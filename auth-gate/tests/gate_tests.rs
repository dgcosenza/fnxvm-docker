use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use fnxvm_auth_gate::config::{
    GateConfig, PLAIN_COOKIE_NAME, SECURE_COOKIE_NAME, validate_next_path,
};
use fnxvm_auth_gate::crypto::{
    DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS, DURATION_30D_SECS,
    generate_session_secret, hash_password_argon2id, validate_argon2id_phc, verify_argon2id_sync,
};
use fnxvm_auth_gate::{AppState, build_router};
use http_body_util::BodyExt;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    dir: PathBuf,
    app: Router,
    user: String,
    password: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn fast_argon2id_hash(password: &str) -> String {
    let params = Params::new(8192, 1, 1, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::generate(&mut OsRng);
    argon2
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string()
}

fn setup(trust_proxy: bool, force_secure_cookie: bool) -> Fixture {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("fnxvm-auth-gate-test-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let user = "fnxvm".to_string();
    let password = "Strong-VM-Test-Password-2026!".to_string();
    let hash = fast_argon2id_hash(&password);
    let secret = generate_session_secret();

    let secrets_path = dir.join("secrets.env");
    fs::write(
        &secrets_path,
        format!("AUTH_USER={user}\nAUTH_PASSWORD_HASH='{hash}'\nAUTH_SESSION_SECRET={secret}\n"),
    )
    .unwrap();

    let cfg = GateConfig {
        socket_path: dir.join("gate.sock"),
        secrets_path,
        state_db_path: dir.join("state.sqlite"),
        trust_proxy,
        force_secure_cookie,
        default_duration_secs: DURATION_14D_SECS,
        argon2_max_concurrency: 2,
        argon2_max_waiters: 16,
        rate_limit_max: 5,
        rate_limit_window_secs: 300,
    };

    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);
    Fixture {
        dir,
        app,
        user,
        password,
    }
}

fn extract_cookie(res: &Response, name: &str) -> Option<(String, i64, bool)> {
    for val in res.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        if let Some(rest) = s.strip_prefix(&format!("{name}=")) {
            let tok = rest.split(';').next()?.trim().to_string();
            let mut max_age = -1i64;
            let mut secure = false;
            for attr in rest.split(';').skip(1) {
                let a = attr.trim();
                if let Some(v) = a.strip_prefix("Max-Age=") {
                    max_age = v.parse::<i64>().unwrap_or(-1);
                }
                if a.eq_ignore_ascii_case("secure") {
                    secure = true;
                }
            }
            return Some((tok, max_age, secure));
        }
    }
    None
}

#[test]
fn argon2id_production_hash_and_validation() {
    let pw = "FNXVM-Argon2id-Check-2026!";
    let phc = hash_password_argon2id(pw).unwrap();
    assert!(phc.starts_with("$argon2id$v=19$m=65536,t=4,p=1$"));
    assert!(validate_argon2id_phc(&phc).is_ok());
    assert!(verify_argon2id_sync(pw, &phc));
    assert!(!verify_argon2id_sync("wrong-password", &phc));
    assert!(validate_argon2id_phc("$2b$10$notargon2id").is_err());
}

#[test]
fn open_redirect_and_auth_loop_paths_are_rejected() {
    assert_eq!(validate_next_path(None), "/");
    assert_eq!(validate_next_path(Some("")), "/");
    assert_eq!(validate_next_path(Some("//evil.example/x")), "/");
    assert_eq!(validate_next_path(Some("/a/..//evil.example")), "/");
    assert_eq!(
        validate_next_path(Some("/a/b/../../..//evil.example/x")),
        "/"
    );
    assert_eq!(validate_next_path(Some("/./..//evil.example")), "/");
    assert_eq!(validate_next_path(Some("https://evil.example/")), "/");
    assert_eq!(validate_next_path(Some("/\\evil.example")), "/");
    assert_eq!(validate_next_path(Some("/auth/login")), "/");
    assert_eq!(validate_next_path(Some("/auth/logout")), "/");
    assert_eq!(validate_next_path(Some("/_fnxvm_auth/verify")), "/");
    assert_eq!(
        validate_next_path(Some("/vnc.html?resize=scale")),
        "/vnc.html?resize=scale"
    );
}

#[tokio::test]
async fn full_login_verify_session_and_logout_revocation_flow() {
    let fx = setup(false, false);

    // Healthz is 200 ok
    let hz = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hz.status(), StatusCode::OK);

    // Unauthenticated verify -> 401
    let unauth_v = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_v.status(), StatusCode::UNAUTHORIZED);

    // Anonymous /auth/session -> 200 {"authenticated":false}
    let sess0 = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sess0.status(), StatusCode::OK);
    let sess0_body = sess0.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(sess0_body.as_ref(), br#"{"authenticated":false}"#);

    // Unauthenticated browser HTML -> 302 to /auth/login?next=...
    let nav = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/unauth")
                .header("x-original-method", "GET")
                .header("x-original-uri", "/vnc.html")
                .header("accept", "text/html,application/xhtml+xml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nav.status(), StatusCode::FOUND);
    assert_eq!(
        nav.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/auth/login?next=%2Fvnc.html"
    );

    // Unauthenticated WebSocket /websockify -> 401 fail-closed
    let ws = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/unauth")
                .header("x-original-method", "GET")
                .header("x-original-uri", "/websockify")
                .header("accept", "text/html")
                .header("upgrade", "websocket")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws.status(), StatusCode::UNAUTHORIZED);

    // Valid login with 30d duration
    let login_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "127.0.0.1:8006")
                .header("origin", "http://127.0.0.1:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header("x-real-ip", "127.0.0.1")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password,
                        "duration": "30d",
                        "next": "/vnc.html"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let (tok, max_age, secure) = extract_cookie(&login_res, PLAIN_COOKIE_NAME).unwrap();
    assert!(!tok.is_empty());
    assert_eq!(max_age, DURATION_30D_SECS);
    assert!(!secure);

    // Verify succeeds with cookie
    let ok_v = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_v.status(), StatusCode::OK);
    assert_eq!(ok_v.headers().get("x-auth-user").unwrap(), "fnxvm");

    // Duplicate cookie smuggling rejected
    let smuggle = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header(
                    "cookie",
                    format!("{PLAIN_COOKIE_NAME}={tok}; {PLAIN_COOKIE_NAME}=forged"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(smuggle.status(), StatusCode::UNAUTHORIZED);

    // /auth/session returns authenticated: true
    let sess1 = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/session")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let sess1_json: serde_json::Value =
        serde_json::from_slice(&sess1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(sess1_json["authenticated"], true);
    assert_eq!(sess1_json["user"], "fnxvm");

    // Logout revokes token immediately
    let out = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/logout")
                .header("host", "127.0.0.1:8006")
                .header("origin", "http://127.0.0.1:8006")
                .header("sec-fetch-site", "same-origin")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(out.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        out.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/auth/login?logged_out=1"
    );

    // Replaying revoked cookie must return 401
    let replay = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn https_tls_header_enforces_host_prefix_secure_cookie() {
    let fx = setup(false, false);

    let login_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password,
                        "duration": "1d"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let (tok, max_age, secure) = extract_cookie(&login_res, SECURE_COOKIE_NAME).unwrap();
    assert!(!tok.is_empty());
    assert_eq!(max_age, DURATION_1D_SECS);
    assert!(secure);

    // Invalid duration falls back to configured default (14d)
    let fallback_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password,
                        "duration": "999d"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, fallback_age, _) = extract_cookie(&fallback_res, SECURE_COOKIE_NAME).unwrap();
    assert_eq!(fallback_age, DURATION_14D_SECS);

    // 7d duration works
    let d7_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password,
                        "duration": "7d"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, d7_age, _) = extract_cookie(&d7_res, SECURE_COOKIE_NAME).unwrap();
    assert_eq!(d7_age, DURATION_7D_SECS);
}

#[tokio::test]
async fn csrf_and_ipv6_64_rate_limiting_and_fail_closed_secrets() {
    let fx = setup(true, false);

    // Cross-site CSRF blocked with 403
    let bad_csrf = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "https://evil.example")
                .header("sec-fetch-site", "cross-site")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"fnxvm","password":"bad"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // 5 failed logins across different IPv6 addresses in the same /64 trigger 429
    for i in 1..=5 {
        let res = fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/login")
                    .header("host", "vm.example.test")
                    .header("origin", "https://vm.example.test")
                    .header("sec-fetch-site", "same-origin")
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", format!("2001:db8:42:1::{i:x}"))
                    .body(Body::from(r#"{"username":"fnxvm","password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    let throttled = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header("cf-connecting-ip", "2001:db8:42:1::cafe")
                .body(Body::from(r#"{"username":"fnxvm","password":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.headers().contains_key(header::RETRY_AFTER));

    // Removing secrets fails closed with 500
    fs::remove_file(fx.dir.join("secrets.env")).unwrap();
    let fail_closed = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fail_closed.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn logout_cookie_scope_and_trusted_proxy_https_detection() {
    // Plain HTTP logout clears fnxvm_session without emitting a Secure __Host- cookie
    let http_fx = setup(false, false);
    let http_out = http_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/logout")
                .header("host", "127.0.0.1:8006")
                .header("origin", "http://127.0.0.1:8006")
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(http_out.status(), StatusCode::SEE_OTHER);
    assert!(extract_cookie(&http_out, PLAIN_COOKIE_NAME).is_some());
    assert!(extract_cookie(&http_out, SECURE_COOKIE_NAME).is_none());

    // Spoofed X-Forwarded-Proto is ignored when trust_proxy=false
    let spoofed = http_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "http://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-forwarded-proto", "https")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": http_fx.user,
                        "password": http_fx.password,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoofed.status(), StatusCode::OK);
    assert!(extract_cookie(&spoofed, PLAIN_COOKIE_NAME).is_some());
    assert!(extract_cookie(&spoofed, SECURE_COOKIE_NAME).is_none());

    // Trusted proxy X-Forwarded-Proto: https enables __Host-fnxvm_session and HTTPS logout clears both
    let proxy_fx = setup(true, false);
    let https_out = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/logout")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(https_out.status(), StatusCode::SEE_OTHER);
    let (_, plain_age, plain_sec) = extract_cookie(&https_out, PLAIN_COOKIE_NAME).unwrap();
    let (_, host_age, host_sec) = extract_cookie(&https_out, SECURE_COOKIE_NAME).unwrap();
    assert_eq!(plain_age, 0);
    assert!(!plain_sec);
    assert_eq!(host_age, 0);
    assert!(host_sec);
}

#[tokio::test]
async fn cswsh_origin_check_https_csrf_scheme_rightmost_xff_and_concurrent_toctou() {
    // 1. Rightmost XFF prevents leftmost spoofing rate-limit bypass
    let proxy_fx = setup(true, false);
    for i in 1..=5 {
        let res = proxy_fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/login")
                    .header("host", "vm.example.test")
                    .header("origin", "https://vm.example.test")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-forwarded-proto", "https")
                    .header("x-forwarded-for", format!("198.51.100.{i}, 203.0.113.55"))
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"username":"fnxvm","password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let xff_limited = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-for", "198.51.100.99, 203.0.113.55")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"fnxvm","password":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xff_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. HTTPS request rejects http:// Origin in CSRF check (cross-scheme CSRF)
    let cross_scheme = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "http://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-for", "192.0.2.10")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": proxy_fx.user,
                        "password": proxy_fx.password,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_scheme.status(), StatusCode::FORBIDDEN);

    // 3. WebSocket CSWSH protection on /_fnxvm_auth/verify
    let login_res = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-for", "192.0.2.11")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": proxy_fx.user,
                        "password": proxy_fx.password,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let (tok, _, _) = extract_cookie(&login_res, SECURE_COOKIE_NAME).unwrap();

    // Cross-origin WS upgrade -> 403
    let ws_evil = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header("host", "vm.example.test")
                .header("x-forwarded-proto", "https")
                .header("upgrade", "websocket")
                .header("origin", "https://evil.example")
                .header("cookie", format!("{SECURE_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws_evil.status(), StatusCode::FORBIDDEN);

    // Sibling subdomain (Sec-Fetch-Site: same-site) WS upgrade -> 403
    let ws_sibling = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header("host", "vm.example.test")
                .header("x-forwarded-proto", "https")
                .header("upgrade", "websocket")
                .header("sec-fetch-site", "same-site")
                .header("cookie", format!("{SECURE_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws_sibling.status(), StatusCode::FORBIDDEN);

    // HTTP Origin on HTTPS WS upgrade -> 403
    let ws_downgrade = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header("host", "vm.example.test")
                .header("x-forwarded-proto", "https")
                .header("upgrade", "websocket")
                .header("origin", "http://vm.example.test")
                .header("cookie", format!("{SECURE_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws_downgrade.status(), StatusCode::FORBIDDEN);

    // Valid same-origin HTTPS WS upgrade -> 200
    let ws_ok = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header("host", "vm.example.test")
                .header("x-forwarded-proto", "https")
                .header("upgrade", "websocket")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("cookie", format!("{SECURE_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws_ok.status(), StatusCode::OK);

    // Headerless non-browser WS client -> 200
    let ws_cli = proxy_fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/_fnxvm_auth/verify")
                .header("host", "vm.example.test")
                .header("x-forwarded-proto", "https")
                .header("upgrade", "websocket")
                .header("cookie", format!("{SECURE_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws_cli.status(), StatusCode::OK);

    // 4. Concurrent login burst cannot bypass rate_limit_max (TOCTOU protection)
    let burst_fx = setup(false, false);
    let mut handles = Vec::new();
    for _ in 0..12 {
        let app = burst_fx.app.clone();
        handles.push(tokio::spawn(async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/login")
                    .header("host", "127.0.0.1:8006")
                    .header("origin", "http://127.0.0.1:8006")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", "192.0.2.88")
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"username":"fnxvm","password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }));
    }
    let mut count_401 = 0usize;
    let mut count_429 = 0usize;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::UNAUTHORIZED => count_401 += 1,
            StatusCode::TOO_MANY_REQUESTS => count_429 += 1,
            other => panic!("unexpected status during concurrent burst: {other}"),
        }
    }
    assert!(
        count_401 <= 5,
        "expected at most 5 verified failures in burst, got {count_401}"
    );
    assert!(
        count_429 >= 7,
        "expected at least 7 throttled requests in burst, got {count_429}"
    );
}
