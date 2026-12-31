use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::Response;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use fnxvm_auth_gate::config::{
    DEFAULT_AUTH_SUBTITLE, DEFAULT_AUTH_TITLE, GateConfig, MAX_AUTH_BRANDING_CHARS,
    PLAIN_COOKIE_NAME, PLAIN_MFA_PENDING_COOKIE_NAME, SECURE_COOKIE_NAME,
    SECURE_MFA_PENDING_COOKIE_NAME, resolve_branding_value, sanitize_branding_text,
    validate_next_path,
};
use fnxvm_auth_gate::crypto::{
    DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS, DURATION_30D_SECS,
    decrypt_totp_secret, encrypt_totp_secret, generate_session_secret, hash_password_argon2id,
    now_unix_secs, validate_argon2id_phc, verify_argon2id_sync,
};
use fnxvm_auth_gate::db::StateDb;
use fnxvm_auth_gate::totp;
use fnxvm_auth_gate::ui::{FAVICON_SVG, LOGIN_CSS, LOGIN_JS, SECURITY_JS, SIGNOUT_JS, THEME_INIT_JS};
use fnxvm_auth_gate::{AppState, build_router};
use http_body_util::BodyExt;
use p256::ecdsa::{SigningKey, signature::Signer};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    dir: PathBuf,
    app: Router,
    state: Arc<AppState>,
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

fn setup_with_options(
    trust_proxy: bool,
    force_secure_cookie: bool,
    user_email: Option<String>,
    webauthn_rp_id: Option<String>,
    webauthn_origin: Option<String>,
) -> Fixture {
    setup_with_branding(
        trust_proxy,
        force_secure_cookie,
        user_email,
        webauthn_rp_id,
        webauthn_origin,
        None,
        None,
    )
}

fn setup_with_branding(
    trust_proxy: bool,
    force_secure_cookie: bool,
    user_email: Option<String>,
    webauthn_rp_id: Option<String>,
    webauthn_origin: Option<String>,
    auth_title: Option<&str>,
    auth_subtitle: Option<&str>,
) -> Fixture {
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
        default_duration_secs: DURATION_7D_SECS,
        argon2_max_concurrency: 2,
        argon2_max_waiters: 16,
        rate_limit_max: 5,
        rate_limit_window_secs: 300,
        user_email,
        webauthn_rp_id,
        webauthn_origin,
        auth_title: resolve_branding_value(auth_title, DEFAULT_AUTH_TITLE),
        auth_subtitle: resolve_branding_value(auth_subtitle, DEFAULT_AUTH_SUBTITLE),
    };

    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(Arc::clone(&state));
    Fixture {
        dir,
        app,
        state,
        user,
        password,
    }
}

fn setup(trust_proxy: bool, force_secure_cookie: bool) -> Fixture {
    setup_with_options(trust_proxy, force_secure_cookie, None, None, None)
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

async fn read_json(res: Response) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn read_text(res: Response) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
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
fn totp_secret_aead_roundtrip_and_tamper_detection() {
    let session_secret = generate_session_secret();
    let raw = totp::generate_totp_secret_bytes();
    let enc = encrypt_totp_secret(&session_secret, &raw).unwrap();
    assert!(enc.starts_with("v1:"));
    let dec = decrypt_totp_secret(&session_secret, &enc).unwrap();
    assert_eq!(dec, raw);

    // Wrong key fails authentication
    let other_secret = generate_session_secret();
    assert!(decrypt_totp_secret(&other_secret, &enc).is_none());

    // Tampered ciphertext fails authentication
    let mut chars: Vec<char> = enc.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
    let tampered: String = chars.into_iter().collect();
    assert!(decrypt_totp_secret(&session_secret, &tampered).is_none());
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
    assert_eq!(validate_next_path(Some("/auth/mfa")), "/");
    assert_eq!(validate_next_path(Some("/_fnxvm_auth/verify")), "/");
    assert_eq!(validate_next_path(Some("/auth/security")), "/auth/security");
    assert_eq!(validate_next_path(Some("/auth/security/state")), "/");
    assert_eq!(
        validate_next_path(Some("/vnc.html?resize=scale")),
        "/vnc.html?resize=scale"
    );
}

#[test]
fn sqlite_falls_back_when_primary_path_is_unwritable() {
    let unwritable = PathBuf::from("/dev/null/impossible-dir/state.sqlite");
    let db = StateDb::open(&unwritable, 10, 300).expect("fallback DB should open cleanly");
    assert_ne!(db.path(), unwritable.as_path());
    assert!(db.count_webauthn_credentials().is_ok());
}

#[test]
fn webauthn_rp_resolution_dynamic_overrides_and_rejection() {
    let fx = setup(true, false);

    // 1. Plain HTTP localhost:8006 -> rpId=localhost, origin=http://localhost:8006
    let mut h_local = HeaderMap::new();
    h_local.insert(header::HOST, "localhost:8006".parse().unwrap());
    let ctx = fx.state.config.resolve_webauthn_rp(&h_local).unwrap();
    assert_eq!(ctx.rp_id, "localhost");
    assert_eq!(ctx.origin_str, "http://localhost:8006");

    // 2. HTTPS behind trusted proxy with X-Forwarded-Host
    let mut h_proxy = HeaderMap::new();
    h_proxy.insert(header::HOST, "127.0.0.1:8006".parse().unwrap());
    h_proxy.insert("x-forwarded-host", "vm.example.test".parse().unwrap());
    h_proxy.insert("x-forwarded-proto", "https".parse().unwrap());
    h_proxy.insert(header::ORIGIN, "https://vm.example.test".parse().unwrap());
    let ctx_proxy = fx.state.config.resolve_webauthn_rp(&h_proxy).unwrap();
    assert_eq!(ctx_proxy.rp_id, "vm.example.test");
    assert_eq!(ctx_proxy.origin_str, "https://vm.example.test");

    // 3. Plain HTTP on non-localhost domain is rejected
    let mut h_plain_domain = HeaderMap::new();
    h_plain_domain.insert(header::HOST, "vm.example.test".parse().unwrap());
    assert!(fx.state.config.resolve_webauthn_rp(&h_plain_domain).is_err());

    // 4. IP literal is rejected as WebAuthn RP ID
    let mut h_ip = HeaderMap::new();
    h_ip.insert(header::HOST, "127.0.0.1:8006".parse().unwrap());
    h_ip.insert("x-fnxvm-tls", "on".parse().unwrap());
    assert!(fx.state.config.resolve_webauthn_rp(&h_ip).is_err());

    // 5. Untrusted Origin header is rejected
    let mut h_bad_origin = HeaderMap::new();
    h_bad_origin.insert(header::HOST, "vm.example.test".parse().unwrap());
    h_bad_origin.insert("x-forwarded-proto", "https".parse().unwrap());
    h_bad_origin.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    assert!(fx.state.config.resolve_webauthn_rp(&h_bad_origin).is_err());

    // 6. Explicit RP ID (parent domain) + Origin override works and rejects spoofed host
    let fx_override = setup_with_options(
        true,
        true,
        None,
        Some("example.test".to_string()),
        Some("https://vm.example.test".to_string()),
    );
    let mut h_ok = HeaderMap::new();
    h_ok.insert(header::HOST, "vm.example.test".parse().unwrap());
    h_ok.insert(header::ORIGIN, "https://vm.example.test".parse().unwrap());
    let ctx_ov = fx_override.state.config.resolve_webauthn_rp(&h_ok).unwrap();
    assert_eq!(ctx_ov.rp_id, "example.test");
    assert_eq!(ctx_ov.origin_str, "https://vm.example.test");

    let mut h_wrong_host = HeaderMap::new();
    h_wrong_host.insert(header::HOST, "other.example.test".parse().unwrap());
    assert!(
        fx_override
            .state
            .config
            .resolve_webauthn_rp(&h_wrong_host)
            .is_err()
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

    // Unauthenticated browser HTML -> 302 to /auth/login?next=<encoded>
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

    // Valid login with 30d duration (backward compatible password-only flow)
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
    let sess1_json = read_json(sess1).await;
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
async fn username_and_email_login_case_insensitive_and_dummy_argon2_path() {
    let fx = setup_with_options(
        false,
        false,
        Some("operator@example.test".to_string()),
        None,
        None,
    );

    // 1. Unknown identifier executes dummy Argon2id verification path and returns 401
    let start_unknown = std::time::Instant::now();
    let bad_user = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header("x-real-ip", "192.0.2.50")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": "nonexistent@example.test",
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_user.status(), StatusCode::UNAUTHORIZED);
    // Dummy Argon2id hash has m=65536, t=4, p=1 so it always executes real work (> 5 ms).
    assert!(
        start_unknown.elapsed().as_millis() >= 5,
        "unknown user must execute dummy Argon2id work"
    );

    // 2. Case-insensitive username login succeeds
    let upper_user = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header("x-real-ip", "192.0.2.51")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": "  FNXVM  ",
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upper_user.status(), StatusCode::OK);
    let (tok, max_age, _) = extract_cookie(&upper_user, PLAIN_COOKIE_NAME).unwrap();
    assert_eq!(max_age, DURATION_7D_SECS);

    // 3. Case-insensitive configured email alias login succeeds
    let email_login = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header("x-real-ip", "192.0.2.52")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": "Operator@Example.TEST",
                        "password": fx.password,
                        "duration": "14d"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(email_login.status(), StatusCode::OK);
    let (_, age_14d, _) = extract_cookie(&email_login, PLAIN_COOKIE_NAME).unwrap();
    assert_eq!(age_14d, DURATION_14D_SECS);

    // 4. Update email alias in SQLite via CSRF-protected /auth/security/email
    let state_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/security/state")
                .header("host", "localhost:8006")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(state_res.status(), StatusCode::OK);
    let state_json = read_json(state_res).await;
    let csrf = state_json["csrf_token"].as_str().unwrap().to_string();
    assert_eq!(state_json["email"], "operator@example.test");

    // Missing CSRF token is blocked
    let no_csrf = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/email")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"email":"new-alias@example.test"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // Valid CSRF updates email alias
    let update_email = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/email")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"email":"new-alias@example.test"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_email.status(), StatusCode::OK);

    // Old env email no longer accepted; new DB email succeeds
    let old_email_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header("x-real-ip", "192.0.2.53")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": "operator@example.test",
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_email_res.status(), StatusCode::UNAUTHORIZED);

    let new_email_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header("x-real-ip", "192.0.2.54")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": "NEW-ALIAS@example.test",
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_email_res.status(), StatusCode::OK);
}

#[tokio::test]
async fn https_tls_header_enforces_host_prefix_secure_cookie_and_all_durations() {
    let fx = setup(false, false);

    for (raw_dur, expected_secs) in [
        ("1d", DURATION_1D_SECS),
        ("7d", DURATION_7D_SECS),
        ("14d", DURATION_14D_SECS),
        ("30d", DURATION_30D_SECS),
        ("999d", DURATION_7D_SECS),
    ] {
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
                    .header("x-fnxvm-tls", "on")
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&json!({
                            "username": fx.user,
                            "password": fx.password,
                            "duration": raw_dur
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (tok, max_age, secure) = extract_cookie(&res, SECURE_COOKIE_NAME).unwrap();
        assert!(!tok.is_empty());
        assert_eq!(max_age, expected_secs, "duration={raw_dur}");
        assert!(secure);
    }
}

#[tokio::test]
async fn full_totp_lifecycle_replay_lockout_recovery_regenerate_and_disable() {
    let fx = setup(false, false);

    // 0. Unauthenticated GET /auth/security redirects to /auth/login?next=%2Fauth%2Fsecurity
    let unauth_sec = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/security")
                .header("host", "vm.example.test")
                .header("x-fnxvm-tls", "on")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_sec.status(), StatusCode::FOUND);
    assert_eq!(
        unauth_sec
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/auth/login?next=%2Fauth%2Fsecurity"
    );

    // 1. Password-only login works immediately while TOTP is disabled
    let login1 = fx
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
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login1.status(), StatusCode::OK);
    let (session_tok, _, _) = extract_cookie(&login1, SECURE_COOKIE_NAME).unwrap();

    // 2. Fetch CSRF token from /auth/security/state
    let state_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/security/state")
                .header("host", "vm.example.test")
                .header("x-fnxvm-tls", "on")
                .header("cookie", format!("{SECURE_COOKIE_NAME}={session_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(state_res.status(), StatusCode::OK);
    let state_json = read_json(state_res).await;
    assert_eq!(state_json["totp_enabled"], false);
    let csrf = state_json["csrf_token"].as_str().unwrap().to_string();

    // 3. Start TOTP setup -> local SVG QR data URI + Base32 secret
    let start_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/totp/start")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{SECURE_COOKIE_NAME}={session_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_res.status(), StatusCode::OK);
    let start_json = read_json(start_res).await;
    let secret_b32 = start_json["secret"].as_str().unwrap().to_string();
    assert!(
        start_json["qr_svg_data_uri"]
            .as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    assert!(
        start_json["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/FnxVM:")
    );
    let raw_secret = data_encoding::BASE32_NOPAD
        .decode(secret_b32.as_bytes())
        .unwrap();

    // 4. Confirm TOTP with step - 1 code -> activates TOTP and returns 8 single-use recovery codes
    let now = now_unix_secs();
    let base_step = now.div_euclid(30);
    let confirm_code = totp::totp_code_at_step(&raw_secret, base_step - 1).unwrap();
    let confirm_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/totp/confirm")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{SECURE_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({ "code": confirm_code })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_res.status(), StatusCode::OK);
    let confirm_json = read_json(confirm_res).await;
    assert_eq!(confirm_json["totp_enabled"], true);
    let recovery_codes: Vec<String> = confirm_json["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(recovery_codes.len(), 8);

    // 5. Password login now sets Secure pending MFA cookie and does NOT emit session cookie yet
    let mfa_login = fx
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
                .header("x-real-ip", "192.0.2.60")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password,
                        "duration": "30d"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_login.status(), StatusCode::OK);
    let (mfa_pending, mfa_age, mfa_sec) =
        extract_cookie(&mfa_login, SECURE_MFA_PENDING_COOKIE_NAME).unwrap();
    assert_eq!(mfa_age, 600);
    assert!(mfa_sec);
    assert!(extract_cookie(&mfa_login, SECURE_COOKIE_NAME).is_none());
    let mfa_login_json = read_json(mfa_login).await;
    assert_eq!(mfa_login_json["mfa_required"], true);

    // 6. Replaying already-used step (confirm_code) is rejected!
    let replay_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/mfa")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-real-ip", "192.0.2.60")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("{SECURE_MFA_PENDING_COOKIE_NAME}={mfa_pending}"),
                )
                .body(Body::from(
                    serde_json::to_string(&json!({ "code": confirm_code })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_res.status(), StatusCode::UNAUTHORIZED);

    // 7. Next step code succeeds, honors chosen 30d duration, and clears pending MFA cookie!
    let next_code = totp::totp_code_at_step(&raw_secret, base_step).unwrap();
    let verify_ok = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/mfa")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-real-ip", "192.0.2.60")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("{SECURE_MFA_PENDING_COOKIE_NAME}={mfa_pending}"),
                )
                .body(Body::from(
                    serde_json::to_string(&json!({ "code": next_code })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify_ok.status(), StatusCode::OK);
    let (_, sess_age, _) = extract_cookie(&verify_ok, SECURE_COOKIE_NAME).unwrap();
    assert_eq!(sess_age, DURATION_30D_SECS);
    let (_, cleared_age, _) = extract_cookie(&verify_ok, SECURE_MFA_PENDING_COOKIE_NAME).unwrap();
    assert_eq!(cleared_age, 0);

    // 8. Single-use recovery code works once (preserving 1d duration) and fails on replay
    let mfa_login2 = fx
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
                .header("x-real-ip", "192.0.2.61")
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
    let (mfa_pending2, _, _) =
        extract_cookie(&mfa_login2, SECURE_MFA_PENDING_COOKIE_NAME).unwrap();

    let rc_ok = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/mfa")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-real-ip", "192.0.2.61")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("{SECURE_MFA_PENDING_COOKIE_NAME}={mfa_pending2}"),
                )
                .body(Body::from(
                    serde_json::to_string(&json!({ "code": recovery_codes[0].to_lowercase() }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rc_ok.status(), StatusCode::OK);
    let (_, rc_age, _) = extract_cookie(&rc_ok, SECURE_COOKIE_NAME).unwrap();
    assert_eq!(rc_age, DURATION_1D_SECS);

    // 9. 5 invalid MFA attempts (using already-consumed recovery code) lock out and clear pending_mfa
    let mfa_login3 = fx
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
                .header("x-real-ip", "192.0.2.62")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (mfa_pending3, _, _) =
        extract_cookie(&mfa_login3, SECURE_MFA_PENDING_COOKIE_NAME).unwrap();

    for attempt in 1..=5 {
        let bad_rc = fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/mfa")
                    .header("host", "vm.example.test")
                    .header("origin", "https://vm.example.test")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-fnxvm-tls", "on")
                    .header("x-real-ip", format!("192.0.2.{}", 70 + attempt))
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .header(
                        "cookie",
                        format!("{SECURE_MFA_PENDING_COOKIE_NAME}={mfa_pending3}"),
                    )
                    .body(Body::from(
                        serde_json::to_string(&json!({ "code": recovery_codes[0] })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_rc.status(), StatusCode::UNAUTHORIZED);
        let bad_json = read_json(bad_rc).await;
        if attempt == 5 {
            assert_eq!(bad_json["locked"], true);
        } else {
            assert_eq!(bad_json["remaining_attempts"], 5 - attempt);
        }
    }

    // 10. Regenerate recovery codes (password-protected) invalidates old codes and emits 8 new ones
    let regen_bad = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/totp/recovery/regenerate")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{SECURE_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"password":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(regen_bad.status(), StatusCode::UNAUTHORIZED);

    let regen_ok = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/totp/recovery/regenerate")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{SECURE_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({ "password": fx.password })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(regen_ok.status(), StatusCode::OK);
    let regen_json = read_json(regen_ok).await;
    assert_eq!(regen_json["recovery_codes"].as_array().unwrap().len(), 8);
    assert_eq!(regen_json["recovery_codes_remaining"], 8);

    // 11. Disable TOTP requires current Argon2id password
    let bad_disable = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/totp/disable")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{SECURE_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"password":"wrong-password"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_disable.status(), StatusCode::UNAUTHORIZED);

    let good_disable = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/totp/disable")
                .header("host", "vm.example.test")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-fnxvm-tls", "on")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{SECURE_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({ "password": fx.password })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good_disable.status(), StatusCode::OK);
    let disable_json = read_json(good_disable).await;
    assert_eq!(disable_json["totp_enabled"], false);
}

#[tokio::test]
async fn passkey_synthetic_es256_roundtrip_signal_404_rename_and_delete() {
    let fx = setup(true, false);

    // 1. Dynamic RP ID on HTTPS custom domain returns discoverable preferred options
    let opt_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/passkey/login/options")
                .header("host", "vm.example.test")
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_res.status(), StatusCode::OK);
    let opt_json = read_json(opt_res).await;
    assert_eq!(opt_json["rpId"], "vm.example.test");
    assert_eq!(opt_json["options"]["rpId"], "vm.example.test");
    assert_eq!(opt_json["options"]["userVerification"], "preferred");
    assert_eq!(opt_json["options"]["allowCredentials"], json!([]));
    let chal_id = opt_json["challenge_id"].as_str().unwrap().to_string();

    // 2. Verifying an unknown credential ID returns explicit HTTP 404 (Signal API path)
    let unknown_id = URL_SAFE_NO_PAD.encode(b"stale-deleted-passkey-id");
    let unk_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/passkey/login/verify")
                .header("host", "vm.example.test")
                .header("x-forwarded-proto", "https")
                .header("origin", "https://vm.example.test")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "192.0.2.80")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "challenge_id": chal_id,
                        "credential": {
                            "id": unknown_id,
                            "rawId": unknown_id,
                            "type": "public-key",
                            "response": {
                                "authenticatorData": URL_SAFE_NO_PAD.encode([0u8; 37]),
                                "clientDataJSON": URL_SAFE_NO_PAD.encode(b"{}"),
                                "signature": URL_SAFE_NO_PAD.encode([1u8; 64])
                            }
                        }
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unk_res.status(), StatusCode::NOT_FOUND);
    let unk_json = read_json(unk_res).await;
    assert_eq!(unk_json["unknown_credential"], true);

    // 3. Sign in with password to register a synthetic ES256 passkey on http://localhost:8006
    let pw_login = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "192.0.2.81")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pw_login.status(), StatusCode::OK);
    let (session_tok, _, _) = extract_cookie(&pw_login, PLAIN_COOKIE_NAME).unwrap();

    let state_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/security/state")
                .header("host", "localhost:8006")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={session_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let state_json = read_json(state_res).await;
    assert_eq!(state_json["webauthn_available"], true);
    assert_eq!(state_json["rpId"], "localhost");
    let csrf = state_json["csrf_token"].as_str().unwrap().to_string();
    let user_id_b64 = state_json["passkeyUserId"].as_str().unwrap().to_string();

    // Start registration on localhost:8006
    let reg_opt_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/passkeys/register/options")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={session_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_opt_res.status(), StatusCode::OK);
    let reg_opt_json = read_json(reg_opt_res).await;
    let reg_chal_id = reg_opt_json["challenge_id"].as_str().unwrap().to_string();
    let reg_challenge_b64 = reg_opt_json["options"]["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(reg_opt_json["options"]["rp"]["id"], "localhost");
    assert_eq!(
        reg_opt_json["options"]["authenticatorSelection"]["userVerification"],
        "preferred"
    );
    assert_eq!(
        reg_opt_json["options"]["authenticatorSelection"]["residentKey"],
        "required"
    );

    // Synthesize a valid WebAuthn ES256 attestationObject (fmt="none", UP=1, UV=0, AT=1)
    let signing_key = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let verifying_key = signing_key.verifying_key();
    let sec1 = verifying_key.to_sec1_point(false);
    let x_bytes = sec1.x().unwrap().as_slice().to_vec();
    let y_bytes = sec1.y().unwrap().as_slice().to_vec();

    let mut cose_map = std::collections::BTreeMap::new();
    cose_map.insert(
        serde_cbor_2::Value::Integer(1),
        serde_cbor_2::Value::Integer(2),
    );
    cose_map.insert(
        serde_cbor_2::Value::Integer(3),
        serde_cbor_2::Value::Integer(-7),
    );
    cose_map.insert(
        serde_cbor_2::Value::Integer(-1),
        serde_cbor_2::Value::Integer(1),
    );
    cose_map.insert(
        serde_cbor_2::Value::Integer(-2),
        serde_cbor_2::Value::Bytes(x_bytes),
    );
    cose_map.insert(
        serde_cbor_2::Value::Integer(-3),
        serde_cbor_2::Value::Bytes(y_bytes),
    );
    let cose_bytes = serde_cbor_2::to_vec(&serde_cbor_2::Value::Map(cose_map)).unwrap();

    let rp_id_hash = Sha256::digest(b"localhost");
    let cred_id_bytes = b"fnxvm-synthetic-es256-cred-01".to_vec();
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(&cred_id_bytes);
    let aaguid_uuid = uuid::Uuid::parse_str("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4").unwrap();

    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(0x41); // UP=1, UV=0, AT=1 (verifies preferred UV does not require UV=1)
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    auth_data.extend_from_slice(aaguid_uuid.as_bytes());
    auth_data.extend_from_slice(&(cred_id_bytes.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id_bytes);
    auth_data.extend_from_slice(&cose_bytes);

    let mut att_map = std::collections::BTreeMap::new();
    att_map.insert(
        serde_cbor_2::Value::Text("fmt".to_string()),
        serde_cbor_2::Value::Text("none".to_string()),
    );
    att_map.insert(
        serde_cbor_2::Value::Text("attStmt".to_string()),
        serde_cbor_2::Value::Map(std::collections::BTreeMap::new()),
    );
    att_map.insert(
        serde_cbor_2::Value::Text("authData".to_string()),
        serde_cbor_2::Value::Bytes(auth_data),
    );
    let att_obj_bytes = serde_cbor_2::to_vec(&serde_cbor_2::Value::Map(att_map)).unwrap();

    let reg_client_data = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": reg_challenge_b64,
        "origin": "http://localhost:8006"
    }))
    .unwrap();

    let reg_verify = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/passkeys/register/verify")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "challenge_id": reg_chal_id,
                        "credential": {
                            "id": cred_id_b64,
                            "rawId": cred_id_b64,
                            "type": "public-key",
                            "response": {
                                "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj_bytes),
                                "clientDataJSON": URL_SAFE_NO_PAD.encode(&reg_client_data),
                                "transports": ["internal", "hybrid"]
                            }
                        }
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_verify.status(), StatusCode::OK);
    let reg_verify_json = read_json(reg_verify).await;
    assert_eq!(
        reg_verify_json["passkey"]["aaguid"],
        "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"
    );
    assert_eq!(
        reg_verify_json["passkey"]["name"],
        "Google Password Manager"
    );

    // 4. Discoverable Passkey login with duration="14d" and UV=0, UP=1 assertion
    let login_opt = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/passkey/login/options")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"duration":"14d","next":"/vnc.html"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_opt.status(), StatusCode::OK);
    let login_opt_json = read_json(login_opt).await;
    let login_chal_id = login_opt_json["challenge_id"].as_str().unwrap().to_string();
    let login_challenge_b64 = login_opt_json["options"]["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    let auth_client_data = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": login_challenge_b64,
        "origin": "http://localhost:8006"
    }))
    .unwrap();
    let client_data_hash = Sha256::digest(&auth_client_data);
    let mut assertion_auth_data = Vec::new();
    assertion_auth_data.extend_from_slice(&rp_id_hash);
    assertion_auth_data.push(0x01); // UP=1, UV=0
    assertion_auth_data.extend_from_slice(&2u32.to_be_bytes());

    let mut signed_payload = Vec::new();
    signed_payload.extend_from_slice(&assertion_auth_data);
    signed_payload.extend_from_slice(&client_data_hash);
    let sig: p256::ecdsa::DerSignature = signing_key.sign(&signed_payload);

    let login_verify = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/passkey/login/verify")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "192.0.2.82")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "challenge_id": login_chal_id,
                        "duration": "14d",
                        "credential": {
                            "id": cred_id_b64,
                            "rawId": cred_id_b64,
                            "type": "public-key",
                            "response": {
                                "authenticatorData": URL_SAFE_NO_PAD.encode(&assertion_auth_data),
                                "clientDataJSON": URL_SAFE_NO_PAD.encode(&auth_client_data),
                                "signature": URL_SAFE_NO_PAD.encode(sig.as_bytes()),
                                "userHandle": user_id_b64
                            }
                        }
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_verify.status(), StatusCode::OK);
    let (pk_tok, pk_age, _) = extract_cookie(&login_verify, PLAIN_COOKIE_NAME).unwrap();
    assert!(!pk_tok.is_empty());
    assert_eq!(pk_age, DURATION_14D_SECS);
    let login_verify_json = read_json(login_verify).await;
    assert_eq!(login_verify_json["redirect"], "/vnc.html");

    // 5. Rename and Delete passkey
    let rename_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/passkeys/rename")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "id": cred_id_b64,
                        "name": "Workstation Key"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename_res.status(), StatusCode::OK);
    let rename_json = read_json(rename_res).await;
    assert_eq!(rename_json["name"], "Workstation Key");

    let delete_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/security/passkeys/delete")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", &csrf)
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={session_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({ "id": cred_id_b64 })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delete_res.status(), StatusCode::OK);
    let del_json = read_json(delete_res).await;
    assert_eq!(del_json["remaining_ids"], json!([]));
    assert_eq!(del_json["rpId"], "localhost");
}

#[tokio::test]
async fn strict_csp_and_typography_gates_across_all_rendered_pages_and_assets() {
    let fx = setup(false, false);

    let login_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let csp = login_res
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("style-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));
    let login_html = read_text(login_res).await;
    assert!(login_html.contains("autocomplete=\"username webauthn\""));
    assert!(login_html.contains("<option value=\"7d\" selected>7 days</option>"));
    assert!(login_html.contains("data-webauthn-available=\"1\""));

    // On IP address host (127.0.0.1), data-webauthn-available is "0"
    let login_ip_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/login")
                .header("host", "127.0.0.1:8006")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let login_ip_html = read_text(login_ip_res).await;
    assert!(login_ip_html.contains("data-webauthn-available=\"0\""));

    let logout_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/logout")
                .header("host", "localhost:8006")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);
    let logout_html = read_text(logout_res).await;

    // Sign in to render /auth/security
    let auth_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "username": fx.user,
                        "password": fx.password
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (tok, _, _) = extract_cookie(&auth_res, PLAIN_COOKIE_NAME).unwrap();

    let sec_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/security")
                .header("host", "localhost:8006")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sec_res.status(), StatusCode::OK);
    assert_eq!(
        sec_res
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        csp
    );
    let sec_html = read_text(sec_res).await;

    // Verify zero inline script/style/handlers on all HTML pages
    for (name, html) in [
        ("login.html", &login_html),
        ("logout.html", &logout_html),
        ("security.html", &sec_html),
    ] {
        assert!(!html.contains("<script>"), "{name} has inline script");
        assert!(!html.contains("<style"), "{name} has inline style tag");
        assert!(!html.contains("style=\""), "{name} has inline style attr");
        assert!(!html.contains("onclick="), "{name} has inline onclick");
        assert!(!html.contains("onchange="), "{name} has inline onchange");
        assert!(!html.contains("onsubmit="), "{name} has inline onsubmit");
    }

    // Verify zero em dashes and zero ellipses in all HTML, CSS, JS, and SVG assets
    let three_dots = ".".repeat(3);
    let ent_mdash = concat!("&", "mdash;");
    let ent_mdash_num = concat!("&#", "8212;");
    let ent_hellip = concat!("&", "hellip;");
    let ent_hellip_num = concat!("&#", "8230;");
    for (name, content) in [
        ("login.html", login_html.as_str()),
        ("logout.html", logout_html.as_str()),
        ("security.html", sec_html.as_str()),
        ("login.css", LOGIN_CSS),
        ("theme-init.js", THEME_INIT_JS),
        ("login.js", LOGIN_JS),
        ("security.js", SECURITY_JS),
        ("signout.js", SIGNOUT_JS),
        ("favicon.svg", FAVICON_SVG),
    ] {
        assert!(!content.contains('\u{2014}'), "{name} contains em dash");
        assert!(!content.contains(ent_mdash), "{name} contains mdash entity");
        assert!(
            !content.contains(ent_mdash_num),
            "{name} contains numeric mdash entity"
        );
        assert!(!content.contains(&three_dots), "{name} contains ellipsis");
        assert!(
            !content.contains('\u{2026}'),
            "{name} contains unicode ellipsis"
        );
        assert!(
            !content.contains(ent_hellip),
            "{name} contains hellip entity"
        );
        assert!(
            !content.contains(ent_hellip_num),
            "{name} contains numeric hellip entity"
        );
    }

    // Static asset routes serve 200 OK
    for asset_uri in [
        "/auth/assets/theme-init.js",
        "/auth/assets/login.css",
        "/auth/assets/login.js",
        "/auth/assets/security.js",
        "/auth/assets/signout.js",
        "/auth/assets/favicon.svg",
    ] {
        let asset_res = fx
            .app
            .clone()
            .oneshot(Request::builder().uri(asset_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(asset_res.status(), StatusCode::OK, "asset {asset_uri}");
    }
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
    assert!(extract_cookie(&http_out, PLAIN_MFA_PENDING_COOKIE_NAME).is_some());
    assert!(extract_cookie(&http_out, SECURE_MFA_PENDING_COOKIE_NAME).is_none());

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

#[tokio::test]
async fn custom_auth_title_and_subtitle_render_html_escaped_with_safe_fallbacks() {
    // Empty, whitespace-only, and control-char-only values fall back to defaults
    assert_eq!(
        resolve_branding_value(Some("   \t\r\n  "), DEFAULT_AUTH_TITLE),
        "FnxVM"
    );
    assert_eq!(
        resolve_branding_value(Some("\x00\x07\x1f"), DEFAULT_AUTH_SUBTITLE),
        "Containerized Virtual Machine"
    );

    // Overlong strings are cleanly trimmed to MAX_AUTH_BRANDING_CHARS (80 chars)
    let long_input = "A".repeat(120);
    let truncated = sanitize_branding_text(&long_input, MAX_AUTH_BRANDING_CHARS).unwrap();
    assert_eq!(truncated.chars().count(), MAX_AUTH_BRANDING_CHARS);

    // XSS payload in AUTH_TITLE and AUTH_SUBTITLE must be HTML-escaped on login, security, and logout
    let raw_title = "  Acme <script>alert(\"xss\")</script> & 'VM'  ";
    let raw_subtitle = "<b>Private</b> \"Cloud\" & 'Lab'\nConsole";
    let expected_title_html =
        "Acme &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; &#39;VM&#39;";
    let expected_subtitle_html = "&lt;b&gt;Private&lt;/b&gt; &quot;Cloud&quot; &amp; &#39;Lab&#39; Console";

    let fx = setup_with_branding(
        false,
        false,
        None,
        None,
        None,
        Some(raw_title),
        Some(raw_subtitle),
    );

    // 1. /auth/login renders escaped title and subtitle in <title>, <h1>, subtitle, button, and footer
    let login_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let login_html = read_text(login_res).await;
    assert!(login_html.contains(&format!("<title>Sign in - {expected_title_html}</title>")));
    assert!(login_html.contains(&format!(
        "<h1 id=\"login-heading\" class=\"mc-title\">{expected_title_html}</h1>"
    )));
    assert!(login_html.contains(expected_subtitle_html));
    assert!(!login_html.contains("<script>alert("));
    assert!(!login_html.contains("<b>Private</b>"));
    assert!(!login_html.to_ascii_lowercase().contains("fnx labs"));

    // 2. Sign in and verify /auth/security renders escaped title and subtitle cleanly
    let login_post = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("host", "localhost:8006")
                .header("origin", "http://localhost:8006")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "username": fx.user,
                        "password": fx.password,
                        "duration": "7d"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_post.status(), StatusCode::OK);
    let (tok, _, _) = extract_cookie(&login_post, PLAIN_COOKIE_NAME).unwrap();

    let sec_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/security")
                .header("host", "localhost:8006")
                .header("cookie", format!("{PLAIN_COOKIE_NAME}={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sec_res.status(), StatusCode::OK);
    let sec_html = read_text(sec_res).await;
    assert!(sec_html.contains(&format!(
        "<title>Account Security - {expected_title_html}</title>"
    )));
    assert!(sec_html.contains(&format!(
        "<h1 class=\"mc-title\">{expected_title_html} Security</h1>"
    )));
    assert!(sec_html.contains(expected_subtitle_html));
    assert!(!sec_html.contains("<script>alert("));
    assert!(!sec_html.contains("<b>Private</b>"));
    assert!(!sec_html.to_ascii_lowercase().contains("fnx labs"));

    // 3. /auth/logout also renders escaped title and subtitle
    let logout_res = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/logout")
                .header("host", "localhost:8006")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);
    let logout_html = read_text(logout_res).await;
    assert!(logout_html.contains(&format!("<title>Sign out - {expected_title_html}</title>")));
    assert!(logout_html.contains(expected_subtitle_html));
    assert!(!logout_html.contains("<script>alert("));
}
