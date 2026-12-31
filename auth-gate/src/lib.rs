pub mod config;
pub mod crypto;
pub mod db;
pub mod passkey;
pub mod totp;
pub mod ui;

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use config::{
    GateConfig, MFA_MAX_FAILED_ATTEMPTS, MFA_PENDING_TTL_SECS, PLAIN_COOKIE_NAME,
    PLAIN_MFA_PENDING_COOKIE_NAME, SECURE_COOKIE_NAME, SECURE_MFA_PENDING_COOKIE_NAME, Secrets,
    SecretsStore, WEBAUTHN_CHALLENGE_TTL_SECS, normalize_optional_email, resolve_duration_secs,
    validate_email_input, validate_next_path,
};
use crypto::{
    Argon2Gate, DURATION_1D_SECS, MAX_SESSION_TTL_SECS, SessionPayload, constant_time_eq_str,
    decrypt_totp_secret, derive_csrf_token, derive_passkey_user_id, encrypt_totp_secret,
    generate_challenge_id, generate_jti, generate_opaque_token, generate_recovery_codes,
    hash_recovery_code, issue_session_token, normalize_recovery_code, now_unix_secs, sha256_hex,
    verify_session_token,
};
use db::{NewWebauthnChallenge, PendingMfaFailure, StateDb, StoredWebauthnCredential};
use passkey::{PasskeyService, normalize_credential_json, sanitize_passkey_name};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use ui::{
    FAVICON_SVG, LOGIN_CSS, LOGIN_JS, SECURITY_JS, SIGNOUT_JS, THEME_INIT_JS, UiAssets,
};
use webauthn_rs_core::proto::{
    AuthenticationState, Credential, CredentialID, PublicKeyCredential,
    RegisterPublicKeyCredential, RegistrationState,
};

const MAX_LOGIN_BODY_BYTES: usize = 16 * 1024;
const MAX_MFA_BODY_BYTES: usize = 8 * 1024;
const MAX_LOGOUT_BODY_BYTES: usize = 4 * 1024;
const MAX_WEBAUTHN_BODY_BYTES: usize = 32 * 1024;
const NO_STORE_HEADER: &str = "no-store, no-cache, must-revalidate, private";

pub struct AppState {
    pub config: GateConfig,
    pub secrets: SecretsStore,
    pub db: StateDb,
    pub argon2: Argon2Gate,
    pub ui: UiAssets,
    in_flight_logins: Mutex<HashMap<String, i64>>,
}

struct InFlightLoginGuard {
    state: Arc<AppState>,
    ip_key: String,
}

impl Drop for InFlightLoginGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.in_flight_logins.lock()
            && let Some(count) = map.get_mut(&self.ip_key)
        {
            if *count <= 1 {
                map.remove(&self.ip_key);
            } else {
                *count -= 1;
            }
        }
    }
}

impl AppState {
    pub fn from_config(config: GateConfig) -> rusqlite::Result<Self> {
        let db = StateDb::open(
            &config.state_db_path,
            config.rate_limit_max,
            config.rate_limit_window_secs,
        )?;
        let secrets = SecretsStore::new(config.secrets_path.clone());
        let argon2 = Argon2Gate::new(config.argon2_max_concurrency, config.argon2_max_waiters);
        let ui = UiAssets::build();
        Ok(Self {
            config,
            secrets,
            db,
            argon2,
            ui,
            in_flight_logins: Mutex::new(HashMap::new()),
        })
    }

    pub fn resolve_effective_email(&self, secrets: &Secrets) -> Option<String> {
        if let Ok(profile) = self.db.get_auth_profile()
            && let Some(db_email) = profile.email
        {
            return normalize_optional_email(&db_email);
        }
        secrets
            .auth_user_email
            .clone()
            .or_else(|| self.config.user_email.clone())
    }

    fn try_reserve_login_slot(
        self: &Arc<Self>,
        ip_key: &str,
        now: i64,
    ) -> rusqlite::Result<Result<InFlightLoginGuard, i64>> {
        let mut in_flight = self
            .in_flight_logins
            .lock()
            .expect("in_flight_logins mutex poisoned");
        let (db_count, oldest) = self.db.count_recent_failures(ip_key, now)?;
        let active = *in_flight.get(ip_key).unwrap_or(&0);
        if db_count.saturating_add(active) >= self.config.rate_limit_max {
            let oldest_ts = oldest.unwrap_or(now);
            let retry_after = (oldest_ts + self.config.rate_limit_window_secs - now)
                .clamp(1, self.config.rate_limit_window_secs);
            return Ok(Err(retry_after));
        }
        *in_flight.entry(ip_key.to_string()).or_insert(0) += 1;
        Ok(Ok(InFlightLoginGuard {
            state: Arc::clone(self),
            ip_key: ip_key.to_string(),
        }))
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let login_route = get(handle_login_page)
        .post(handle_login_submit)
        .layer(DefaultBodyLimit::max(MAX_LOGIN_BODY_BYTES));
    let mfa_route = post(handle_mfa_verify).layer(DefaultBodyLimit::max(MAX_MFA_BODY_BYTES));
    let logout_route = get(handle_logout_page)
        .post(handle_logout_submit)
        .layer(DefaultBodyLimit::max(MAX_LOGOUT_BODY_BYTES));
    let pk_login_opt =
        post(handle_passkey_login_options).layer(DefaultBodyLimit::max(MAX_LOGIN_BODY_BYTES));
    let pk_login_ver =
        post(handle_passkey_login_verify).layer(DefaultBodyLimit::max(MAX_WEBAUTHN_BODY_BYTES));
    let sec_email =
        post(handle_security_email).layer(DefaultBodyLimit::max(MAX_MFA_BODY_BYTES));
    let sec_totp_confirm =
        post(handle_totp_confirm).layer(DefaultBodyLimit::max(MAX_MFA_BODY_BYTES));
    let sec_totp_regen =
        post(handle_totp_regenerate_recovery).layer(DefaultBodyLimit::max(MAX_MFA_BODY_BYTES));
    let sec_totp_disable =
        post(handle_totp_disable).layer(DefaultBodyLimit::max(MAX_MFA_BODY_BYTES));
    let sec_pk_reg_ver =
        post(handle_passkey_register_verify).layer(DefaultBodyLimit::max(MAX_WEBAUTHN_BODY_BYTES));
    let sec_pk_rename =
        post(handle_passkey_rename).layer(DefaultBodyLimit::max(MAX_MFA_BODY_BYTES));
    let sec_pk_delete =
        post(handle_passkey_delete).layer(DefaultBodyLimit::max(MAX_MFA_BODY_BYTES));

    Router::new()
        .route("/_fnxvm_auth/healthz", get(handle_healthz))
        .route("/_fnxvm_auth/verify", get(handle_verify))
        .route("/_fnxvm_auth/unauth", get(handle_unauth))
        .route("/auth/login", login_route)
        .route("/auth/mfa", mfa_route)
        .route("/auth/logout", logout_route)
        .route("/auth/session", get(handle_session_status))
        .route("/auth/passkey/login/options", pk_login_opt)
        .route("/auth/passkey/login/verify", pk_login_ver)
        .route("/auth/security", get(handle_security_page))
        .route("/auth/security/state", get(handle_security_state))
        .route("/auth/security/email", sec_email)
        .route("/auth/security/totp/start", post(handle_totp_start))
        .route("/auth/security/totp/confirm", sec_totp_confirm)
        .route("/auth/security/totp/recovery/regenerate", sec_totp_regen)
        .route("/auth/security/totp/disable", sec_totp_disable)
        .route(
            "/auth/security/passkeys/register/options",
            post(handle_passkey_register_options),
        )
        .route("/auth/security/passkeys/register/verify", sec_pk_reg_ver)
        .route("/auth/security/passkeys/rename", sec_pk_rename)
        .route("/auth/security/passkeys/delete", sec_pk_delete)
        .route("/auth/assets/theme-init.js", get(handle_theme_init_js))
        .route("/auth/assets/login.css", get(handle_login_css))
        .route("/auth/assets/login.js", get(handle_login_js))
        .route("/auth/assets/security.js", get(handle_security_js))
        .route("/auth/assets/signout.js", get(handle_signout_js))
        .route("/auth/assets/favicon.svg", get(handle_favicon_svg))
        .with_state(state)
}

fn add_no_store_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(NO_STORE_HEADER),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
}

fn build_set_cookie_header(name: &str, token: &str, max_age: i64, secure: bool) -> HeaderValue {
    let secure_attr = if secure { "; Secure" } else { "" };
    let val = if max_age <= 0 {
        format!(
            "{name}=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly{secure_attr}; SameSite=Lax"
        )
    } else {
        format!("{name}={token}; Path=/; Max-Age={max_age}; HttpOnly{secure_attr}; SameSite=Lax")
    };
    HeaderValue::from_str(&val).expect("valid Set-Cookie header")
}

fn append_clear_mfa_cookies(headers: &mut HeaderMap, is_https: bool) {
    if is_https {
        headers.append(
            header::SET_COOKIE,
            build_set_cookie_header(SECURE_MFA_PENDING_COOKIE_NAME, "", 0, true),
        );
    }
    headers.append(
        header::SET_COOKIE,
        build_set_cookie_header(PLAIN_MFA_PENDING_COOKIE_NAME, "", 0, false),
    );
}

fn empty_status(status: StatusCode) -> Response {
    let mut res = status.into_response();
    add_no_store_headers(res.headers_mut());
    res
}

fn json_response(status: StatusCode, payload: serde_json::Value) -> Response {
    let body = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let mut res = (status, body).into_response();
    add_no_store_headers(res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    res
}

fn redirect_response(status: StatusCode, location: &str) -> Response {
    let Ok(loc) = HeaderValue::from_str(location) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut res = status.into_response();
    add_no_store_headers(res.headers_mut());
    res.headers_mut().insert(header::LOCATION, loc);
    res
}

fn wants_json(headers: &HeaderMap) -> bool {
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let xrw = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    accept.contains("application/json")
        || content_type.contains("application/json")
        || xrw == "fetch"
        || xrw == "xmlhttprequest"
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

fn verify_request_session(
    state: &AppState,
    headers: &HeaderMap,
    now: i64,
) -> Result<Option<SessionPayload>, StatusCode> {
    let Some(secrets) = state.secrets.get() else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Some(token) = state.config.extract_session_cookie(headers) else {
        return Ok(None);
    };
    let Some(payload) = verify_session_token(
        &token,
        &secrets.auth_user,
        &secrets.auth_session_secret,
        now,
    ) else {
        return Ok(None);
    };
    let revoked = state
        .db
        .is_session_revoked(&payload.jti)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if revoked {
        return Ok(None);
    }
    Ok(Some(payload))
}

fn is_browser_html_navigation(headers: &HeaderMap, original_uri: &str) -> bool {
    let method = headers
        .get("x-original-method")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "GET".to_string());
    if method != "GET" && method != "HEAD" {
        return false;
    }

    if !wants_html(headers) {
        return false;
    }

    let upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if upgrade.contains("websocket") {
        return false;
    }

    let xrw = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if xrw == "xmlhttprequest" || xrw == "fetch" {
        return false;
    }

    let path_only = original_uri
        .split('?')
        .next()
        .unwrap_or(original_uri)
        .to_ascii_lowercase();
    !(path_only == "/websockify"
        || path_only.starts_with("/websockify/")
        || path_only == "/status"
        || path_only.starts_with("/status/")
        || path_only == "/audio"
        || path_only == "/msg.html"
        || path_only.starts_with("/api/"))
}

async fn handle_healthz(State(state): State<Arc<AppState>>) -> Response {
    if state.secrets.get().is_none() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut res = (StatusCode::OK, "ok\n").into_response();
    add_no_store_headers(res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}

async fn handle_verify(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if upgrade.contains("websocket") && !state.config.check_ws_origin(&headers) {
        return empty_status(StatusCode::FORBIDDEN);
    }

    let now = now_unix_secs();
    match verify_request_session(&state, &headers, now) {
        Ok(Some(payload)) => {
            let mut res = empty_status(StatusCode::OK);
            if let Ok(user_hdr) = HeaderValue::from_str(&payload.u) {
                res.headers_mut()
                    .insert(header::HeaderName::from_static("x-auth-user"), user_hdr);
            }
            res
        }
        Ok(None) => empty_status(StatusCode::UNAUTHORIZED),
        Err(code) => empty_status(code),
    }
}

async fn handle_unauth(headers: HeaderMap) -> Response {
    let original_uri = headers
        .get("x-original-uri")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| s.starts_with('/') && !s.starts_with("//"))
        .unwrap_or("/");

    if !is_browser_html_navigation(&headers, original_uri) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Authentication required" }),
        );
    }

    let safe_next = validate_next_path(Some(original_uri));
    let encoded_next: String = url::form_urlencoded::byte_serialize(safe_next.as_bytes()).collect();
    let location = if safe_next == "/" {
        "/auth/login".to_string()
    } else {
        format!("/auth/login?next={encoded_next}")
    };
    redirect_response(StatusCode::FOUND, &location)
}

async fn handle_session_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let now = now_unix_secs();
    match verify_request_session(&state, &headers, now) {
        Ok(Some(payload)) => json_response(
            StatusCode::OK,
            json!({ "authenticated": true, "user": payload.u }),
        ),
        Ok(None) => json_response(StatusCode::OK, json!({ "authenticated": false })),
        Err(code) => empty_status(code),
    }
}

async fn handle_login_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if state.secrets.get().is_none() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let next_path = validate_next_path(params.get("next").map(String::as_str));
    let now = now_unix_secs();

    match verify_request_session(&state, &headers, now) {
        Ok(Some(_)) => return redirect_response(StatusCode::FOUND, &next_path),
        Ok(None) => {}
        Err(code) => return empty_status(code),
    }

    let passkey_count = state.db.count_webauthn_credentials().unwrap_or(0);
    let webauthn_available = state.config.resolve_webauthn_rp(&headers).is_ok();
    let wants_mfa = params.get("mfa").map(String::as_str) == Some("1");

    let mut mfa_active = false;
    let mut clear_stale_mfa = false;
    if let Some(mfa_cookie) = state.config.extract_mfa_pending_cookie(&headers) {
        let token_hash = sha256_hex(&mfa_cookie);
        match state.db.get_pending_mfa(&token_hash, now) {
            Ok(Some(row)) if row.failed_count < MFA_MAX_FAILED_ATTEMPTS => {
                mfa_active = wants_mfa;
            }
            _ => {
                clear_stale_mfa = true;
            }
        }
    }

    let (alert_type, alert_message) = if params.get("logged_out").map(String::as_str) == Some("1") {
        (Some("success"), Some("Signed out successfully."))
    } else if wants_mfa && !mfa_active {
        (
            Some("error"),
            Some("Two-factor verification expired. Please sign in again."),
        )
    } else if let Some(err) = params.get("error").map(String::as_str) {
        let text = match err {
            "ratelimit" => {
                "Too many failed attempts. Please wait a few minutes before trying again."
            }
            "csrf" => "Request rejected for security reasons. Reload the page and try again.",
            "mfa_expired" => "Two-factor verification expired. Please sign in again.",
            "mfa_locked" => "Too many invalid verification attempts. Please sign in again.",
            _ => "Invalid username or password. Check your credentials and try again.",
        };
        (Some("error"), Some(text))
    } else {
        (None, None)
    };

    let mut res = render_login_response(
        &state,
        StatusCode::OK,
        &next_path,
        alert_type,
        alert_message,
        mfa_active,
        passkey_count,
        webauthn_available,
    );
    if clear_stale_mfa || (wants_mfa && !mfa_active) {
        append_clear_mfa_cookies(res.headers_mut(), state.config.is_https(&headers));
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn render_login_response(
    state: &AppState,
    status: StatusCode,
    next_path: &str,
    alert_type: Option<&str>,
    alert_message: Option<&str>,
    mfa_active: bool,
    passkey_count: i64,
    webauthn_available: bool,
) -> Response {
    let html = state.ui.render_login_html(
        &state.config.auth_title,
        &state.config.auth_subtitle,
        state.config.default_duration_secs,
        next_path,
        alert_type,
        alert_message,
        mfa_active,
        passkey_count,
        webauthn_available,
    );
    let mut res = (status, html).into_response();
    add_no_store_headers(res.headers_mut());
    state.ui.apply_page_security_headers(res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    res
}

#[allow(clippy::too_many_arguments)]
fn complete_login_session(
    state: &AppState,
    secrets: &Secrets,
    headers: &HeaderMap,
    next_path: &str,
    ttl_secs: i64,
    now: i64,
    as_json: bool,
    clear_mfa_cookie: bool,
) -> Response {
    let clamped_ttl = ttl_secs.clamp(DURATION_1D_SECS, MAX_SESSION_TTL_SECS);
    let jti = generate_jti();
    let exp = now.saturating_add(clamped_ttl);

    let Some(token) = issue_session_token(
        &secrets.auth_user,
        &jti,
        &secrets.auth_session_secret,
        now,
        exp,
    ) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let secure = state.config.is_https(headers);
    let cookie_name = state.config.active_cookie_name(headers);

    let mut res = if as_json {
        json_response(StatusCode::OK, json!({ "ok": true, "redirect": next_path }))
    } else {
        redirect_response(StatusCode::SEE_OTHER, next_path)
    };
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(cookie_name, &token, clamped_ttl, secure),
    );
    if clear_mfa_cookie {
        append_clear_mfa_cookies(res.headers_mut(), secure);
    }
    res
}

#[derive(Debug, Deserialize)]
struct LoginInput {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    duration: Option<String>,
}

fn parse_login_body(headers: &HeaderMap, body: &Bytes) -> LoginInput {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if ct.contains("application/json") {
        return serde_json::from_slice::<LoginInput>(body).unwrap_or(LoginInput {
            username: String::new(),
            password: String::new(),
            next: None,
            duration: None,
        });
    }

    let mut username = String::new();
    let mut password = String::new();
    let mut next: Option<String> = None;
    let mut duration: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(body) {
        match k.as_ref() {
            "username" => username = v.into_owned(),
            "password" => password = v.into_owned(),
            "next" => next = Some(v.into_owned()),
            "duration" => duration = Some(v.into_owned()),
            _ => {}
        }
    }
    LoginInput {
        username,
        password,
        next,
        duration,
    }
}

async fn handle_login_submit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secrets) = state.secrets.get() else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let input = parse_login_body(&headers, &body);
    let next_path = validate_next_path(input.next.as_deref());
    let passkey_count = state.db.count_webauthn_credentials().unwrap_or(0);
    let webauthn_available = state.config.resolve_webauthn_rp(&headers).is_ok();

    if !state.config.check_csrf(&headers) {
        let msg = "Request rejected for security reasons. Reload the page and try again.";
        if wants_json(&headers) || !wants_html(&headers) {
            return json_response(StatusCode::FORBIDDEN, json!({ "ok": false, "error": msg }));
        }
        return render_login_response(
            &state,
            StatusCode::FORBIDDEN,
            &next_path,
            Some("error"),
            Some(msg),
            false,
            passkey_count,
            webauthn_available,
        );
    }

    let ip_key = state.config.extract_client_ip(&headers);
    let now = now_unix_secs();

    let _in_flight_guard = match state.try_reserve_login_slot(&ip_key, now) {
        Ok(Ok(guard)) => guard,
        Ok(Err(retry_after)) => {
            let msg = "Too many failed attempts. Please wait a few minutes before trying again.";
            let mut res = if wants_json(&headers) || !wants_html(&headers) {
                json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({ "ok": false, "error": msg, "retry_after": retry_after }),
                )
            } else {
                render_login_response(
                    &state,
                    StatusCode::TOO_MANY_REQUESTS,
                    &next_path,
                    Some("error"),
                    Some(msg),
                    false,
                    passkey_count,
                    webauthn_available,
                )
            };
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    let expected_email = state.resolve_effective_email(&secrets);

    let verified = match state
        .argon2
        .verify_credentials_with_email(
            secrets.auth_user.clone(),
            expected_email,
            secrets.auth_password_hash.clone(),
            input.username,
            input.password,
        )
        .await
    {
        Ok(ok) => ok,
        Err(_) => {
            let mut res = json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "ok": false,
                    "error": "Authentication service is busy. Please try again in a few seconds."
                }),
            );
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
            return res;
        }
    };

    if !verified {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        let msg = "Invalid username or password. Check your credentials and try again.";
        if wants_json(&headers) || !wants_html(&headers) {
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": msg }),
            );
        }
        return render_login_response(
            &state,
            StatusCode::UNAUTHORIZED,
            &next_path,
            Some("error"),
            Some(msg),
            false,
            passkey_count,
            webauthn_available,
        );
    }

    let _ = state.db.clear_rate_limit(&ip_key);
    let ttl_secs = resolve_duration_secs(
        input.duration.as_deref(),
        state.config.default_duration_secs,
    );

    // Optional 2FA TOTP gate: disabled by default so password-only users proceed immediately.
    let profile = match state.db.get_auth_profile() {
        Ok(p) => p,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    if profile.totp_enabled && profile.totp_secret_enc.is_some() {
        let (opaque_mfa, mfa_hash) = generate_opaque_token();
        let mfa_exp = now.saturating_add(MFA_PENDING_TTL_SECS);
        if state
            .db
            .create_pending_mfa(&mfa_hash, ttl_secs, &next_path, mfa_exp, now)
            .is_err()
        {
            return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let encoded_next: String =
            url::form_urlencoded::byte_serialize(next_path.as_bytes()).collect();
        let mfa_redirect = format!("/auth/login?mfa=1&next={encoded_next}");

        let secure = state.config.is_https(&headers);
        let mfa_cookie_name = state.config.active_mfa_pending_cookie_name(&headers);

        let mut res = if wants_json(&headers) {
            json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "mfa_required": true,
                    "passkey_count": passkey_count,
                    "next": next_path,
                    "redirect": mfa_redirect,
                }),
            )
        } else {
            redirect_response(StatusCode::SEE_OTHER, &mfa_redirect)
        };
        res.headers_mut().append(
            header::SET_COOKIE,
            build_set_cookie_header(mfa_cookie_name, &opaque_mfa, MFA_PENDING_TTL_SECS, secure),
        );
        return res;
    }

    complete_login_session(
        &state,
        &secrets,
        &headers,
        &next_path,
        ttl_secs,
        now,
        wants_json(&headers),
        false,
    )
}

#[derive(Debug, Deserialize)]
struct MfaInput {
    #[serde(default)]
    code: String,
    #[serde(default)]
    cancel: bool,
}

fn parse_mfa_body(headers: &HeaderMap, body: &Bytes) -> MfaInput {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if ct.contains("application/json") {
        return serde_json::from_slice::<MfaInput>(body).unwrap_or(MfaInput {
            code: String::new(),
            cancel: false,
        });
    }

    let mut code = String::new();
    let mut cancel = false;
    for (k, v) in url::form_urlencoded::parse(body) {
        match k.as_ref() {
            "code" => code = v.into_owned(),
            "cancel" => cancel = v == "1" || v.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    MfaInput { code, cancel }
}

async fn handle_mfa_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secrets) = state.secrets.get() else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "error": "Request rejected for security reasons. Reload the page and try again."
            }),
        );
    }

    let input = parse_mfa_body(&headers, &body);
    let as_json = wants_json(&headers) || !wants_html(&headers);
    let secure = state.config.is_https(&headers);

    if input.cancel {
        if let Some(mfa_cookie) = state.config.extract_mfa_pending_cookie(&headers) {
            let _ = state.db.delete_pending_mfa(&sha256_hex(&mfa_cookie));
        }
        let mut res = if as_json {
            json_response(StatusCode::OK, json!({ "ok": true, "cancelled": true }))
        } else {
            redirect_response(StatusCode::SEE_OTHER, "/auth/login")
        };
        append_clear_mfa_cookies(res.headers_mut(), secure);
        return res;
    }

    let ip_key = state.config.extract_client_ip(&headers);
    let now = now_unix_secs();

    match state.db.check_rate_limit(&ip_key, now) {
        Ok(Some(retry_after)) => {
            let mut res = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "ok": false,
                    "error": "Too many failed attempts. Please wait a few minutes before trying again.",
                    "retry_after": retry_after
                }),
            );
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Ok(None) => {}
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    }

    let expired_msg = "Two-factor verification expired. Please sign in again.";
    let Some(mfa_cookie) = state.config.extract_mfa_pending_cookie(&headers) else {
        let mut res = if as_json {
            json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": expired_msg, "expired": true }),
            )
        } else {
            redirect_response(StatusCode::SEE_OTHER, "/auth/login?error=mfa_expired")
        };
        append_clear_mfa_cookies(res.headers_mut(), secure);
        return res;
    };

    let token_hash = sha256_hex(&mfa_cookie);
    let pending = match state.db.get_pending_mfa(&token_hash, now) {
        Ok(Some(row)) if row.failed_count < MFA_MAX_FAILED_ATTEMPTS => row,
        Ok(_) => {
            let mut res = if as_json {
                json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "ok": false, "error": expired_msg, "expired": true }),
                )
            } else {
                redirect_response(StatusCode::SEE_OTHER, "/auth/login?error=mfa_expired")
            };
            append_clear_mfa_cookies(res.headers_mut(), secure);
            return res;
        }
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    let profile = match state.db.get_auth_profile() {
        Ok(p) => p,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Some(secret_enc) = profile
        .totp_secret_enc
        .as_deref()
        .filter(|_| profile.totp_enabled)
    else {
        let _ = state.db.delete_pending_mfa(&token_hash);
        let mut res = json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": expired_msg, "expired": true }),
        );
        append_clear_mfa_cookies(res.headers_mut(), secure);
        return res;
    };
    let Some(raw_secret) = decrypt_totp_secret(&secrets.auth_session_secret, secret_enc) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let mut verified = false;
    if let Some(matched_step) = totp::verify_totp_code(&raw_secret, &input.code, now) {
        match state.db.consume_totp_step(matched_step) {
            Ok(true) => verified = true,
            Ok(false) => verified = false,
            Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    } else {
        let normalized_rc = normalize_recovery_code(&input.code);
        if normalized_rc.len() == 8 {
            let rc_hash = hash_recovery_code(&secrets.auth_session_secret, &normalized_rc);
            match state.db.consume_recovery_code(&rc_hash, now) {
                Ok(true) => verified = true,
                Ok(false) => verified = false,
                Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
            }
        }
    }

    if !verified {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        let fail_outcome = state
            .db
            .record_pending_mfa_failure(&token_hash, MFA_MAX_FAILED_ATTEMPTS, now)
            .unwrap_or(PendingMfaFailure::LockedOut);
        match fail_outcome {
            PendingMfaFailure::Remaining(rem) => {
                let err_msg = "Invalid or already used verification code.";
                if as_json {
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({
                            "ok": false,
                            "error": err_msg,
                            "remaining_attempts": rem
                        }),
                    );
                }
                let next_path = validate_next_path(pending.next_url.as_deref());
                let passkey_count = state.db.count_webauthn_credentials().unwrap_or(0);
                let webauthn_available = state.config.resolve_webauthn_rp(&headers).is_ok();
                return render_login_response(
                    &state,
                    StatusCode::UNAUTHORIZED,
                    &next_path,
                    Some("error"),
                    Some(err_msg),
                    true,
                    passkey_count,
                    webauthn_available,
                );
            }
            PendingMfaFailure::LockedOut | PendingMfaFailure::NotFound => {
                let locked_msg = "Too many invalid verification attempts. Please sign in again.";
                let mut res = if as_json {
                    json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({
                            "ok": false,
                            "error": locked_msg,
                            "locked": true
                        }),
                    )
                } else {
                    redirect_response(StatusCode::SEE_OTHER, "/auth/login?error=mfa_locked")
                };
                append_clear_mfa_cookies(res.headers_mut(), secure);
                return res;
            }
        }
    }

    let _ = state.db.delete_pending_mfa(&token_hash);
    let _ = state.db.clear_rate_limit(&ip_key);
    let next_path = validate_next_path(pending.next_url.as_deref());
    complete_login_session(
        &state,
        &secrets,
        &headers,
        &next_path,
        pending.requested_ttl_secs,
        now,
        wants_json(&headers),
        true,
    )
}

async fn handle_logout_page(State(state): State<Arc<AppState>>) -> Response {
    let html = state
        .ui
        .render_logout_html(&state.config.auth_title, &state.config.auth_subtitle);
    let mut res = (StatusCode::OK, html).into_response();
    add_no_store_headers(res.headers_mut());
    state.ui.apply_page_security_headers(res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    res
}

async fn handle_logout_submit(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Unauthorized request." }),
        );
    }

    let now = now_unix_secs();
    match verify_request_session(&state, &headers, now) {
        Ok(Some(session)) => {
            if state
                .db
                .revoke_session(&session.jti, session.exp, now)
                .is_err()
            {
                return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
        Ok(None) => {}
        Err(code) => return empty_status(code),
    }

    if let Some(mfa_cookie) = state.config.extract_mfa_pending_cookie(&headers) {
        let _ = state.db.delete_pending_mfa(&sha256_hex(&mfa_cookie));
    }

    let redirect_loc = "/auth/login?logged_out=1";
    let mut res = if wants_json(&headers) {
        json_response(
            StatusCode::OK,
            json!({ "ok": true, "redirect": redirect_loc }),
        )
    } else {
        redirect_response(StatusCode::SEE_OTHER, redirect_loc)
    };
    let secure = state.config.is_https(&headers);
    if secure {
        res.headers_mut().append(
            header::SET_COOKIE,
            build_set_cookie_header(SECURE_COOKIE_NAME, "", 0, true),
        );
    }
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(PLAIN_COOKIE_NAME, "", 0, false),
    );
    append_clear_mfa_cookies(res.headers_mut(), secure);
    res
}

#[derive(Debug, Default, Deserialize)]
struct PasskeyLoginOptionsInput {
    #[serde(default)]
    duration: Option<String>,
    #[serde(default)]
    next: Option<String>,
}

async fn handle_passkey_login_options(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if state.secrets.get().is_none() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if !state.config.check_optional_same_origin(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "error": "Request rejected for security reasons. Reload the page and try again."
            }),
        );
    }
    let rp_ctx = match state.config.resolve_webauthn_rp(&headers) {
        Ok(ctx) => ctx,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "ok": false,
                    "error": "Passkeys require HTTPS or localhost with a valid domain name."
                }),
            );
        }
    };

    let input: PasskeyLoginOptionsInput = if body.is_empty() {
        PasskeyLoginOptionsInput::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };

    let passkeys = PasskeyService::from_rp(&rp_ctx, &state.config.auth_title);
    let (options, auth_state) = match passkeys.start_login() {
        Ok(pair) => pair,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Ok(state_json) = serde_json::to_string(&auth_state) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let challenge_id = generate_challenge_id();
    let now = now_unix_secs();
    let next_path = validate_next_path(input.next.as_deref());
    let stored_dur = input
        .duration
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if state
        .db
        .store_webauthn_challenge(
            NewWebauthnChallenge {
                id: &challenge_id,
                kind: "login",
                rp_id: passkeys.rp_id(),
                origin: passkeys.origin(),
                state_json: &state_json,
                duration: stored_dur,
                next_url: Some(&next_path),
                expires_at: now.saturating_add(WEBAUTHN_CHALLENGE_TTL_SECS),
            },
            now,
        )
        .is_err()
    {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "challenge_id": challenge_id,
            "rpId": passkeys.rp_id(),
            "options": options
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasskeyLoginVerifyInput {
    challenge_id: String,
    credential: serde_json::Value,
    #[serde(default)]
    duration: Option<String>,
    #[serde(default)]
    next: Option<String>,
}

async fn handle_passkey_login_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secrets) = state.secrets.get() else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "error": "Request rejected for security reasons. Reload the page and try again."
            }),
        );
    }
    let rp_ctx = match state.config.resolve_webauthn_rp(&headers) {
        Ok(ctx) => ctx,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "ok": false,
                    "error": "Passkeys require HTTPS or localhost with a valid domain name."
                }),
            );
        }
    };

    let ip_key = state.config.extract_client_ip(&headers);
    let now = now_unix_secs();

    match state.db.check_rate_limit(&ip_key, now) {
        Ok(Some(retry_after)) => {
            let mut res = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "ok": false,
                    "error": "Too many failed attempts. Please wait a few minutes before trying again.",
                    "retry_after": retry_after
                }),
            );
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Ok(None) => {}
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    }

    let Ok(input) = serde_json::from_slice::<PasskeyLoginVerifyInput>(&body) else {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
        );
    };

    let consumed = match state
        .db
        .consume_webauthn_challenge(&input.challenge_id, "login", now)
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            let _ = state.db.record_failed_attempt(&ip_key, now);
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": "Passkey challenge expired. Please try again." }),
            );
        }
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    if consumed.rp_id != rp_ctx.rp_id || consumed.origin != rp_ctx.origin_str {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
        );
    }

    let Ok(auth_state) = serde_json::from_str::<AuthenticationState>(&consumed.state_json) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let normalized_cred = normalize_credential_json(input.credential);
    let Ok(pub_cred) = serde_json::from_value::<PublicKeyCredential>(normalized_cred) else {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
        );
    };

    // Return explicit HTTP 404 when the credential ID is unknown so the browser invokes
    // PublicKeyCredential.signalUnknownCredential({ rpId, credentialId }).
    let stored_row = match state.db.get_webauthn_credential(&pub_cred.id) {
        Ok(Some(row)) => row,
        Ok(None) => {
            let _ = state.db.record_failed_attempt(&ip_key, now);
            return json_response(
                StatusCode::NOT_FOUND,
                json!({
                    "ok": false,
                    "error": "Passkey not recognized on this server.",
                    "unknown_credential": true
                }),
            );
        }
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    let Ok(mut stored_cred) = serde_json::from_str::<Credential>(&stored_row.credential_json)
    else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let (expected_user_id, _) =
        derive_passkey_user_id(&secrets.auth_session_secret, &secrets.auth_user);
    if let Some(handle) = pub_cred.get_user_unique_id()
        && !handle.is_empty()
        && handle != expected_user_id
    {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
        );
    }

    let passkeys = PasskeyService::from_rp(&rp_ctx, &state.config.auth_title);
    let auth_result = match passkeys.finish_login(&pub_cred, &auth_state, &stored_cred) {
        Ok(res) => res,
        Err(_) => {
            let _ = state.db.record_failed_attempt(&ip_key, now);
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
            );
        }
    };

    if auth_result.needs_update() {
        stored_cred.counter = auth_result.counter();
        stored_cred.backup_state = auth_result.backup_state();
        stored_cred.backup_eligible = auth_result.backup_eligible();
    }
    if let Ok(updated_json) = serde_json::to_string(&stored_cred) {
        let _ = state
            .db
            .update_webauthn_credential_after_login(&stored_row.id, &updated_json, now);
    }

    // Clear any pending MFA session since a Passkey satisfies full authentication.
    let mut clear_mfa = false;
    if let Some(mfa_cookie) = state.config.extract_mfa_pending_cookie(&headers) {
        let _ = state.db.delete_pending_mfa(&sha256_hex(&mfa_cookie));
        clear_mfa = true;
    }

    let _ = state.db.clear_rate_limit(&ip_key);
    let chosen_dur = input
        .duration
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(consumed.duration.as_deref());
    let ttl_secs = resolve_duration_secs(chosen_dur, state.config.default_duration_secs);
    let chosen_next = input
        .next
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(consumed.next_url.as_deref());
    let next_path = validate_next_path(chosen_next);

    complete_login_session(
        &state, &secrets, &headers, &next_path, ttl_secs, now, true, clear_mfa,
    )
}

fn require_authenticated_security_session(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<(Arc<Secrets>, SessionPayload), Response> {
    let Some(secrets) = state.secrets.get() else {
        return Err(empty_status(StatusCode::INTERNAL_SERVER_ERROR));
    };
    let now = now_unix_secs();
    let session = match verify_request_session(state, headers, now) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return Err(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": "Unauthorized request." }),
            ));
        }
        Err(code) => return Err(empty_status(code)),
    };

    if require_csrf {
        if !state.config.check_csrf(headers) {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "error": "Request rejected for security reasons. Reload the page and try again."
                }),
            ));
        }
        let expected_csrf = derive_csrf_token(&secrets.auth_session_secret, &session.jti);
        let provided_csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if !constant_time_eq_str(&expected_csrf, provided_csrf) {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "error": "Request rejected for security reasons. Reload the page and try again."
                }),
            ));
        }
    }

    Ok((secrets, session))
}

async fn handle_security_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if state.secrets.get().is_none() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let now = now_unix_secs();
    let session = match verify_request_session(&state, &headers, now) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return redirect_response(StatusCode::FOUND, "/auth/login?next=%2Fauth%2Fsecurity");
        }
        Err(code) => return empty_status(code),
    };

    let display_host = state.config.display_host(&headers);
    let webauthn_available = state.config.resolve_webauthn_rp(&headers).is_ok();
    let html = state.ui.render_security_html(
        &state.config.auth_title,
        &state.config.auth_subtitle,
        &session.u,
        &display_host,
        webauthn_available,
    );
    let mut res = (StatusCode::OK, html).into_response();
    add_no_store_headers(res.headers_mut());
    state.ui.apply_page_security_headers(res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    res
}

fn serialize_passkey_summary(row: &StoredWebauthnCredential) -> serde_json::Value {
    let transports: Vec<String> = serde_json::from_str(&row.transports).unwrap_or_default();
    json!({
        "id": row.id,
        "name": row.name,
        "aaguid": row.aaguid,
        "transports": transports,
        "created_at": row.created_at,
        "last_used_at": row.last_used_at
    })
}

async fn handle_security_state(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (secrets, session) = match require_authenticated_security_session(&state, &headers, false) {
        Ok(v) => v,
        Err(res) => return res,
    };

    let profile = match state.db.get_auth_profile() {
        Ok(p) => p,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let recovery_remaining = state.db.count_remaining_recovery_codes().unwrap_or(0);
    let passkeys_rows = match state.db.list_webauthn_credentials() {
        Ok(rows) => rows,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let passkey_list: Vec<serde_json::Value> = passkeys_rows
        .iter()
        .map(serialize_passkey_summary)
        .collect();
    let effective_email = state.resolve_effective_email(&secrets);
    let (_, passkey_user_id) =
        derive_passkey_user_id(&secrets.auth_session_secret, &secrets.auth_user);
    let csrf_token = derive_csrf_token(&secrets.auth_session_secret, &session.jti);
    let rp_ctx = state.config.resolve_webauthn_rp(&headers).ok();
    let webauthn_available = rp_ctx.is_some();
    let rp_id = rp_ctx.map(|c| c.rp_id).unwrap_or_default();

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "username": secrets.auth_user,
            "email": effective_email,
            "totp_enabled": profile.totp_enabled,
            "recovery_codes_remaining": recovery_remaining,
            "passkeys": passkey_list,
            "webauthn_available": webauthn_available,
            "rpId": rp_id,
            "passkeyUserId": passkey_user_id,
            "csrf_token": csrf_token
        }),
    )
}

#[derive(Debug, Deserialize)]
struct UpdateEmailInput {
    #[serde(default)]
    email: String,
}

async fn handle_security_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (secrets, _session) = match require_authenticated_security_session(&state, &headers, true) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let invalid_msg = "Enter a valid email address or leave it empty.";
    let Ok(input) = serde_json::from_slice::<UpdateEmailInput>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": invalid_msg }),
        );
    };
    let validated = match validate_email_input(&input.email) {
        Ok(v) => v,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": invalid_msg }),
            );
        }
    };
    let stored = validated.as_deref().unwrap_or("");
    if state.db.set_profile_email(stored).is_err() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let (_, passkey_user_id) =
        derive_passkey_user_id(&secrets.auth_session_secret, &secrets.auth_user);
    let rp_id = state
        .config
        .resolve_webauthn_rp(&headers)
        .map(|c| c.rp_id)
        .unwrap_or_default();

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "username": secrets.auth_user,
            "email": validated,
            "rpId": rp_id,
            "passkeyUserId": passkey_user_id
        }),
    )
}

async fn handle_totp_start(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (secrets, _session) = match require_authenticated_security_session(&state, &headers, true) {
        Ok(v) => v,
        Err(res) => return res,
    };

    let raw_secret = totp::generate_totp_secret_bytes();
    let Some(secret_enc) = encrypt_totp_secret(&secrets.auth_session_secret, &raw_secret) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    if state.db.set_totp_pending_secret(&secret_enc).is_err() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }

    let secret_b32 = totp::encode_base32_secret(&raw_secret);
    let account = state
        .resolve_effective_email(&secrets)
        .unwrap_or_else(|| secrets.auth_user.clone());
    let otpauth_uri = totp::build_otpauth_uri(&state.config.auth_title, &account, &secret_b32);
    let Some(qr_svg_data_uri) = totp::render_qr_svg_data_uri(&otpauth_uri) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "secret": secret_b32,
            "otpauth_uri": otpauth_uri,
            "qr_svg_data_uri": qr_svg_data_uri
        }),
    )
}

#[derive(Debug, Deserialize)]
struct TotpConfirmInput {
    code: String,
}

async fn handle_totp_confirm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (secrets, _session) = match require_authenticated_security_session(&state, &headers, true) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let bad_code_msg = "Invalid 6-digit code. Check your authenticator clock and try again.";
    let Ok(input) = serde_json::from_slice::<TotpConfirmInput>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": bad_code_msg }),
        );
    };

    let profile = match state.db.get_auth_profile() {
        Ok(p) => p,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Some(pending_enc) = profile.totp_pending_secret_enc else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Start 2FA setup first to generate a QR code." }),
        );
    };
    let Some(raw_secret) = decrypt_totp_secret(&secrets.auth_session_secret, &pending_enc) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let now = now_unix_secs();
    let Some(matched_step) = totp::verify_totp_code(&raw_secret, &input.code, now) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": bad_code_msg }),
        );
    };

    let recovery_codes = generate_recovery_codes(8);
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| {
            let norm = normalize_recovery_code(c);
            hash_recovery_code(&secrets.auth_session_secret, &norm)
        })
        .collect();

    if state
        .db
        .enable_totp_with_recovery_codes(&pending_enc, matched_step, &hashes)
        .is_err()
    {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "totp_enabled": true,
            "recovery_codes": recovery_codes,
            "recovery_codes_remaining": hashes.len()
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasswordConfirmInput {
    password: String,
}

async fn handle_totp_regenerate_recovery(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (secrets, _session) = match require_authenticated_security_session(&state, &headers, true) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let Ok(input) = serde_json::from_slice::<PasswordConfirmInput>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Current password is incorrect." }),
        );
    };

    let profile = match state.db.get_auth_profile() {
        Ok(p) => p,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    if !profile.totp_enabled {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Two-factor authentication is not enabled." }),
        );
    }

    let verified = match state
        .argon2
        .verify_credentials(
            secrets.auth_user.clone(),
            secrets.auth_password_hash.clone(),
            secrets.auth_user.clone(),
            input.password,
        )
        .await
    {
        Ok(ok) => ok,
        Err(_) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "ok": false,
                    "error": "Authentication service is busy. Please try again in a few seconds."
                }),
            );
        }
    };
    if !verified {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Current password is incorrect." }),
        );
    }

    let recovery_codes = generate_recovery_codes(8);
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| {
            let norm = normalize_recovery_code(c);
            hash_recovery_code(&secrets.auth_session_secret, &norm)
        })
        .collect();

    if state.db.replace_recovery_codes(&hashes).is_err() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "recovery_codes": recovery_codes,
            "recovery_codes_remaining": hashes.len()
        }),
    )
}

async fn handle_totp_disable(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (secrets, _session) = match require_authenticated_security_session(&state, &headers, true) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let Ok(input) = serde_json::from_slice::<PasswordConfirmInput>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Current password is incorrect." }),
        );
    };

    let verified = match state
        .argon2
        .verify_credentials(
            secrets.auth_user.clone(),
            secrets.auth_password_hash.clone(),
            secrets.auth_user.clone(),
            input.password,
        )
        .await
    {
        Ok(ok) => ok,
        Err(_) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "ok": false,
                    "error": "Authentication service is busy. Please try again in a few seconds."
                }),
            );
        }
    };
    if !verified {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Current password is incorrect." }),
        );
    }

    if state.db.disable_totp().is_err() {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "totp_enabled": false,
            "recovery_codes_remaining": 0
        }),
    )
}

async fn handle_passkey_register_options(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let (secrets, _session) = match require_authenticated_security_session(&state, &headers, true) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let rp_ctx = match state.config.resolve_webauthn_rp(&headers) {
        Ok(ctx) => ctx,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "ok": false,
                    "error": "Passkeys require HTTPS or localhost with a valid domain name."
                }),
            );
        }
    };

    let existing_rows = match state.db.list_webauthn_credentials() {
        Ok(r) => r,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let exclude_ids: Vec<CredentialID> = existing_rows
        .iter()
        .filter_map(|row| serde_json::from_str::<Credential>(&row.credential_json).ok())
        .map(|c| c.cred_id)
        .collect();

    let (user_id_bytes, _) =
        derive_passkey_user_id(&secrets.auth_session_secret, &secrets.auth_user);
    let user_name = state
        .resolve_effective_email(&secrets)
        .unwrap_or_else(|| secrets.auth_user.clone());
    let display_name = secrets.auth_user.clone();

    let passkeys = PasskeyService::from_rp(&rp_ctx, &state.config.auth_title);
    let (options, reg_state) = match passkeys.start_registration(
        &user_id_bytes,
        &user_name,
        &display_name,
        exclude_ids,
    ) {
        Ok(pair) => pair,
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Ok(state_json) = serde_json::to_string(&reg_state) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let challenge_id = generate_challenge_id();
    let now = now_unix_secs();

    if state
        .db
        .store_webauthn_challenge(
            NewWebauthnChallenge {
                id: &challenge_id,
                kind: "register",
                rp_id: passkeys.rp_id(),
                origin: passkeys.origin(),
                state_json: &state_json,
                duration: None,
                next_url: None,
                expires_at: now.saturating_add(WEBAUTHN_CHALLENGE_TTL_SECS),
            },
            now,
        )
        .is_err()
    {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "challenge_id": challenge_id,
            "rpId": passkeys.rp_id(),
            "options": options
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasskeyRegisterVerifyInput {
    challenge_id: String,
    #[serde(default)]
    name: Option<String>,
    credential: serde_json::Value,
}

async fn handle_passkey_register_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_secrets, _session) = match require_authenticated_security_session(&state, &headers, true)
    {
        Ok(v) => v,
        Err(res) => return res,
    };
    let rp_ctx = match state.config.resolve_webauthn_rp(&headers) {
        Ok(ctx) => ctx,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "ok": false,
                    "error": "Passkeys require HTTPS or localhost with a valid domain name."
                }),
            );
        }
    };

    let Ok(input) = serde_json::from_slice::<PasskeyRegisterVerifyInput>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
        );
    };

    let now = now_unix_secs();
    let consumed = match state
        .db
        .consume_webauthn_challenge(&input.challenge_id, "register", now)
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": "Passkey challenge expired. Please try again." }),
            );
        }
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    if consumed.rp_id != rp_ctx.rp_id || consumed.origin != rp_ctx.origin_str {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
        );
    }

    let Ok(reg_state) = serde_json::from_str::<RegistrationState>(&consumed.state_json) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let normalized_cred = normalize_credential_json(input.credential);
    let Ok(reg_cred) = serde_json::from_value::<RegisterPublicKeyCredential>(normalized_cred)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
        );
    };

    let passkeys = PasskeyService::from_rp(&rp_ctx, &state.config.auth_title);
    let registered = match passkeys.finish_registration(
        &reg_cred,
        &reg_state,
        input.name.as_deref(),
    ) {
        Ok(r) => r,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": "Passkey verification failed. Please try again." }),
            );
        }
    };

    let Ok(credential_json) = serde_json::to_string(&registered.credential) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let transports_json =
        serde_json::to_string(&registered.transports).unwrap_or_else(|_| "[]".to_string());

    let row = StoredWebauthnCredential {
        id: registered.id.clone(),
        credential_json,
        name: registered.default_name.clone(),
        aaguid: registered.aaguid.clone(),
        transports: transports_json,
        created_at: now,
        last_used_at: None,
    };

    if state.db.insert_webauthn_credential(&row).is_err() {
        return json_response(
            StatusCode::CONFLICT,
            json!({ "ok": false, "error": "This passkey is already registered." }),
        );
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "passkey": serialize_passkey_summary(&row)
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasskeyRenameInput {
    id: String,
    name: String,
}

async fn handle_passkey_rename(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_secrets, _session) = match require_authenticated_security_session(&state, &headers, true)
    {
        Ok(v) => v,
        Err(res) => return res,
    };
    let invalid_msg = "Enter a valid label up to 64 characters.";
    let Ok(input) = serde_json::from_slice::<PasskeyRenameInput>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": invalid_msg }),
        );
    };
    let Some(clean_name) = sanitize_passkey_name(Some(&input.name)) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": invalid_msg }),
        );
    };
    match state.db.rename_webauthn_credential(&input.id, &clean_name) {
        Ok(true) => json_response(
            StatusCode::OK,
            json!({ "ok": true, "id": input.id, "name": clean_name }),
        ),
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            json!({ "ok": false, "error": "Credential not found." }),
        ),
        Err(_) => empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[derive(Debug, Deserialize)]
struct PasskeyDeleteInput {
    id: String,
}

async fn handle_passkey_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (secrets, _session) = match require_authenticated_security_session(&state, &headers, true) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let Ok(input) = serde_json::from_slice::<PasskeyDeleteInput>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Credential not found." }),
        );
    };
    match state.db.delete_webauthn_credential(&input.id) {
        Ok(true) => {
            let remaining_ids: Vec<String> = state
                .db
                .list_webauthn_credentials()
                .unwrap_or_default()
                .into_iter()
                .map(|c| c.id)
                .collect();
            let (_, passkey_user_id) =
                derive_passkey_user_id(&secrets.auth_session_secret, &secrets.auth_user);
            let rp_id = state
                .config
                .resolve_webauthn_rp(&headers)
                .map(|c| c.rp_id)
                .unwrap_or_default();
            json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "deleted_id": input.id,
                    "remaining_ids": remaining_ids,
                    "rpId": rp_id,
                    "passkeyUserId": passkey_user_id
                }),
            )
        }
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            json!({ "ok": false, "error": "Credential not found." }),
        ),
        Err(_) => empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn static_asset_response(body: &'static str, content_type: &'static str) -> Response {
    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

async fn handle_theme_init_js() -> Response {
    static_asset_response(THEME_INIT_JS, "application/javascript; charset=utf-8")
}

async fn handle_login_css() -> Response {
    static_asset_response(LOGIN_CSS, "text/css; charset=utf-8")
}

async fn handle_login_js() -> Response {
    static_asset_response(LOGIN_JS, "application/javascript; charset=utf-8")
}

async fn handle_security_js() -> Response {
    static_asset_response(SECURITY_JS, "application/javascript; charset=utf-8")
}

async fn handle_signout_js() -> Response {
    static_asset_response(SIGNOUT_JS, "application/javascript; charset=utf-8")
}

async fn handle_favicon_svg() -> Response {
    static_asset_response(FAVICON_SVG, "image/svg+xml")
}
