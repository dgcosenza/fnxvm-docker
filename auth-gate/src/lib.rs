pub mod config;
pub mod crypto;
pub mod db;
pub mod ui;

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use config::{
    GateConfig, PLAIN_COOKIE_NAME, SECURE_COOKIE_NAME, SecretsStore, resolve_duration_secs,
    validate_next_path,
};
use crypto::{
    Argon2Gate, SessionPayload, generate_jti, issue_session_token, now_unix_secs,
    verify_session_token,
};
use db::StateDb;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use ui::{FAVICON_SVG, LOGIN_JS, SIGNOUT_JS, UiAssets};

const MAX_LOGIN_BODY_BYTES: usize = 16 * 1024;
const MAX_LOGOUT_BODY_BYTES: usize = 4 * 1024;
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
    let logout_route = get(handle_logout_page)
        .post(handle_logout_submit)
        .layer(DefaultBodyLimit::max(MAX_LOGOUT_BODY_BYTES));

    Router::new()
        .route("/_fnxvm_auth/healthz", get(handle_healthz))
        .route("/_fnxvm_auth/verify", get(handle_verify))
        .route("/_fnxvm_auth/unauth", get(handle_unauth))
        .route("/auth/login", login_route)
        .route("/auth/logout", logout_route)
        .route("/auth/session", get(handle_session_status))
        .route("/auth/assets/login.js", get(handle_login_js))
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

    let (alert_type, alert_message) = if params.get("logged_out").map(String::as_str) == Some("1") {
        (Some("success"), Some("Signed out successfully."))
    } else if let Some(err) = params.get("error").map(String::as_str) {
        let text = match err {
            "ratelimit" => {
                "Too many failed attempts. Please wait a few minutes before trying again."
            }
            "csrf" => "Request rejected for security reasons. Reload the page and try again.",
            _ => "Invalid username or password. Check your credentials and try again.",
        };
        (Some("error"), Some(text))
    } else {
        (None, None)
    };

    render_login_response(
        &state,
        StatusCode::OK,
        &next_path,
        alert_type,
        alert_message,
    )
}

fn render_login_response(
    state: &AppState,
    status: StatusCode,
    next_path: &str,
    alert_type: Option<&str>,
    alert_message: Option<&str>,
) -> Response {
    let html = state.ui.render_login_html(
        state.config.default_duration_secs,
        next_path,
        alert_type,
        alert_message,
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
                )
            };
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    let verified = match state
        .argon2
        .verify_credentials(
            secrets.auth_user.clone(),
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
        );
    }

    let _ = state.db.clear_rate_limit(&ip_key);
    let jti = generate_jti();
    let ttl_secs = resolve_duration_secs(
        input.duration.as_deref(),
        state.config.default_duration_secs,
    );
    let exp = now.saturating_add(ttl_secs);

    let Some(token) = issue_session_token(
        &secrets.auth_user,
        &jti,
        &secrets.auth_session_secret,
        now,
        exp,
    ) else {
        return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let secure = state.config.is_https(&headers);
    let cookie_name = state.config.active_cookie_name(&headers);

    let mut res = if wants_json(&headers) {
        json_response(StatusCode::OK, json!({ "ok": true, "redirect": next_path }))
    } else {
        redirect_response(StatusCode::SEE_OTHER, &next_path)
    };
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(cookie_name, &token, ttl_secs, secure),
    );
    res
}

async fn handle_logout_page(State(state): State<Arc<AppState>>) -> Response {
    let html = state.ui.render_logout_html();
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

    let redirect_loc = "/auth/login?logged_out=1";
    let mut res = if wants_json(&headers) {
        json_response(
            StatusCode::OK,
            json!({ "ok": true, "redirect": redirect_loc }),
        )
    } else {
        redirect_response(StatusCode::SEE_OTHER, redirect_loc)
    };
    if state.config.is_https(&headers) {
        res.headers_mut().append(
            header::SET_COOKIE,
            build_set_cookie_header(SECURE_COOKIE_NAME, "", 0, true),
        );
    }
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(PLAIN_COOKIE_NAME, "", 0, false),
    );
    res
}

async fn handle_login_js() -> Response {
    let mut res = (StatusCode::OK, LOGIN_JS).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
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

async fn handle_signout_js() -> Response {
    let mut res = (StatusCode::OK, SIGNOUT_JS).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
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

async fn handle_favicon_svg() -> Response {
    let mut res = (StatusCode::OK, FAVICON_SVG).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml"),
    );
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
