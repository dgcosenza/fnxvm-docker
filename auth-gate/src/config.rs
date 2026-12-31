use crate::crypto::{
    DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS, DURATION_30D_SECS, validate_argon2id_phc,
};
use axum::http::{HeaderMap, header};
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;
use url::Url;

pub const SECURE_COOKIE_NAME: &str = "__Host-fnxvm_session";
pub const PLAIN_COOKIE_NAME: &str = "fnxvm_session";
pub const SECURE_MFA_PENDING_COOKIE_NAME: &str = "__Host-fnxvm_mfa_pending";
pub const PLAIN_MFA_PENDING_COOKIE_NAME: &str = "fnxvm_mfa_pending";

pub const MFA_PENDING_TTL_SECS: i64 = 600;
pub const MFA_MAX_FAILED_ATTEMPTS: i64 = 5;
pub const WEBAUTHN_CHALLENGE_TTL_SECS: i64 = 300;

pub const DEFAULT_SOCKET_PATH: &str = "/run/shm/auth-gate.sock";
pub const DEFAULT_SECRETS_PATH: &str = "/storage/.fnxvm-auth/secrets.env";
pub const DEFAULT_DB_PATH: &str = "/storage/.fnxvm-auth/state.sqlite";
pub const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 2;
pub const DEFAULT_ARGON2_MAX_WAITERS: usize = 16;
pub const DEFAULT_RATE_LIMIT_MAX: i64 = 10;
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: i64 = 300;
pub const DEFAULT_AUTH_TITLE: &str = "FnxVM";
pub const DEFAULT_AUTH_SUBTITLE: &str = "Containerized Virtual Machine";
pub const MAX_AUTH_BRANDING_CHARS: usize = 80;

pub fn parse_env_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "y" | "yes" | "true" | "1" | "on" | "enable" | "enabled"
    )
}

pub fn parse_allowed_duration(raw: &str) -> Option<i64> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1d" => Some(DURATION_1D_SECS),
        "7d" => Some(DURATION_7D_SECS),
        "14d" => Some(DURATION_14D_SECS),
        "30d" => Some(DURATION_30D_SECS),
        _ => None,
    }
}

pub fn resolve_duration_secs(raw: Option<&str>, default_secs: i64) -> i64 {
    let safe_default = match default_secs {
        DURATION_1D_SECS | DURATION_7D_SECS | DURATION_14D_SECS | DURATION_30D_SECS => default_secs,
        _ => DURATION_7D_SECS,
    };
    raw.and_then(parse_allowed_duration).unwrap_or(safe_default)
}

pub fn normalize_optional_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'<' || b == b'>')
    {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return None;
    }
    Some(trimmed)
}

pub fn validate_email_input(raw: &str) -> Result<Option<String>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    normalize_optional_email(trimmed)
        .map(Some)
        .ok_or("invalid_email")
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Sanitizes user-configurable branding text (e.g., `AUTH_TITLE` / `AUTH_SUBTITLE`):
/// strips control characters, collapses whitespace, trims edges, truncates cleanly to
/// `max_chars` Unicode scalar values, and returns `None` when empty so callers fall back
/// to defaults. Callers still HTML-escape output before rendering into templates.
pub fn sanitize_branding_text(raw: &str, max_chars: usize) -> Option<String> {
    let mut normalized = String::with_capacity(raw.len().min(max_chars));
    let mut last_was_space = true;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !last_was_space {
                normalized.push(' ');
                last_was_space = true;
            }
        } else {
            normalized.push(ch);
            last_was_space = false;
        }
    }
    let truncated: String = normalized.trim().chars().take(max_chars).collect();
    let final_trimmed = truncated.trim();
    if final_trimmed.is_empty() {
        None
    } else {
        Some(final_trimmed.to_string())
    }
}

pub fn resolve_branding_value(raw: Option<&str>, fallback: &str) -> String {
    raw.and_then(|v| sanitize_branding_text(v, MAX_AUTH_BRANDING_CHARS))
        .unwrap_or_else(|| fallback.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnRpContext {
    pub rp_id: String,
    pub origin: Url,
    pub origin_str: String,
}

#[derive(Debug, Clone)]
pub struct GateConfig {
    pub socket_path: PathBuf,
    pub secrets_path: PathBuf,
    pub state_db_path: PathBuf,
    pub trust_proxy: bool,
    pub force_secure_cookie: bool,
    pub default_duration_secs: i64,
    pub argon2_max_concurrency: usize,
    pub argon2_max_waiters: usize,
    pub rate_limit_max: i64,
    pub rate_limit_window_secs: i64,
    pub user_email: Option<String>,
    pub webauthn_rp_id: Option<String>,
    pub webauthn_origin: Option<String>,
    pub auth_title: String,
    pub auth_subtitle: String,
}

impl GateConfig {
    pub fn from_env() -> Self {
        let socket_path = env_non_empty("FNXVM_AUTH_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
        let secrets_path = env_non_empty("FNXVM_AUTH_SECRETS")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SECRETS_PATH));
        let state_db_path = env_non_empty("FNXVM_AUTH_DB")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DB_PATH));

        let trust_proxy = env_non_empty("WEB_AUTH_TRUST_PROXY")
            .or_else(|| env_non_empty("TRUST_PROXY"))
            .is_some_and(|v| parse_env_bool(&v));
        let force_secure_cookie = env_non_empty("WEB_AUTH_SECURE_COOKIE")
            .is_some_and(|v| parse_env_bool(&v))
            || env_non_empty("WEB_TLS")
                .is_some_and(|v| parse_env_bool(&v) || v.eq_ignore_ascii_case("selfsigned"));

        let default_duration_secs = env_non_empty("WEB_AUTH_DURATION")
            .and_then(|v| parse_allowed_duration(&v))
            .unwrap_or(DURATION_7D_SECS);

        let argon2_max_concurrency = env_non_empty("ARGON2_MAX_CONCURRENCY")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_ARGON2_MAX_CONCURRENCY)
            .clamp(1, 8);

        let argon2_max_waiters = env_non_empty("ARGON2_MAX_WAITERS")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_ARGON2_MAX_WAITERS)
            .clamp(1, 128);

        let rate_limit_max = env_non_empty("WEB_AUTH_RATE_LIMIT")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_MAX)
            .clamp(1, 100);

        let rate_limit_window_secs = env_non_empty("WEB_AUTH_RATE_WINDOW")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_WINDOW_SECS)
            .clamp(10, 86_400);

        let user_email = env_non_empty("WEB_USER_EMAIL")
            .or_else(|| env_non_empty("FNXVM_AUTH_EMAIL"))
            .or_else(|| env_non_empty("AUTH_USER_EMAIL"))
            .and_then(|raw| normalize_optional_email(&raw));

        let webauthn_rp_id = env_non_empty("WEB_AUTH_WEBAUTHN_RP_ID")
            .or_else(|| env_non_empty("AUTH_WEBAUTHN_RP_ID"))
            .or_else(|| env_non_empty("FNXVM_WEBAUTHN_RP_ID"))
            .and_then(|raw| normalize_rp_id(&raw));

        let webauthn_origin = env_non_empty("WEB_AUTH_WEBAUTHN_ORIGIN")
            .or_else(|| env_non_empty("AUTH_WEBAUTHN_ORIGIN"))
            .or_else(|| env_non_empty("FNXVM_WEBAUTHN_ORIGIN"))
            .and_then(|raw| normalize_webauthn_origin(&raw).map(|(_, s)| s));

        let auth_title = env_non_empty("AUTH_TITLE")
            .or_else(|| env_non_empty("WEB_AUTH_TITLE"))
            .or_else(|| env_non_empty("FNXVM_AUTH_TITLE"))
            .and_then(|raw| sanitize_branding_text(&raw, MAX_AUTH_BRANDING_CHARS))
            .unwrap_or_else(|| DEFAULT_AUTH_TITLE.to_string());

        let auth_subtitle = env_non_empty("AUTH_SUBTITLE")
            .or_else(|| env_non_empty("WEB_AUTH_SUBTITLE"))
            .or_else(|| env_non_empty("FNXVM_AUTH_SUBTITLE"))
            .and_then(|raw| sanitize_branding_text(&raw, MAX_AUTH_BRANDING_CHARS))
            .unwrap_or_else(|| DEFAULT_AUTH_SUBTITLE.to_string());

        Self {
            socket_path,
            secrets_path,
            state_db_path,
            trust_proxy,
            force_secure_cookie,
            default_duration_secs,
            argon2_max_concurrency,
            argon2_max_waiters,
            rate_limit_max,
            rate_limit_window_secs,
            user_email,
            webauthn_rp_id,
            webauthn_origin,
            auth_title,
            auth_subtitle,
        }
    }

    pub fn is_https(&self, headers: &HeaderMap) -> bool {
        if self.force_secure_cookie {
            return true;
        }
        // Nginx sets X-FNXVM-TLS: $https ("on" when built-in WEB_TLS is active).
        if headers
            .get("x-fnxvm-tls")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("on"))
        {
            return true;
        }
        if !self.trust_proxy {
            return false;
        }
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.split(',').next())
            .map(|proto| proto.trim().eq_ignore_ascii_case("https"))
            .unwrap_or(false)
    }

    pub fn active_cookie_name(&self, headers: &HeaderMap) -> &'static str {
        if self.is_https(headers) {
            SECURE_COOKIE_NAME
        } else {
            PLAIN_COOKIE_NAME
        }
    }

    pub fn active_mfa_pending_cookie_name(&self, headers: &HeaderMap) -> &'static str {
        if self.is_https(headers) {
            SECURE_MFA_PENDING_COOKIE_NAME
        } else {
            PLAIN_MFA_PENDING_COOKIE_NAME
        }
    }

    fn extract_named_cookie(&self, headers: &HeaderMap, target: &str) -> Option<String> {
        let mut found: Option<String> = None;
        for hv in headers.get_all(header::COOKIE) {
            let Ok(raw) = hv.to_str() else {
                continue;
            };
            for pair in raw.split(';') {
                let trimmed = pair.trim();
                let Some((name, val)) = trimmed.split_once('=') else {
                    continue;
                };
                if name.trim() == target {
                    if found.is_some() {
                        return None;
                    }
                    let v = val.trim();
                    if v.is_empty() {
                        return None;
                    }
                    found = Some(v.to_string());
                }
            }
        }
        found
    }

    /// Extracts the active session cookie value. Rejects duplicate cookie names to prevent
    /// cookie-tossing and smuggling attacks.
    pub fn extract_session_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let target = self.active_cookie_name(headers);
        self.extract_named_cookie(headers, target)
    }

    /// Extracts the pending MFA cookie value. Rejects duplicate cookie names.
    pub fn extract_mfa_pending_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let target = self.active_mfa_pending_cookie_name(headers);
        self.extract_named_cookie(headers, target)
    }

    /// Resolves client IP: honors CF-Connecting-IP / X-Forwarded-For ONLY when trust_proxy=true,
    /// otherwise uses the Nginx-injected X-Real-IP ($remote_addr) peer address.
    /// Uses the rightmost valid X-Forwarded-For entry appended by the trusted proxy to prevent
    /// client-side spoofing of leftmost XFF values.
    pub fn extract_client_ip(&self, headers: &HeaderMap) -> String {
        if self.trust_proxy {
            if let Some(cf) = headers
                .get("cf-connecting-ip")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                return rate_limit_key(cf);
            }
            if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                for candidate in xff.split(',').rev() {
                    if let Ok(ip) = candidate.trim().parse::<IpAddr>() {
                        return rate_limit_key(ip);
                    }
                }
            }
        }

        if let Some(xri) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            return rate_limit_key(xri);
        }

        "unknown".to_string()
    }

    /// Strict CSRF validation for mutating POST endpoints.
    pub fn check_csrf(&self, headers: &HeaderMap) -> bool {
        if let Some(sfs) = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            && sfs != "same-origin"
        {
            return false;
        }

        let allowed_hosts = self.allowed_request_hosts(headers);
        if allowed_hosts.is_empty() {
            return false;
        }
        let require_https = self.is_https(headers);

        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let referer = headers
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if origin.is_none() && referer.is_none() {
            return false;
        }

        if let Some(orig) = origin {
            let Some((orig_scheme, orig_host)) = extract_normalized_url_origin(orig) else {
                return false;
            };
            if require_https && orig_scheme != "https" {
                return false;
            }
            if !allowed_hosts.iter().any(|h| h == &orig_host) {
                return false;
            }
        }

        if let Some(ref_val) = referer {
            let Some((ref_scheme, ref_host)) = extract_normalized_url_origin(ref_val) else {
                return false;
            };
            if require_https && ref_scheme != "https" {
                return false;
            }
            if !allowed_hosts.iter().any(|h| h == &ref_host) {
                return false;
            }
        }

        true
    }

    /// Optional same-origin check for public challenge generation (rejects cross-site browser
    /// origins and malformed Origin headers while permitting headerless non-browser probes).
    pub fn check_optional_same_origin(&self, headers: &HeaderMap) -> bool {
        if let Some(sfs) = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            && sfs != "same-origin"
        {
            return false;
        }

        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(orig) = origin else {
            return true;
        };

        let allowed_hosts = self.allowed_request_hosts(headers);
        if allowed_hosts.is_empty() {
            return false;
        }
        let Some((orig_scheme, orig_host)) = extract_normalized_url_origin(orig) else {
            return false;
        };
        if self.is_https(headers) && orig_scheme != "https" {
            return false;
        }
        allowed_hosts.iter().any(|h| h == &orig_host)
    }

    /// Cross-Site WebSocket Hijacking (CSWSH) origin validation for WebSocket upgrades.
    /// Rejects cross-site / sibling-subdomain Sec-Fetch-Site and mismatched Origin headers
    /// while permitting non-browser clients that send neither header.
    pub fn check_ws_origin(&self, headers: &HeaderMap) -> bool {
        if let Some(sfs) = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            && sfs != "same-origin"
            && sfs != "none"
        {
            return false;
        }

        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let Some(orig) = origin else {
            return true;
        };

        let allowed_hosts = self.allowed_request_hosts(headers);
        if allowed_hosts.is_empty() {
            return false;
        }
        let Some((orig_scheme, orig_host)) = extract_normalized_url_origin(orig) else {
            return false;
        };
        if self.is_https(headers) && orig_scheme != "https" {
            return false;
        }
        allowed_hosts.iter().any(|h| h == &orig_host)
    }

    /// Resolves a strict WebAuthn Relying Party ID and Origin from explicit env overrides
    /// or dynamically from `Host` / `X-Forwarded-Host` (when `trust_proxy=true`) and TLS status.
    /// Rejects IP literals, plain HTTP on non-localhost domains, malformed hosts, and
    /// mismatched `Origin` headers cleanly.
    pub fn resolve_webauthn_rp(&self, headers: &HeaderMap) -> Result<WebAuthnRpContext, &'static str> {
        let (origin, origin_str, origin_host) = if let Some(explicit) =
            self.webauthn_origin.as_deref()
        {
            let Some((url, normalized)) = normalize_webauthn_origin(explicit) else {
                return Err("invalid_webauthn_origin");
            };
            let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
                return Err("invalid_webauthn_origin");
            };
            (url, normalized, host)
        } else {
            let raw_authority = self
                .primary_request_host(headers)
                .ok_or("missing_request_host")?;
            let scheme = if self.is_https(headers) {
                "https"
            } else {
                "http"
            };
            let candidate = format!("{scheme}://{raw_authority}");
            let Some((url, normalized)) = normalize_webauthn_origin(&candidate) else {
                return Err("webauthn_origin_unsupported");
            };
            let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
                return Err("webauthn_origin_unsupported");
            };
            (url, normalized, host)
        };

        let rp_id = if let Some(explicit_rp) = self.webauthn_rp_id.as_deref() {
            let clean_rp = normalize_rp_id(explicit_rp).ok_or("invalid_rp_id")?;
            if !is_valid_rp_id_for_host(&clean_rp, &origin_host) {
                return Err("rp_id_origin_mismatch");
            }
            clean_rp
        } else {
            normalize_rp_id(&origin_host).ok_or("invalid_rp_id")?
        };

        // If the browser sent an Origin header, enforce an exact match against the resolved origin.
        if let Some(req_origin) = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some((req_scheme, req_authority)) = extract_normalized_url_origin(req_origin) else {
                return Err("untrusted_origin");
            };
            let req_norm = format!("{req_scheme}://{req_authority}");
            if req_norm != origin_str {
                return Err("untrusted_origin");
            }
        }

        // When an explicit origin override is set, ensure request host (when present) matches.
        if self.webauthn_origin.is_some() {
            let allowed = self.allowed_request_hosts(headers);
            let expected_authority = origin_str
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or("");
            if !allowed.is_empty() && !allowed.iter().any(|h| h == expected_authority) {
                return Err("untrusted_host");
            }
        }

        Ok(WebAuthnRpContext {
            rp_id,
            origin,
            origin_str,
        })
    }

    pub fn display_host(&self, headers: &HeaderMap) -> String {
        self.primary_request_host(headers)
            .unwrap_or_else(|| self.auth_title.clone())
    }

    fn primary_request_host(&self, headers: &HeaderMap) -> Option<String> {
        if self.trust_proxy
            && let Some(raw) = headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .and_then(normalize_host_header)
        {
            return Some(raw);
        }
        headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_host_header)
    }

    fn allowed_request_hosts(&self, headers: &HeaderMap) -> Vec<String> {
        let mut hosts = Vec::new();
        if let Some(raw) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_host_header)
        {
            hosts.push(raw);
        }
        if self.trust_proxy
            && let Some(raw) = headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .and_then(normalize_host_header)
            && !hosts.contains(&raw)
        {
            hosts.push(raw);
        }
        hosts
    }
}

#[derive(Debug, Clone)]
pub struct Secrets {
    pub auth_user: String,
    pub auth_user_email: Option<String>,
    pub auth_password_hash: String,
    pub auth_session_secret: String,
}

#[derive(Debug, Clone)]
struct CachedSecrets {
    mtime: Option<SystemTime>,
    len: u64,
    secrets: Option<Arc<Secrets>>,
}

#[derive(Debug)]
pub struct SecretsStore {
    path: PathBuf,
    cache: RwLock<CachedSecrets>,
}

impl SecretsStore {
    pub fn new(path: PathBuf) -> Self {
        let initial = load_secrets_with_meta(&path);
        Self {
            path,
            cache: RwLock::new(initial),
        }
    }

    pub fn get(&self) -> Option<Arc<Secrets>> {
        let meta = match fs::metadata(&self.path) {
            Ok(m) if m.is_file() => m,
            _ => {
                if let Ok(mut guard) = self.cache.write() {
                    guard.secrets = None;
                    guard.mtime = None;
                    guard.len = 0;
                }
                return None;
            }
        };
        let mtime = meta.modified().ok();
        let len = meta.len();

        if let Ok(guard) = self.cache.read()
            && guard.mtime == mtime
            && guard.len == len
            && guard.secrets.is_some()
        {
            return guard.secrets.clone();
        }

        let reloaded = load_secrets_with_meta(&self.path);
        let result = reloaded.secrets.clone();
        if let Ok(mut guard) = self.cache.write() {
            *guard = reloaded;
        }
        result
    }
}

fn load_secrets_with_meta(path: &Path) -> CachedSecrets {
    let Ok(meta) = fs::metadata(path) else {
        return CachedSecrets {
            mtime: None,
            len: 0,
            secrets: None,
        };
    };
    if !meta.is_file() {
        return CachedSecrets {
            mtime: None,
            len: 0,
            secrets: None,
        };
    }
    let mtime = meta.modified().ok();
    let len = meta.len();
    let parsed = fs::read_to_string(path)
        .ok()
        .and_then(|raw| parse_secrets_env(&raw))
        .map(Arc::new);
    CachedSecrets {
        mtime,
        len,
        secrets: parsed,
    }
}

pub fn parse_secrets_env(raw: &str) -> Option<Secrets> {
    let mut auth_user: Option<String> = None;
    let mut auth_user_email: Option<String> = None;
    let mut auth_password_hash: Option<String> = None;
    let mut auth_session_secret: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let mut val = v.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        match key {
            "AUTH_USER" => auth_user = Some(val.to_string()),
            "AUTH_USER_EMAIL" => auth_user_email = normalize_optional_email(val),
            "AUTH_PASSWORD_HASH" => auth_password_hash = Some(val.to_string()),
            "AUTH_SESSION_SECRET" => auth_session_secret = Some(val.to_string()),
            _ => {}
        }
    }

    let user = auth_user?;
    let hash = auth_password_hash?;
    let secret = auth_session_secret?;

    if user.is_empty() || user.len() > 128 || secret.len() < 32 {
        return None;
    }

    if validate_argon2id_phc(&hash).is_err() {
        return None;
    }

    Some(Secrets {
        auth_user: user,
        auth_user_email,
        auth_password_hash: hash,
        auth_session_secret: secret,
    })
}

fn normalize_host_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    let normalized = trimmed
        .strip_suffix(":443")
        .or_else(|| trimmed.strip_suffix(":80"))
        .unwrap_or(&trimmed);
    Some(normalized.to_string())
}

fn is_valid_domain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn normalize_rp_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.starts_with('[') || trimmed.contains(':') || trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !trimmed.split('.').all(is_valid_domain_label) {
        return None;
    }
    Some(trimmed)
}

pub fn is_valid_rp_id_for_host(rp_id: &str, origin_host: &str) -> bool {
    if rp_id == origin_host {
        return true;
    }
    origin_host
        .strip_suffix(rp_id)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

pub fn normalize_webauthn_origin(raw: &str) -> Option<(Url, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return None;
    }
    let host_raw = parsed.host_str()?;
    let host = normalize_rp_id(host_raw)?;
    if scheme == "http" && host != "localhost" && !host.ends_with(".localhost") {
        return None;
    }
    let canonical = match (scheme, parsed.port()) {
        ("https", Some(443)) | ("http", Some(80)) | (_, None) => format!("{scheme}://{host}"),
        (_, Some(port)) => format!("{scheme}://{host}:{port}"),
    };
    let clean_url = Url::parse(&canonical).ok()?;
    Some((clean_url, canonical))
}

fn extract_normalized_url_origin(raw: &str) -> Option<(String, String)> {
    if raw.eq_ignore_ascii_case("null") {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let authority = match (scheme, parsed.port()) {
        ("https", Some(443)) | ("http", Some(80)) | (_, None) => host,
        (_, Some(p)) => format!("{host}:{p}"),
    };
    Some((scheme.to_string(), authority))
}

/// Computes the rate-limit key for a client IP: exact IPv4 address (unwrapping IPv4-mapped IPv6)
/// or IPv6 /64 prefix so rotating interface identifiers cannot bypass throttling.
pub fn rate_limit_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let masked = u128::from(v6) & (!0u128 << 64);
            format!("{}/64", Ipv6Addr::from(masked))
        }
    }
}

/// Strictly validates the optional `next` redirect parameter to prevent open redirects and loops.
pub fn validate_next_path(raw: Option<&str>) -> String {
    let Some(val) = raw else {
        return "/".to_string();
    };
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "/".to_string();
    }
    let Ok(parsed) = Url::parse(&format!("http://localhost{trimmed}")) else {
        return "/".to_string();
    };
    if parsed.host_str() != Some("localhost")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return "/".to_string();
    }
    let path = parsed.path();
    if !path.starts_with('/') || path.starts_with("//") || path.contains('\\') {
        return "/".to_string();
    }
    let lower = path.to_ascii_lowercase();
    if lower == "/auth/security" {
        return "/auth/security".to_string();
    }
    if lower == "/auth"
        || lower.starts_with("/auth/")
        || lower.starts_with("/_fnxvm_auth")
        || lower == "/login"
    {
        return "/".to_string();
    }
    match parsed.query() {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    }
}
