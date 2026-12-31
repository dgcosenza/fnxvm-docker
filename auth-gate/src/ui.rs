use crate::crypto::{DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS, DURATION_30D_SECS};
use axum::http::{HeaderMap, HeaderValue, header};

const LOGIN_HTML_TEMPLATE: &str = include_str!("../assets/login.html");
const LOGOUT_HTML_TEMPLATE: &str = include_str!("../assets/logout.html");
const SECURITY_HTML_TEMPLATE: &str = include_str!("../assets/security.html");
pub const LOGIN_CSS: &str = include_str!("../assets/login.css");
pub const THEME_INIT_JS: &str = include_str!("../assets/theme-init.js");
pub const LOGIN_JS: &str = include_str!("../assets/login.js");
pub const SECURITY_JS: &str = include_str!("../assets/security.js");
pub const SIGNOUT_JS: &str = include_str!("../assets/signout.js");
pub const FAVICON_SVG: &str = include_str!("../assets/favicon.svg");

const STRICT_PAGE_CSP: &str = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'none'";

#[derive(Debug, Clone)]
pub struct UiAssets {
    pub page_csp: HeaderValue,
}

impl UiAssets {
    pub fn build() -> Self {
        Self {
            page_csp: HeaderValue::from_static(STRICT_PAGE_CSP),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_login_html(
        &self,
        auth_title: &str,
        auth_subtitle: &str,
        default_duration_secs: i64,
        next_path: &str,
        alert_type: Option<&str>,
        alert_message: Option<&str>,
        mfa_active: bool,
        passkey_count: i64,
        webauthn_available: bool,
    ) -> String {
        let banner = match (alert_type, alert_message) {
            (Some(kind), Some(text)) => {
                let (cls, role) = if kind == "success" {
                    ("alert alert-success", "status")
                } else {
                    ("alert alert-error", "alert")
                };
                format!(
                    "<div id=\"login-alert\" class=\"{cls}\" role=\"{role}\" aria-live=\"assertive\"><span class=\"alert-text\">{}</span></div>",
                    html_escape(text)
                )
            }
            _ => "<div id=\"login-alert\" class=\"alert\" role=\"alert\" aria-live=\"assertive\" hidden><span class=\"alert-text\"></span></div>".to_string(),
        };

        let duration_options = build_duration_options(default_duration_secs);
        let mfa_flag = if mfa_active { "1" } else { "0" };
        let pk_count_str = passkey_count.max(0).to_string();
        let webauthn_flag = if webauthn_available { "1" } else { "0" };
        let escaped_title = html_escape(auth_title);
        let escaped_subtitle = html_escape(auth_subtitle);

        LOGIN_HTML_TEMPLATE
            .replace("<!--AUTH_TITLE-->", &escaped_title)
            .replace("<!--AUTH_SUBTITLE-->", &escaped_subtitle)
            .replace("<!--ALERT_BANNER-->", &banner)
            .replace("<!--NEXT_VALUE-->", &html_escape(next_path))
            .replace("<!--DURATION_OPTIONS-->", &duration_options)
            .replace("<!--MFA_ACTIVE-->", mfa_flag)
            .replace("<!--PASSKEY_COUNT-->", &pk_count_str)
            .replace("<!--WEBAUTHN_AVAILABLE-->", webauthn_flag)
    }

    pub fn render_security_html(
        &self,
        auth_title: &str,
        auth_subtitle: &str,
        username: &str,
        display_host: &str,
        webauthn_available: bool,
    ) -> String {
        let webauthn_flag = if webauthn_available { "1" } else { "0" };
        SECURITY_HTML_TEMPLATE
            .replace("<!--AUTH_TITLE-->", &html_escape(auth_title))
            .replace("<!--AUTH_SUBTITLE-->", &html_escape(auth_subtitle))
            .replace("<!--USERNAME-->", &html_escape(username))
            .replace("<!--HOST_LABEL-->", &html_escape(display_host))
            .replace("<!--WEBAUTHN_AVAILABLE-->", webauthn_flag)
    }

    pub fn render_logout_html(&self, auth_title: &str, auth_subtitle: &str) -> String {
        LOGOUT_HTML_TEMPLATE
            .replace("<!--AUTH_TITLE-->", &html_escape(auth_title))
            .replace("<!--AUTH_SUBTITLE-->", &html_escape(auth_subtitle))
    }

    pub fn apply_page_security_headers(&self, headers: &mut HeaderMap) {
        headers.insert(header::CONTENT_SECURITY_POLICY, self.page_csp.clone());
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(
            header::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        );
        headers.insert(
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        );
    }
}

fn build_duration_options(default_secs: i64) -> String {
    let options = [
        ("1d", "1 day", DURATION_1D_SECS),
        ("7d", "7 days", DURATION_7D_SECS),
        ("14d", "14 days", DURATION_14D_SECS),
        ("30d", "30 days", DURATION_30D_SECS),
    ];
    let safe_default = match default_secs {
        DURATION_1D_SECS | DURATION_7D_SECS | DURATION_14D_SECS | DURATION_30D_SECS => default_secs,
        _ => DURATION_7D_SECS,
    };
    let mut out = String::new();
    for (val, label, secs) in options {
        if secs == safe_default {
            out.push_str(&format!(
                "<option value=\"{val}\" selected>{label}</option>"
            ));
        } else {
            out.push_str(&format!("<option value=\"{val}\">{label}</option>"));
        }
    }
    out
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
