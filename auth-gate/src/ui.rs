use crate::crypto::{DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS, DURATION_30D_SECS};
use axum::http::{HeaderMap, HeaderValue, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

const LOGIN_HTML_TEMPLATE: &str = include_str!("../assets/login.html");
const LOGOUT_HTML_TEMPLATE: &str = include_str!("../assets/logout.html");
const LOGIN_CSS_RAW: &str = include_str!("../assets/login.css");
pub const LOGIN_JS: &str = include_str!("../assets/login.js");
pub const SIGNOUT_JS: &str = include_str!("../assets/signout.js");
pub const FAVICON_SVG: &str = include_str!("../assets/favicon.svg");

#[derive(Debug, Clone)]
pub struct UiAssets {
    pub minified_css: String,
    pub login_csp: HeaderValue,
}

impl UiAssets {
    pub fn build() -> Self {
        let minified_css = minify_css(LOGIN_CSS_RAW);
        let css_hash = STANDARD.encode(Sha256::digest(minified_css.as_bytes()));
        let csp = format!(
            "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data:; style-src 'sha256-{css_hash}'; script-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'none'"
        );
        Self {
            minified_css,
            login_csp: HeaderValue::from_str(&csp).expect("valid CSP header"),
        }
    }

    pub fn render_login_html(
        &self,
        default_duration_secs: i64,
        next_path: &str,
        alert_type: Option<&str>,
        alert_message: Option<&str>,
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

        LOGIN_HTML_TEMPLATE
            .replace("<!--INLINE_CSS-->", &self.minified_css)
            .replace("<!--ALERT_BANNER-->", &banner)
            .replace("<!--NEXT_VALUE-->", &html_escape(next_path))
            .replace("<!--DURATION_OPTIONS-->", &duration_options)
    }

    pub fn render_logout_html(&self) -> String {
        LOGOUT_HTML_TEMPLATE.replace("<!--INLINE_CSS-->", &self.minified_css)
    }

    pub fn apply_page_security_headers(&self, headers: &mut HeaderMap) {
        headers.insert(header::CONTENT_SECURITY_POLICY, self.login_csp.clone());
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
    let mut out = String::new();
    for (val, label, secs) in options {
        if secs == default_secs {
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

fn minify_css(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut prev_space = false;
    for line in css.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        for ch in trimmed.chars() {
            if ch.is_whitespace() {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                out.push(ch);
                prev_space = false;
            }
        }
        if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out.trim().to_string()
}
