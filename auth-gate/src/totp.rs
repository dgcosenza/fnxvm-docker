use crate::crypto::constant_time_eq_str;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use qrcode::{QrCode, render::svg};
use rand::RngCore;
use rand::rngs::OsRng;
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_PERIOD_SECS: i64 = 30;
pub const TOTP_DIGITS: u32 = 6;

pub fn generate_totp_secret_bytes() -> [u8; 20] {
    let mut secret = [0u8; 20];
    OsRng.fill_bytes(&mut secret);
    secret
}

pub fn encode_base32_secret(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

fn percent_encode_component(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

pub fn build_otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let label_issuer = percent_encode_component(issuer).replace('+', "%20");
    let label_account = percent_encode_component(account).replace('+', "%20");
    let query_issuer = percent_encode_component(issuer).replace('+', "%20");
    format!(
        "otpauth://totp/{label_issuer}:{label_account}?secret={secret_b32}&issuer={query_issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

pub fn render_qr_svg_data_uri(otpauth_uri: &str) -> Option<String> {
    let code = QrCode::new(otpauth_uri.as_bytes()).ok()?;
    let svg_markup = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();
    let encoded = STANDARD.encode(svg_markup.as_bytes());
    Some(format!("data:image/svg+xml;base64,{encoded}"))
}

pub fn totp_code_at_step(secret: &[u8], step: i64) -> Option<String> {
    if secret.is_empty() || step < 0 {
        return None;
    }
    let counter = (step as u64).to_be_bytes();
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).ok()?;
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = (((digest[offset] & 0x7f) as u32) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulo = 10u32.pow(TOTP_DIGITS);
    Some(format!("{:06}", binary % modulo))
}

/// Verifies a 6-digit RFC 6238 SHA-1 TOTP code within a +/- 1 time step window (30s steps).
/// Checks all three candidate steps in constant time and returns the matched step index.
pub fn verify_totp_code(secret: &[u8], raw_code: &str, now_unix: i64) -> Option<i64> {
    let cleaned: String = raw_code
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if cleaned.len() != TOTP_DIGITS as usize || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current_step = now_unix.div_euclid(TOTP_PERIOD_SECS);
    let mut matched_step: Option<i64> = None;
    for delta in [-1i64, 0, 1] {
        let candidate_step = current_step.saturating_add(delta);
        if let Some(expected) = totp_code_at_step(secret, candidate_step)
            && constant_time_eq_str(&expected, &cleaned)
        {
            matched_step = Some(candidate_step);
        }
    }
    matched_step
}
