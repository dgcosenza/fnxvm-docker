use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

// RFC 9106 Argon2id parameters: 64 MiB memory, 4 passes, 1 lane, 32-byte tag, 16-byte salt.
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_TIME_COST: u32 = 4;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const ARGON2_TAG_LEN: usize = 32;
pub const ARGON2_SALT_LEN: usize = 16;

// Strict safety bounds when parsing externally provided PHC hashes.
pub const MIN_MEMORY_KIB: u32 = 8_192;
pub const MAX_MEMORY_KIB: u32 = 262_144;
pub const MIN_TIME_COST: u32 = 1;
pub const MAX_TIME_COST: u32 = 16;
pub const MIN_PARALLELISM: u32 = 1;
pub const MAX_PARALLELISM: u32 = 4;
pub const MIN_SALT_BYTES: usize = 8;
pub const MAX_SALT_BYTES: usize = 64;
pub const MIN_TAG_BYTES: usize = 16;
pub const MAX_TAG_BYTES: usize = 64;
pub const MAX_PASSWORD_BYTES: usize = 256;
pub const MAX_PHC_LEN: usize = 512;

pub const DURATION_1D_SECS: i64 = 86_400;
pub const DURATION_7D_SECS: i64 = 604_800;
pub const DURATION_14D_SECS: i64 = 1_209_600;
pub const DURATION_30D_SECS: i64 = 2_592_000;
pub const MAX_SESSION_TTL_SECS: i64 = DURATION_30D_SECS;

const MAX_TOKEN_LEN: usize = 1024;
const TOKEN_VERSION: &str = "v1";

// Valid pre-computed RFC 9106 Argon2id hash (m=65536, t=4, p=1) over a fixed non-secret
// placeholder so failed username or invalid-length attempts execute identical Argon2id work.
pub const DUMMY_ARGON2ID_HASH: &str = "$argon2id$v=19$m=65536,t=4,p=1$MFlkcGlvU0pjV0J3eXN5dQ$bIFGMmN6jlkN7ZF28fSKOneawxt0WF0j8ypaFrlbflQ";
const DUMMY_PASSWORD_INPUT: &str = "fnxvm-auth-gate-constant-time-dummy";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionPayload {
    pub u: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyBusyError {
    Busy,
}

#[derive(Debug)]
pub struct Argon2Gate {
    semaphore: Arc<Semaphore>,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: usize,
}

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Argon2Gate {
    pub fn new(max_concurrency: usize, max_waiters: usize) -> Self {
        let concurrency = max_concurrency.clamp(1, 8);
        let waiters = max_waiters.clamp(1, 128);
        Self {
            semaphore: Arc::new(Semaphore::new(concurrency)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_in_flight: concurrency.saturating_add(waiters),
        }
    }

    pub async fn verify_credentials(
        &self,
        expected_user: String,
        expected_hash: String,
        candidate_user: String,
        mut candidate_password: String,
    ) -> Result<bool, VerifyBusyError> {
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= self.max_in_flight {
                candidate_password.zeroize();
                return Err(VerifyBusyError::Busy);
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let guard = InFlightGuard {
            counter: Arc::clone(&self.in_flight),
        };

        let permit = match tokio::time::timeout(
            Duration::from_secs(10),
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => {
                candidate_password.zeroize();
                return Err(VerifyBusyError::Busy);
            }
        };

        let result = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let _permit = permit;

            let trimmed_user = candidate_user.trim();
            let user_match = !expected_user.is_empty()
                && trimmed_user.len() <= 128
                && constant_time_eq_str(&expected_user, trimmed_user);

            let pw_valid_len =
                !candidate_password.is_empty() && candidate_password.len() <= MAX_PASSWORD_BYTES;

            let (pw_to_check, hash_to_check) = if user_match && pw_valid_len {
                (candidate_password.as_str(), expected_hash.as_str())
            } else {
                (DUMMY_PASSWORD_INPUT, DUMMY_ARGON2ID_HASH)
            };

            let verified = verify_argon2id_sync(pw_to_check, hash_to_check);
            candidate_password.zeroize();
            user_match && pw_valid_len && verified
        })
        .await
        .map_err(|_| VerifyBusyError::Busy)?;

        Ok(result)
    }
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Constant-time equality over SHA-256 digests so neither content nor length leaks via timing.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.as_slice().ct_eq(db.as_slice()))
}

pub fn generate_jti() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn generate_session_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn is_valid_jti(jti: &str) -> bool {
    jti.len() == 32
        && jti
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_argon2id_phc(phc: &str) -> Result<(), String> {
    if phc.is_empty() || phc.len() > MAX_PHC_LEN {
        return Err("Argon2id hash length out of bounds".to_string());
    }
    let parsed = PasswordHash::new(phc).map_err(|e| format!("invalid PHC hash format: {e}"))?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err(format!(
            "unsupported password hash algorithm '{}': expected argon2id",
            parsed.algorithm.as_str()
        ));
    }
    if parsed.version != Some(0x13) {
        return Err("Argon2id hash must specify v=19".to_string());
    }
    let m: u32 = parsed
        .params
        .get_decimal("m")
        .ok_or_else(|| "missing or invalid Argon2id parameter 'm'".to_string())?;
    let t: u32 = parsed
        .params
        .get_decimal("t")
        .ok_or_else(|| "missing or invalid Argon2id parameter 't'".to_string())?;
    let p: u32 = parsed
        .params
        .get_decimal("p")
        .ok_or_else(|| "missing or invalid Argon2id parameter 'p'".to_string())?;

    if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&m) {
        return Err(format!(
            "Argon2id memory parameter m={m} outside allowed range {MIN_MEMORY_KIB}..={MAX_MEMORY_KIB}"
        ));
    }
    if !(MIN_TIME_COST..=MAX_TIME_COST).contains(&t) {
        return Err(format!(
            "Argon2id time parameter t={t} outside allowed range {MIN_TIME_COST}..={MAX_TIME_COST}"
        ));
    }
    if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&p) {
        return Err(format!(
            "Argon2id parallelism parameter p={p} outside allowed range {MIN_PARALLELISM}..={MAX_PARALLELISM}"
        ));
    }

    let salt = parsed
        .salt
        .ok_or_else(|| "Argon2id hash missing salt".to_string())?;
    let mut salt_buf = [0u8; 128];
    let salt_bytes = salt
        .decode_b64(&mut salt_buf)
        .map_err(|_| "Argon2id hash contains invalid base64 salt".to_string())?;
    if !(MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&salt_bytes.len()) {
        return Err("Argon2id salt length outside allowed bounds".to_string());
    }

    let hash = parsed
        .hash
        .ok_or_else(|| "Argon2id hash missing digest".to_string())?;
    if !(MIN_TAG_BYTES..=MAX_TAG_BYTES).contains(&hash.len()) {
        return Err("Argon2id digest length outside allowed bounds".to_string());
    }

    Ok(())
}

pub fn hash_password_argon2id(password: &str) -> Result<String, String> {
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(format!(
            "password exceeds maximum length of {MAX_PASSWORD_BYTES} bytes"
        ));
    }
    let mut salt_bytes = [0u8; ARGON2_SALT_LEN];
    OsRng.fill_bytes(&mut salt_bytes);
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|e| format!("failed to encode salt: {e}"))?;
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        Some(ARGON2_TAG_LEN),
    )
    .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let phc = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("Argon2id hashing failed: {e}"))?
        .to_string();
    Ok(phc)
}

pub fn verify_argon2id_sync(password: &str, phc_hash: &str) -> bool {
    if validate_argon2id_phc(phc_hash).is_err() {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn issue_session_token(
    user: &str,
    jti: &str,
    secret: &str,
    now: i64,
    exp: i64,
) -> Option<String> {
    if !is_valid_jti(jti)
        || secret.len() < 32
        || exp <= now
        || exp > now.saturating_add(MAX_SESSION_TTL_SECS)
    {
        return None;
    }
    let payload = SessionPayload {
        u: user.to_string(),
        jti: jti.to_string(),
        iat: now,
        exp,
    };
    let json = serde_json::to_vec(&payload).ok()?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(json);
    let signing_input = format!("{TOKEN_VERSION}.{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(signing_input.as_bytes());
    let sig_bytes = mac.finalize().into_bytes();
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);

    Some(format!("{signing_input}.{sig_b64}"))
}

pub fn verify_session_token(
    token: &str,
    expected_user: &str,
    secret: &str,
    now: i64,
) -> Option<SessionPayload> {
    if token.is_empty() || token.len() > MAX_TOKEN_LEN || secret.len() < 32 {
        return None;
    }

    let mut parts = token.split('.');
    let ver = parts.next()?;
    let payload_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some()
        || ver != TOKEN_VERSION
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return None;
    }

    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
    if sig_bytes.len() != 32 {
        return None;
    }

    let signing_input = format!("{TOKEN_VERSION}.{payload_b64}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes).ok()?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let payload: SessionPayload = serde_json::from_slice(&payload_bytes).ok()?;

    if !is_valid_jti(&payload.jti) {
        return None;
    }
    if !constant_time_eq_str(&payload.u, expected_user) {
        return None;
    }
    if payload.exp <= now
        || payload.iat > now.saturating_add(60)
        || payload.exp > payload.iat.saturating_add(MAX_SESSION_TTL_SECS)
    {
        return None;
    }

    Some(payload)
}
