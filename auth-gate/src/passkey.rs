use crate::config::WebAuthnRpContext;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::Duration;
use uuid::Uuid;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::error::{WebauthnError, WebauthnResult};
use webauthn_rs_core::proto::{
    AttestationMetadata, AuthenticationResult, AuthenticationState, Credential, CredentialID,
    PublicKeyCredential, RegisterPublicKeyCredential, RegistrationState, UserVerificationPolicy,
};

const ZERO_AAGUID: &str = "00000000-0000-0000-0000-000000000000";

pub struct PasskeyService {
    core: WebauthnCore,
    rp_id: String,
    origin_str: String,
}

pub struct RegisteredPasskey {
    pub id: String,
    pub credential: Credential,
    pub aaguid: String,
    pub default_name: String,
    pub transports: Vec<String>,
}

impl PasskeyService {
    pub fn from_rp(ctx: &WebAuthnRpContext, rp_display_name: &str) -> Self {
        let display = if rp_display_name.trim().is_empty() {
            "FnxVM"
        } else {
            rp_display_name.trim()
        };
        let core = WebauthnCore::new_unsafe_experts_only(
            display,
            &ctx.rp_id,
            vec![ctx.origin.clone()],
            Duration::from_secs(300),
            Some(false),
            Some(false),
        );
        Self {
            core,
            rp_id: ctx.rp_id.clone(),
            origin_str: ctx.origin_str.clone(),
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn origin(&self) -> &str {
        &self.origin_str
    }

    /// Generates discoverable passkey authentication options (`allowCredentials: []`,
    /// `userVerification: "preferred"`).
    pub fn start_login(&self) -> WebauthnResult<(serde_json::Value, AuthenticationState)> {
        let builder = self.core.new_challenge_authenticate_builder(
            Vec::new(),
            Some(UserVerificationPolicy::Preferred),
        )?;
        let (rcr, state) = self.core.generate_challenge_authenticate(builder)?;
        let options = serde_json::to_value(&rcr.public_key)
            .map_err(|_| WebauthnError::InvalidClientDataType)?;
        Ok((options, state))
    }

    /// Verifies a single passkey assertion against the stored credential and persisted challenge
    /// state (honoring `UserVerificationPolicy::Preferred` so UP=true suffices without forcing UV).
    pub fn finish_login(
        &self,
        rsp: &PublicKeyCredential,
        state: &AuthenticationState,
        cred: &Credential,
    ) -> WebauthnResult<AuthenticationResult> {
        self.core.authenticate_single_credential(rsp, state, cred)
    }

    /// Generates passkey creation options for the authenticated security panel:
    /// discoverable resident key required, `userVerification: "preferred"`, and no attachment
    /// restriction so both platform passkeys and roaming security keys work.
    pub fn start_registration(
        &self,
        user_id: &[u8],
        user_name: &str,
        display_name: &str,
        exclude_ids: Vec<CredentialID>,
    ) -> WebauthnResult<(serde_json::Value, RegistrationState)> {
        let mut builder =
            self.core
                .new_challenge_register_builder(user_id, user_name, display_name)?;
        builder = builder
            .user_verification_policy(UserVerificationPolicy::Preferred)
            .require_resident_key(true)
            .authenticator_attachment(None);
        if !exclude_ids.is_empty() {
            builder = builder.exclude_credentials(Some(exclude_ids));
        }
        let (ccr, state) = self.core.generate_challenge_register(builder)?;
        let options = serde_json::to_value(&ccr.public_key)
            .map_err(|_| WebauthnError::InvalidClientDataType)?;
        Ok((options, state))
    }

    /// Verifies a passkey registration attestation response and extracts UX metadata for storage.
    pub fn finish_registration(
        &self,
        reg: &RegisterPublicKeyCredential,
        state: &RegistrationState,
        custom_name: Option<&str>,
    ) -> WebauthnResult<RegisteredPasskey> {
        let cred = self.core.register_credential(reg, state, None)?;
        let id = URL_SAFE_NO_PAD.encode(cred.cred_id.as_slice());

        let aaguid = extract_aaguid_from_attestation_object(&reg.response.attestation_object)
            .or_else(|| extract_aaguid_from_metadata(&cred.attestation.metadata))
            .filter(|a| a != ZERO_AAGUID)
            .unwrap_or_default();

        let transports: Vec<String> = cred
            .transports
            .as_ref()
            .map(|list| {
                list.iter()
                    .filter_map(|t| serde_json::to_value(t).ok())
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let default_name = sanitize_passkey_name(custom_name)
            .or_else(|| aaguid_provider_name(&aaguid).map(String::from))
            .unwrap_or_else(|| "Passkey".to_string());

        Ok(RegisteredPasskey {
            id,
            credential: cred,
            aaguid,
            default_name,
            transports,
        })
    }
}

pub fn sanitize_passkey_name(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let final_str = cleaned.trim().to_string();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

/// Normalizes a browser `credential.toJSON()` payload so `rawId` is populated from `id`
/// if omitted by an older browser or shim.
pub fn normalize_credential_json(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = value.as_object_mut()
        && !obj.contains_key("rawId")
        && let Some(id_val) = obj.get("id").cloned()
    {
        obj.insert("rawId".to_string(), id_val);
    }
    value
}

fn extract_aaguid_from_metadata(meta: &AttestationMetadata) -> Option<String> {
    match meta {
        AttestationMetadata::Packed { aaguid } => Some(aaguid.to_string()),
        AttestationMetadata::Tpm { aaguid, .. } => Some(aaguid.to_string()),
        _ => None,
    }
}

/// Bounds-checked CBOR scan of the WebAuthn attestationObject map to extract the 16-byte AAGUID
/// from `authData[37..53]` when the AT flag (0x40) is set. Works even when `fmt == "none"`.
fn extract_aaguid_from_attestation_object(cbor: &[u8]) -> Option<String> {
    let auth_data = find_cbor_auth_data(cbor)?;
    if auth_data.len() < 53 {
        return None;
    }
    let flags = auth_data[32];
    if (flags & 0x40) == 0 {
        return None;
    }
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&auth_data[37..53]);
    Some(Uuid::from_bytes(raw).to_string())
}

fn read_cbor_uint(buf: &[u8], pos: &mut usize) -> Option<(u8, u64)> {
    let initial = *buf.get(*pos)?;
    *pos += 1;
    let major = initial >> 5;
    let info = initial & 0x1f;
    let val = match info {
        0..=23 => u64::from(info),
        24 => {
            let b = *buf.get(*pos)?;
            *pos += 1;
            u64::from(b)
        }
        25 => {
            let slice = buf.get(*pos..*pos + 2)?;
            *pos += 2;
            u64::from(u16::from_be_bytes([slice[0], slice[1]]))
        }
        26 => {
            let slice = buf.get(*pos..*pos + 4)?;
            *pos += 4;
            u64::from(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
        }
        27 => {
            let slice = buf.get(*pos..*pos + 8)?;
            *pos += 8;
            u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ])
        }
        _ => return None,
    };
    Some((major, val))
}

fn skip_cbor_item(buf: &[u8], pos: &mut usize, depth: u8) -> Option<()> {
    if depth > 8 {
        return None;
    }
    let (major, val) = read_cbor_uint(buf, pos)?;
    match major {
        0 | 1 | 7 => Some(()),
        2 | 3 => {
            let len = usize::try_from(val).ok()?;
            *pos = pos.checked_add(len)?;
            if *pos <= buf.len() { Some(()) } else { None }
        }
        4 => {
            for _ in 0..val {
                skip_cbor_item(buf, pos, depth + 1)?;
            }
            Some(())
        }
        5 => {
            for _ in 0..val {
                skip_cbor_item(buf, pos, depth + 1)?;
                skip_cbor_item(buf, pos, depth + 1)?;
            }
            Some(())
        }
        6 => skip_cbor_item(buf, pos, depth + 1),
        _ => None,
    }
}

fn find_cbor_auth_data(buf: &[u8]) -> Option<&[u8]> {
    let mut pos = 0usize;
    let (major, count) = read_cbor_uint(buf, &mut pos)?;
    if major != 5 || count > 16 {
        return None;
    }
    for _ in 0..count {
        let (kmaj, klen) = read_cbor_uint(buf, &mut pos)?;
        if kmaj != 3 {
            return None;
        }
        let klen = usize::try_from(klen).ok()?;
        let key_bytes = buf.get(pos..pos.checked_add(klen)?)?;
        pos += klen;
        if key_bytes == b"authData" {
            let (vmaj, vlen) = read_cbor_uint(buf, &mut pos)?;
            if vmaj != 2 {
                return None;
            }
            let vlen = usize::try_from(vlen).ok()?;
            return buf.get(pos..pos.checked_add(vlen)?);
        }
        skip_cbor_item(buf, &mut pos, 0)?;
    }
    None
}

/// Curated UX-hinting lookup for common passkey authenticators (never used for security decisions).
pub fn aaguid_provider_name(aaguid: &str) -> Option<&'static str> {
    if aaguid.is_empty() || aaguid == ZERO_AAGUID {
        return None;
    }
    match aaguid.to_ascii_lowercase().as_str() {
        "fbfc3007-154e-4ecc-8c0b-6e020557d7bd" => Some("iCloud Keychain"),
        "adce0002-35bc-c60a-648b-0b25f1f05503" => Some("Chrome on Mac"),
        "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" => Some("Google Password Manager"),
        "08987058-cadc-4b81-b6e1-30de50dcbe96" => Some("Windows Hello"),
        "9ddd1817-af5a-4672-a2b9-3e3dd95000a9" => Some("Windows Hello"),
        "6028b017-b1d4-4c02-b4b3-afcdafc96bb2" => Some("Windows Hello"),
        "bada5566-a7aa-401f-bd96-45619a55120d" => Some("1Password"),
        "d548826e-79b4-db40-a3d8-11116f7e8349" => Some("Bitwarden"),
        "531126d6-e717-415c-9320-3d9aa6981239" => Some("Dashlane"),
        "7a98c250-6808-11cf-b73b-00aa00b677a7" => Some("Proton Pass"),
        "f3809540-7f14-49c1-a8b3-8f813b225541" => Some("Enpass"),
        "53414d53-554e-4700-0000-000000000000" => Some("Samsung Pass"),
        "fdb141b2-5d84-443e-8a35-4698c205a502" => Some("KeePassXC"),
        "2fc0579f-8113-47ea-b116-bb5a8db9202a" => Some("YubiKey 5 Series"),
        "cb69481e-8ff7-4039-93ec-0a2729a154a8" => Some("YubiKey 5 Series"),
        "ee882879-721c-4913-9775-3dfcce97072a" => Some("YubiKey 5 Series"),
        "73bb0cd4-e502-49b8-9c6f-b59445bf720b" => Some("YubiKey 5 FIPS"),
        _ => None,
    }
}
