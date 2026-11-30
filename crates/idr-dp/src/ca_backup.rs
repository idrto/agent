//! Password-encrypted CA backup and validated restore (ADR-0021).
//!
//! Callers pass the CA entries exactly as the host stores them (`dp.admin_ca`,
//! `dp.zone_cas`) and get the same shapes back from [`restore_backup`], so the
//! host only does I/O. Every decision (crypto, chain, co-sign, identity,
//! revocation, permission) is made here.

use std::collections::BTreeMap;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dp_rust_mtls::{
    ed25519_public_b64url_from_cert_pem, jwks_from_private_pem, private_pem_from_jwk,
    ski_from_public_b64url, verify_ed25519_cert_against_issuer,
};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub const BACKUP_FORMAT: &str = "idr-ca-backup";
pub const BACKUP_VERSION: u32 = 1;
const MIN_PASSWORD_CHARS: usize = 12;
const KDF_DEFAULT: (u32, u32, u32) = (64 * 1024, 3, 1); // m KiB, t, p
const KDF_M_RANGE: (u32, u32) = (19 * 1024, 1024 * 1024);
const KDF_T_RANGE: (u32, u32) = (2, 10);
const KDF_P_MAX: u32 = 4;

/// Error text starts with a stable code (`code: detail`); hosts map the code.
/// Details never contain key material.
#[derive(Debug, Error)]
pub enum CaBackupError {
    #[error("weak_password: use at least {MIN_PASSWORD_CHARS} characters")]
    WeakPassword,
    #[error("nothing_to_back_up: this machine holds no CA")]
    Empty,
    #[error("unsupported_format: {0}")]
    UnsupportedFormat(String),
    #[error("kdf_params_out_of_range")]
    KdfOutOfRange,
    #[error("wrong_password_or_damaged")]
    WrongPasswordOrDamaged,
    #[error("invalid_backup: {0}")]
    Invalid(String),
    #[error("key_cert_mismatch: {0}")]
    KeyCertMismatch(String),
    #[error("chain_invalid: {0}")]
    ChainInvalid(String),
    #[error("no_platform_endorsement: the server has no IDR endorsement for this CA")]
    NoPlatformEndorsement,
    #[error("platform_not_pinned: no pinned IDR platform key is configured")]
    PlatformNotPinned,
    #[error("cosign_invalid: {0}")]
    CosignInvalid(String),
    #[error("identity_mismatch: {0}")]
    IdentityMismatch(String),
    #[error("hierarchy_mismatch: {0}")]
    HierarchyMismatch(String),
    #[error("revoked: {0}")]
    Revoked(String),
    #[error("not_authorized: {0}")]
    NotAuthorized(String),
    #[error("package_mismatch: {0}")]
    PackageMismatch(String),
    #[error("local_conflict: {0}")]
    LocalConflict(String),
}

type Result<T> = std::result::Result<T, CaBackupError>;

fn invalid(msg: impl Into<String>) -> CaBackupError {
    CaBackupError::Invalid(msg.into())
}

// --- Host store shapes (no Debug: they hold private keys) ---------------------

/// `dp.admin_ca`: the entity root CA.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminCa {
    pub issuer_ski: String,
    pub private_jwk: Value,
    pub ca_cert_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// One `dp.zone_cas[zone]` entry.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneCa {
    pub ski: String,
    pub private_jwk: Value,
    pub cert_pem: String,
    pub chain_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<String>,
}

/// The CAs a machine holds. Also the encrypted payload of a backup.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalCas {
    #[serde(default)]
    pub admin_ca: Option<AdminCa>,
    #[serde(default)]
    pub zone_cas: BTreeMap<String, ZoneCa>,
}

/// Redacting `Debug`: SKIs only, never key material (observability R-PRIV-1).
impl std::fmt::Debug for LocalCas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCas")
            .field("root", &self.admin_ca.as_ref().map(|a| &a.issuer_ski))
            .field("zones", &self.zone_cas.keys().collect::<Vec<_>>())
            .finish()
    }
}

// --- File format ----------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    pub v: u32,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AeadParams {
    pub alg: String,
    pub nonce: String,
}

/// Plaintext, authenticated (AAD) header. Holds no secrets.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupHeader {
    pub entity_id: String,
    pub package: String,
    pub created_at: String,
    pub authorities: Vec<HeaderAuthority>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct HeaderAuthority {
    /// `entity_root` | `zone_authority`
    pub role: String,
    pub ski: String,
    pub zone: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    kdf: KdfParams,
    aead: AeadParams,
    header: BackupHeader,
    ciphertext: String,
}

/// AAD bytes: typed serialization, so field order is fixed by this struct.
#[derive(Serialize)]
struct Aad<'a> {
    format: &'a str,
    version: u32,
    kdf: &'a KdfParams,
    aead_alg: &'a str,
    header: &'a BackupHeader,
}

fn aad(env: &Envelope) -> Vec<u8> {
    serde_json::to_vec(&Aad {
        format: &env.format,
        version: env.version,
        kdf: &env.kdf,
        aead_alg: &env.aead.alg,
        header: &env.header,
    })
    .expect("AAD serializes")
}

fn derive_key(password: &str, kdf: &KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    if kdf.alg != "argon2id" || kdf.v != 19 {
        return Err(CaBackupError::UnsupportedFormat(format!("kdf {}", kdf.alg)));
    }
    if !(KDF_M_RANGE.0..=KDF_M_RANGE.1).contains(&kdf.m_kib)
        || !(KDF_T_RANGE.0..=KDF_T_RANGE.1).contains(&kdf.t)
        || !(1..=KDF_P_MAX).contains(&kdf.p)
    {
        return Err(CaBackupError::KdfOutOfRange);
    }
    let salt = URL_SAFE_NO_PAD
        .decode(&kdf.salt)
        .map_err(|_| invalid("salt"))?;
    let params =
        Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|_| CaBackupError::KdfOutOfRange)?;
    let password = Zeroizing::new(password.nfc().collect::<String>());
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|_| CaBackupError::KdfOutOfRange)?;
    Ok(key)
}

fn parse_envelope(file: &str) -> Result<Envelope> {
    let v: Value =
        serde_json::from_str(file.trim()).map_err(|_| invalid("not a CA backup file"))?;
    if v.get("format").and_then(Value::as_str) != Some(BACKUP_FORMAT) {
        return Err(CaBackupError::UnsupportedFormat(
            "not an IDR CA backup".into(),
        ));
    }
    let version = v.get("version").and_then(Value::as_u64).unwrap_or(0);
    if version != u64::from(BACKUP_VERSION) {
        return Err(CaBackupError::UnsupportedFormat(format!(
            "version {version}; update the app"
        )));
    }
    let env: Envelope = serde_json::from_value(v).map_err(|e| invalid(e.to_string()))?;
    if env.aead.alg != "xchacha20poly1305" {
        return Err(CaBackupError::UnsupportedFormat(format!(
            "aead {}",
            env.aead.alg
        )));
    }
    Ok(env)
}

/// Header of a backup file, readable without the password.
pub fn inspect_backup(file: &str) -> Result<BackupHeader> {
    Ok(parse_envelope(file)?.header)
}

fn open(file: &str, password: &str) -> Result<(BackupHeader, LocalCas)> {
    let env = parse_envelope(file)?;
    let key = derive_key(password, &env.kdf)?;
    let nonce = URL_SAFE_NO_PAD
        .decode(&env.aead.nonce)
        .ok()
        .filter(|n| n.len() == 24)
        .ok_or_else(|| invalid("nonce"))?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&env.ciphertext)
        .map_err(|_| CaBackupError::WrongPasswordOrDamaged)?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad(&env),
                },
            )
            .map_err(|_| CaBackupError::WrongPasswordOrDamaged)?,
    );
    let cas: LocalCas = serde_json::from_slice(&plain).map_err(|_| invalid("payload"))?;
    if header_authorities(&cas) != env.header.authorities {
        return Err(invalid("header does not match contents"));
    }
    Ok((env.header, cas))
}

fn header_authorities(cas: &LocalCas) -> Vec<HeaderAuthority> {
    let root = cas.admin_ca.iter().map(|a| HeaderAuthority {
        role: "entity_root".into(),
        ski: a.issuer_ski.clone(),
        zone: None,
    });
    let zones = cas.zone_cas.iter().map(|(zone, z)| HeaderAuthority {
        role: "zone_authority".into(),
        ski: z.ski.clone(),
        zone: Some(zone.clone()),
    });
    root.chain(zones).collect()
}

// --- Export ---------------------------------------------------------------------

/// Encrypt the CAs this machine holds. Validates each key against its cert
/// first, so a broken backup is never written.
pub fn export_backup(
    local: &LocalCas,
    entity_id: &str,
    package: &str,
    password: &str,
    created_at: &str,
) -> Result<String> {
    let (m, t, p) = KDF_DEFAULT;
    seal(local, entity_id, package, password, created_at, m, t, p)
}

#[allow(clippy::too_many_arguments)]
fn seal(
    local: &LocalCas,
    entity_id: &str,
    package: &str,
    password: &str,
    created_at: &str,
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<String> {
    if password.nfc().count() < MIN_PASSWORD_CHARS {
        return Err(CaBackupError::WeakPassword);
    }
    if local.admin_ca.is_none() && local.zone_cas.is_empty() {
        return Err(CaBackupError::Empty);
    }
    let entity_id = entity_id.trim().to_lowercase();
    if entity_id.is_empty() {
        return Err(invalid("entity id required"));
    }
    let package = check_package(package)?;
    validate_local(local, &entity_id, package)?;

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let mut env = Envelope {
        format: BACKUP_FORMAT.into(),
        version: BACKUP_VERSION,
        kdf: KdfParams {
            alg: "argon2id".into(),
            v: 19,
            m_kib,
            t,
            p,
            salt: URL_SAFE_NO_PAD.encode(salt),
        },
        aead: AeadParams {
            alg: "xchacha20poly1305".into(),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
        },
        header: BackupHeader {
            entity_id,
            package: package.into(),
            created_at: created_at.into(),
            authorities: header_authorities(local),
        },
        ciphertext: String::new(),
    };
    let key = derive_key(password, &env.kdf)?;
    let plain = Zeroizing::new(serde_json::to_vec(local).map_err(|e| invalid(e.to_string()))?);
    let sealed = XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad(&env),
            },
        )
        .map_err(|_| invalid("encrypt"))?;
    env.ciphertext = URL_SAFE_NO_PAD.encode(sealed);
    serde_json::to_string_pretty(&env).map_err(|e| invalid(e.to_string()))
}

fn check_package(package: &str) -> Result<&'static str> {
    match package.trim() {
        "personal" => Ok("personal"),
        "enterprise" => Ok("enterprise"),
        other => Err(CaBackupError::PackageMismatch(format!(
            "unknown package {other}"
        ))),
    }
}

/// Keys match certs, zone chains are intact, and stored entity/package agree.
fn validate_local(local: &LocalCas, entity_id: &str, package: &str) -> Result<()> {
    if let Some(a) = &local.admin_ca {
        if a.entity_id
            .as_deref()
            .is_some_and(|e| e.to_lowercase() != entity_id)
        {
            return Err(CaBackupError::IdentityMismatch(
                "root CA belongs to another entity".into(),
            ));
        }
        if a.package.as_deref().is_some_and(|p| p != package) {
            return Err(CaBackupError::PackageMismatch(format!(
                "root CA is {}",
                a.package.as_deref().unwrap_or("")
            )));
        }
        check_key_cert(&a.private_jwk, &a.issuer_ski, &a.ca_cert_pem, "root")?;
        if !verifies(&a.ca_cert_pem, &a.ca_cert_pem) {
            return Err(CaBackupError::ChainInvalid(
                "root CA is not self-signed".into(),
            ));
        }
    }
    for (zone, z) in &local.zone_cas {
        check_key_cert(&z.private_jwk, &z.ski, &z.cert_pem, zone)?;
        let chain = check_chain(&z.cert_pem, &z.chain_pem, zone)?;
        if let Some(a) = &local.admin_ca {
            if chain.last() != pem_ders(&a.ca_cert_pem).first() {
                return Err(CaBackupError::HierarchyMismatch(format!(
                    "zone {zone} is not under this root"
                )));
            }
        }
    }
    Ok(())
}

// --- Restore --------------------------------------------------------------------

/// What the control plane says about the entity and the caller
/// (`GET /delegate-permissions/ca-recovery-evidence`).
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryEvidence {
    pub entity_id: String,
    pub package: String,
    pub root_ski: String,
    pub ca_cert_pem: String,
    #[serde(default)]
    pub platform_endorsement_pem: Option<String>,
    #[serde(default)]
    pub platform_root_pem: Option<String>,
    #[serde(default)]
    pub credentials: Vec<EvidenceCredential>,
    pub caller: EvidenceCaller,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceCredential {
    pub ski: String,
    pub kind: String,
    #[serde(default)]
    pub zone: Option<String>,
    pub status: String,
    #[serde(default)]
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub credential: Option<Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceCaller {
    pub is_owner: bool,
    #[serde(default)]
    pub root_admin: bool,
    #[serde(default)]
    pub zone_admin_zones: Vec<String>,
}

/// Facts the host knows locally.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreContext {
    /// The signed-in account's entity (email for Personal, org entity for Enterprise).
    pub account_entity_id: String,
    /// The plan's DP package.
    pub package: String,
    /// RFC 7638 thumbprint of the IDR platform key, from build config.
    #[serde(default)]
    pub pinned_platform_ski: Option<String>,
    /// Dev only: accept the platform key the server presents.
    #[serde(default)]
    pub allow_unpinned: bool,
    /// What this machine holds now.
    #[serde(default)]
    pub local: LocalCas,
}

/// Decrypt and validate a backup. Returns the entries to store; nothing is
/// returned unless every check passes.
pub fn restore_backup(
    file: &str,
    password: &str,
    evidence: &RecoveryEvidence,
    ctx: &RestoreContext,
) -> Result<LocalCas> {
    let (header, mut cas) = open(file, password)?;
    let entity = header.entity_id.to_lowercase();

    // Identity and package.
    if evidence.entity_id.to_lowercase() != entity {
        return Err(CaBackupError::IdentityMismatch(
            "server entity differs from the backup".into(),
        ));
    }
    let account = ctx.account_entity_id.trim().to_lowercase();
    if !account.is_empty() && account != entity {
        return Err(CaBackupError::IdentityMismatch(format!(
            "this backup is for {entity}, not the signed-in account"
        )));
    }
    let package = check_package(&header.package)?;
    if evidence.package != package || check_package(&ctx.package)? != package {
        return Err(CaBackupError::PackageMismatch(format!(
            "backup is {package}"
        )));
    }
    validate_local(&cas, &entity, package)?;

    // IDR co-signature over the server's root CA.
    let platform_x = check_platform(evidence, ctx)?;
    let root_pem = &evidence.ca_cert_pem;
    if !verifies(root_pem, root_pem) {
        return Err(CaBackupError::ChainInvalid(
            "server root CA is not self-signed".into(),
        ));
    }
    let root_x = cert_x(root_pem)?;
    if ski_from_public_b64url(&root_x) != evidence.root_ski {
        return Err(CaBackupError::HierarchyMismatch(
            "server root SKI does not match its CA".into(),
        ));
    }
    let root_cred = active(evidence, &evidence.root_ski, "root CA")?;
    check_root_cosign(root_cred, &platform_x, &evidence.root_ski, &entity)?;
    let root_der = pem_ders(root_pem).into_iter().next();
    let caller = &evidence.caller;
    let root_rights = caller.is_owner || caller.root_admin;

    // Entity root.
    if let Some(a) = &mut cas.admin_ca {
        if a.issuer_ski != evidence.root_ski
            || pem_ders(&a.ca_cert_pem).first() != root_der.as_ref()
        {
            return Err(CaBackupError::HierarchyMismatch(
                "the backup holds a different root CA than this account".into(),
            ));
        }
        if !root_rights {
            return Err(CaBackupError::NotAuthorized(
                "you are not the root admin of this account".into(),
            ));
        }
        if let Some(have) = &ctx.local.admin_ca {
            if have.issuer_ski != a.issuer_ski {
                return Err(CaBackupError::LocalConflict(
                    "this machine already holds another root CA".into(),
                ));
            }
        }
        a.entity_id.get_or_insert_with(|| entity.clone());
        a.package.get_or_insert_with(|| package.to_string());
        a.common_name.get_or_insert_with(|| a.issuer_ski.clone());
    }

    // Zones.
    for (zone, z) in &cas.zone_cas {
        let chain = check_chain(&z.cert_pem, &z.chain_pem, zone)?;
        if chain.last() != root_der.as_ref() {
            return Err(CaBackupError::HierarchyMismatch(format!(
                "zone {zone} is not under this account's root"
            )));
        }
        if !(root_rights || caller.zone_admin_zones.iter().any(|a| a == zone)) {
            return Err(CaBackupError::NotAuthorized(format!(
                "you are not an admin of zone {zone}"
            )));
        }
        let cred = active(evidence, &z.ski, &format!("zone {zone}"))?;
        check_zone_credential(cred, z, zone, &entity, &z.chain_pem)?;
        if let Some(have) = ctx.local.zone_cas.get(zone) {
            if have.ski != z.ski {
                return Err(CaBackupError::LocalConflict(format!(
                    "this machine already holds another key for zone {zone}"
                )));
            }
        }
    }
    Ok(cas)
}

fn check_platform(evidence: &RecoveryEvidence, ctx: &RestoreContext) -> Result<String> {
    let (Some(endorsement), Some(platform_root)) = (
        evidence
            .platform_endorsement_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        evidence
            .platform_root_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
    ) else {
        return Err(CaBackupError::NoPlatformEndorsement);
    };
    let platform_x = cert_x(platform_root)?;
    match ctx
        .pinned_platform_ski
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(pin) if ski_from_public_b64url(&platform_x) != pin => {
            return Err(CaBackupError::CosignInvalid(
                "server platform key is not the pinned IDR key".into(),
            ))
        }
        None if !ctx.allow_unpinned => return Err(CaBackupError::PlatformNotPinned),
        _ => {}
    }
    if !verifies(platform_root, platform_root) || !verifies(endorsement, platform_root) {
        return Err(CaBackupError::CosignInvalid(
            "IDR endorsement does not verify".into(),
        ));
    }
    if cert_x(endorsement)? != cert_x(&evidence.ca_cert_pem)? {
        return Err(CaBackupError::CosignInvalid(
            "IDR endorsement is for another key".into(),
        ));
    }
    Ok(platform_x)
}

fn active<'a>(
    evidence: &'a RecoveryEvidence,
    ski: &str,
    what: &str,
) -> Result<&'a EvidenceCredential> {
    let c = evidence
        .credentials
        .iter()
        .find(|c| c.ski == ski)
        .ok_or_else(|| {
            CaBackupError::HierarchyMismatch(format!("{what} is not registered for this account"))
        })?;
    if c.status != "active" || c.revoked_at.is_some() {
        return Err(CaBackupError::Revoked(format!("{what} is {}", c.status)));
    }
    Ok(c)
}

fn check_root_cosign(
    cred: &EvidenceCredential,
    platform_x: &str,
    root_ski: &str,
    entity: &str,
) -> Result<()> {
    let cosign = cred
        .credential
        .as_ref()
        .and_then(|c| c.get("platformCosign"))
        .and_then(|c| c.get("signature"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CaBackupError::CosignInvalid("root credential has no IDR co-signature".into())
        })?;
    let body = jws_payload(cosign, platform_x)
        .ok_or_else(|| CaBackupError::CosignInvalid("root co-signature does not verify".into()))?;
    if body.get("ski").and_then(Value::as_str) != Some(root_ski)
        || body
            .get("entityId")
            .and_then(Value::as_str)
            .map(str::to_lowercase)
            .as_deref()
            != Some(entity)
    {
        return Err(CaBackupError::CosignInvalid(
            "root co-signature is for another credential".into(),
        ));
    }
    Ok(())
}

fn check_zone_credential(
    cred: &EvidenceCredential,
    z: &ZoneCa,
    zone: &str,
    entity: &str,
    chain_pem: &str,
) -> Result<()> {
    let c = cred
        .credential
        .as_ref()
        .ok_or_else(|| CaBackupError::CosignInvalid(format!("zone {zone} has no credential")))?;
    let issuer = c
        .get("issuerSki")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let jws = c
        .get("signature")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // The issuer is the root or a parent zone; both are in the verified chain.
    let issuer_x = pem_blocks(chain_pem)
        .iter()
        .filter_map(|pem| cert_x(pem).ok())
        .find(|x| ski_from_public_b64url(x) == issuer)
        .ok_or_else(|| {
            CaBackupError::HierarchyMismatch(format!("zone {zone} issuer is not in its chain"))
        })?;
    let body = jws_payload(jws, &issuer_x).ok_or_else(|| {
        CaBackupError::CosignInvalid(format!("zone {zone} credential signature does not verify"))
    })?;
    let field = |k: &str| body.get(k).and_then(Value::as_str).map(str::to_lowercase);
    let x = body
        .get("publicJwk")
        .and_then(|j| j.get("x"))
        .and_then(Value::as_str);
    if field("ski").as_deref() != Some(&z.ski.to_lowercase())
        || field("entityId").as_deref() != Some(entity)
        || field("zone").as_deref() != Some(zone)
        || x != Some(cert_x(&z.cert_pem)?.as_str())
    {
        return Err(CaBackupError::HierarchyMismatch(format!(
            "zone {zone} credential does not match the key"
        )));
    }
    Ok(())
}

// --- JSON entry points (C ABI) -------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportRequest {
    local: LocalCas,
    entity_id: String,
    package: String,
    created_at: String,
}

fn from_json<T: serde::de::DeserializeOwned>(s: &str, what: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|e| invalid(format!("{what}: {e}")))
}

/// `request_json` = `{local:{adminCa,zoneCas}, entityId, package, createdAt}`.
pub fn export_backup_json(request_json: &str, password: &str) -> Result<String> {
    let r: ExportRequest = from_json(request_json, "request")?;
    export_backup(&r.local, &r.entity_id, &r.package, password, &r.created_at)
}

pub fn inspect_backup_json(file: &str) -> Result<String> {
    serde_json::to_string(&inspect_backup(file)?).map_err(|e| invalid(e.to_string()))
}

/// Returns `{adminCa, zoneCas}` to store.
pub fn restore_backup_json(
    file: &str,
    password: &str,
    evidence_json: &str,
    context_json: &str,
) -> Result<String> {
    let evidence: RecoveryEvidence = from_json(evidence_json, "evidence")?;
    let ctx: RestoreContext = from_json(context_json, "context")?;
    serde_json::to_string(&restore_backup(file, password, &evidence, &ctx)?)
        .map_err(|e| invalid(e.to_string()))
}

// --- Helpers --------------------------------------------------------------------

/// The private key's public half equals the cert's key and the stated SKI.
fn check_key_cert(private_jwk: &Value, ski: &str, cert_pem: &str, what: &str) -> Result<()> {
    let mismatch = || CaBackupError::KeyCertMismatch(what.to_string());
    let pem = Zeroizing::new(private_pem_from_jwk(private_jwk).map_err(|_| mismatch())?);
    let (_, public, derived_ski) = jwks_from_private_pem(&pem).map_err(|_| mismatch())?;
    let x = public
        .get("x")
        .and_then(Value::as_str)
        .ok_or_else(mismatch)?;
    let stated_x = private_jwk.get("x").and_then(Value::as_str);
    if derived_ski != ski
        || stated_x.is_some_and(|s| s != x)
        || cert_x(cert_pem).ok().as_deref() != Some(x)
    {
        return Err(mismatch());
    }
    Ok(())
}

/// `chain_pem` starts with `cert_pem`, each cert is signed by the next and the
/// last is self-signed. Returns the chain as DER.
fn check_chain(cert_pem: &str, chain_pem: &str, what: &str) -> Result<Vec<Vec<u8>>> {
    let bad = |m: &str| CaBackupError::ChainInvalid(format!("{what}: {m}"));
    let blocks = pem_blocks(chain_pem);
    if blocks.len() < 2 {
        return Err(bad("chain has no issuer"));
    }
    if pem_ders(&blocks[0]) != pem_ders(cert_pem) {
        return Err(bad("chain does not start with the CA cert"));
    }
    for pair in blocks.windows(2) {
        if !verifies(&pair[0], &pair[1]) {
            return Err(bad("a certificate is not signed by the next one"));
        }
    }
    let last = blocks.last().expect("len >= 2");
    if !verifies(last, last) {
        return Err(bad("chain does not end at a root"));
    }
    Ok(blocks.iter().flat_map(|b| pem_ders(b)).collect())
}

fn verifies(cert: &str, issuer: &str) -> bool {
    verify_ed25519_cert_against_issuer(cert, issuer).unwrap_or(false)
}

fn cert_x(pem: &str) -> Result<String> {
    ed25519_public_b64url_from_cert_pem(pem)
        .map_err(|_| CaBackupError::ChainInvalid("certificate has no Ed25519 key".into()))
}

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

fn pem_blocks(pem: &str) -> Vec<String> {
    pem.split(BEGIN)
        .skip(1)
        .filter_map(|rest| rest.split(END).next())
        .map(|body| format!("{BEGIN}\n{}\n{END}\n", body.trim()))
        .collect()
}

fn pem_ders(pem: &str) -> Vec<Vec<u8>> {
    pem.split(BEGIN)
        .skip(1)
        .filter_map(|rest| rest.split(END).next())
        .filter_map(|body| {
            let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::STANDARD.decode(b64).ok()
        })
        .collect()
}

/// Verify a compact EdDSA JWS with raw public key `x` (base64url); returns its
/// JSON payload. The payload is read from the JWS itself, so JSON key order
/// on the signer side does not matter.
fn jws_payload(jws: &str, x: &str) -> Option<Value> {
    let mut parts = jws.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let key: [u8; 32] = URL_SAFE_NO_PAD.decode(x).ok()?.try_into().ok()?;
    let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(s).ok()?).ok()?;
    VerifyingKey::from_bytes(&key)
        .ok()?
        .verify_strict(format!("{h}.{p}").as_bytes(), &sig)
        .ok()?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ca_cert_pem_from_jwk_json, sign_intermediate_ca_json};
    use dp_rust_mtls::{compact_jws_sign, generate_ed25519, GeneratedEd25519};
    use serde_json::json;

    const PW: &str = "correct horse battery";
    const ENTITY: &str = "acme.example";

    struct World {
        platform: GeneratedEd25519,
        platform_root: String,
        root: GeneratedEd25519,
        root_cert: String,
        zone: GeneratedEd25519,
        zone_cert: String,
    }

    fn world() -> World {
        let platform = generate_ed25519().unwrap();
        let platform_root =
            ca_cert_pem_from_jwk_json(&platform.private_jwk.to_string(), "IDR Platform CA")
                .unwrap();
        let root = generate_ed25519().unwrap();
        let root_cert =
            ca_cert_pem_from_jwk_json(&root.private_jwk.to_string(), &root.ski).unwrap();
        let zone = generate_ed25519().unwrap();
        let zone_cert = sign_intermediate_ca_json(
            &zone.public_jwk.to_string(),
            &zone.ski,
            &root.private_jwk.to_string(),
            &root.ski,
        )
        .unwrap();
        World {
            platform,
            platform_root,
            root,
            root_cert,
            zone,
            zone_cert,
        }
    }

    fn local(w: &World) -> LocalCas {
        let mut zones = BTreeMap::new();
        zones.insert(
            "fin".to_string(),
            ZoneCa {
                ski: w.zone.ski.clone(),
                private_jwk: w.zone.private_jwk.clone(),
                cert_pem: w.zone_cert.clone(),
                chain_pem: format!("{}{}", w.zone_cert, w.root_cert),
                device_id: Some(json!("dev-1")),
                issued_at: None,
            },
        );
        LocalCas {
            admin_ca: Some(AdminCa {
                issuer_ski: w.root.ski.clone(),
                private_jwk: w.root.private_jwk.clone(),
                ca_cert_pem: w.root_cert.clone(),
                entity_id: Some(ENTITY.into()),
                common_name: Some(w.root.ski.clone()),
                package: Some("enterprise".into()),
            }),
            zone_cas: zones,
        }
    }

    fn jws(signer: &GeneratedEd25519, body: Value) -> String {
        compact_jws_sign(&signer.private_pem, body.to_string().as_bytes()).unwrap()
    }

    fn evidence(w: &World) -> RecoveryEvidence {
        // Endorsement = platform-signed CA cert over the root's key.
        let endorsement = sign_intermediate_ca_json(
            &w.root.public_jwk.to_string(),
            &w.root.ski,
            &w.platform.private_jwk.to_string(),
            "IDR Platform CA",
        )
        .unwrap();
        let root_cred = json!({
            "ski": w.root.ski,
            "platformCosign": { "signature": jws(&w.platform, json!({
                "ski": w.root.ski, "kind": "entity_root", "entityId": ENTITY, "host": null, "signedAt": "x"
            })) },
        });
        let zone_cred = json!({
            "issuerSki": w.root.ski,
            "signature": jws(&w.root, json!({
                "ski": w.zone.ski, "entityId": ENTITY, "zone": "fin", "publicJwk": w.zone.public_jwk,
            })),
        });
        RecoveryEvidence {
            entity_id: ENTITY.into(),
            package: "enterprise".into(),
            root_ski: w.root.ski.clone(),
            ca_cert_pem: w.root_cert.clone(),
            platform_endorsement_pem: Some(endorsement),
            platform_root_pem: Some(w.platform_root.clone()),
            credentials: vec![
                EvidenceCredential {
                    ski: w.root.ski.clone(),
                    kind: "entity_root".into(),
                    zone: None,
                    status: "active".into(),
                    revoked_at: None,
                    credential: Some(root_cred),
                },
                EvidenceCredential {
                    ski: w.zone.ski.clone(),
                    kind: "zone_authority".into(),
                    zone: Some("fin".into()),
                    status: "active".into(),
                    revoked_at: None,
                    credential: Some(zone_cred),
                },
            ],
            caller: EvidenceCaller {
                is_owner: true,
                root_admin: true,
                zone_admin_zones: vec![],
            },
        }
    }

    fn ctx(w: &World) -> RestoreContext {
        RestoreContext {
            account_entity_id: ENTITY.into(),
            package: "enterprise".into(),
            pinned_platform_ski: Some(w.platform.ski.clone()),
            ..Default::default()
        }
    }

    /// Cheapest params the reader accepts, to keep tests fast.
    fn backup(cas: &LocalCas) -> String {
        seal(
            cas,
            ENTITY,
            "enterprise",
            PW,
            "2026-11-27T00:00:00Z",
            KDF_M_RANGE.0,
            KDF_T_RANGE.0,
            1,
        )
        .unwrap()
    }

    fn code(e: CaBackupError) -> String {
        e.to_string().split(':').next().unwrap().to_string()
    }

    #[test]
    fn roundtrip_restores_same_ca() {
        let w = world();
        let file = backup(&local(&w));
        assert!(!file.contains(w.root.private_jwk["d"].as_str().unwrap()));
        let header = inspect_backup(&file).unwrap();
        assert_eq!(header.entity_id, ENTITY);
        assert_eq!(header.authorities.len(), 2);

        let got = restore_backup(&file, PW, &evidence(&w), &ctx(&w)).unwrap();
        let a = got.admin_ca.unwrap();
        assert_eq!(a.issuer_ski, w.root.ski);
        assert_eq!(a.private_jwk, w.root.private_jwk);
        assert_eq!(got.zone_cas["fin"].ski, w.zone.ski);
    }

    #[test]
    fn wrong_password_and_tamper_fail_alike() {
        let w = world();
        let file = backup(&local(&w));
        let e = restore_backup(&file, "wrong password!!", &evidence(&w), &ctx(&w)).unwrap_err();
        assert_eq!(code(e), "wrong_password_or_damaged");
        let tampered = file.replace(ENTITY, "evil.example");
        let e = restore_backup(&tampered, PW, &evidence(&w), &ctx(&w)).unwrap_err();
        assert_eq!(code(e), "wrong_password_or_damaged");
    }

    #[test]
    fn export_rejects_weak_password_and_mismatched_key() {
        let w = world();
        let e = seal(
            &local(&w),
            ENTITY,
            "enterprise",
            "short",
            "t",
            KDF_M_RANGE.0,
            2,
            1,
        )
        .unwrap_err();
        assert_eq!(code(e), "weak_password");
        let mut bad = local(&w);
        bad.admin_ca.as_mut().unwrap().private_jwk = w.zone.private_jwk.clone();
        let e = seal(&bad, ENTITY, "enterprise", PW, "t", KDF_M_RANGE.0, 2, 1).unwrap_err();
        assert_eq!(code(e), "key_cert_mismatch");
    }

    #[test]
    fn kdf_bounds_enforced_on_read() {
        let w = world();
        let file = backup(&local(&w)).replace(
            &format!("\"m_kib\": {}", KDF_M_RANGE.0),
            "\"m_kib\": 99999999",
        );
        let e = restore_backup(&file, PW, &evidence(&w), &ctx(&w)).unwrap_err();
        assert_eq!(code(e), "kdf_params_out_of_range");
    }

    #[test]
    fn refuses_unpinned_or_wrong_platform() {
        let w = world();
        let file = backup(&local(&w));
        let mut c = ctx(&w);
        c.pinned_platform_ski = None;
        assert_eq!(
            code(restore_backup(&file, PW, &evidence(&w), &c).unwrap_err()),
            "platform_not_pinned"
        );
        c.allow_unpinned = true;
        assert!(restore_backup(&file, PW, &evidence(&w), &c).is_ok());
        c.pinned_platform_ski = Some(w.root.ski.clone());
        assert_eq!(
            code(restore_backup(&file, PW, &evidence(&w), &c).unwrap_err()),
            "cosign_invalid"
        );
        let mut ev = evidence(&w);
        ev.platform_endorsement_pem = None;
        assert_eq!(
            code(restore_backup(&file, PW, &ev, &ctx(&w)).unwrap_err()),
            "no_platform_endorsement"
        );
    }

    #[test]
    fn refuses_a_different_hierarchy() {
        let w = world();
        let other = world();
        let file = backup(&local(&other));
        // Server knows `w`'s root; the backup holds another root CA.
        let mut ev = evidence(&w);
        ev.platform_root_pem = Some(w.platform_root.clone());
        let e = restore_backup(&file, PW, &ev, &ctx(&w)).unwrap_err();
        assert_eq!(code(e), "hierarchy_mismatch");
    }

    #[test]
    fn refuses_revoked_unauthorized_and_wrong_account() {
        let w = world();
        let file = backup(&local(&w));
        let mut ev = evidence(&w);
        ev.credentials[1].status = "revoked".into();
        assert_eq!(
            code(restore_backup(&file, PW, &ev, &ctx(&w)).unwrap_err()),
            "revoked"
        );

        let mut ev = evidence(&w);
        ev.caller = EvidenceCaller {
            is_owner: false,
            root_admin: false,
            zone_admin_zones: vec!["fin".into()],
        };
        assert_eq!(
            code(restore_backup(&file, PW, &ev, &ctx(&w)).unwrap_err()),
            "not_authorized"
        );

        let mut c = ctx(&w);
        c.account_entity_id = "someone.else".into();
        assert_eq!(
            code(restore_backup(&file, PW, &evidence(&w), &c).unwrap_err()),
            "identity_mismatch"
        );

        c = ctx(&w);
        c.package = "personal".into();
        assert_eq!(
            code(restore_backup(&file, PW, &evidence(&w), &c).unwrap_err()),
            "package_mismatch"
        );
    }

    #[test]
    fn zone_admin_restores_only_its_zone() {
        let w = world();
        let mut cas = local(&w);
        cas.admin_ca = None;
        let file = backup(&cas);
        let mut ev = evidence(&w);
        ev.caller = EvidenceCaller {
            is_owner: false,
            root_admin: false,
            zone_admin_zones: vec!["fin".into()],
        };
        let got = restore_backup(&file, PW, &ev, &ctx(&w)).unwrap();
        assert!(got.admin_ca.is_none());
        assert_eq!(got.zone_cas.len(), 1);

        ev.caller.zone_admin_zones.clear();
        assert_eq!(
            code(restore_backup(&file, PW, &ev, &ctx(&w)).unwrap_err()),
            "not_authorized"
        );
    }

    #[test]
    fn never_overwrites_a_different_local_ca() {
        let w = world();
        let file = backup(&local(&w));
        let mut c = ctx(&w);
        c.local = local(&world());
        assert_eq!(
            code(restore_backup(&file, PW, &evidence(&w), &c).unwrap_err()),
            "local_conflict"
        );
        c.local = local(&w); // same CA already here: fine
        assert!(restore_backup(&file, PW, &evidence(&w), &c).is_ok());
    }
}
