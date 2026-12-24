//! Live re-authorization of open Source sessions (ADR 0022, Enterprise V1).
//!
//! The Presence-signed offer authorizes a session when it opens. Afterwards:
//! - Presence → Target [`AuthzChanged`]: a hint that billing changed something
//!   (revocation, grant, policy). Unsigned: it grants nothing, it only makes
//!   the Target ask again sooner.
//! - Target → Presence [`SourcePolicyRefresh`], signed by the Target identity
//!   key: "re-check the Sources of these open sessions". Sent on a hint, every
//!   [`REFRESH_EVERY_SECS`] and after a reconnect. Presence answers only for a
//!   registered Target whose key verifies it.
//! - Presence → Target [`SourcePolicyUpdate`], signed by the Presence key: per
//!   session the current policy, or the reason it is gone. The Target keeps the
//!   newest `issued_at` per session, closes denied sessions, resets streams to
//!   services no longer granted, and closes any session whose lease
//!   (`valid_for_secs`, at most [`MAX_LEASE_SECS`]) runs out without a renewal.
//!
//! Same file in agents_engine `idr-protocol` and Relay `protocol`.

use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto;
use crate::errors::{ProtocolError, Result};
use crate::signaling::{PresenceRole, SignalingMessageType};
use crate::webrtc_signaling::SourcePolicy;

/// Target asks Presence again this often while a session is open.
pub const REFRESH_EVERY_SECS: u64 = 30;
/// Lease Presence grants per answer (also the first lease from the offer).
pub const LEASE_SECS: u32 = 90;
/// Longest lease a Target accepts, whatever Presence says.
pub const MAX_LEASE_SECS: u32 = 300;
/// Sessions one refresh / update may carry.
pub const MAX_SESSIONS_PER_MESSAGE: usize = 512;

/// Presence → Target: billing changed access; re-check now.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthzChanged {
    pub version: u32,
    pub message_type: SignalingMessageType,
    pub message_id: Uuid,
    /// Sources affected; empty = every Source of this Target.
    #[serde(default)]
    pub source_skis: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSource {
    pub session_id: Uuid,
    pub source_ski: String,
}

/// Target → Presence: re-authorize these open sessions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourcePolicyRefresh {
    pub version: u32,
    pub message_type: SignalingMessageType,
    pub message_id: Uuid,
    pub target_fqhn: String,
    pub role: PresenceRole,
    pub sessions: Vec<SessionSource>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

impl SourcePolicyRefresh {
    pub fn sign(mut self, target_key: &SigningKey) -> Result<Self> {
        self.signature = String::new();
        self.signature = crypto::sign_json_canonical(&unsigned(&self)?, target_key)?;
        Ok(self)
    }

    pub fn verify(&self, target_key: &VerifyingKey) -> Result<()> {
        if self.message_type != SignalingMessageType::SourcePolicyRefresh
            || self.sessions.len() > MAX_SESSIONS_PER_MESSAGE
        {
            return Err(ProtocolError::MalformedDocument(
                "bad source_policy_refresh".into(),
            ));
        }
        crypto::verify_json_canonical(&unsigned(self)?, &self.signature, target_key)
    }
}

/// Canonical body of a signed message: the JSON without `signature`.
fn unsigned<T: Serialize>(msg: &T) -> Result<serde_json::Value> {
    let mut v =
        serde_json::to_value(msg).map_err(|e| ProtocolError::Serialization(e.to_string()))?;
    if let Some(o) = v.as_object_mut() {
        o.remove("signature");
    }
    Ok(v)
}

/// One session's answer: `policy` when still allowed, else `reason`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourcePolicyResult {
    pub session_id: Uuid,
    pub source_ski: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SourcePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Presence → Target, signed over the canonical body without `signature`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourcePolicyUpdate {
    pub version: u32,
    pub message_type: SignalingMessageType,
    pub message_id: Uuid,
    pub target_fqhn: String,
    pub issued_at: DateTime<Utc>,
    pub valid_for_secs: u32,
    pub results: Vec<SourcePolicyResult>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

impl SourcePolicyUpdate {
    pub fn sign(mut self, key: &SigningKey) -> Result<Self> {
        self.signature = crypto::sign_json_canonical(&unsigned(&self)?, key)?;
        Ok(self)
    }

    /// Signature by Presence, addressed to `target_fqhn`, sane size.
    pub fn verify(&self, presence_key: &VerifyingKey, target_fqhn: &str) -> Result<()> {
        if self.message_type != SignalingMessageType::SourcePolicyUpdate
            || self.results.len() > MAX_SESSIONS_PER_MESSAGE
        {
            return Err(ProtocolError::MalformedDocument(
                "bad source_policy_update".into(),
            ));
        }
        crypto::verify_json_canonical(&unsigned(self)?, &self.signature, presence_key)?;
        if !self.target_fqhn.eq_ignore_ascii_case(target_fqhn) {
            return Err(ProtocolError::MalformedDocument(
                "source_policy_update for another Target".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(results: Vec<SourcePolicyResult>) -> SourcePolicyUpdate {
        SourcePolicyUpdate {
            version: 1,
            message_type: SignalingMessageType::SourcePolicyUpdate,
            message_id: Uuid::nil(),
            target_fqhn: "hq--acme.idr.to".into(),
            issued_at: Utc::now(),
            valid_for_secs: LEASE_SECS,
            results,
            signature: String::new(),
        }
    }

    #[test]
    fn signed_update_verifies_only_unchanged_and_for_its_target() {
        let presence = SigningKey::from_bytes(&[9; 32]);
        let deny = SourcePolicyResult {
            session_id: Uuid::nil(),
            source_ski: "s1".into(),
            policy: None,
            reason: Some("source_revoked".into()),
        };
        let signed = update(vec![deny]).sign(&presence).unwrap();
        let wire: SourcePolicyUpdate =
            serde_json::from_str(&serde_json::to_string(&signed).unwrap()).unwrap();
        let vk = presence.verifying_key();
        assert!(wire.verify(&vk, "hq--acme.idr.to").is_ok());
        assert!(wire.verify(&vk, "hq--other.idr.to").is_err());
        assert!(wire
            .verify(
                &SigningKey::from_bytes(&[8; 32]).verifying_key(),
                "hq--acme.idr.to"
            )
            .is_err());

        // A deny turned into an allow no longer verifies.
        let mut widened = wire.clone();
        widened.results[0].reason = None;
        widened.results[0].policy = Some(SourcePolicy {
            ski: "s1".into(),
            zone: None,
            allowed_services: vec!["*".into()],
            policy_version: 1,
        });
        assert!(widened.verify(&vk, "hq--acme.idr.to").is_err());
        let mut longer = wire;
        longer.valid_for_secs = MAX_LEASE_SECS * 10;
        assert!(longer.verify(&vk, "hq--acme.idr.to").is_err());
    }

    #[test]
    fn wire_names() {
        let hint: AuthzChanged = serde_json::from_str(
            r#"{"version":1,"message_type":"authz_changed","message_id":"00000000-0000-0000-0000-000000000000"}"#,
        )
        .unwrap();
        assert!(hint.source_skis.is_empty());
        let target = SigningKey::from_bytes(&[3; 32]);
        let refresh = SourcePolicyRefresh {
            version: 1,
            message_type: SignalingMessageType::SourcePolicyRefresh,
            message_id: Uuid::nil(),
            target_fqhn: "hq--acme.idr.to".into(),
            role: PresenceRole::Primary,
            sessions: vec![SessionSource {
                session_id: Uuid::nil(),
                source_ski: "s1".into(),
            }],
            signature: String::new(),
        }
        .sign(&target)
        .unwrap();
        let json = serde_json::to_string(&refresh).unwrap();
        assert!(json.contains("\"source_policy_refresh\""));
        let wire: SourcePolicyRefresh = serde_json::from_str(&json).unwrap();
        assert!(wire.verify(&target.verifying_key()).is_ok());
        let mut other = wire.clone();
        other.sessions[0].source_ski = "s2".into();
        assert!(other.verify(&target.verifying_key()).is_err());
    }
}
