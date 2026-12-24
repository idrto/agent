//! Live authorization of open Source sessions (ADR 0022).
//!
//! Every session that opened with a Presence-signed `source.policy` is listed
//! here with a lease. The refresher asks Presence to re-check them every
//! [`REFRESH_EVERY_SECS`], on an `authz_changed` hint and after a reconnect;
//! each signed answer renews the lease or withdraws access. The session loop
//! watches its entry: a deny or a lapsed lease closes the session, a narrower
//! policy resets the streams it no longer allows. The Source takes no part.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use idr_protocol::authz::{
    SessionSource, SourcePolicyRefresh, SourcePolicyUpdate, LEASE_SECS, MAX_LEASE_SECS,
    MAX_SESSIONS_PER_MESSAGE, REFRESH_EVERY_SECS,
};
use idr_protocol::signaling::{PresenceRole, SignalingMessageType};
use idr_protocol::webrtc_signaling::SourcePolicy;
use idr_protocol::PROTOCOL_VERSION;
use parking_lot::Mutex;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;
use tracing::{info, warn};
use uuid::Uuid;

use crate::identity::TargetIdentity;
use crate::presence::outbox::PresenceSignalingOutbox;

/// What a session may do right now.
#[derive(Debug, Clone)]
pub struct Live {
    pub policy: Option<SourcePolicy>,
    /// Some(reason) once Presence says the Source lost access.
    pub denied: Option<String>,
    /// No renewal by then → the session closes (fail closed).
    pub lease_until: Instant,
    issued_at: Option<DateTime<Utc>>,
}

struct Entry {
    ski: String,
    tx: watch::Sender<Live>,
}

/// Where and as whom refreshes are sent: the latest Presence connection.
#[derive(Clone)]
pub struct Uplink {
    pub outbox: PresenceSignalingOutbox,
    pub identity: TargetIdentity,
    pub fqhn: String,
    pub role: PresenceRole,
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<Uuid, Entry>,
    uplink: Option<Uplink>,
}

#[derive(Clone, Default)]
pub struct AuthzRegistry {
    inner: Arc<Mutex<Inner>>,
    kick: Arc<Notify>,
}

fn lease(secs: u32) -> Instant {
    Instant::now() + Duration::from_secs(u64::from(secs.min(MAX_LEASE_SECS)))
}

impl AuthzRegistry {
    /// Start watching a session. Without a policy (no Source proof) there is
    /// nothing to re-check and the lease never lapses.
    pub fn register(
        &self,
        session_id: Uuid,
        policy: Option<SourcePolicy>,
    ) -> watch::Receiver<Live> {
        let Some(p) = policy else {
            let far = Instant::now() + Duration::from_secs(10 * 365 * 24 * 3600);
            let (_tx, rx) = watch::channel(Live {
                policy: None,
                denied: None,
                lease_until: far,
                issued_at: None,
            });
            return rx;
        };
        let (tx, rx) = watch::channel(Live {
            policy: Some(p.clone()),
            denied: None,
            lease_until: lease(LEASE_SECS),
            issued_at: None,
        });
        self.inner
            .lock()
            .sessions
            .insert(session_id, Entry { ski: p.ski, tx });
        rx
    }

    pub fn unregister(&self, session_id: Uuid) {
        self.inner.lock().sessions.remove(&session_id);
    }

    /// New Presence connection: use it and resync every open session now.
    pub fn set_uplink(&self, uplink: Uplink) {
        self.inner.lock().uplink = Some(uplink);
        self.kick.notify_one();
    }

    /// `authz_changed`: re-check now if any listed Source (or all) is open here.
    pub fn hint(&self, source_skis: &[String]) {
        let hit = {
            let inner = self.inner.lock();
            inner
                .sessions
                .values()
                .any(|e| source_skis.is_empty() || source_skis.contains(&e.ski))
        };
        if hit {
            self.kick.notify_one();
        }
    }

    /// Apply a verified update. Older answers than the one in force are
    /// ignored (duplicates, reordering); unknown sessions are skipped.
    pub fn apply(&self, update: &SourcePolicyUpdate) -> usize {
        let inner = self.inner.lock();
        let mut changed = 0;
        for r in &update.results {
            let Some(entry) = inner.sessions.get(&r.session_id) else {
                continue;
            };
            if entry.ski != r.source_ski {
                continue;
            }
            let current = entry.tx.borrow().clone();
            if current.issued_at.is_some_and(|at| at >= update.issued_at) {
                continue;
            }
            // An allow must still name this Source; anything else is a deny.
            let policy = r.policy.clone().filter(|p| p.ski == entry.ski);
            let denied = match (&policy, &r.reason) {
                (Some(_), None) => None,
                (_, reason) => Some(reason.clone().unwrap_or_else(|| "denied".into())),
            };
            if denied.is_some() {
                info!(event = "webrtc.source_access_withdrawn", session_id = %r.session_id, reason = denied.as_deref().unwrap_or("denied"));
            }
            entry.tx.send_replace(Live {
                policy: policy.or(current.policy),
                denied,
                lease_until: lease(update.valid_for_secs),
                issued_at: Some(update.issued_at),
            });
            changed += 1;
        }
        changed
    }

    fn pending(&self) -> (Option<Uplink>, Vec<SessionSource>) {
        let inner = self.inner.lock();
        let sessions = inner
            .sessions
            .iter()
            .filter(|(_, e)| e.tx.borrow().denied.is_none())
            .map(|(id, e)| SessionSource {
                session_id: *id,
                source_ski: e.ski.clone(),
            })
            .collect();
        (inner.uplink.clone(), sessions)
    }

    /// Ask Presence about every open session, now and then every
    /// [`REFRESH_EVERY_SECS`] or on a kick. Runs for the agent's life.
    pub async fn run_refresher(self) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(REFRESH_EVERY_SECS)) => {}
                _ = self.kick.notified() => {}
            }
            let (uplink, sessions) = self.pending();
            let Some(up) = uplink else { continue };
            for chunk in sessions.chunks(MAX_SESSIONS_PER_MESSAGE) {
                let msg = SourcePolicyRefresh {
                    version: PROTOCOL_VERSION,
                    message_type: SignalingMessageType::SourcePolicyRefresh,
                    message_id: Uuid::new_v4(),
                    target_fqhn: up.fqhn.clone(),
                    role: up.role,
                    sessions: chunk.to_vec(),
                    signature: String::new(),
                };
                let sent = match msg
                    .sign(up.identity.signing_key())
                    .map_err(anyhow::Error::from)
                    .and_then(|m| Ok(serde_json::to_string(&m)?))
                {
                    Ok(json) => up.outbox.send_json(&json).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = sent {
                    // The lease bounds how long this can go on.
                    warn!(event = "webrtc.source_policy_refresh_failed", error.message = %e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use idr_protocol::authz::SourcePolicyResult;

    fn policy(ski: &str, services: &[&str]) -> SourcePolicy {
        SourcePolicy {
            ski: ski.into(),
            zone: None,
            allowed_services: services.iter().map(|s| s.to_string()).collect(),
            policy_version: 1,
        }
    }

    fn update(at: DateTime<Utc>, results: Vec<SourcePolicyResult>) -> SourcePolicyUpdate {
        SourcePolicyUpdate {
            version: 1,
            message_type: SignalingMessageType::SourcePolicyUpdate,
            message_id: Uuid::new_v4(),
            target_fqhn: "hq--acme.idr.to".into(),
            issued_at: at,
            valid_for_secs: 60,
            results,
            signature: String::new(),
        }
    }

    fn result(
        id: Uuid,
        ski: &str,
        p: Option<SourcePolicy>,
        reason: Option<&str>,
    ) -> SourcePolicyResult {
        SourcePolicyResult {
            session_id: id,
            source_ski: ski.into(),
            policy: p,
            reason: reason.map(Into::into),
        }
    }

    #[tokio::test]
    async fn deny_narrow_stale_and_foreign_answers() {
        let reg = AuthzRegistry::default();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let ra = reg.register(a, Some(policy("s1", &["*"])));
        let rb = reg.register(b, Some(policy("s2", &["*"])));
        let t0 = Utc::now();

        // Narrowing s1, revoking s2, a wrong-ski answer for a, an unknown session.
        let u1 = update(
            t0,
            vec![
                result(a, "s1", Some(policy("s1", &["id-1"])), None),
                result(b, "s2", None, Some("source_revoked")),
                result(a, "evil", Some(policy("evil", &["*"])), None),
                result(Uuid::new_v4(), "s1", None, Some("x")),
            ],
        );
        assert_eq!(reg.apply(&u1), 2);
        assert_eq!(
            ra.borrow().policy.as_ref().unwrap().allowed_services,
            ["id-1"]
        );
        assert!(ra.borrow().denied.is_none());
        assert_eq!(rb.borrow().denied.as_deref(), Some("source_revoked"));

        // Duplicate and older answers change nothing.
        assert_eq!(reg.apply(&u1), 0);
        let older = update(
            t0 - chrono::Duration::seconds(5),
            vec![result(a, "s1", Some(policy("s1", &["*"])), None)],
        );
        assert_eq!(reg.apply(&older), 0);
        assert_eq!(
            ra.borrow().policy.as_ref().unwrap().allowed_services,
            ["id-1"]
        );

        // An allow for another SKI under the right SKI is a deny, not a grant.
        let swapped = update(
            t0 + chrono::Duration::seconds(1),
            vec![result(a, "s1", Some(policy("other", &["*"])), None)],
        );
        assert_eq!(reg.apply(&swapped), 1);
        assert!(ra.borrow().denied.is_some());

        // Denied sessions are not asked about again.
        assert!(reg.pending().1.is_empty());
    }

    #[tokio::test]
    async fn lease_is_capped_and_unproofed_sessions_never_lapse() {
        let reg = AuthzRegistry::default();
        let id = Uuid::new_v4();
        let rx = reg.register(id, Some(policy("s1", &["*"])));
        assert!(rx.borrow().lease_until <= Instant::now() + Duration::from_secs(LEASE_SECS.into()));
        let mut u = update(
            Utc::now(),
            vec![result(id, "s1", Some(policy("s1", &["*"])), None)],
        );
        u.valid_for_secs = u32::MAX;
        reg.apply(&u);
        assert!(
            rx.borrow().lease_until <= Instant::now() + Duration::from_secs(MAX_LEASE_SECS.into())
        );
        let open = reg.register(Uuid::new_v4(), None);
        assert!(open.borrow().lease_until > Instant::now() + Duration::from_secs(86_400));
        assert_eq!(reg.pending().1.len(), 1);
    }
}
