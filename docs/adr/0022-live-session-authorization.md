# ADR-0022: Live authorization of open sessions (active revocation)

**Status:** Accepted 2026-12-06 (requested by the product owner in "IDR Enterprise V1 — Testing Findings and Required Fixes", fix 1). Implemented, not deployed.
**Scope:** `idr-protocol` (agent) and `protocol` (Relay) `authz` module, Target agent (`idr-target` `webrtc/authz.rs`, `session.rs`, `mux_streams.rs`), Presence (`signaling/mod.rs`, `auth/authz_feed.rs`, `auth/session_policy.rs`), billing (`authz_events` table + trigger, `GET /machine-authn/authz-events`, `revalidate` on `POST /machine-authn/session-policy`).
**Approves (per AGENTS.md):** three signaling messages (`authz_changed`, `source_policy_refresh`, `source_policy_update`), one `Reset.reason` value (`RESET_REVOKED = 3`), one billing endpoint and one request field.

## Context

A Source session is authorized once, when it opens:

1. Presence `verify_source` checks the Source proof and asks billing's session-policy.
2. The resulting `source.policy` (SKI, zone, `allowed_services`, `policy_version`) goes into the Presence-signed offer.
3. The Target checks that policy on every stream open.

Nothing re-checked it afterwards (test finding L-1, cases I-57, I-58, E-09). Revoking a Source, narrowing its service grants or revoking the Target left open sessions working until the Source hung up. Data flows peer to peer over WebRTC, or through TURN, so neither Presence nor the Relay can cut it. Only the Target can.

## Decision

The Target enforces. Presence and billing only tell it to look again and give it a signed answer.

```
admin change ─► billing devices row ─► trigger ─► authz_events
                                                      │ long poll (NOTIFY wakes it)
Presence ─ authz_changed{source_skis} ─► Target       │
Target ─ source_policy_refresh{sessions} (Target-signed) ─► Presence ─► billing session-policy (revalidate)
Presence ─ source_policy_update{results, valid_for_secs} (Presence-signed) ─► Target
Target: deny → close session · narrower → reset streams of lost services · no renewal by lease end → close session
```

### Messages (`idr_protocol::authz`, same file in both repos)

| Message | Direction | Signed by | Content |
| --- | --- | --- | --- |
| `authz_changed` | Presence → Target | none | `source_skis` (empty = all). It grants nothing; it only triggers a refresh. |
| `source_policy_refresh` | Target → Presence | Target identity key | `target_fqhn`, `role`, `sessions[{session_id, source_ski}]` (max 512) |
| `source_policy_update` | Presence → Target | Presence key | `target_fqhn`, `issued_at`, `valid_for_secs`, `results[{session_id, source_ski, policy?, reason?}]` |

- Presence answers a refresh only for a registered Target whose identity key verifies it, and only about that Target. It never trusts a name in the message.
- The Target accepts an update only with a valid Presence signature and its own `target_fqhn`.
- An allow must name the session's own SKI. Anything else is treated as a deny.

### Target rules (`webrtc/authz.rs`)

- Every session that opened with a `source.policy` is registered with a lease of `LEASE_SECS` = 90 s.
- The refresher asks again:
  - every `REFRESH_EVERY_SECS` = 30 s;
  - on an `authz_changed` hint that names a Source open here (or names none);
  - on every new Presence connection (resync after a reconnect).
- Per session, the newest `issued_at` wins. Duplicate and older answers are ignored, which handles reordering and replays.
- A lease from an answer is `min(valid_for_secs, MAX_LEASE_SECS = 300)` on the Target's own clock.
- The session loop watches its entry:
  - **Deny** (`source_revoked`, `target_revoked`, `target_not_granted`, `source_blocked`, …): the session ends, and `peer.close()` tears down the PeerConnection.
  - **Narrower grant:** streams to services no longer allowed get `Reset{reason: RESET_REVOKED}` and their bridge task is aborted. This also cuts half-closed streams whose response is still streaming back. Other streams keep running.
  - **Lease lapses** with no renewal (Presence unreachable, Target offline from control): the session ends. This fails closed.
- New stream opens and the catalog use the live policy. A denied or lapsed session grants nothing even before the loop reacts.
- A session without a policy (no Source proof: Personal/legacy) has nothing to re-check and no lease. With `require_source_policy` it could not open anything anyway.
- Grants are evaluated by service ID (fix 2). A service is matched by its permanent ID, so renaming it does not change what is cut.

### Enforcement bounds

| Situation | Worst case until the cut |
| --- | --- |
| Normal (hint delivered) | commit → NOTIFY → feed answer (ms) + refresh round trip, typically < 2 s |
| Hint lost (Presence restart, feed outage) | next periodic refresh: ≤ 30 s + round trip |
| Billing errors for that Source | the session is left out of the answer; the lease ends it ≤ 90 s after the last renewal |
| Target loses Presence | the lease: ≤ 90 s after the last renewal (never more than 300 s) |

The Source cannot extend any of these. It does not take part in the exchange.

### Billing

- **Trigger** `trg_devices_authz_event` on `devices` (UPDATE/DELETE of `machine_source`, `machine_target` and CA rows (`zone_authority`, `interim_admin`, `root_admin`) when status, metadata, credential, zone or host change) inserts into `authz_events` and calls `pg_notify('authz_events', '')`. Because it is a trigger, every code path is covered: revoke, Target access, service policy, zone policy, delete. Revoking a CA (an R1/R2 device CA or a zone CA) re-checks every session below it: the session policy walks the issuer chain and answers `issuer_revoked` (`target_issuer_revoked` for the Target's own chain).
- **`GET /api/v1/machine-authn/authz-events?after=<seq>`** (Presence service token) returns `{events[{seq, entityId, deviceKind, ski, host}], latest}`. Without `after`, it returns only the cursor. Rows older than a day are pruned.
  - **Long poll (amendment, 2026-12-06):** with `wait=<s>` (0–25) and no events after the cursor, billing holds the request until a NOTIFY or `wait` seconds pass, then reads again. Each billing process keeps one `LISTEN authz_events` connection outside the pool, so a waiting request holds no pool connection. A lost NOTIFY costs at most one `wait`; without a working LISTEN billing answers at once. Unknown to an older billing, `wait` is ignored there.
  - Presence sends `wait=25` with a 35 s client timeout and starts at most one request per second, so an older billing (or a failing one) is polled as before. Proxies in front of billing must allow ≥ 35 s per request.
- **`POST /session-policy` with `revalidate: true`** needs no `leafPem`, because the proof was verified at open. Enrollment, revocation, Target, zone, block, trial and service checks run as for a new session.
- Presence derives the feed URL from `session_policy_url` (`…/session-policy` → `…/authz-events`).
- Presence pushes a hint to every registered Target of the event's entity: the changed Source's SKI, or "all" for Target or zone changes.

## Consequences

- Deploy order: billing (migration `20261206100000_authz_events`), then the Relay, then agents.
  - Agents before the Relay would lose policy sessions after 90 s, because an old Presence does not answer refreshes.
  - The Relay before billing just logs failed feed polls, and lapsed leases close sessions. Billing must therefore go first.
- Load:
  - One billing call per distinct open Source per Target every 30 s.
  - Idle: one feed request per Presence node per 25 s (was one per second); one more per batch of changes.
- Proven by:
  - unit tests in `authz.rs` (both crates), `webrtc::authz`, `mux_streams::revoke_cuts_a_half_closed_streaming_response` and `auth::authz_feed`;
  - live WebRTC cut tests in `.e2e/ev1t` (I-57, I-58, E-09 with timings), see `docs/enterprise-v1-fixes-report.md`.

## Not decided here (V2)

- Pushing the decision itself instead of a hint (would need Presence to track every open session).
- Revoking certificates by CRL/OCSP inside the data path.
