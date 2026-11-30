# Fix plan: custom domains, agent lifecycle and certificate issuance

**Status:** Draft for review. Nothing in this plan is implemented.
**Date:** 2026-11-26
**Aligns with:** ADR-0020 (per-profile agents), the observability rules (`docs/observability/07`), ADR-0012 (TLS leg 2).
**Covers:** the remaining and new issues from the 2026-11-26 review (IDs O1–O7, N1–N6) and four new findings from the pre-fix reviews (E1, D1, T3, T4).

## 1. Principles

Every change in this plan must keep these properties.

1. **Per-profile isolation.** A change touches one profile's agent, files and registration. Nothing is shared between profiles at runtime except the agent binary and the per-flavor registry.
2. **The agent is the source of truth for runtime state.** Apps read state from `agent_status` and pushed events, not from files or their own memory.
3. **Explicit user intent wins.** `desired: stopped`, an explicit stop and the keep flag are never overridden automatically. Automatic behaviour may *ask*; it never silently flips a preference.
4. **The GUI and CLI stay in sync through the agent.** Anything one app changes (domains, services, keep, stop) reaches the other through `agent_status` pushes, not through polling of shared files.
5. **No new IDs, wire fields or dependencies without approval.** Items that need one are marked **[needs approval]**.
6. **Logging follows the rules:** registered events, `error.type` on every WARN and ERROR, no secrets or personal data, failures logged once.

## 2. Pre-fix reviews

### 2.1 Entitlement refresh

| Finding | Detail | Evidence |
|---|---|---|
| **E1 (new): every token rotation takes Presence offline for 3–12 s.** | The agent polls the token file every 10 s. On a change it closes the Presence connection ("entitlement rotated"), sleeps 2 s, then reconnects. Reconnecting pays the IPv6 penalty (O1), so each role is offline for up to about 12 s, about once an hour, per profile. Relay ensures that arrive in that window fail as "target offline". | `presence/websocket.rs:286` (close), `:150` (2 s sleep), `:300` (10 s poll) |
| The 2 s sleep is obsolete. | It guarded against Presence dropping the *new* registration when the old connection closed. The deployed Presence fix (`unregister_session` only removes the session that the closing connection owns) removes that race. | `Servers/presence/src/registry/mod.rs` |
| Presence enforces expiry correctly. | Cached claims are checked on every ensure, TURN mint and session accept, with a 30 s skew. An expired token gives `entitlement_jwt_expired`. Alias resolve does not check claims; that is fine, because the ensure that follows does. | `Servers/presence/src/auth/mod.rs:156` |
| SDK refresher: ADR items still missing. | Wake-from-sleep re-check, backoff when billing is offline, and the revoked-entitlement attention are not started. `agent_status.entitlement_expires_at` is not implemented. | ADR-0020 implementation status |
| No refresher while no app runs. | Accepted in U1. It matters more now: a background profile with custom domains goes offline about 1 h after the last app closes, and its renewals can't be validated. | ADR-0020 U1 |

**Conclusion:** fix E1 (make-before-break re-registration) and finish the ADR refresher items. Revisit U1 only for profiles that serve custom domains (decision D-3 in section 7).

### 2.2 Command deduplication security

| Finding | Detail | Evidence |
|---|---|---|
| Verification happens before deduplication. | `cmd.verify(relay_verify_key)` checks the Presence signature and `expires_at` before `check_or_register`. A forged or expired command never reaches the dedup map. | `presence/websocket.rs:537` |
| The `conflicting command_id` error (O5) is a false positive. | Both Presence nodes forward the same Relay command, and each re-signs it with its own key and rewrites `using_party` and `paying_party`. The dedup digest covers the whole command, signature included, so the second, authentic copy is rejected as a conflict and logged at ERROR. | `presence/dedup.rs:71`, Presence `resign_ensure_for_target` |
| **D1 (new): the agent does not check that the command is for it.** | `process_command` dials whatever relay the command names, without comparing `cmd.target_fqhn` to its own FQHN. With several profile agents on one machine, a misrouted push would make the wrong profile dial out. The relay's token check would reject it, but the agent should refuse first. | `presence/websocket.rs:672` |

**Conclusion:** leaving the signature and the two Presence-rewritten party fields out of the digest is safe, because both copies are verified first. Every other field (relay descriptor, token, FQHN, epoch, expiry) stays in the digest, so a same-id command with different content is still rejected. Add the FQHN check.

### 2.3 TLS termination

| Path | Today | Finding |
|---|---|---|
| Custom domain, HTTPS | Relay passes it through by SNI. The agent's web gateway terminates TLS with the ACME certificate. SNI must be in `[acme].domains`, and the certificate is reloaded when its mtime changes. | Correct. |
| Custom domain, HTTP (:80) | Relay passes it through. The agent answers ACME itself, then serves the web gateway over **plain HTTP**. | **T4 (new):** private routes accept `?idr_key=` over plain HTTP, so the access key crosses the internet unencrypted. |
| Native `*.idr.to`, HTTPS | The relay should terminate with a wildcard certificate, then send HTTP over the QUIC tunnel (ADR-0012). No relay has `wildcard_cert_path`, so the relay passes it through, and the agent refuses because the SNI is not one of its domains. | **N6:** no certificate at all ("no peer certificate"). |
| Relay HTTP edge | The relay parses the request with `parse_http_host_and_path`. | **T3 (new):** only `GET` and `HEAD` are accepted. `POST`, `PUT`, `DELETE` and others get "no Host header" and are dropped, so APIs behind the gateway (for example Ollama's `POST /api/chat`) fail over plain HTTP, and over native HTTPS once termination is on. |
| Relay logs | `Host header parsed … path=` logs the full request target at INFO. | **T4 (new):** query strings, including `?idr_key=<access key>`, are written to the relay logs. This breaks R-PRIV-1. |
| Relay QUIC (Target dial) | Uses the copied `presence.idr.to` certificate, with `server_name = presence.idr.to`. | O7: no renewal; replace with a `*.idr.to` wildcard. |

**Conclusion:** before turning on native termination (N6), fix T3 and T4. The agent cannot tell whether HTTP reached it over TLS at the relay or as plain text on :80 (see S-8).

## 3. Rust agent changes

| ID | Change | Fixes | Detail |
|---|---|---|---|
| **A-1** | **Idle shutdown counts serving work** | N1 | Add two activity sources next to `sessions.active_count()` in `supervise()`: open relay tunnel streams (the `RelayConnection` stream counters already exist) and an ACME order in progress. Expose them in `agent_status` as `relay_streams_active` and `acme_in_progress`. An active stream or order resets the idle timer, exactly as a WebRTC session does (U7). This never overrides `desired: stopped` or an explicit `agent_shutdown`. |
| **A-2** | **`agent_reload`** | O2, N2 | Implement the IPC command from ADR-0020 §5. Re-read the TOML and swap in place: the connector registry (`ArcSwap`, as the ADR requires), web gateway routes and access mode, and the ACME domain set. New domains start an order at once; removed domains stop renewing and leave the SNI allowlist, but their certificate files are kept. Changes to identity, FQHN, entitlement path, DP identity or Presence settings return `restart_required`. Push a `status` event with a new `config_generation`. **[needs approval: `config_generation` field]** |
| **A-3** | **ACME state in `agent_status`** | O2, sync | Add `acme: [{domain, state, not_after, last_error, staging}]`, replacing the apps' reading of `acme-status.json`. Both apps show the same progress live. **[needs approval: wire field]** |
| **A-4** | **Real IPv6 detection** | O1 | `NetworkCapabilities::detect()` uses a routed UDP `connect()` (no packet sent) to an IPv6 and an IPv4 anycast address instead of `bind()`. `connect()` fails at once with `NetworkUnreachable` when there is no route. The existing `probe_reachability` is replaced. Re-detect on network change (the loop already exists). |
| **A-5** | **Happy-eyeballs connect** | O1 | For the Presence connect (`connect_with_fallback`) and the relay dial (`RelayConnector::connect`), start the preferred family, then start the other after `ipv4_fallback_delay` (150 ms) **in parallel**, and keep the first to finish. A synchronous `NetworkUnreachable` fails that attempt at once instead of waiting for the timeout. |
| **A-6** | **Make-before-break entitlement rotation** | E1 | When the token file changes, open a new Presence connection and register with the new token while the old one keeps serving. Close the old connection with a dedicated close code once the new registration is acknowledged. Remove the 2 s sleep. |
| **A-7** | **Superseded-registration handling** | N3 | When Presence closes a connection with the "superseded" code (S-4), do not reconnect at once. Log `presence.registration_superseded` at ERROR once (another agent with this identity is running), back off to `reconnect_max`, and report `presence[].superseded = true` in `agent_status` so the apps can show it. |
| **A-8** | **Instance lock on the profile directory** | N3 | At startup, take an exclusive OS lock on `<profile dir>/agent.instance.lock` before opening the pipe. If it is held, exit with code 3 (duplicate), as the pipe check already does. This catches a legacy agent (old pipe name) and a profile agent (new pipe name) sharing one folder, which the pipe check cannot see. |
| **A-9** | **ACME token lifetime** | O6 | Keep the HTTP-01 tokens until the order is `valid` or `invalid`, not just until the authorization is valid, so late Let's Encrypt checks from other vantage points still get an answer. Remove them after finalize, or on failure. |
| **A-10** | **ACME polling** | performance | Poll the authorization every 1 s for the first 10 s, then every 2 s. Same for order readiness and certificate download. Log one `target.acme_phase` event per phase with its duration (order, token ready, first challenge served, authorization valid, finalized, installed), for the performance test. **[event registration]** |
| **A-11** | **Staging certificates never stay** | N5 | `acme-status.json` and A-3 record `staging`. When the configured environment differs from the installed certificate's, treat the certificate as missing and order a new one. This stops a staging certificate from being served after switching back to production. |
| **A-12** | **Ensure dedup and FQHN check** | O5, D1 | Compute the dedup digest over the command with `signature`, `using_party` and `paying_party` cleared. A duplicate with an identical core is logged at DEBUG as `presence.ensure_duplicate_from_peer`; a real conflict stays an ERROR. Before dialing, reject a command whose canonical `target_fqhn` is not this agent's FQHN (`presence.ensure_wrong_target`, WARN). |
| **A-13** | **Plain HTTP on custom domains** | T4 | In the web gateway, plain-HTTP requests for a custom domain that has a certificate get a `308` to `https://` before any route or access check. ACME challenges are still answered first. Requests that carry `?idr_key=` over plain HTTP are refused, never redirected, so the key is not echoed. Native hosts are unaffected until S-8 says how the request arrived. |
| **A-14** | **Lazy TURN probe** | ADR §5 | Run the TURN probe on the first session, not at startup (an ADR item not yet started). It cuts startup work and Presence log noise for every profile agent. |

## 4. SDK changes (`idr_target`)

| ID | Change | Fixes | Detail |
|---|---|---|---|
| **K-1** | **Reload instead of restart** | O2, N2 | `reloadConfig` writes the TOML under `agent.lock` and sends `agent_reload`. Only on `restart_required` does it fall back to stop and start. If other clients hold leases or sessions are active, it returns a `RestartNeedsConfirmation` result for the app to ask, never stopping silently. |
| **K-2** | **Apply domains after verification** | O2 | `verifyCustomDomain` and `removeCustomDomain` call K-1 when the agent is running and the verified-domain set changed. The "restart serving" step disappears. If the agent is not running, the domains are picked up on the next start, as today. |
| **K-3** | **Keep for serving profiles** | N1 | When a profile gets its first verified custom domain or its first web-enabled service, ask once whether to keep serving in the background. The answer is stored in the registry `keep` flag (ADR-0020), and changing it later is always possible. Never set keep without the user's answer. Show a warning when a serving profile has keep off. |
| **K-4** | **Migration guard** | N3 | `ProfileRegistry.migrate()` checks first for a running legacy agent on the legacy pipe (`idr-target-agent-<SID>`, no flavor or profile) and on the legacy PID file. If one runs, it returns `MigrationBlocked` and adopts nothing, as ADR-0020 "Migration" step 1 requires. Retry on the next start. |
| **K-5** | **Refresher completion** | E1, ADR | Implement the ADR items not started: re-check after wake from sleep, backoff from 15 s doubling to 5 min while billing is unreachable, and stop retrying with the billing attention when the entitlement is revoked. Read `entitlement_expires_at` from `agent_status` once A-3 adds it. |
| **K-6** | **ACME staging switch** | N5 | Restore an explicit staging switch for any flavor: `IDR_ACME_STAGING=1` (environment, for tests), or a per-profile developer setting. It is written into the TOML and shown in the domain UI (A-3), so nobody mistakes a staging certificate for a real one. |
| **K-7** | **Status-driven domain UI data** | sync | Expose the A-3 ACME state as a stream on `IdrTarget`, so the GUI and CLI render the same per-domain state without reading files. |
| **K-8** | **Test isolation** | hygiene | SDK tests that start the real agent set `IDR_LOG_DIR` and the profiles root to a temporary directory, and stop every agent they start in `tearDown`. Today they leave dozens of `profiles/<id>` log folders in the user's real `%LOCALAPPDATA%\idr.to\logs` and can leave agents running. |

## 5. Application changes (GUI and CLI)

| ID | Change | Fixes | Detail |
|---|---|---|---|
| **G-1** | **Remove "Restart serving" from the domain flow** | O2 | After K-2 the domain screen shows live per-domain state from A-3: verifying DNS, requesting certificate, issued (production or staging), failed with reason. "Restart serving" stays only behind K-1's confirmation. |
| **G-2** | **Keep prompt and warning** | N1 | Implements K-3's question and warning in the GUI. The tray shows per profile whether it is serving custom domains and whether keep is on. |
| **G-3** | **Restart confirmation** | N2 | When K-1 returns `RestartNeedsConfirmation`, name the other clients (for example "idr CLI") and active sessions, as the ADR's switch dialog already does. |
| **G-4** | **Duplicate and migration banners** | N3 | Show `presence[].superseded` (A-7) as "Another agent for this host is running" with how to stop it, and `MigrationBlocked` (K-4) as "Stop the running agent first". |
| **C-1** | **CLI domain commands** | O2, sync | `idr domains verify` and `remove` use K-2. `idr domains list` and `idr status` show the A-3 state. `--json` includes it. A non-interactive CLI that would need a restart fails with `RESTART_REQUIRED` and lists the holders, like `PROFILE_REQUIRED`. |
| **C-2** | **CLI keep prompt** | N1 | On an interactive TTY, `idr domains verify` asks the K-3 question. With `--json` it never asks and prints a hint when keep is off. |

## 6. Server-side changes

### Relay

| ID | Change | Fixes | Detail |
|---|---|---|---|
| **S-1** | **IPv6 capability from the socket** | O3 | Set `PresenceNetworkCaps.ipv6` from the control socket's address family and a routed `connect()` check, instead of the hard-coded `true`. This removes the failing IPv6 attempt and the 150 ms fallback on every alias lookup and ensure. |
| **S-2** | **First-answer ensure** | O4 | Return from `send_ensure_relay_connection` as soon as either Presence node answers `received`, and let the other finish in the background for metrics. When one node is down, ensures no longer wait for its 10 s timeout. |
| **S-3** | **HTTP edge accepts every method** | T3 | `parse_http_host_and_path` reads the Host header for any valid request line, not only `GET`/`HEAD`. ACME detection stays `GET`-only. |
| **S-4** | **Log path without query** | T4 | Log only the path part of the request target. Strip the query and fragment before any log call. Add a regression test that a request with `?idr_key=secret` never puts `secret` into a log record. |
| **S-5** | **Reject infrastructure hostnames early** | first review #7 | Hostnames that are infrastructure (`relay-*`, `presence*`, `public`, `turn-*`, the relay's own `server_name`) never trigger an ensure; answer 404 or close at once. This stops scanners from causing Presence ensure traffic. |
| **S-6** | **Wildcard terminate for native hosts** | N6, O7 | Configure `wildcard_cert_path`/`wildcard_key_path` with a `*.idr.to` certificate (see I-1). Reload it on file change, as the agent does. Use the same certificate for the QUIC listener and set `server_name` back to the relay's own name. Requires S-3 and S-4 first. |
| **S-8** | **Tell the Target how HTTP arrived** | T4 | When the relay terminated TLS for a native host, mark the tunnel stream as "TLS at edge" so the agent can apply A-13 to native hosts too. **[needs approval: new `TunnelOpen` field, a wire change under ADR-0012]** |

### Presence

| ID | Change | Fixes | Detail |
|---|---|---|---|
| **S-7** | **Superseded close code and duplicate detection** | N3 | When a registration replaces an existing session, close the old connection with a dedicated "superseded" application code (A-7 reads it), not code 0. If the same `(fqhn, role, identity)` is replaced from a different remote address more than 3 times in 60 s, log `presence.duplicate_target_suspected` once per minute at WARN. |

### Infrastructure

| ID | Change | Fixes | Detail |
|---|---|---|---|
| **I-1** | **`*.idr.to` wildcard certificate** | N6, O7 | Issue it with DNS-01 at the `idr.to` DNS host (Namecheap today), with a renewal job that copies it to both relays and Presence and triggers their reload. This replaces the copied `presence.idr.to` certificate. |
| **I-2** | **HAProxy host rules** | O7 | On the primary, list Atlas's real hostnames instead of `*.3u.gg`, so every other host defaults to IDR. Keep the config in the repo (`presence/deploy/haproxy.cfg` plus an Atlas variant) and use it from the deploy script, so a reinstall can't revert it. |
| **I-3** | **TURN UDP 3478 reachability** | known open | Check the coturn containers and the UDP firewall on both hosts. Both `idr-coturn` containers were `Exited` on the secondary in the earlier listing. |

## 7. Decisions needed from reviewers

| # | Question | Recommendation |
|---|---|---|
| D-1 | Approve the new wire fields `config_generation`, `acme[]`, `relay_streams_active`, `acme_in_progress` and `presence[].superseded` in `agent_status` (A-2, A-3, A-1, A-7). | Approve as an ADR-0020 amendment (revision 3). |
| D-2 | Approve the `TunnelOpen` "TLS at edge" field (S-8). | Approve under ADR-0012; it is needed before native private routes are safe. |
| D-3 | For profiles serving custom domains, accept U1 (offline about 1 h after the last app closes), or schedule the headless refresher. | Keep U1 for now; show the expiry clearly (K-5, G-2). Schedule the headless refresher as the next ADR item if custom domains become a paid feature. |
| D-4 | K-3: ask once, or default keep on for serving profiles. | Ask once; never set it silently (principle 3). |
| D-5 | One ACME account per profile (isolation) or one per machine. | Per profile. Note Let's Encrypt's limit of 10 new accounts per IP per 3 hours: creating 15 profiles with domains at once would hit it. Accounts are created only when a profile gets its first domain, so normal use stays far below. |

## 8. Implementation order

| Phase | Items | Why first |
|---|---|---|
| 1. Lifecycle safety | A-1, A-8, K-4, S-7, A-7, G-4 | A site going down after 60 s, and duplicate agents fighting, are the most visible failures. |
| 2. Dynamic domain reload | A-2, A-3, K-1, K-2, K-7, G-1, G-3, C-1 | Removes the manual restart and the shared-agent stop; this is the biggest issuance delay. |
| 3. IPv6 fallback | A-4, A-5, S-1 | The biggest latency win, multiplied by the number of profiles. |
| 4. ACME token handling and performance | A-9, A-10, A-11, K-6 | Reliability of issuance and measurement for the performance test. |
| 5. Dedup and entitlement | A-12, A-6, K-5 | Correctness and the hourly outage. |
| 6. Keep and serving UX | K-3, G-2, C-2 | Depends on A-1 and A-3. |
| 7. Relay and TLS | S-3, S-4, S-2, S-5, then I-1, S-6, then A-13, S-8 | S-4 is a privacy fix and can ship first on its own. Termination must wait for S-3 and S-4. |
| 8. Infrastructure and hygiene | I-2, I-3, A-14, K-8 | Independent; can run in parallel with any phase. |

Each phase ships on its own and keeps the previous phases' tests green.

## 9. Regression tests

### Rust agent

| Test | Covers |
|---|---|
| With idle grace on, an open relay tunnel stream and an ACME order in progress each keep the agent alive past the grace; the agent stops within about 1 s after the last one ends. | A-1 |
| `agent_shutdown` and `desired: stopped` still stop at once with streams open. | A-1, principle 3 |
| `agent_reload` with a new service, a new domain and a removed domain keeps the Presence connection and sessions up, starts exactly one ACME order and drops the removed domain from the SNI allowlist. | A-2 |
| `agent_reload` with a changed FQHN or identity returns `restart_required` and changes nothing. | A-2 |
| A second agent on the same profile folder with a different pipe name exits with code 3. | A-8 |
| Capability detection returns `ipv6 = false` on a host without an IPv6 route (test with a fake route probe). | A-4 |
| With IPv6 unreachable, the Presence connect and the relay dial finish within the IPv4 RTT plus 150 ms, not after 5–10 s. | A-5 |
| Token rotation: the old connection serves until the new registration is acknowledged; no ensure is lost (in-memory Presence). | A-6 |
| A "superseded" close leads to one ERROR and a long backoff, never a tight reconnect loop. | A-7 |
| A late HTTP-01 request after the authorization is valid but before finalize still gets the key authorization. | A-9 |
| A staging certificate on disk with `staging = false` configured triggers a new order. | A-11 |
| Two copies of one command with different signatures and parties are a duplicate, not a conflict; a copy with a changed relay descriptor or token is still a conflict. | A-12 |
| A command for another FQHN is refused before any dial. | A-12 |
| Plain HTTP to a custom domain with a certificate gets a 308; a request with `?idr_key=` over plain HTTP is refused; ACME is still answered. | A-13 |
| Redaction: no access key, token or email in any agent log line during the above (existing scanner). | rules |

### SDK

| Test | Covers |
|---|---|
| Verifying a domain while the agent runs sends `agent_reload`, not stop and start; the other app's lease survives. | K-1, K-2 |
| `restart_required` with another lease returns `RestartNeedsConfirmation` and stops nothing. | K-1 |
| `migrate()` with a legacy agent answering on the legacy pipe returns `MigrationBlocked` and writes no registry. | K-4 |
| Refresher: backoff while billing is down, re-check after a simulated resume, stop on revoked. | K-5 |
| `IDR_ACME_STAGING=1` writes `staging = true` for the prod flavor. | K-6 |
| No SDK test writes outside its temporary directory, and no agent outlives its test. | K-8 |

### GUI and CLI

| Test | Covers |
|---|---|
| GUI verifies a domain while `idr start` is attached to the same profile: the CLI shows the new domain's state, and no `stopping` event reaches it. | sync, N2 |
| CLI verifies a domain while the GUI shows the profile: the GUI's domain list updates from the agent push. | sync |
| A serving profile with keep off shows the warning; answering the keep question sets keep in the registry for both apps. | K-3, G-2, C-2 |
| Explicit Stop from the GUI with keep on: the agent stops and stays stopped, even with relay traffic arriving. | principle 3 |

### Servers

| Test | Covers |
|---|---|
| Relay: `POST`, `PUT` and `DELETE` with a Host header are routed. | S-3 |
| Relay: a request target with a query never puts the query in a log record. | S-4 |
| Relay: with one Presence node blackholed, an ensure returns in the healthy node's RTT. | S-2 |
| Relay: `relay-hel-1.idr.to` and `public.idr.to` never cause an ensure. | S-5 |
| Presence: the replaced connection gets the superseded code; flapping logs `duplicate_target_suspected`. | S-7 |
| Relay with the wildcard certificate: native HTTPS returns the Target's page; a custom domain still passes through. | S-6 |

### End-to-end (staging servers, two profiles on one machine)

1. Two profiles, each with its own custom domain, served at the same time. Each certificate is issued to the right agent, and neither profile's files change when the other is operated on.
2. Legacy agent running when the new app first starts: migration is blocked, then succeeds after the legacy agent stops. At no point are two agents registered for the same host.
3. GUI closed, keep on: the custom domain keeps serving and renews; keep off: the agent stops after the grace only once no traffic is flowing.
4. The secondary Presence stopped mid-test: ensures and issuance still succeed through the primary without 10 s stalls.

## 10. Certificate issuance performance test

### Goal

Measure how long it takes from a verified domain to an installed certificate, find which phase is slow, and stop regressions.

### Method

- **Environments:**
  - **CI:** Pebble (Let's Encrypt's test ACME server) plus a local relay and Presence, with `PEBBLE_VA_NOSLEEP=1`. This measures our code without Let's Encrypt's own variance.
  - **Staging:** Let's Encrypt staging through the real relays. This measures the full path, including multi-vantage validation.
- **Timing source:** the `target.acme_phase` events from A-10, plus the relay's `stage=` events, joined on the domain and the token. No stopwatch timing in the test itself.
- **Phases reported:** reload applied → order created → token ready → first challenge served → authorization valid → order ready → finalized → installed.
- **Runs:** 10 runs per scenario in CI and 5 on staging (Let's Encrypt staging limits). Report p50, p95 and max per phase and in total.

### Scenarios

| # | Scenario | Target (staging, p95 total) |
|---|---|---|
| P-1 | Warm agent, domain verified, reload (K-2) | ≤ 20 s |
| P-2 | Cold start: agent stopped, start with one domain | ≤ 30 s |
| P-3 | Host without IPv6 | Same as P-1; no `family="ipv6"` timeout events |
| P-4 | One Presence node down | ≤ P-1 + 2 s |
| P-5 | Two profiles requesting at the same time | Each ≤ P-1 + 5 s |
| P-6 | Renewal (certificate forced into the renewal window) | ≤ 20 s, with no serving gap (the old certificate stays until the new one is installed) |
| P-7 | Five profiles at the same time (soak, staging only) | All issued; no Let's Encrypt rate-limit errors |

### Pass criteria

- P-1 to P-6 meet their targets on staging.
- In CI, the total for P-1 stays within 20 % of the recorded baseline; a slower run fails the job.
- Zero `relay_connect_timeout family="ipv6"` and zero `conflicting command_id` events in any run.
- Baseline before the fixes (from the 2026-11-25 run): about 35 s from agent start, and about 100 s from domain verification including the manual restart.

## 11. Out of scope

- The headless background refresher (U1), unless D-3 decides otherwise.
- Cross-profile sign-in reuse (U8).
- A shared engine for all profiles (rejected in ADR-0020).
- Secrets at rest (U5). It is its own ADR-0020 work item, but A-2 must not write secrets into the TOML it re-reads.
