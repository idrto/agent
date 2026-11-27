# ADR-0020: Profiles with one Target agent per profile

**Status:** Proposed, revision 2. Decisions U1–U10 are recorded. Waiting for final approval; implementation of the Rust foundation (section 5) has started on request.
**Scope:** `target-agent` (Rust), `idr_target` SDK, `idr` CLI and the Target GUI (`applications/apps`).
**Supersedes:** the "one Target per machine" rule in the SDK, CLI and GUI.

## Context

Today a machine holds exactly one Target account:

- **One shared store.** `%APPDATA%/idr.to/target/idr_target/secure/auth.json` holds the session, bound org (`idrt.org`), provider tenants (`idrt.provider`), zone (`idrt.zone`) and setup flags (`idrg.setup`).
  - It is DPAPI-encrypted.
  - It is guarded by an OS lock on `auth.json.lock` and written by atomic rename (`idr_session/file_auth_storage.dart`).
  - The GUI and `idr` share it.
- **One agent config dir.** `idr_target/` next to the store holds:
  - `target.local.toml`
  - `target.identity.key`, `entitlement.jwt`, `identity.dp.json` and `web-access.key`
  - `target-agent.db`, `acme/`, `transfers/` and `target-agent.pid`
  - These files are **not** DPAPI-encrypted.
- **The app that starts the agent owns it.** `ProcessManager` starts `target-agent` as a **child** of whichever app called `start`. That app's SDK instance alone does four jobs:
  - It restarts the agent after a crash (`HealthMonitor`).
  - It refreshes the entitlement token (about 1 h lifetime) through `TokenRefresher`, then `AgentRuntime.applyFreshEntitlement`.
  - It rewrites the TOML.
  - It restarts the agent when services change.
- **The other app can only see the agent, not manage it.** It asks the agent's IPC with `peers` (`IdrTarget.agentRunningElsewhere`). Only the owning app can stop the agent, reload it or refresh its token.
- **Fixed names in the agent.**
  - The IPC pipe is `\\.\pipe\idr-target-agent-<user SID>` (`idr-transfer/src/native/ipc.rs`). The name ignores the data dir and exists only with `[file_transfer]` on.
  - Metrics listen on `127.0.0.1:9091`, written by the SDK (the Rust default is `:9090`).
  - `#[tokio::main]` starts one worker per CPU.

We need several accounts and roles (Personal, Enterprise, Service Provider) on one machine at the same time. Each must be manageable from either app, with the Rust agent as the single source of truth for runtime state.

## Decision

### Terms

- **Profile:** one IDR account session plus at most **one** host registration (one FQHN), in one role.
  - Example: you as Personal, you as admin of Acme Enterprise, or you as Service Provider serving tenant `t1`.
  - A provider serving two tenants from one machine has two profiles, because today's code registers one tenant per machine (`machineTenant`).
- **Profile id:** an opaque UUIDv7 created by the SDK. It is never derived from the email, and is safe to put in file names, pipe names and logs.
  - This ADR is the approval that AGENTS.md requires for a new ID.
  - It never changes, even when the label, email or org slug changes.
- **Account key:** what makes two profiles "the same", built from stable billing ids, never from display values (see "Stable account ids").
- **Client:** a CLI or GUI process that uses a profile.
- **Lease:** an open IPC "attach" connection from a client to a profile's agent.

### 1. Shared profile management (SDK)

#### Registry

- **File:** `%APPDATA%/idr.to/target/profiles.json`, one per flavor (`target`, `target-dev`, …).
- **Contents:** `schema`, plus a list of `{id, label, email, plan, org, tenant, dir, created}`.
- **No secrets** in the registry.
- **Concurrency:** read-modify-write under an OS lock on `profiles.json.lock`, with atomic rename. This is the same pattern as `FileAuthStorage`.
- **Uniqueness:** one profile per account key `(user_id, plan, organization_id, tenant_id)`. Creating a duplicate returns the existing profile.
- **Labels:** user-editable and unique within the registry, compared case-insensitively after trimming (U9). A rename that collides is refused.
- **No hard limit on the number of profiles.** Fifteen is the benchmark and soak-test target, not an enforced cap (U10).

#### Stable account ids

- **Display values change; ids don't.** Email addresses can be changed, and org slugs can be renamed in the billing portal. Keying profiles on them would split or merge profiles after a rename.
- **The ids come from billing.**
  - `user_id`: `IdrAuthSession.userId`.
  - `organization_id`: `POST /organization/bind` already returns `organizationId` (`billing_api_token_mint.dart`), but `IdrTarget.bindOrganization` drops it today. The SDK must keep it and store it in the profile record. Personal profiles use the id returned for slug `me`.
  - `tenant_id`: the provider's tenant id, already lowercase and validated (`addTenant`).
- **Email and slug are cached display fields.** They are refreshed on each sign-in and bind, and never used for matching.
- **Fallback:** if billing returns no `userId`, the profile records `user_id = null` and matches on the normalised email until a later sign-in supplies the id. The record is then upgraded in place.
- **Sign-in to a different account:** if a profile's sign-in returns a different `user_id` from the one recorded, the SDK refuses it. Using another account means creating another profile, so one profile's keys and registration never pass silently to another account.

#### Per-profile layout

Machine-specific data lives under **LocalAppData** (U6). A host registration, its keys and its certificates belong to this machine and must not roam to other machines through Roaming AppData.

| Data | Location | Protection |
|---|---|---|
| Registry `profiles.json`, per-app selection files | `%APPDATA%/idr.to/<flavor>/` | No secrets. Small, so it may roam. |
| Session, bound org, tenants, zone, setup flags | `%LOCALAPPDATA%/idr.to/<flavor>/profiles/<id>/secure/auth.json` | DPAPI (as today) |
| Identity key, DP identity, entitlement token, web access key, ACME private keys | `%LOCALAPPDATA%/idr.to/<flavor>/profiles/<id>/secure/` | DPAPI (new, U5) |
| Agent TOML, ACME certificates (public), database, transfer outbox, PID file, IPC socket (Unix) | `%LOCALAPPDATA%/idr.to/<flavor>/profiles/<id>/` | User-only ACL. The TOML no longer embeds secrets (U5). |
| Logs | `%LOCALAPPDATA%/idr.to/logs/<flavor>/profiles/<id>/` (`IDR_LOG_DIR` set per agent) | User-only ACL. No secrets or personal data, per the observability rules. |

- On macOS and Linux, "LocalAppData" means the existing state directory from `idrStateDirectory`, and DPAPI means the OS keychain or a 0600 file, as `FileAuthStorage` does today.
- **Migrated `default` profile:** keeps its current Roaming location until the user moves it, so no live files move (see Migration).

- **API:** the SDK exposes `ProfileRegistry` (list, create, rename, remove, resolve) and `IdrTarget.forProfile(id)`.
- **Existing code still works:** `IdrTarget` keeps today's single-profile shape, with `configDirectory` and `SessionStore(storage:)` already parameterised.

#### Credentials at rest (U5)

- **Every secret is protected at rest:** the session, identity key, DP identity, entitlement token, web access key and ACME account and certificate private keys.
  - On Windows: DPAPI, current-user scope, as `FileAuthStorage` already does.
  - On macOS and Linux: the OS keychain where available, otherwise a 0600 file in a 0700 directory.
- **The agent reads secrets through one module.** The Rust agent gets a small `secret_file` module that decrypts DPAPI blobs (`CryptUnprotectData`). Both the SDK and the agent use the same envelope: a 4-byte magic `IDR1`, then the DPAPI blob. A file without the magic is read as plaintext, for migrated profiles, and rewritten protected on the next write.
- **The TOML no longer embeds secrets.** Today `[target].identity_key` is inline. It becomes `[target].identity_key_path` (already supported) pointing at a protected file.
- **The entitlement token** is written protected by the SDK and re-read by the agent's existing file watcher, which now goes through `secret_file`.
- **Limit:** DPAPI protects against offline copying and other Windows users. It does not protect against code running as the same user, which can call `CryptUnprotectData` too. See Security considerations.

### 2. Account selection (per application)

- **Separate preferences:**
  - The GUI keeps its selection in `…/target/gui.json` (`{"selected": "<id>"}`).
  - The CLI keeps its selection in `…/target/idrt/cli.json`.
  - Neither file is in the shared registry, so switching in one app never changes the other.
- **Order of resolution:**
  1. An explicit choice: `idr --profile <id|label>`, `IDR_PROFILE`, or the GUI switcher.
  2. The app's saved selection, if that profile still exists.
  3. If exactly one profile exists, select it and save it.
  4. If several exist, ask the user. The GUI shows a picker; an interactive CLI shows a menu.
     - A non-interactive CLI (`--json`, no TTY) fails with `PROFILE_REQUIRED` and lists the profiles. It never guesses.
- **Removed profile:** if a saved selection points to a removed profile, it is cleared and resolution restarts at step 3.

### 3. Agent lifecycle

#### One agent per profile

- **Agents run on their own.** An agent is started **detached**, so it is not a child of either client.
- **The pipe prevents duplicates.** The per-profile IPC pipe (section 5) is the lock: only one agent per profile can hold it.
  - **Required agent change:** if the pipe is already held, the agent exits with a distinct exit code. Today it only logs `local IPC unavailable` and keeps running, which allows duplicates.

#### Start

The SDK runs these steps:

1. Take `profiles/<id>/agent.lock` with an OS exclusive lock. This serialises start, stop and switch for one profile across processes.
2. If `agent_status` answers, attach and release the lock. Done.
3. Otherwise write the TOML, start the agent detached, and wait up to 15 s for `agent_status`.
4. Attach, then release the lock.

#### Stop

- Send IPC `agent_shutdown`. The agent drains for its grace period (default 10 s).
- **Fallback** if IPC doesn't answer:
  - Kill the PID in the PID file, but only if that process is `target-agent` and its start time matches the one recorded. This guards against a reused PID.
  - Remove the "kill whatever the PID file names" step from `ProcessManager.start`. It would kill the other app's agent.

#### Leases and "keep running"

- **Leases are counted in the agent.** It counts open attach connections, so a client crash releases its lease without any heartbeat.
- **The keep flag lives in the agent.** It is set by IPC `agent_keep`, and mirrored into the registry so a restart after a crash restores it.

#### 60-second idle grace (decided in the agent)

- **Opt-in per agent:** `[runtime] idle_shutdown_seconds`, written as 60 by the SDK. Unset means the agent never stops for idleness. That protects agents started the old way, as a child process with no lease, which would otherwise stop a minute after starting.
- **When the timer runs:** only while there are no leases, no keep flag **and** no active sessions. Any of them resets it.
- **When it stops:** after 60 s of that, the agent pushes `stopping` with reason `idle` and exits 0. `app.stopping` is logged with reason `idle`.
- **Active sessions (U7):** automatic shutdown never cuts a session. Because an active session resets the timer, a new 60 s grace starts only when the last session ends.
- **Checking:** the agent checks every second, so it stops within about 1 s of the deadline.
  - Once no client refreshes the token, Presence drops the agent at token expiry (about 1 h) and no new sessions can start, so the wait ends on its own.
- **Explicit `stop` ignores the grace period.** It asks for confirmation when other clients hold leases or sessions are active (`--force` in a non-interactive CLI).

#### Switching profiles in an app

Switching changes only **this app's** selection and leases.

- **When the dialog appears:** only if this app holds a lease on a running agent of the current profile **and** the keep flag is not already set. Otherwise the app switches without asking.
- **Choices:**
  - **Keep running in background:** set keep, release this app's lease, then switch. The agent keeps serving; the GUI keeps refreshing its token while the GUI runs (see Token refresh).
  - **Stop agent and switch:** if another app holds a lease or sessions are active, a second confirmation names them. Then intentional stop (see "Intentional shutdown versus automatic restart"), then switch.
  - **Cancel:** nothing changes.
- **While an operation is running** (sign-in, registration, start or stop, approval), switching is disabled until it finishes. This avoids running half of an operation against the next profile.
- **Per-profile background work** (enrollment polling, store watcher, transfers view) is cancelled for the old profile and started for the new one.
- **The other app is never affected.** If the CLI is attached to the old profile, its agent keeps running whatever the GUI chooses, unless the user explicitly chose Stop and confirmed.
- **The CLI has no switch dialog.** `idr profiles use <id|label>` changes the CLI's saved selection. A running `idr start` stays attached to the profile it started with until Ctrl+C.

#### Intentional shutdown versus automatic restart

A client must never resurrect an agent that was stopped on purpose, and must always restart one that crashed. Three signals tell them apart:

1. **Desired state in the registry.** Each profile record has `desired: "running" | "stopped"`, written under `agent.lock`.
   - Explicit start (`idr start`, GUI Start, tray Open with Start) sets `running`.
   - Explicit stop (`idr stop`, GUI Stop, tray Stop, Stop all, sign-out, profile removal) sets `stopped` **before** sending `agent_shutdown`.
2. **The agent announces intentional exits.** Before an intentional exit the agent sends `{"event":"stopping","reason":…}` to every lease, then exits with code 0.
   - Reasons: `requested` (IPC `agent_shutdown`), `idle` (grace expired), `os` (Ctrl+C, logoff, OS shutdown).
3. **Exit codes.** 0 means intentional. 3 means a duplicate (pipe already held); the client attaches to the running agent instead. Any other code, or a lease lost with no `stopping` event, means a crash.

**Restart rule.** A client restarts the agent only when **all** of these hold:

- The lease was lost with no `stopping` event, or the exit code was not 0 or 3.
- The registry still says `desired: running`, re-read under `agent.lock`. This closes the race where another app stops the agent while this one tries to restart it.
- This client holds a lease for that profile (`idr start` or the GUI), or the profile has keep set and this is the GUI.
- The restart budget isn't exhausted: bounded backoff, five restarts in ten minutes. The existing `HealthMonitor` budget moves here. After that, the client shows "the agent keeps crashing" and sets `desired: stopped`.

**Idle exits** (`reason: idle`) leave `desired: running` unchanged, so the next client to attach starts the agent again without a prompt.

#### CLI semantics (changed)

- `idr start`: ensure the agent is running, attach, and stream status.
  - **Ctrl+C detaches.** The agent then follows the grace rule, so it never stops an agent the GUI still uses.
- `idr start --background`: set keep, then exit.
- `idr stop`: explicit stop.
- `idr status [--all]`: show the runtime state from the agent.
- `idr profiles …`: manage profiles.

### 4. System tray (GUI)

- **One GUI process per user, per flavor.**
  - A second launch focuses the existing window and exits. On Windows this uses a named mutex plus a message to the first instance.
  - This process owns the **single** tray icon.
- **What the tray shows:**
  - Every profile with an agent answering `agent_status`, including ones the CLI started.
  - For each: label, connection state (Presence connected, transport, since) and active session count.
- **Tray actions:** open (selects that profile in the GUI), stop that profile's agent, **Stop all agents**, and Quit.
- **Background refresh:** while the GUI runs, it holds a lease and runs the entitlement refresher (see Token refresh) for every profile whose keep flag is set, not only the selected one.
- **Start at login (U2):** an optional setting, **off by default**. When on, the GUI registers a per-user Run entry (Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, macOS login item, XDG autostart) and starts hidden in the tray. Profiles with keep set and `desired: running` are then started. When off, nothing starts at login, and after a reboot agents start only when an app is opened.

#### Window close and app exit

| Action | Behaviour |
|---|---|
| Close the window, no agent running in any profile | Exit. |
| Close the window, agents running | Hide to tray. Show a one-time hint. |
| Tray > Quit | Release this app's leases. If background profiles are running, ask: **Stop them** (intentional stop) or **Leave running**. The dialog says they will stop serving when their tokens expire (about 1 h) unless an IDR app runs (U1). Agents leased by the CLI are untouched either way. |
| Tray > Stop all agents | Stop every agent, with one confirmation listing profiles in use by the CLI or with active sessions. |
| Sign-out or OS shutdown | Agents receive the OS shutdown signal. |

### 5. Rust and SDK responsibilities

#### Rust agent: source of truth for runtime state

- **IPC always on:** the profile IPC opens regardless of `[file_transfer]`.
- **Pipe name per environment and profile:** `\\.\pipe\idr-target-agent-<flavor>-<profile id>-<user SID>` on Windows, and `<runtime dir>/ipc/target-agent.sock` on Unix. The Unix runtime dir is already per flavor and per profile.
  - **Why the flavor is in the name:** today dev, staging and prod builds all use `idr-target-agent-<SID>`. A dev agent and a prod agent on one machine collide, and a prod client can attach to a dev agent. Profile ids are per registry and the registry is per flavor, but the legacy name has no profile id. So the flavor must be in the name.
  - The existing checks stay: the server must be this user (`server_is_this_user`) and remote clients are rejected.
  - New config `[ipc] flavor = "…"` and `profile_id = "…"`, written by the SDK. Each accepts only `[a-z0-9-]` (flavor up to 16 characters, profile id up to 64); setting only one is a config error. Both empty means today's name, which keeps the legacy agent compatible during migration.
  - `agent_status` returns `flavor` and `profile_id`. A client refuses to attach when either doesn't match what it expected; this is a second check after the name.
- **New IPC commands.** These are new wire fields; approving this ADR approves them. They are prefixed `agent_`, because the IPC already has a transfer `status` command. The agent answers them itself; transfer commands still go to file transfer, which answers `file_transfer_disabled` when it is off.

| Command | Response or effect |
|---|---|
| `agent_status` | `{ipc_version, agent_version, pid, started_at, flavor, profile_id, fqhn, presence: [{role, connected, transport, since}], sessions_active, leases, keep, idle_deadline, entitlement_expires_at, metrics_addr}` |
| `agent_attach` | Holds the connection open as a lease. Pushes `agent_status` on change, so clients don't need to poll. |
| `agent_keep {on}` | Sets or clears the keep flag. |
| `agent_shutdown {drain_secs?}` | Graceful drain, then exit 0. Replaces `TerminateProcess`. Stops on Windows today are not graceful. |
| `agent_reload` | Re-reads `[[services]]` and web settings in place, without dropping Presence or sessions. Changes to identity, FQHN, entitlement path or DP identity return `restart_required`. |

**Implementation status (revision 2):**

| Item | Status |
|---|---|
| `[runtime] worker_threads`, `max_blocking_threads`, `IDR_WORKER_THREADS` | Done. 2 workers = 8 threads per agent (was 21), measured on the release binary. |
| `[ipc] flavor`, `profile_id`; pipe `idr-target-agent-<flavor>-<profile id>-<SID>` | Done |
| IPC always on (not tied to file transfer) | Done |
| Duplicate start: exits with code 3, logs `agent.ipc.duplicate`; Unix no longer unlinks a live socket | Done, tested (unit and end-to-end) |
| `agent_status` | Done: adds `leases`, `idle_shutdown_seconds` and `idle_deadline`. Still missing: `presence[].transport`, `presence[].since` and `entitlement_expires_at`. |
| `agent_keep`, `agent_shutdown` (exit 0, stop reason `user`) | Done. `drain_secs` is not implemented yet. |
| `metrics_listen = ""` turns metrics off; `:0` is reported in `metrics_addr` | Done |
| `agent_attach`: reply = status, then pushed `status` (on change, within 1 s) and `stopping` events | Done, tested (unit and end-to-end) |
| Leases: one per attached connection, released when the client disconnects or crashes | Done, tested: killing the client process released the lease, and the idle grace then stopped the agent |
| `stopping` event before every intentional exit (`requested`, `idle`, `os`), always the last event | Done, tested |
| 60 s idle grace (`[runtime] idle_shutdown_seconds`, opt-in) | Done, tested: exits within about 1 s of the grace with no client; held by a lease or keep; never fires when unset |
| Idle grace counts serving work: open relay tunnel streams and a running ACME order, besides sessions (fix plan A-1). `agent_status` adds `relay_streams_active` and `acme_in_progress` (approved 2026-11-27) | Done, unit-tested |
| Folder claim `agent.instance.lock`: a second agent on one profile folder exits 3 even under another pipe name, logs `agent.instance.duplicate` (A-8) | Done, tested end-to-end |
| Presence closes a replaced registration with QUIC code `CLOSE_SUPERSEDED` (0x10) and logs `duplicate_target_suspected` on repeated replacement from another address; the agent backs off 60 s doubling to 10 min and reports `presence[].superseded` for 15 min (S-7, A-7; approved 2026-11-27) | Done, unit-tested |
| Migration and the migrated profile refuse to run next to a pre-profile agent (`LegacyAgentRunning`); the GUI offers Stop with confirmation, the CLI `idr profiles stop-legacy` (K-4, G-4) | Done, tested end-to-end |
| `agent_reload` | Not started |
| Lazy TURN probe and libdatachannel | Not started |
| **SDK:** `ProfileRegistry` (UUIDv7 ids, unique labels, account keys from stable ids, desired and keep, OS-locked atomic writes, rebuild from `profile.json`, newer schema refused) | Done, unit-tested |
| **SDK:** migration (adopts the legacy folder in place as `default`, idempotent) | Done, unit-tested. Not yet called by the apps. |
| **SDK:** `ProfileSelection` (per-app preference file; explicit, saved, only one, else ask) | Done, unit-tested |
| **SDK:** `ProfileAgentClient` (`agent_status`, `agent_keep`, `agent_shutdown`, `agent_attach` lease; flavor and profile checked on every answer). The Windows lease uses overlapped I/O so it can always be released. | Done, tested against the real agent |
| **SDK:** `ProfileAgentLauncher` (detached start and stop under `agent.lock`; desired state written first; kill only the pid the live agent reported) | Done, tested against the real agent: two concurrent starts give one agent; stop in under 5 s; profiles independent |
| **SDK:** `TomlWriter.profile` (`[ipc]`, `[runtime]` with `min(4, CPU)` workers and 60 s idle, metrics off, `data_dir`); unchanged without it | Done, unit-tested |
| **SDK:** `IdrTarget(profile: AgentProfileBinding(…), store: SessionStore.forProfileDir(dir))`: profile folder, per-profile pipe for transfers; `start(launchAgent: false)` attaches to an agent another app runs; `stop()` is an intentional stop for every app; `dispose()` only releases the lease | Done, tested against the real agent |
| **SDK:** token refresher under `refresh.lock` (one refresher per profile, takeover every 60 s); the token file is written atomically even when the other app started the agent | Done, tested (file written for a shared agent) |
| **SDK:** crash-restart rule (lease lost without `stopping` → restart only if `desired: running`, re-read under `agent.lock`; backoff; budget → `desired: stopped` plus attention) | Done, tested: killed agent restarted; a stop from the other app is never undone |
| **SDK:** a service edit still restarts the shared agent (stop and start) until `agent_reload` lands, so the other app sees it stop | Known limitation |
| **SDK:** secrets at rest (U5), wake-from-sleep re-check, refresh backoff when billing is offline | Not started |
| **CLI:** `--profile` / `IDR_PROFILE`, `idr profiles list/add/use/rename/remove`, `idr stop`, Ctrl+C detaches; account bound to the profile at sign-in | Done |
| **GUI:** profile picker and top-bar switcher (Keep serving / Stop it / Cancel), attaches to an agent `idr` starts | Done |
| **GUI:** tray listing every profile (serving marked, click switches), Tray > Stop all agents, Tray > Quit asks Stop / Leave running, single instance per user and flavor | Done (Windows) |
| Shutdown waits only while sessions are active (bounded by the grace period); Presence reconnect sleeps and connect attempts end at drain; `wait_for_drain` lost-wakeup race fixed | Done: `agent_shutdown` exits in 0.1 s, down from 10 s |

- **Required code for `agent_reload`:** today the connector registry is built once and passed by `Arc` to both Presence clients (`main.rs`). It must become swappable, for example with `ArcSwap`. Today the SDK restarts the whole agent on every service edit, which drops sessions.
- **Metrics port conflicts:**
  - Desktop configs write `metrics_listen = ""`, which turns the endpoint off. Presence state comes from `agent_status`.
  - When metrics are on, `127.0.0.1:0` is accepted, and the bound address is reported in `agent_status.metrics_addr`.
- **Tokio worker limit:** `[runtime].worker_threads` (`#[tokio::main]` replaced by a runtime `Builder`). The SDK writes `min(4, CPU count)` for desktop agents, validated under active sessions (see "Worker limit validation"). Unset means today's behaviour, one worker per CPU.
- **`[runtime].max_blocking_threads`:** default 16.
- **Lazy initialisation:**
  - No TURN probe until the first session (`turn_probe_enabled` runs at startup today).
  - No ACME manager without domains (already the case).
  - No transfer manager without `[file_transfer]`.
  - libdatachannel loaded on the first peer connection.

#### SDK: profiles, credentials, config, lifecycle, refresh

- **Owns:** registry, stores, TOML and key files, start, stop, keep and attach, plus the single entitlement refresher.
- **Token refresh:** see the next section.
- **Replaced APIs:**
  - `agentRunningElsewhere()` and the GUI's 5 s `peers` poll are replaced by `agent_status` and `agent_attach`.
  - `ProcessManager` child ownership is replaced by detached start plus IPC.

### Token refresh

- **What it needs:** the profile's billing session cookie and the machine key. Both are per profile, so any client that can open the profile's store can refresh it.
- **Which profiles a client refreshes:**
  - The CLI refreshes only the profile `idr start` is attached to, and only while it runs.
  - The GUI refreshes its selected profile while that profile's agent runs, plus every profile with keep set.
  - Nobody refreshes a profile whose agent isn't running.
- **One refresher per profile:** the refresher takes `profiles/<id>/refresh.lock` with a non-blocking OS lock. The holder refreshes; other clients only watch the token's expiry.
  - If the holder exits or crashes, the OS releases the lock, and the next client takes it on its next check (every 60 s).
- **Writing the token:** the refresher writes the protected token file atomically (temp file, then rename) and no longer goes through `AgentRuntime.applyFreshEntitlement`, which writes only for a child agent. The agent's existing file watcher picks it up and re-registers with Presence without dropping sessions.
- **Timing:**
  - Refresh 5 min before expiry (existing `TokenRefresher` skew).
  - Re-check after the machine wakes from sleep, because timers don't advance while asleep.
  - When billing is unreachable, retry with backoff (15 s doubling to 5 min) until expiry.
- **Failures:**
  - When billing says the entitlement is revoked or the plan has lapsed, stop retrying and show the billing attention in both apps.
  - When the session itself has expired, show "sign in again" for that profile only.
- **No application running (U1):** accepted. Background profiles stop serving within about an hour; `agent_status.entitlement_expires_at` lets the apps show when. A headless background refresher can be added later without changing this design.

### Worker limit validation

Measured on 2026-11-26 under active sessions, because idle runs can't show contention.

- **Harness:** `crates/idr-target/examples/worker_bench.rs` (`cargo run --release -p idr-target --features webrtc --example worker_bench`, `TARGET_WORKERS=N`).
  - Real WebRTC (libdatachannel) sessions between a real Source (`SourceRuntime` + `NativePeer`) and the Target's real session, mux and connector code (`run_responder_session`), with Presence replaced by the in-memory relay from `tests/common`.
  - The Target side runs on its own Tokio runtime of N workers, as `[runtime].worker_threads` would give the real agent. The Source side and the upstream servers run on separate runtimes, standing in for separate processes.
- **Workload, run concurrently:**
  - 1 session downloading an endless byte stream from a local `bulk` service.
  - 5 sessions × 4 streams doing closed-loop 1 KiB request-response against a local `echo` service.
  - 3 s warm-up, then 20 s measured.
- **Runs:** 3 rounds, with the order of worker counts varied per round to cancel machine drift. One 1-worker run produced no result, so that row has 2 runs. Medians are shown.
- **Machine:** Windows 11, 16 logical CPUs. Release build.
- **Pass criterion:** the smallest worker count whose request-response throughput and p99 latency are within 10 % of the CPU-count setting.

| worker_threads | Request-response ops/s | vs 16 | p50 | p99 | vs 16 (p99) | Bulk download | Process CPU (% of one core) | Process threads | Process private RAM |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 3,884 | −90 % | 4.66 ms | 16.20 ms | +1,786 % | 63.7 MB/s | 474 % | 46 | 18.2 MB |
| 2 | 22,659 | −41 % | 0.85 ms | 1.76 ms | +105 % | 48.2 MB/s | 1,063 % | 48 | 20.3 MB |
| **4** | **36,982** | **−3.7 %** | **0.53 ms** | **0.96 ms** | **+11 %** | 43.4 MB/s | 1,388 % | 50 | 23.6 MB |
| 16 (CPU count) | 38,421 | baseline | 0.51 ms | 0.86 ms | baseline | 43.2 MB/s | 1,433 % | 61 | 24.2 MB |

How to read it:

- **This is a saturation test.** Twenty closed-loop streams plus a bulk download keep about 14 cores busy, far beyond normal desktop use. It shows where the Target side runs out of workers, not typical latency.
- **Request-response is the limiting metric.**
  - Bulk download goes *up* with fewer workers only because the starved request-response streams leave it more of the shared CPU. It is not a gain.
  - CPU, thread and memory columns are for the whole process: the Target side plus the Source side, the upstream servers and libdatachannel's own threads. Compare them across rows, not as the agent's absolute cost.
- **Results by setting:**
  - **1 worker** is unusable under concurrent load: 90 % fewer requests, p99 16 ms.
  - **2 workers fail the criterion:** 41 % fewer requests and twice the p99 latency.
  - **4 workers are at parity:** throughput −3.7 %, and p99 0.96 ms against 0.86 ms. That is +11 % on a sub-millisecond figure, and within the run-to-run spread of the 16-worker runs (858–918 µs).
- **libdatachannel's native threads** (DTLS, SCTP) are not governed by `worker_threads` and are the same in every row. That matches the real agent.

**Decision:**
- **Default `worker_threads = min(4, CPU count)`** for desktop agents, written by the SDK. The proposed 2 is rejected: it measurably throttles concurrent sessions.
- **Cost of 4 instead of 2:** about two extra idle threads per agent.
- **Estimated 15-agent idle threads:** about 10 per agent, so about 150 in total, against about 315 with one worker per CPU. This is extrapolated from the measured 8 threads at 2 workers and 21 at 16; it has not been measured at 4.
- **Single heavy profile:** `[runtime].worker_threads` (or `IDR_WORKER_THREADS`) can raise the limit. The agent's own default when unset stays one worker per CPU, so servers are unaffected.

### 6. Account operations

Each operation takes an explicit profile id and touches only that profile.

| Operation | Affects | Never affects |
|---|---|---|
| **Select** | This app's preference file | The other app's selection, any agent |
| **Sign in** | The profile's `auth.json` (new session) | Other profiles. Each profile signs in on its own. |
| **Start or stop** | The profile's agent | Other profiles' agents |
| **Sign out** | Stops the profile's agent. Confirms if another app holds a lease or sessions are active. Deletes the session, registration and org keys from the profile's store, as `signOut` does today. | The profile's registry entry and its other files |
| **Remove profile** | Offers **Also deregister this host from IDR** (U3), checked by default when the profile is registered and signed in. Then sign-out, delete `profiles/<id>/` (keys, certs, database, logs) and the registry entry. Irreversible; needs typed confirmation. | Other profiles |

- **Deregistration (U3):**
  - Revokes the host's registration with billing and Presence before local data is deleted, while the session and machine key still exist.
  - If it fails (offline, session expired), removal asks whether to continue locally. The host then stays listed in the billing portal, where it can be removed later.
  - Enterprise admin machines get an extra warning: removing the profile deletes the org's local CA, and other machines approved by it can no longer be approved here.
  - The exact billing endpoint must be confirmed; if none exists yet, adding it is a dependency of this item.
- **Cross-profile sign-in reuse (U8):** deferred. Every profile signs in on its own, even with the same email.

- **Store watcher:** the GUI's shared-store watcher (`_watchSharedStore`) watches only the selected profile's `auth.json` and `profiles.json`.

## Benchmark results

All runs on 2026-11-26: release `target-agent.exe`, Windows 11, 16 logical CPUs, each sampled every 5 s for 60 s after a 20 s warm-up.

| Setup | RAM in use (total) | RAM private to the agents (total) | Threads | CPU, % of one core |
|---|---|---|---|---|
| 1 agent, Presence unreachable | 15.1 MB | 4.9 MB | 20 | ~0 |
| 3 agents, Presence unreachable | 45.6 MB | 14.6 MB | 58 | 0.15 |
| 5 agents, Presence unreachable | 75.5 MB | 24.0 MB | 98 | 0.44 |
| **1 agent, Presence connected** (QUIC, logs confirmed `presence_connected`) | **16.3 MB** | **4.6 MB** | **21** | **~0** |
| 15 agents, connected (linear extrapolation) | ≈ 245 MB | ≈ 69 MB | ≈ 315 | ≈ 0 |
| 1 agent, Presence unreachable, `worker_threads = 2` (measured, release binary) | — | — | 8 | ~0 |
| 15 agents with `worker_threads = 4`, the chosen default (estimate) | ≈ 245 MB | ≈ 66 MB | ≈ 150 | ≈ 0 |

How to read these:

- **Linear:** each agent adds the same amount.
- **"RAM in use" overstates the real cost,** because it counts the shared program code once per process. Private RAM is the real memory cost.
- **Unreachable vs connected:** "Presence unreachable" means a local discovery document pointing at a closed port, so the agents ran their real reconnect loop.
- **Threads depend on the CPU.** 16 of the 21 threads are Tokio workers, one per CPU.

Not measured:

- **Under load, through the real Presence path:** the worker validation used an in-memory Presence relay (see "Worker limit validation"). Load cost per session is the same in both architectures.
- **Several connected agents:** this needs several registered hosts.
- **A shared engine:** it isn't built.

## Alternatives

### One shared engine with isolated profile contexts (rejected)

- **Savings are small:** at 15 profiles it would save an estimated 30–60 MB private RAM and about 80 threads once workers are capped. Idle CPU is about 0 in both designs.
- **One failure domain:**
  - libdatachannel is a vendored C++ library that parses untrusted ICE, DTLS and SCTP traffic. A crash there aborts the process with no unwinding.
  - An out-of-memory error or a blocking call stalling the shared runtime also takes all 15 profiles down.
- **Isolation:** all profiles' identity keys, mTLS keys and tokens would sit in one address space.
- **Refactor:**
  - Split `run_service()` into a per-profile runtime plus a shared layer.
  - Add a profile registry and lifecycle inside Rust.
  - Move crash supervision into Rust.
  - Add per-profile session, CPU and bandwidth budgets.
  - Label every metric and log record by profile (telemetry spec changes).
  - Route IPC by profile.
  - Key the ACME token map per profile (it is process-global today).
- **Maintenance:** every future feature would need to be profile-aware.
- **Revisit** only for server-scale tenancy (100 or more tenants on one host).

### Keep the owner-process model and add a lease between the two apps (rejected)

Both Dart apps would need a control server, which duplicates the agent's IPC. Presence state still lives only in the agent.

### Agent refreshes its own entitlement (deferred, U1)

This removes the 1 h limit with no app open. But it moves the billing session and DPAPI handling into Rust, giving two sign-in implementations.

## Security considerations

- **One agent per process:** the OS process boundary contains memory corruption and crashes in one profile's agent, including libdatachannel.
  - It does **not** protect against code already running as the same user. That code can read every profile's files, exactly as today.
- **IPC:**
  - The pipe and socket stay user-only and refuse remote clients.
  - The client verifies the server's owner, which guards against pipe-name squatting.
  - Profile ids are predictable but not secret; the owner check is the real control.
  - `agent_shutdown`, `agent_keep` and `agent_reload` give no more authority than the user already has over the agent's files.
- **No personal data in names or logs:** profile ids, not emails, appear in file names, pipe names and logs.
  - `profile.id` is registered in `spec/telemetry/attributes.yaml`.
  - Email is never logged (rules in docs/observability/07).
- **Removing a profile:** it deletes keys and certificates locally. The host registration on the server remains until it is revoked (U3).
- **Roaming:** today keys live under Roaming AppData, which domain-joined machines can sync to other machines. New profiles keep all machine-specific data, keys included, under LocalAppData (U6).
- **Secrets at rest (U5):** protected with DPAPI or the OS keychain. This defeats offline copies, backups and other OS users, but not malware running as the same user.
- **Wrong environment:** the flavor in the pipe name plus the `agent_status` check stops a prod app from driving a dev agent, or the reverse.
- **Concurrent writes:** registry, store, `agent.lock` and `refresh.lock` all use OS locks. A crash releases them, so a stale lock can't wedge a profile.

## Failure recovery

| Failure | Recovery |
|---|---|
| Agent crashes | A leasing client sees the lease drop and `agent_status` fail. It restarts the agent under `agent.lock` with backoff. The keep flag is read back from the registry. |
| Client crashes | The OS closes its lease. The agent's 60 s grace applies. If that client held the refresher, the next client gets `refresh.lock`. |
| Two clients start the same profile at once | `agent.lock` serialises them. The pipe singleton plus the agent's fail-fast exit stops any agent that slips through. |
| Stale PID file | Ignored unless the image name and start time match. |
| IPC not answering, process alive | Fall back to PID kill after the `agent_shutdown` timeout (10 s drain plus 5 s). |
| Token expires (no refresher) | The agent reports `presence.connected = false` in `agent_status`. The GUI and CLI show "entitlement expired" and resume when a client refreshes. |
| `profiles.json` corrupt | Rebuild it from the `profiles/*/` dirs, which hold `profile.json` with the same record. Never delete profile dirs automatically. |
| Version skew between CLI and GUI | Each side checks `agent_status.ipc_version`. Unknown commands get `unsupported`. The registry `schema` is checked, and an app refuses to write a newer schema it doesn't know. |

## Migration impact

- **Done once, by whichever app starts first** after the upgrade, under `profiles.json.lock`.
- **Steps:**
  1. If the legacy agent is running, migration waits. The legacy agent answers on the legacy pipe name, with `[ipc].name` empty. Migration doesn't kill it; the user stops it from the app that started it.
  2. Create profile `default` with `dir` pointing at the **existing** `idr_target/` dir (Roaming).
     - **No files move**, so ACME cert paths, the database and absolute paths in the TOML stay valid. Nothing can be lost by a half-finished move.
     - The label comes from the session email and plan.
  3. Write `profile.json` into that dir, set both apps' selections to it, and switch its agent to the per-profile pipe on its next start.
- **Idempotent:** an existing registry means migration is skipped.
- **Flavors:** each flavor migrates on its own.
- **CLI-only state:** `idrt/orgs.json` (known orgs per email) stays shared, because it is keyed by email.
- **Secrets in the migrated profile (U5):** plaintext files stay readable. The SDK rewrites each one protected the next time it writes it. The inline `identity_key` moves into a protected `identity_key_path` file at the next TOML write.
- **Stable ids:** the migrated record gets `user_id` and `organization_id` on the next sign-in or bind.
- **Location (U6):** the migrated profile stays in Roaming. Moving it to LocalAppData is offered later as an explicit action while its agent is stopped; it is not part of migration.
- **Rollback:**
  - An older build ignores `profiles.json` and still finds the `default` profile at the legacy path, because nothing moved.
  - Profiles created after the upgrade are invisible to older builds.

## Testing requirements

### Rust

- **IPC commands:** `agent_status`, `agent_attach`, `agent_keep`, `agent_shutdown`, `agent_reload` and `unsupported`. A `stopping` event is sent before every intentional exit, with the right reason and exit code.
- **Environment isolation:** dev and prod agents with the same profile id don't collide, and a client with the wrong flavor refuses to attach.
- **Secrets:** the agent reads DPAPI-protected and plaintext identity and token files.
- **Duplicate start:** a second agent on the same profile pipe exits with the duplicate code.
- **Idle grace:** fires at 60 s with no leases. It is cancelled by `agent_attach` and by keep. It waits while sessions are active.
- **`agent_reload`:** a services change keeps Presence and sessions up. An identity change returns `restart_required`.
- **Metrics:** `metrics_listen = ""` binds nothing. `:0` is reported in `agent_status`.
- **Workers:** `worker_threads` is honoured (thread count check).
- **Graceful shutdown on Windows:** `agent_shutdown` drains.

### SDK

- **Registry:** concurrent create and remove from two processes, with no lost entries.
- **Corrupt registry:** rebuilt from `profile.json` files.
- **Migration:** from a real legacy dir, idempotent, no data movement, legacy agent running. Older build still works after migration.
- **Selection rules:** one profile, many profiles, a removed profile, non-interactive `PROFILE_REQUIRED`.
- **Start race:** two processes start the same profile at once, giving exactly one agent.
- **Refresher handover:** the holder process is killed and another takes over within one refresh interval.
- **Isolation:** each operation in section 6 leaves another profile's files and agent byte-for-byte unchanged.
- **Stable ids:** renaming the org slug or changing the email keeps the same profile. A sign-in returning another `user_id` is refused.
- **Labels:** a rename to a duplicate label (any case) is refused.
- **Secrets:** every secret file is DPAPI-protected after write. Plaintext legacy files are read and rewritten protected.
- **Intentional versus automatic:** explicit stop is never restarted, idle exit isn't restarted until the next attach, and a crash is restarted once by exactly one client. A stop racing a restart ends stopped.
- **Token refresh:** refresher handover on crash, re-check after resume from sleep, revoked entitlement stops retries.

### GUI and CLI

- **Two apps on one profile:**
  - GUI and CLI each select different profiles, then restart: each selection is restored independently.
  - Both use the same profile: one agent; Ctrl+C in `idr start` leaves the GUI's agent running.
- **Switch dialog:** all three choices, including stop when the CLI holds a lease (confirmation shown).
- **Tray:**
  - A second GUI launch focuses the first.
  - The tray lists CLI-started profiles.
  - Stop one or all; Quit behaviour.
  - Background profiles are refreshed past one token lifetime (soak test of 2 h or more).

### Performance

- Re-run `worker_bench` when the session, mux or connector code changes materially.
- Re-run the idle benchmark with the chosen default for 1, 5 and 15 agents, plus a 15-agent soak of 2 h or more.

## Consequences

- **Agents outlive the app that started them.** Behaviour changes:
  - Closing apps no longer stops them; the grace rule and the keep flag do.
  - `idr start` + Ctrl+C now detaches instead of stopping.
- **Service edits stop dropping sessions,** once `agent_reload` lands.
- **The CLI's "one Target per machine" comment** (`createTarget`) and the GUI's single controller are replaced by per-profile instances.
- **Approval needed:** the new IPC wire fields, the profile id and the `profile.id` telemetry attribute are approved together with this ADR.

## Conflicts with the current code, to be changed

1. `ProcessManager.start` kills whatever process `target-agent.pid` names. That kills the other app's agent.
2. The agent only warns when its IPC can't be created, so duplicate agents are possible.
3. The IPC exists only with `[file_transfer]` on, and the Windows pipe name ignores the data dir.
4. `TokenRefresher` writes the token only into an agent this SDK instance started.
5. Service changes restart the agent (`reloadConfig` = stop + start), dropping sessions.
6. Fixed `metrics_listen` (`127.0.0.1:9091`) collides between agents.
7. On Windows, `ProcessManager.stop` uses `TerminateProcess`, so the agent never drains.
8. `idr start` Ctrl+C stops the agent. That conflicts with "never stop an agent another app uses".
9. The GUI allows several instances. The single-tray requirement needs one instance per user.
10. The GUI shows CLI-started agents as "Serving (idr CLI)" with Stop disabled (added in 770b775). This is replaced by real per-profile status and stop.

## Decisions record (revision 2)

| # | Decision |
|---|---|
| U1 | Token expiry with no application running is accepted. A background refresher may be added later. |
| U2 | Start at login is optional and off by default. |
| U3 | Removing a profile offers server-side host deregistration. |
| U4 | One profile and one agent per tenant registration. |
| U5 | Credentials, keys and tokens are protected at rest (DPAPI or OS keychain). |
| U6 | Machine-specific data lives under LocalAppData. The migrated profile stays in place until moved explicitly. |
| U7 | The 60 s grace period stays. Automatic shutdown never interrupts active sessions. |
| U8 | Cross-profile sign-in reuse is deferred. |
| U9 | Profile labels are user-editable and unique (case-insensitive). |
| U10 | Fifteen profiles is a benchmark target, not a hard limit. |

## Still open

- **Deregistration endpoint (U3):** confirm the billing API, or add one.

The worker limit default is settled: `min(4, CPU count)` (see "Worker limit validation").
