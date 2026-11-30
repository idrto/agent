# ADR-0021: CA backup and recovery

**Status:** Accepted 2026-11-27. Implemented (see "Implementation notes"). Open questions were settled with the proposed defaults.
**Scope:** `idr-dp` / `idr-dp-ffi` (Rust), `idr_dp_ffi` + `idr_target` SDK (Dart), Target GUI and `idr` CLI (`applications/apps`), control-plane routes in `Auth_repo/billing` (`/api/auth/delegate-permissions/*`).
**Approves (per AGENTS.md):** the `.idrca` backup file format (a new wire format) and one new control-plane endpoint with its response fields.

## Context

### Where CA keys come from today

- **Entity root CA** (Personal and Enterprise root admin).
  - `EnrollmentManager.kickstartEntity` (Dart) generates an Ed25519 key through `idr_dp_ffi` → `dp_rust_mtls::generate_ed25519`.
  - It self-signs the CA cert (CN = root SKI), signs `entity_root` and `root_admin` credentials, and posts them to `POST /delegate-permissions/kickstart-entity`.
  - The server co-signs. It attaches `platformCosign` to the root credential and issues a **platform endorsement cert**: an X.509 CA cert over the entity CA public key, signed by the platform CA. It stores this as `dpEntity.platformCaCertCosign` (`platformCertPem`, `platformRootPem`).
  - The client stores `{issuerSki, privateJwk, entityId, caCertPem, commonName, package}` under `dp.admin_ca`.
  - The client throws away the `root_admin` private key. Only the CA key is kept.
- **Zone CA** (Enterprise zones). There are two paths, and both store `{ski, privateJwk, certPem, chainPem, deviceId, issuedAt}` under `dp.zone_cas[zone]`.
  - The root admin machine runs `issueZoneAuthority`. The zone key is generated on the root machine, and the zone cert is signed by the root (path length 0).
  - A zone admin machine runs `requestZoneKey`. The zone key is generated there, and the root approves the CSR. Until it is signed, the key waits in `dp.zone_key_requests`.
- **Service Provider.** Provider machines are always Targets: `accountPath = joinTarget`, and `adminPathEnabled` is false. They generate and hold **no CA**.

### How keys are protected at rest

| Platform | Store | Protection |
| --- | --- | --- |
| Windows | `<target dir>/secure/auth.json` | DPAPI, current-user scope |
| macOS, Linux | the same file | plain JSON, file mode `0600` (the `ponytail:` note in `file_auth_storage.dart`) |

The keys are **software keys**. They are not in a TPM or the Secure Enclave, and neither supports Ed25519 (TPM 2.0 profiles and the Secure Enclave offer P-256 only). The onboarding screen's "Storage: Secure Enclave / TPM" line is therefore wrong.

### What breaks today

- A lost or reinstalled admin machine means the CA private key is gone. Nobody can approve enrollments, issue zones or re-sign zone policy, and nothing can recover the key.
- Signing in as the same admin on a second machine hits `kickstart-entity`, which answers `exists`. `kickstartEntity` then logs and **returns without a CA**, so the machine silently ends up without admin capability.

## Decision

### 1. Roles covered

| Account type | CA held | Backup and recovery |
| --- | --- | --- |
| Personal | entity root (`package: personal`) | yes |
| Enterprise root admin | entity root (`package: enterprise`), plus any zone CAs issued on that machine | yes, one file holds them all |
| Enterprise zone admin | zone CA(s) in `dp.zone_cas` | yes |
| Service Provider | none | **no UI and no file.** A provider account that also has a Personal or Enterprise profile uses that profile's flow (ADR-0020 profiles). If providers ever get their own CA, it is added as a new `role` in the same format. |

Not backed up:

- **Pending zone key requests.** They are unsigned, so after recovery you request again.
- **The `root_admin` key.** It is never stored.
- **Machine leaf keys.** A Target re-enrolls; it does not restore.

### 2. Logic lives in Rust

There is one implementation, `idr_dp::ca_backup`, exported over the existing `idr_dp_*` C ABI. Rust owns all of the following:

- Argon2id and the authenticated encryption, plus parsing the file.
- Every validation decision in section 5.
- Building the entries to store.

Dart is transport only:

- It reads the store entries and passes them in.
- It fetches server evidence over HTTP.
- It writes the entries Rust returns through the existing `DpIdentityStore` (`saveAdminCa`, `saveZoneCa`).

Storage stays where it is, as decided.

FFI surface:

- `idr_dp_ca_backup_export(request_json, password, out)` → the `.idrca` file text. `request_json` = `{local:{adminCa, zoneCas}, entityId, package, createdAt}`, the store shapes as they are. It validates each key against its cert first, so a broken backup is never written.
- `idr_dp_ca_backup_inspect(file, out)` → the plaintext header (entity, package, SKIs, roles, created). It needs no password.
- `idr_dp_ca_backup_restore(file, password, evidence_json, context_json, out)` → `{adminCa, zoneCas}` to store, or `-3` with `idr_dp_last_error()` = `code: detail`. `context_json` = `{accountEntityId, package, pinnedPlatformSki, allowUnpinned, local}`.

The same three calls serve Personal, Enterprise root, and Zone admin. Only the list of authorities differs.

The SDK holds one thin `CaBackupManager` (`export`, `inspect`, `restore`), used by both the GUI and `idr ca export|import|status` in the CLI.

### 3. File format: `.idrca` version 1

The file is UTF-8 JSON:

```json
{
  "format": "idr-ca-backup",
  "version": 1,
  "kdf":  { "alg": "argon2id", "v": 19, "m_kib": 65536, "t": 3, "p": 1, "salt": "<b64url 16 B>" },
  "aead": { "alg": "xchacha20poly1305", "nonce": "<b64url 24 B>" },
  "header": {
    "entityId": "syed.idr.to",
    "package": "personal|enterprise",
    "createdAt": "2026-11-27T00:00:00Z",
    "authorities": [ { "role": "entity_root|zone_authority", "ski": "...", "zone": null } ]
  },
  "ciphertext": "<b64url>"
}
```

- **Additional authenticated data (AAD)** = the JSON of `{format, version, kdf, aead_alg, header}` serialized from Rust's typed structs, so field order is fixed by the code, not by the file. Editing the header, raising or lowering the KDF parameters, or swapping the algorithm makes decryption fail.
- **Encrypted payload:** `{ "authorities": [ { role, entityId, package, zone, ski, commonName, privateJwk, certPem, chainPem, issuedAt } ] }`.
- **The header holds no secrets.** It does hold the entity id, which may be an email for Personal accounts. The file is the user's own, and the UI says so.
- **Key derivation:** `key = Argon2id(password_utf8_nfc, salt, m, t, p) → 32 B`.
- **Encryption:** XChaCha20-Poly1305. The 24-byte random nonce makes nonce reuse a non-issue, and a fresh salt and nonce are drawn on every export.
- **Bounds on read:** `19 MiB ≤ m ≤ 1 GiB`, `2 ≤ t ≤ 10`, `p ≤ 4`. This stops a crafted file from exhausting memory. The default is 64 MiB, t=3, p=1, about 0.5 s on a laptop.
- **Password policy, enforced in Rust:** at least 12 characters. The UI asks for it twice.
- **Never stored or logged:** the password, the derived key, or the plaintext. Rust holds them in `Zeroizing` / `Secret` and wipes them on drop.
- **Errors:** a wrong password and a tampered file return the same error, `wrong_password_or_damaged`.
- **Versioning:** a reader refuses any unknown `format` or a `version` above what it knows.
- **New Rust dependencies:** `argon2` and `chacha20poly1305` (RustCrypto). `zeroize` is already in the lockfile. Both new crates are checked against `deny.toml`.

### 4. Server evidence endpoint (new, additive)

`GET /api/auth/delegate-permissions/ca-recovery-evidence`, in `Auth_repo/billing` (the control plane the apps call). The org and the member come from the token, never from a parameter.

The caller must be the entity owner, or hold a grant with root admin rights on the entity, or hold zone admin rights on at least one zone. Anyone else gets `403`.

Response:

```json
{
  "entityId": "...", "package": "personal|enterprise",
  "rootSki": "...", "caCertPem": "...",
  "platformEndorsementPem": "<dpEntity.platformCaCertCosign.platformCertPem>",
  "credentials": [ { "ski": "...", "kind": "entity_root|zone_authority", "zone": null,
                     "status": "active|revoked|...", "revokedAt": null, "issuerSki": "...",
                     "credential": { "...signed CapabilityCredential..." } } ],
  "caller": { "isOwner": true, "rootAdmin": true, "zoneAdminZones": ["fin.apac"] }
}
```

- `credentials` lists the entity root and the zone authorities the caller may restore, and nothing else.
- Existing endpoints do not change. `GET /entity` keeps returning only `exists` and `package`.

### 5. Validation on restore

All checks run in Rust, in this order. Any failure aborts, and nothing is written.

1. **Decrypt.** AEAD authenticates the header and payload together. The payload's entity and SKIs must equal the header's.
2. **Key matches cert.** For each authority, the public key derived from `privateJwk`, the cert's public key (SPKI), the SKI recomputed from that public key, and the credential's `publicJwk` must all agree.
3. **Certificate chain.**
   - The root cert must be self-signed and a CA (`basicConstraints` CA=true).
   - Each zone cert must verify against the root cert in the backup (`verify_ed25519_cert_against_issuer`), with path length 0.
   - Each `chainPem` must be in order: leaf CA first, root last.
   - Expiry is not checked. An expired CA can still be restored, so it can be renewed.
4. **IDR co-signature.**
   - The `platformEndorsementPem` from the server must verify against the **pinned** platform root, and its public key must equal the root CA's.
   - The root credential's `platformCosign` (compact JWS) must verify with the platform key.
   - Zone credentials must carry a valid issuer signature from the root key.
5. **Same hierarchy.**
   - `evidence.entityId`, the backup entity, and the account's entity id (the signed-in email for Personal, the bound org entity for Enterprise) must all match.
   - `evidence.rootSki` must equal the backup root SKI.
   - `evidence.caCertPem` must be the same certificate as the backup's (DER compared).
   - Together these guarantee that **no new CA is generated** and that the existing hierarchy is reused unchanged.
6. **Revocation.** Every authority being restored, and the entity root, must have `status == "active"` and `revokedAt == null`.
7. **Current permissions.** A root authority needs `caller.isOwner || caller.rootAdmin`. Zone `z` needs `caller.rootAdmin` or `z ∈ caller.zoneAdminZones`. Authorities the caller may not hold are refused. The server also enforces this, so the check is defense in depth.
8. **Package.** The backup `package` must equal the plan's DP package, the same rule `kickstartEntity` applies today.
9. **Local state** (`local_json`).
   - A different root CA already on this machine: refuse. Restore never overwrites.
   - The same CA already present: no-op, success.

**Pinned platform key.** The client pins the platform key, not a PEM: `IdrTargetConfig.platformKeySki` = the RFC 7638 thumbprint of billing's `PLATFORM_COSIGN_JWK` public key. The platform root certificate is re-derived from that key and may be re-issued; the key does not change. The server sends its current root, and Rust accepts it only if its key matches the pin. Without a pin, restore is refused (`platform_not_pinned`) unless `insecureDev` is set (development only).

**Admin capabilities.** They return only after `restore` succeeds and the entries are written:

1. Zone entries are written first and the root last, because `dp.admin_ca` is what makes the machine a root admin.
2. The SDK then sets `accountPath = rootAdmin` and `entityRole = adminCa`, as `finishSetup` does today.

### 6. Flows and UI (Target GUI, same flow for every account type)

- **Generate root key page** (the existing design).
  - Replace the "Storage: Secure Enclave / TPM" line with the actual protection:
    - Windows: "Encrypted on this device with Windows DPAPI".
    - macOS and Linux: "Stored on this device in a file only your user account can read".
  - Keep the warning: "If you lose this device without a backup, you cannot recover your identity."
- **After generation.**
  - An "Export Encrypted Backup" step asks for a password and its confirmation, then opens a save dialog (`native_dialogs`).
  - The user may choose "Later". A persistent warning then stays on the home screen until an export succeeds.
  - A non-secret flag `dp.ca_backup_state = {ski: exportedAt}` drives that warning.
- **Settings → CA backup.** Exports the authorities this machine currently holds (root and/or zones), at any time.
- **Second device.**
  - When `entityRootExists(entity)` is true, the user is owner or admin, and no local CA is present, the setup shows **Import CA Backup** instead of Generate.
  - It asks for the file, shows the inspected header ("Backup of syed.idr.to, root …a1b2, 2 zones"), asks for the password, then runs restore.
  - This replaces the silent no-CA outcome described in Context.
- **Zone admin machine.** Same import entry, offered from the zone section when the account has zone admin rights and no local zone key.
- **CLI parity:** `idr ca export --out <file>`, `idr ca import <file>` and `idr ca status`. The password is read from a hidden TTY prompt, never from argv or an env var. `idr personal|enterprise setup` stops with `CA_RECOVERY_REQUIRED` when the account's root lives on another machine.
- **Lost backup.** The UI says plainly that recovery is impossible. Resetting the entity is a separate, support-driven process and is out of scope.

### 7. Telemetry

These events are registered in `spec/telemetry/` in the same PR, following the observability rules:

- `target.ca_backup.exported` (`count`)
- `target.ca_backup.restored` (`count`)
- `target.ca_backup.restore_failed` (`reason` = the typed error code, WARN)

No passwords, keys, file paths or entity ids are logged. SKIs are only logged if `02-identifiers.md` allows them. Otherwise they are omitted.

### 8. Backward compatibility

- No existing key, cert, credential or entity changes. Kickstart, zone issuance and enrollment are untouched.
- Storage keys `dp.admin_ca` and `dp.zone_cas` keep their shapes. The only new store key is `dp.ca_backup_state`, which is non-secret.
- The endpoint is new and the server change is additive. Old clients never call it. New clients against an old server see `404` and show "Recovery needs a newer server".
- Entities created before `platformCaCertCosign` was stored have no endorsement, so co-sign validation cannot pass for them. Those restores are refused with `no_platform_endorsement`. See open question 2.
- `.idrca` carries `version`. Future versions add fields, and readers refuse versions they do not know.

### 9. Hardware-backed storage (not in this phase)

- **What we have now.** DPAPI on Windows, a `0600` file elsewhere. The UI states exactly this.
- **What would improve it later.**
  - Short term: Keychain on macOS and libsecret on Linux for `auth.json`.
  - Longer term: wrap the Ed25519 key at rest with a non-exportable TPM or Secure Enclave key. Those support P-256 ECDH and RSA, so they can wrap keys, but they cannot hold an Ed25519 key natively.
- **Constraint on any future hardware design.** It must keep backup possible, either by exporting the `.idrca` before wrapping or by unwrapping on export. A truly non-exportable CA key would make this ADR's recovery impossible. That would need a different model, such as a re-key ceremony with platform re-endorsement.

## Consequences

- An admin can recover the same CA on a new machine without breaking machines, zones or credentials already issued.
- The security of a backup depends on the password and the Argon2id cost. Offline brute force is the threat, since the server cannot rate-limit a file.
- **Known gap:** the decrypted `privateJwk` crosses FFI into Dart to be written by the existing store, the same exposure it has today on every sign. Dart strings cannot be zeroized. Moving the store into Rust removes this, and is out of scope per the scope decision.

## Decisions on the open questions

1. **Argon2id defaults:** 64 MiB, t=3, p=1. The parameters are stored in each file, so they can be raised later without breaking old backups.
2. **Legacy entities without a platform endorsement:** refused with `no_platform_endorsement`. Re-endorsement by the server is a possible follow-up.
3. **Skipping the post-generation export:** "Later" is allowed. A warning stays on the home screen, and a badge stays on Settings → CA backup, until an export succeeds.
4. **Pinned platform key:** a per-build config value (`platformKeySki`), described in section 5.

## Implementation notes

- **Rust:** `crates/idr-dp/src/ca_backup.rs` and the three exports in `crates/idr-dp-ffi/src/lib.rs` + `include/idr_dp.h`.
  - New dependencies: `argon2`, `chacha20poly1305`, `unicode-normalization`, `zeroize`.
  - `dp-rust-mtls` gains `ed25519_public_b64url_from_cert_pem`.
- **Credential checks** read the payload embedded in each compact JWS and verify the signature over it, so JSON key order on the signer's side does not matter.
- **Billing:** `services/machine-authn/ca-recovery.service.ts` and its route.
  - Owners get the root key and all zone keys.
  - Zone admins get only their own zone keys.
- **Dart:**
  - `IdrCaBackupNative` / `CaBackupException` in `idr_dp_ffi`.
  - `CaBackupManager` and `caBackupMessage` in `idr_target`, plus facade methods on `IdrTarget`.
  - Screens in `idr_target_app/lib/screens/ca_backup_screens.dart`.
  - The CLI's `idr ca`.
- **Key generation is gated in the GUI.** The root key is created only from the Generate Root Key page, before registration. When the account's root already exists elsewhere, the page becomes Import CA Backup.
