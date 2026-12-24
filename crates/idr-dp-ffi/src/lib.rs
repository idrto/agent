//! C ABI for Target desktop crypto (`IdrCrypto` via Dart FFI).
//!
//! Artifacts:
//! - Windows: `idr_dp.dll`
//! - macOS: `libidr_dp.dylib`
//! - Linux: `libidr_dp.so`

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uchar};
use std::ptr;
use std::slice;

use idr_dp::{
    build_csr, ca_cert_pem_from_jwk_json, generate_ed25519_json, sign, sign_ca_with_path_len_json,
    sign_csr_with_ca_jwk_json, sign_csr_with_issuer_chain_json, sign_intermediate_ca_json,
    sign_json, ski,
};

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = RefCell::new(None);
}

fn set_error(msg: impl Into<String>) {
    LAST_ERROR.with(|e| *e.borrow_mut() = Some(msg.into()));
}

fn clear_error() {
    LAST_ERROR.with(|e| *e.borrow_mut() = None);
}

/// Panic code for `idr_dp_*` exports (`-1`..`-3` are argument/encoding errors).
pub const IDR_DP_ERR_PANIC: c_int = -4;

/// Runs an export body under `idr_telemetry::ffi_guard` (docs/observability/04 §3.1): no
/// panic crosses the ABI. A panic poisons the engine, sets the last error and returns
/// `$on_panic`; once poisoned, every guarded export fails fast.
macro_rules! dp_guarded {
    ($name:literal, $on_panic:expr, $body:block) => {{
        let mut finished = false;
        let out = ::idr_telemetry::ffi_guard($name, $on_panic, || {
            // The inner closure makes `return` in an export body return from the closure.
            #[allow(clippy::redundant_closure_call)]
            let r = (|| $body)();
            finished = true;
            r
        });
        if !finished {
            set_error(concat!(
                $name,
                ": panicked; native library is poisoned, restart it"
            ));
        }
        out
    }};
}

/// Like `dp_guarded!` without the fail-fast check (frees and `idr_dp_last_error`).
macro_rules! dp_caught {
    ($name:literal, $on_panic:expr, $body:block) => {{
        #[allow(clippy::redundant_closure_call)]
        ::idr_telemetry::ffi_catch($name, $on_panic, || (|| $body)())
    }};
}

unsafe fn write_cstring(out: *mut *mut c_char, s: String) -> c_int {
    match CString::new(s) {
        Ok(c) => {
            *out = c.into_raw();
            0
        }
        Err(_) => {
            set_error("string contains interior NUL");
            -2
        }
    }
}

/// Free a string returned by this ABI.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_string_free(ptr: *mut c_char) {
    dp_caught!("idr_dp_string_free", (), {
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
        }
    })
}

/// Last error message (valid until next call). Returns null if none.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_last_error() -> *const c_char {
    dp_caught!("idr_dp_last_error", std::ptr::null(), {
        thread_local! {
            static BUF: RefCell<Option<CString>> = RefCell::new(None);
        }
        LAST_ERROR.with(|e| {
            let msg = e.borrow().clone();
            BUF.with(|b| {
                *b.borrow_mut() = msg.and_then(|m| CString::new(m).ok());
                b.borrow()
                    .as_ref()
                    .map(|c| c.as_ptr())
                    .unwrap_or(ptr::null())
            })
        })
    })
}

/// Generate Ed25519 key material JSON (private_pem, public_pem, public_b64url, public_jwk, ski).
#[no_mangle]
pub unsafe extern "C" fn idr_dp_generate_ed25519(out_json: *mut *mut c_char) -> c_int {
    dp_guarded!("idr_dp_generate_ed25519", IDR_DP_ERR_PANIC, {
        clear_error();
        if out_json.is_null() {
            set_error("null out_json");
            return -1;
        }
        match generate_ed25519_json() {
            Ok(json) => write_cstring(out_json, json),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// Build PKCS#10 CSR PEM for an existing private key + FQHN.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_build_csr(
    private_pem: *const c_char,
    fqhn: *const c_char,
    out_pem: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_build_csr", IDR_DP_ERR_PANIC, {
        clear_error();
        if private_pem.is_null() || fqhn.is_null() || out_pem.is_null() {
            set_error("null argument");
            return -1;
        }
        let pem = match CStr::from_ptr(private_pem).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("private_pem not utf8");
                return -2;
            }
        };
        let host = match CStr::from_ptr(fqhn).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("fqhn not utf8");
                return -2;
            }
        };
        match build_csr(pem, host) {
            Ok(csr) => write_cstring(out_pem, csr),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// Sign message bytes → base64url signature.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_sign(
    private_pem: *const c_char,
    msg: *const c_uchar,
    msg_len: usize,
    out_b64: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_sign", IDR_DP_ERR_PANIC, {
        clear_error();
        if private_pem.is_null() || out_b64.is_null() || (msg.is_null() && msg_len > 0) {
            set_error("null argument");
            return -1;
        }
        let pem = match CStr::from_ptr(private_pem).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("private_pem not utf8");
                return -2;
            }
        };
        let bytes = if msg_len == 0 {
            &[][..]
        } else {
            slice::from_raw_parts(msg, msg_len)
        };
        match sign(pem, bytes) {
            Ok(sig) => write_cstring(out_b64, sig),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// Sign JSON UTF-8 → base64url signature.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_sign_json(
    private_pem: *const c_char,
    json: *const c_char,
    out_b64: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_sign_json", IDR_DP_ERR_PANIC, {
        clear_error();
        if private_pem.is_null() || json.is_null() || out_b64.is_null() {
            set_error("null argument");
            return -1;
        }
        let pem = match CStr::from_ptr(private_pem).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("private_pem not utf8");
                return -2;
            }
        };
        let body = match CStr::from_ptr(json).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("json not utf8");
                return -2;
            }
        };
        match sign_json(pem, body) {
            Ok(sig) => write_cstring(out_b64, sig),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// SKI from public key base64url (`x`).
#[no_mangle]
pub unsafe extern "C" fn idr_dp_ski(
    public_b64url: *const c_char,
    out_ski: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_ski", IDR_DP_ERR_PANIC, {
        clear_error();
        if public_b64url.is_null() || out_ski.is_null() {
            set_error("null argument");
            return -1;
        }
        let x = match CStr::from_ptr(public_b64url).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("public_b64url not utf8");
                return -2;
            }
        };
        write_cstring(out_ski, ski(x))
    })
}

/// DNS-safe Target FQHN (`laptop--me@x.com` → `laptop--me-40x-2ecom.idr.to`).
#[no_mangle]
pub unsafe extern "C" fn idr_dp_dns_fqhn(fqhn: *const c_char, out: *mut *mut c_char) -> c_int {
    dp_guarded!("idr_dp_dns_fqhn", IDR_DP_ERR_PANIC, {
        fqhn_ffi(fqhn, out, idr_protocol::fqhn::dns_fqhn)
    })
}

/// Canonical DNS-safe Target FQHN; same as `idr_dp_dns_fqhn` (any spelling in).
#[no_mangle]
pub unsafe extern "C" fn idr_dp_canonical_fqhn(
    fqhn: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_canonical_fqhn", IDR_DP_ERR_PANIC, {
        fqhn_ffi(fqhn, out, idr_protocol::fqhn::canonicalize)
    })
}

unsafe fn fqhn_ffi(
    fqhn: *const c_char,
    out: *mut *mut c_char,
    f: fn(&str) -> idr_protocol::errors::Result<String>,
) -> c_int {
    clear_error();
    if fqhn.is_null() || out.is_null() {
        set_error("null argument");
        return -1;
    }
    let Ok(s) = CStr::from_ptr(fqhn).to_str() else {
        set_error("fqhn not utf8");
        return -2;
    };
    match f(s) {
        Ok(v) => write_cstring(out, v),
        Err(e) => {
            set_error(e.to_string());
            -3
        }
    }
}

/// Self-signed CA cert PEM from a CA private JWK (JSON) + common name (= CA SKI by convention).
#[no_mangle]
pub unsafe extern "C" fn idr_dp_ca_cert_pem_from_jwk(
    ca_private_jwk_json: *const c_char,
    common_name: *const c_char,
    out_pem: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_ca_cert_pem_from_jwk", IDR_DP_ERR_PANIC, {
        clear_error();
        if ca_private_jwk_json.is_null() || common_name.is_null() || out_pem.is_null() {
            set_error("null argument");
            return -1;
        }
        let jwk = match CStr::from_ptr(ca_private_jwk_json).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("ca_private_jwk_json not utf8");
                return -2;
            }
        };
        let cn = match CStr::from_ptr(common_name).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("common_name not utf8");
                return -2;
            }
        };
        match ca_cert_pem_from_jwk_json(jwk, cn) {
            Ok(pem) => write_cstring(out_pem, pem),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// Sign device CSR with admin CA private JWK → JSON `{leaf_pem, chain_pem}`.
/// `host` may be null.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_sign_csr(
    csr_pem: *const c_char,
    ca_private_jwk_json: *const c_char,
    issuer_ski: *const c_char,
    host: *const c_char,
    out_json: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_sign_csr", IDR_DP_ERR_PANIC, {
        clear_error();
        if csr_pem.is_null()
            || ca_private_jwk_json.is_null()
            || issuer_ski.is_null()
            || out_json.is_null()
        {
            set_error("null argument");
            return -1;
        }
        let csr = match CStr::from_ptr(csr_pem).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("csr_pem not utf8");
                return -2;
            }
        };
        let jwk = match CStr::from_ptr(ca_private_jwk_json).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("ca_private_jwk_json not utf8");
                return -2;
            }
        };
        let issuer = match CStr::from_ptr(issuer_ski).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_error("issuer_ski not utf8");
                return -2;
            }
        };
        let host_opt = if host.is_null() {
            None
        } else {
            match CStr::from_ptr(host).to_str() {
                Ok(s) => Some(s),
                Err(_) => {
                    set_error("host not utf8");
                    return -2;
                }
            }
        };
        match sign_csr_with_ca_jwk_json(csr, jwk, issuer, host_opt) {
            Ok(json) => write_cstring(out_json, json),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// Borrow a required UTF-8 C string argument; sets the last error on failure.
unsafe fn arg<'a>(p: *const c_char, name: &str) -> Result<&'a str, c_int> {
    if p.is_null() {
        set_error(format!("{name} is null"));
        return Err(-1);
    }
    CStr::from_ptr(p).to_str().map_err(|_| {
        set_error(format!("{name} not utf8"));
        -2
    })
}

/// Sign device CSR with a (zone or root) CA private JWK, appending the issuer's
/// real chain PEM (issuer cert, then parents to the root) → JSON
/// `{leaf_pem, chain_pem}`. `host` may be null.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_sign_csr_with_chain(
    csr_pem: *const c_char,
    ca_private_jwk_json: *const c_char,
    issuer_ski: *const c_char,
    issuer_chain_pem: *const c_char,
    host: *const c_char,
    out_json: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_sign_csr_with_chain", IDR_DP_ERR_PANIC, {
        clear_error();
        if out_json.is_null() {
            set_error("null argument");
            return -1;
        }
        let args = (|| {
            Ok::<_, c_int>((
                arg(csr_pem, "csr_pem")?,
                arg(ca_private_jwk_json, "ca_private_jwk_json")?,
                arg(issuer_ski, "issuer_ski")?,
                arg(issuer_chain_pem, "issuer_chain_pem")?,
                if host.is_null() {
                    None
                } else {
                    Some(arg(host, "host")?)
                },
            ))
        })();
        let (csr, jwk, issuer, chain, host) = match args {
            Ok(a) => a,
            Err(code) => return code,
        };
        match sign_csr_with_issuer_chain_json(csr, jwk, issuer, chain, host) {
            Ok(json) => write_cstring(out_json, json),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// Zone / subordinate CA cert PEM (CA, path length 0) for a child public JWK,
/// signed by the parent CA private JWK. CNs are SKIs by convention.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_sign_intermediate_ca(
    child_public_jwk_json: *const c_char,
    child_common_name: *const c_char,
    parent_private_jwk_json: *const c_char,
    parent_common_name: *const c_char,
    out_pem: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_sign_intermediate_ca", IDR_DP_ERR_PANIC, {
        clear_error();
        if out_pem.is_null() {
            set_error("null argument");
            return -1;
        }
        let args = (|| {
            Ok::<_, c_int>((
                arg(child_public_jwk_json, "child_public_jwk_json")?,
                arg(child_common_name, "child_common_name")?,
                arg(parent_private_jwk_json, "parent_private_jwk_json")?,
                arg(parent_common_name, "parent_common_name")?,
            ))
        })();
        let (child, child_cn, parent, parent_cn) = match args {
            Ok(a) => a,
            Err(code) => return code,
        };
        match sign_intermediate_ca_json(child, child_cn, parent, parent_cn) {
            Ok(pem) => write_cstring(out_pem, pem),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

/// Subordinate CA cert PEM with pathLenConstraint `path_len` (0..=2): a
/// device intermediate (2), a zone CA that signs sub-zones (1), a sub-zone (0).
#[no_mangle]
pub unsafe extern "C" fn idr_dp_sign_ca_path_len(
    child_public_jwk_json: *const c_char,
    child_common_name: *const c_char,
    parent_private_jwk_json: *const c_char,
    parent_common_name: *const c_char,
    path_len: c_int,
    out_pem: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_sign_ca_path_len", IDR_DP_ERR_PANIC, {
        clear_error();
        if out_pem.is_null() || !(0..=2).contains(&path_len) {
            set_error("bad argument");
            return -1;
        }
        let args = (|| {
            Ok::<_, c_int>((
                arg(child_public_jwk_json, "child_public_jwk_json")?,
                arg(child_common_name, "child_common_name")?,
                arg(parent_private_jwk_json, "parent_private_jwk_json")?,
                arg(parent_common_name, "parent_common_name")?,
            ))
        })();
        let (child, child_cn, parent, parent_cn) = match args {
            Ok(a) => a,
            Err(code) => return code,
        };
        match sign_ca_with_path_len_json(child, child_cn, parent, parent_cn, path_len as u8) {
            Ok(pem) => write_cstring(out_pem, pem),
            Err(e) => {
                set_error(e.to_string());
                -3
            }
        }
    })
}

// --- CA backup (ADR-0021) -------------------------------------------------------

/// Shared body of the CA backup exports. Errors are `code: detail` and never
/// contain key material.
unsafe fn ca_backup_call(
    out: *mut *mut c_char,
    run: impl FnOnce() -> Result<Result<String, idr_dp::CaBackupError>, c_int>,
) -> c_int {
    if out.is_null() {
        set_error("null argument");
        return -1;
    }
    match run() {
        Ok(Ok(s)) => write_cstring(out, s),
        Ok(Err(e)) => {
            set_error(e.to_string());
            -3
        }
        Err(code) => code,
    }
}

/// Encrypt this machine's CAs. `request_json` = `{local:{adminCa,zoneCas},
/// entityId, package, createdAt}`; `out_file` = the `.idrca` file text.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_ca_backup_export(
    request_json: *const c_char,
    password: *const c_char,
    out_file: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_ca_backup_export", IDR_DP_ERR_PANIC, {
        clear_error();
        ca_backup_call(out_file, || {
            Ok(idr_dp::export_backup_json(
                arg(request_json, "request_json")?,
                arg(password, "password")?,
            ))
        })
    })
}

/// Plaintext header of a backup file (no password): `{entityId, package,
/// createdAt, authorities:[{role, ski, zone}]}`.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_ca_backup_inspect(
    file: *const c_char,
    out_json: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_ca_backup_inspect", IDR_DP_ERR_PANIC, {
        clear_error();
        ca_backup_call(out_json, || {
            Ok(idr_dp::inspect_backup_json(arg(file, "file")?))
        })
    })
}

/// Decrypt and validate a backup against server evidence and local context;
/// `out_json` = `{adminCa, zoneCas}` to store. Nothing is returned on failure.
#[no_mangle]
pub unsafe extern "C" fn idr_dp_ca_backup_restore(
    file: *const c_char,
    password: *const c_char,
    evidence_json: *const c_char,
    context_json: *const c_char,
    out_json: *mut *mut c_char,
) -> c_int {
    dp_guarded!("idr_dp_ca_backup_restore", IDR_DP_ERR_PANIC, {
        clear_error();
        ca_backup_call(out_json, || {
            Ok(idr_dp::restore_backup_json(
                arg(file, "file")?,
                arg(password, "password")?,
                arg(evidence_json, "evidence_json")?,
                arg(context_json, "context_json")?,
            ))
        })
    })
}
