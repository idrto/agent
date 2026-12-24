//! Target FQHN identity. The one canonical form is the **DNS-safe** name
//! (`laptop--me-40gmail-2ecom.idr.to`, `laptop.fin--acme.idr.to`): it is what
//! Presence indexes, what SNI/Host carry, what certificates name and what
//! people see. Lookups compare canonical strings.
//!
//! Two entry points, chosen by the caller, never by guessing:
//! - [`from_parts`]: **raw** host path + entity (an email, or an org slug) →
//!   canonical. The only place raw values are encoded.
//! - [`parse_dns`]: a name that is **already DNS-safe** (wire, DNS, SNI,
//!   certificates, config written by this code) → canonical.
//!
//! [`canonicalize`] (product input) picks between them by grammar: a string a
//! DNS name cannot hold (`@`, `_`) is raw; anything in DNS grammar is DNS.
//!
//! Encoding (DEF, `dns-encoded-format`): the raw `host--entity` keeps its
//! spelling when it is already a DNS name (`laptop.fin--acme`,
//! `laptop--acme.com`) and no component would read back as a *different*
//! valid value; otherwise every component is DEF-encoded
//! (`laptop--me@x.com` → `laptop--me-40x-2ecom`). Only the read-back
//! condition is new: every name that resolved before keeps its spelling, and
//! `acme-148092`, `acme-40`, `web-01` now resolve as themselves.
//!
//! Reading is per component: valid DEF for a valid value → that value, else
//! the spelling itself. The mapping is injective (every canonical name reads
//! back as exactly its parts) and no spelling resolves to another entity.

use crate::errors::{ProtocolError, Result};

const IDR_TO_SUFFIX: &str = ".idr.to";

fn invalid(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::InvalidFqhn(msg.into())
}

/// Raw host path (`laptop`, `laptop.fin`) + raw entity (`me@gmail.com`,
/// `acme`, `acme.com`) → canonical DNS-safe FQHN. Never pass an encoded name.
pub fn from_parts(host_path: &str, entity: &str) -> Result<String> {
    let host = host_path.trim().to_ascii_lowercase();
    let entity = entity.trim().to_ascii_lowercase();
    validate_raw_host(&host)?;
    validate_raw_entity(&entity)?;
    let body = format!("{host}--{entity}");
    let fqhn = if keeps_spelling(&host, &entity) {
        format!("{body}{IDR_TO_SUFFIX}")
    } else {
        format!("{}{IDR_TO_SUFFIX}", dns_encoded_format::encode_body(&body))
    };
    validate_dns_labels(&fqhn)?;
    Ok(fqhn)
}

/// An already DNS-safe name → canonical. Classic dotted names (no `--`) are
/// returned lowercased. Another valid spelling of the same parts (the full
/// DEF form `my-2dlaptop--acme` of `my-laptop--acme`) maps to the canonical.
pub fn parse_dns(fqhn: &str) -> Result<String> {
    let name = basic_clean(fqhn)?;
    if !is_dns_grammar(&name) {
        return Err(invalid(format!("not a DNS name: {name}")));
    }
    let Some((host_enc, entity_enc)) = split_locator(&name) else {
        validate_dns_labels(&name)?;
        return Ok(name);
    };
    let (host, entity) = decode_parts(host_enc, entity_enc)?;
    from_parts(&host, &entity)
}

/// Product input (CLI argument, config, API field): a name with characters a
/// DNS name cannot hold (`@`, `_`; uppercase is folded) is the raw
/// `host--entity` form and is encoded; any other name is DNS-safe already.
pub fn canonicalize(fqhn: &str) -> Result<String> {
    let name = basic_clean(fqhn)?;
    if is_dns_grammar(&name) {
        return parse_dns(&name);
    }
    let body = name.strip_suffix(IDR_TO_SUFFIX).unwrap_or(&name);
    let (host, entity) = body
        .split_once("--")
        .ok_or_else(|| invalid(format!("not a DNS name: {name}")))?;
    from_parts(host, entity)
}

/// Same as [`canonicalize`]; kept for callers that ask for "the DNS-safe name".
pub fn dns_fqhn(fqhn: &str) -> Result<String> {
    canonicalize(fqhn)
}

/// Canonical name → raw `(host_path, entity)`, for display or for calls that
/// need the raw entity. Exact: canonical names read back uniquely.
pub fn parts(fqhn: &str) -> Result<(String, String)> {
    let canonical = canonicalize(fqhn)?;
    let (host_enc, entity_enc) =
        split_locator(&canonical).ok_or_else(|| invalid("not a host--entity name"))?;
    decode_parts(host_enc, entity_enc)
}

/// The human form `laptop--me@gmail.com.idr.to` of a name.
pub fn logical(fqhn: &str) -> Result<String> {
    match parts(fqhn) {
        Ok((host, entity)) => Ok(format!("{host}--{entity}{IDR_TO_SUFFIX}")),
        Err(_) => canonicalize(fqhn),
    }
}

/// SHA-256 of the Presence placement key, unchanged for every name that
/// resolved before: a kept name hashes as it is; an encoded name hashes as its
/// DEF body with the `.idr.to` suffix encoded too.
pub fn fqhn_digest(fqhn: &str) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let canonical = canonicalize(fqhn)?;
    let encoded = parts(&canonical).is_ok_and(|(h, e)| !keeps_spelling(&h, &e));
    let key = match canonical.strip_suffix(IDR_TO_SUFFIX) {
        Some(body) if encoded => {
            format!(
                "{body}{}",
                dns_encoded_format::encode_component(IDR_TO_SUFFIX)
            )
        }
        _ => canonical,
    };
    Ok(Sha256::digest(key.as_bytes()).into())
}

/// The raw name is already a DNS name and every component reads back as itself.
fn keeps_spelling(host: &str, entity: &str) -> bool {
    let dns = |s: &str| s.split('.').all(|l| validate_raw_label(l).is_ok());
    dns(host)
        && dns(entity)
        && read_host(host).is_ok_and(|h| h == host)
        && read_entity(entity).is_ok_and(|e| e == entity)
}

fn is_dns_grammar(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn basic_clean(fqhn: &str) -> Result<String> {
    let trimmed = fqhn.trim();
    if trimmed.is_empty() {
        return Err(invalid("empty"));
    }
    if trimmed.contains("://") || trimmed.contains('/') {
        return Err(invalid("must not include scheme or path"));
    }
    if trimmed.contains(':') {
        return Err(invalid("must not include port"));
    }
    let mut name = trimmed.to_ascii_lowercase();
    if name.ends_with('.') {
        name.pop();
    }
    if name.is_empty() {
        return Err(invalid("empty after canonicalization"));
    }
    Ok(name)
}

/// `host--entity[.idr.to]` → `(host, entity)` (encoded halves).
fn split_locator(name: &str) -> Option<(&str, &str)> {
    let body = name.strip_suffix(IDR_TO_SUFFIX).unwrap_or(name);
    let (host, entity) = body.split_once("--")?;
    Some((host, entity))
}

fn decode_parts(host_enc: &str, entity_enc: &str) -> Result<(String, String)> {
    if host_enc.is_empty() || entity_enc.is_empty() || entity_enc.contains("--") {
        return Err(invalid("invalid host--entity"));
    }
    Ok((read_host(host_enc)?, read_entity(entity_enc)?))
}

/// One component: valid DEF for a valid value → that value; else the
/// spelling itself when that is a valid value (a name kept as typed).
fn read_component(enc: &str, valid: impl Fn(&str) -> bool) -> Result<String> {
    match dns_encoded_format::decode_component(enc) {
        Ok(raw) if valid(&raw) => Ok(raw),
        _ if valid(enc) => Ok(enc.to_string()),
        _ => Err(invalid(format!("invalid name component: {enc}"))),
    }
}

fn read_host(enc: &str) -> Result<String> {
    read_component(enc, |s| validate_raw_host(s).is_ok())
}

fn read_entity(enc: &str) -> Result<String> {
    read_component(enc, |s| validate_raw_entity(s).is_ok())
}

/// Host path: dot-separated host/zone labels.
fn validate_raw_host(host: &str) -> Result<()> {
    if host.split('.').all(|l| validate_raw_label(l).is_ok()) {
        Ok(())
    } else {
        Err(invalid(format!("invalid host: {host}")))
    }
}

/// Host or zone label: `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, no `--`, ≤ 63.
fn validate_raw_label(label: &str) -> std::result::Result<(), ()> {
    let ok = !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
        && !label.contains("--");
    ok.then_some(()).ok_or(())
}

/// Email (`local@domain`) or org slug: dot-separated labels
/// `[a-z0-9]([a-z0-9_-]*[a-z0-9])?` (string slugs and domain-name slugs).
fn validate_raw_entity(entity: &str) -> Result<()> {
    let bad = || invalid(format!("invalid entity: {entity}"));
    if entity.is_empty() || entity.len() > 254 || entity.contains("--") {
        return Err(bad());
    }
    let label = |l: &str, extra: &[u8]| {
        let b = l.as_bytes();
        let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        !b.is_empty()
            && b.len() <= 63
            && edge(b[0])
            && edge(b[b.len() - 1])
            && b.iter()
                .all(|&c| edge(c) || c == b'-' || extra.contains(&c))
    };
    let ok = match entity.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && local
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._%+-".contains(&c))
                && domain.split('.').all(|l| label(l, b""))
        }
        None => entity.split('.').all(|l| label(l, b"_")),
    };
    ok.then_some(()).ok_or_else(bad)
}

fn validate_dns_labels(fqhn: &str) -> Result<()> {
    if fqhn.len() > 253 {
        return Err(invalid("name longer than 253"));
    }
    for label in fqhn.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid(format!("invalid label: {label}")));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(invalid(format!("invalid chars in {label}")));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid(format!("invalid label edges: {label}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> String {
        canonicalize(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn round_trip(host: &str, entity: &str, want: &str) {
        assert_eq!(from_parts(host, entity).unwrap(), want, "{host}--{entity}");
        assert_eq!(parse_dns(want).unwrap(), want, "{want} idempotent");
        assert_eq!(ok(want), want, "{want} canonicalize");
        assert_eq!(parts(want).unwrap(), (host.into(), entity.into()), "{want}");
    }

    #[test]
    fn escape_like_slugs_round_trip() {
        for (slug, kept) in [
            ("acme-40", true),
            ("acme-2e", true),
            ("acme-2d", true),
            ("acme-148092", true),
            ("a-40-2e-2d", true),
            ("my-acme", true),
            ("acme-corp", true),
            ("acme.com", true),
            // Spellings DEF reads as a different valid value are encoded.
            ("acme-2d40", false),
            ("a-2db", false),
            ("x-40y-2ecom", false),
            ("sp_tenant", false),
        ] {
            for host in ["hq", "m2.game.fin"] {
                let want = if kept {
                    format!("{host}--{slug}.idr.to")
                } else {
                    format!(
                        "{}.idr.to",
                        dns_encoded_format::encode_body(&format!("{host}--{slug}"))
                    )
                };
                round_trip(host, slug, &want);
            }
        }
        assert_eq!(
            from_parts("hq", "acme-2d40").unwrap(),
            "hq--acme-2d2d40.idr.to"
        );
        assert_eq!(
            from_parts("hq", "x-40y-2ecom").unwrap(),
            "hq--x-2d40y-2d2ecom.idr.to"
        );
        assert_eq!(
            from_parts("m2.game.fin", "a-2db").unwrap(),
            "m2-2egame-2efin--a-2d2db.idr.to"
        );
        // A dotted host never reads as DEF (`.` is not DEF), so it keeps its spelling.
        round_trip("web-01.a-2db", "acme-40", "web-01.a-2db--acme-40.idr.to");
        round_trip("web-01", "acme", "web-01--acme.idr.to");
    }

    #[test]
    fn distinct_raw_entities_never_share_a_name() {
        let names = [
            from_parts("hq", "acme-40").unwrap(),
            from_parts("hq", "acme-2d40").unwrap(),
            from_parts("hq", "acme@x.io").unwrap(),
            from_parts("hq", "x-40y-2ecom").unwrap(),
            from_parts("hq", "x@y.com").unwrap(),
            from_parts("h", "a").unwrap(),
            from_parts("a-b", "acme").unwrap(),
            from_parts("a-2db", "acme").unwrap(),
            from_parts("hq", "acme.com").unwrap(),
            from_parts("hq", "acme-2ecom").unwrap(),
        ];
        let set: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(set.len(), names.len(), "{names:?}");
    }

    #[test]
    fn spellings_never_change_entity() {
        // `-40` alone is not a valid entity (`acme@`): the slug itself.
        assert_eq!(ok("hq--acme-40"), "hq--acme-40.idr.to");
        assert_eq!(parts("hq--acme-40.idr.to").unwrap().1, "acme-40");
        // Raw input with a non-DNS character is encoded, never misread.
        assert_eq!(ok("hq--sp_tenant"), "hq--sp-5ftenant.idr.to");
        assert!(canonicalize("hq--acme@").is_err());
        assert!(canonicalize("hq--a--b").is_err());
        assert!(canonicalize("--acme").is_err());
    }

    #[test]
    fn already_encoded_is_not_encoded_twice() {
        let personal = "laptop--muzamiltest9-40gmail-2ecom.idr.to";
        assert_eq!(ok(personal), personal);
        assert_eq!(ok(&ok(personal)), personal);
        assert_eq!(ok("hq--acme-2d2d40.idr.to"), "hq--acme-2d2d40.idr.to");
        // Another valid spelling of the same parts names the same Target
        // (custom-domain CNAME targets use the full DEF spelling).
        assert_eq!(ok("my-2dlaptop--acme.idr.to"), "my-laptop--acme.idr.to");
        assert_eq!(ok("hq--acme-2d148092.idr.to"), "hq--acme-148092.idr.to");
    }

    #[test]
    fn personal_email_entities() {
        assert_eq!(
            ok("laptop67--muzamiltest9@gmail.com"),
            "laptop67--muzamiltest9-40gmail-2ecom.idr.to"
        );
        round_trip(
            "ollama-box",
            "syed.m.shah8989@gmail.com",
            "ollama-2dbox--syed-2em-2eshah8989-40gmail-2ecom.idr.to",
        );
        assert_eq!(
            logical("laptop--me-40gmail-2ecom.idr.to").unwrap(),
            "laptop--me@gmail.com.idr.to"
        );
    }

    #[test]
    fn enterprise_and_sp_slugs_root_and_zones() {
        assert_eq!(ok("laptop--acme"), "laptop--acme.idr.to");
        assert_eq!(ok("Laptop.FIN--Acme.idr.to."), "laptop.fin--acme.idr.to");
        round_trip("m2.game.fin", "acme", "m2.game.fin--acme.idr.to");
        round_trip("ollama-box", "sp-tenant", "ollama-box--sp-tenant.idr.to");
        assert!(
            from_parts("a--b", "acme").is_err(),
            "no `--` inside a label"
        );
        assert!(from_parts("laptop", "a--b").is_err());
    }

    #[test]
    fn classic_names_and_bad_input() {
        assert_eq!(ok("Device-01.Example.IDR.to."), "device-01.example.idr.to");
        assert!(canonicalize("https://bad.example").is_err());
        assert!(canonicalize("host:443").is_err());
        assert!(canonicalize("").is_err());
    }

    #[test]
    fn placement_digest_unchanged_for_names_that_resolved_before() {
        use sha2::{Digest, Sha256};
        let sha = |s: &str| -> [u8; 32] { Sha256::digest(s.as_bytes()).into() };
        assert_eq!(
            fqhn_digest("laptop67--muzamiltest9@gmail.com").unwrap(),
            sha("laptop67--muzamiltest9-40gmail-2ecom-2eidr-2eto")
        );
        assert_eq!(
            fqhn_digest("laptop--muzamiltest9-40gmail-2ecom.idr.to").unwrap(),
            fqhn_digest("laptop--muzamiltest9@gmail.com").unwrap()
        );
        assert_eq!(
            fqhn_digest("laptop.fin--acme").unwrap(),
            sha("laptop.fin--acme.idr.to")
        );
        assert_eq!(
            fqhn_digest("laptop--acme.com").unwrap(),
            sha("laptop--acme.com.idr.to")
        );
        assert_eq!(
            fqhn_digest("device-01.example.idr.to").unwrap(),
            sha("device-01.example.idr.to")
        );
    }
}
