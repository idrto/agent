//! Ed25519 / CSR helpers for Target SDK (`IdrCrypto` shape).

use dp_rust_mtls::{
    build_csr_from_private_pem, ca_cert_pem_from_private_jwk, generate_ed25519,
    sign_client_cert_from_csr, sign_intermediate_ca, sign_json_b64url, sign_message_b64url,
    ski_from_csr_pem, ski_from_public_b64url, GeneratedEd25519, MtlsError,
    SignClientCertFromCsrParams, SignIntermediateCaParams,
};
use idr_telemetry::Secret;
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DpCryptoError {
    #[error(transparent)]
    Mtls(#[from] MtlsError),
    #[error("json: {0}")]
    Json(String),
}

/// PEM + JWK key material matching Dart `Ed25519KeyMaterial`.
#[derive(Debug, Clone, Serialize)]
pub struct Ed25519KeyMaterialJson {
    pub private_pem: Secret<String>,
    pub public_pem: String,
    pub public_b64url: String,
    pub public_jwk: serde_json::Value,
    pub ski: String,
}

impl From<GeneratedEd25519> for Ed25519KeyMaterialJson {
    fn from(g: GeneratedEd25519) -> Self {
        Self {
            private_pem: g.private_pem.into(),
            public_pem: g.public_pem,
            public_b64url: g.public_b64url,
            public_jwk: g.public_jwk,
            ski: g.ski,
        }
    }
}

/// Issued leaf + chain PEMs from CSR signing.
#[derive(Debug, Clone, Serialize)]
pub struct SignedLeafJson {
    pub leaf_pem: String,
    pub chain_pem: String,
}

pub fn generate_ed25519_material() -> Result<Ed25519KeyMaterialJson, DpCryptoError> {
    Ok(generate_ed25519()?.into())
}

pub fn build_csr(private_pem: &str, fqhn: &str) -> Result<String, DpCryptoError> {
    Ok(build_csr_from_private_pem(private_pem, fqhn)?)
}

pub fn sign(private_pem: &str, message: &[u8]) -> Result<String, DpCryptoError> {
    Ok(sign_message_b64url(private_pem, message)?)
}

pub fn sign_json(private_pem: &str, json: &str) -> Result<String, DpCryptoError> {
    Ok(sign_json_b64url(private_pem, json)?)
}

pub fn ski(public_b64url: &str) -> String {
    ski_from_public_b64url(public_b64url)
}

pub fn generate_ed25519_json() -> Result<String, DpCryptoError> {
    let mat = generate_ed25519_material()?;
    serde_json::to_string(&mat).map_err(|e| DpCryptoError::Json(e.to_string()))
}

fn parse_jwk(json: &str) -> Result<serde_json::Value, DpCryptoError> {
    serde_json::from_str(json).map_err(|e| DpCryptoError::Json(e.to_string()))
}

/// Sign CSR with CA private JWK. Re-derives CA cert using common_name (= issuer_ski by convention).
pub fn sign_csr_with_ca_jwk(
    csr_pem: &str,
    ca_private_jwk_json: &str,
    issuer_ski: &str,
    host: Option<&str>,
) -> Result<SignedLeafJson, DpCryptoError> {
    let ca_cert_pem = ca_cert_pem_from_private_jwk(&parse_jwk(ca_private_jwk_json)?, issuer_ski)?;
    sign_csr_with_issuer_chain(csr_pem, ca_private_jwk_json, issuer_ski, &ca_cert_pem, host)
}

/// Sign CSR with a (possibly subordinate) CA key, appending the issuer's real
/// chain (`issuer_chain_pem` = issuer cert, then its parents up to the root).
pub fn sign_csr_with_issuer_chain(
    csr_pem: &str,
    ca_private_jwk_json: &str,
    issuer_ski: &str,
    issuer_chain_pem: &str,
    host: Option<&str>,
) -> Result<SignedLeafJson, DpCryptoError> {
    let ca_private_jwk = parse_jwk(ca_private_jwk_json)?;
    let leaf_ski = ski_from_csr_pem(csr_pem)?;
    let signed = sign_client_cert_from_csr(SignClientCertFromCsrParams {
        csr_pem,
        ca_cert_pem: issuer_chain_pem,
        ca_private_jwk: &ca_private_jwk,
        ca_common_name: issuer_ski,
        ski: &leaf_ski,
        host,
        not_after_days: None,
    })?;
    Ok(SignedLeafJson {
        leaf_pem: signed.leaf_pem,
        chain_pem: signed.chain_pem,
    })
}

pub fn sign_csr_with_issuer_chain_json(
    csr_pem: &str,
    ca_private_jwk_json: &str,
    issuer_ski: &str,
    issuer_chain_pem: &str,
    host: Option<&str>,
) -> Result<String, DpCryptoError> {
    let signed = sign_csr_with_issuer_chain(
        csr_pem,
        ca_private_jwk_json,
        issuer_ski,
        issuer_chain_pem,
        host,
    )?;
    serde_json::to_string(&signed).map_err(|e| DpCryptoError::Json(e.to_string()))
}

/// Zone / subordinate CA cert PEM for `child_public_jwk_json`, signed by the
/// parent CA key. CNs are SKIs by convention.
pub fn sign_intermediate_ca_json(
    child_public_jwk_json: &str,
    child_common_name: &str,
    parent_private_jwk_json: &str,
    parent_common_name: &str,
) -> Result<String, DpCryptoError> {
    sign_ca_with_path_len_json(
        child_public_jwk_json,
        child_common_name,
        parent_private_jwk_json,
        parent_common_name,
        0,
    )
}

/// Like [`sign_intermediate_ca_json`] with an explicit pathLenConstraint:
/// 2 for a device intermediate (R1/R2), 1 for a zone CA that may sign its
/// sub-zones, 0 for a sub-zone CA. At most 2 (the V1 hierarchy depth).
pub fn sign_ca_with_path_len_json(
    child_public_jwk_json: &str,
    child_common_name: &str,
    parent_private_jwk_json: &str,
    parent_common_name: &str,
    path_len: u8,
) -> Result<String, DpCryptoError> {
    if path_len > 2 {
        return Err(DpCryptoError::Json("path length above 2".into()));
    }
    Ok(sign_intermediate_ca(SignIntermediateCaParams {
        child_public_jwk: &parse_jwk(child_public_jwk_json)?,
        child_common_name,
        parent_private_jwk: &parse_jwk(parent_private_jwk_json)?,
        parent_common_name,
        not_after_days: None,
        path_len: Some(path_len),
    })?)
}

/// Rebuild the self-signed CA cert PEM from a stored CA private JWK (JSON) + CN.
pub fn ca_cert_pem_from_jwk_json(
    ca_private_jwk_json: &str,
    common_name: &str,
) -> Result<String, DpCryptoError> {
    let jwk: serde_json::Value = serde_json::from_str(ca_private_jwk_json)
        .map_err(|e| DpCryptoError::Json(e.to_string()))?;
    Ok(ca_cert_pem_from_private_jwk(&jwk, common_name)?)
}

pub fn sign_csr_with_ca_jwk_json(
    csr_pem: &str,
    ca_private_jwk_json: &str,
    issuer_ski: &str,
    host: Option<&str>,
) -> Result<String, DpCryptoError> {
    let signed = sign_csr_with_ca_jwk(csr_pem, ca_private_jwk_json, issuer_ski, host)?;
    serde_json::to_string(&signed).map_err(|e| DpCryptoError::Json(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dp_rust_mtls::create_self_signed_ca;

    #[test]
    fn keygen_csr_ski_sign_roundtrip() {
        let mat = generate_ed25519_material().expect("keygen");
        assert!(mat.private_pem.expose().contains("PRIVATE KEY"));
        assert!(!mat.public_b64url.is_empty());
        assert_eq!(ski(&mat.public_b64url), mat.ski);
        let csr = build_csr(&mat.private_pem.expose(), "smoke.test.idrto.local").expect("csr");
        assert!(csr.contains("CERTIFICATE REQUEST"));
        let sig = sign(&mat.private_pem.expose(), b"hello").expect("sign");
        assert!(!sig.is_empty());
        let sig_j = sign_json(&mat.private_pem.expose(), r#"{"a":1}"#).expect("sign_json");
        assert!(!sig_j.is_empty());
    }

    #[test]
    fn sign_csr_with_ca_jwk_issues_leaf_and_chain() {
        let ca = create_self_signed_ca("unused-cn").expect("ca");
        let mat = generate_ed25519_material().expect("device");
        let csr = build_csr(&mat.private_pem.expose(), "device--acme.example").expect("csr");
        let jwk = serde_json::to_string(&ca.private_jwk).expect("jwk json");
        // Helper re-derives CA with common_name = issuer_ski.
        let signed = sign_csr_with_ca_jwk(&csr, &jwk, &ca.ski, Some("device--acme.example"))
            .expect("sign_csr");
        assert!(signed.leaf_pem.contains("BEGIN CERTIFICATE"));
        assert!(signed.chain_pem.contains(&signed.leaf_pem.trim()));
        assert!(signed.chain_pem.contains("BEGIN CERTIFICATE"));
        let json = sign_csr_with_ca_jwk_json(&csr, &jwk, &ca.ski, None).expect("json");
        assert!(json.contains("leaf_pem"));
        assert!(json.contains("chain_pem"));
    }

    #[test]
    fn zone_ca_and_member_leaf_chain_to_root_via_json_api() {
        use dp_rust_mtls::verify_ed25519_cert_against_issuer;

        // Root as kickstart builds it: CN = root SKI.
        let root_key = dp_rust_mtls::generate_ed25519().expect("root key");
        let root_jwk = serde_json::to_string(&root_key.private_jwk).unwrap();
        let root_pem = ca_cert_pem_from_jwk_json(&root_jwk, &root_key.ski).expect("root cert");

        let zone = dp_rust_mtls::generate_ed25519().expect("zone key");
        let zone_pem = sign_intermediate_ca_json(
            &serde_json::to_string(&zone.public_jwk).unwrap(),
            &zone.ski,
            &root_jwk,
            &root_key.ski,
        )
        .expect("zone cert");
        assert!(verify_ed25519_cert_against_issuer(&zone_pem, &root_pem).unwrap());

        let member = generate_ed25519_material().expect("member");
        let csr = build_csr(&member.private_pem.expose(), "laptop--a@acme.com").expect("csr");
        let chain = format!("{zone_pem}{root_pem}");
        let json = sign_csr_with_issuer_chain_json(
            &csr,
            &serde_json::to_string(&zone.private_jwk).unwrap(),
            &zone.ski,
            &chain,
            Some("laptop--a@acme.com"),
        )
        .expect("member leaf");
        let leaf: serde_json::Value = serde_json::from_str(&json).unwrap();
        let leaf_pem = leaf["leaf_pem"].as_str().unwrap();
        assert!(verify_ed25519_cert_against_issuer(leaf_pem, &zone_pem).unwrap());
        assert!(leaf["chain_pem"]
            .as_str()
            .unwrap()
            .contains(root_pem.trim()));
    }

    /// pathLenConstraint of a CA cert PEM (BasicConstraints `cA TRUE, n`).
    fn path_len(pem: &str) -> Option<u8> {
        use base64::Engine;
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        der.windows(8)
            .find(|w| w[..7] == [0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01])
            .map(|w| w[7])
    }

    /// V1 hierarchy (ADR-0021 addendum / Enterprise V1 §4): root → device
    /// intermediate R1 (2) → zone CA (1) → sub-zone CA (0) → leaf, each
    /// signed by its parent and nothing deeper than 2.
    #[test]
    fn v1_hierarchy_device_intermediate_zone_subzone_leaf() {
        use dp_rust_mtls::verify_ed25519_cert_against_issuer;
        let jwk = |v: &serde_json::Value| serde_json::to_string(v).unwrap();
        let root = dp_rust_mtls::generate_ed25519().unwrap();
        let root_pem = ca_cert_pem_from_jwk_json(&jwk(&root.private_jwk), &root.ski).unwrap();
        let mut parent = (jwk(&root.private_jwk), root.ski.clone(), root_pem.clone());
        let mut chain = vec![root_pem.clone()];
        let mut levels = vec![
            serde_json::json!({"ski": root.ski, "publicJwk": root.public_jwk, "certPem": root_pem}),
        ];
        for want in [2u8, 1, 0] {
            let k = dp_rust_mtls::generate_ed25519().unwrap();
            let pem =
                sign_ca_with_path_len_json(&jwk(&k.public_jwk), &k.ski, &parent.0, &parent.1, want)
                    .unwrap();
            assert!(verify_ed25519_cert_against_issuer(&pem, &parent.2).unwrap());
            assert_eq!(path_len(&pem), Some(want));
            chain.insert(0, pem.clone());
            levels
                .push(serde_json::json!({"ski": k.ski, "publicJwk": k.public_jwk, "certPem": pem}));
            parent = (jwk(&k.private_jwk), k.ski.clone(), pem);
        }
        // The sub-zone CA signs a leaf whose chain runs to the root.
        let member = generate_ed25519_material().unwrap();
        let csr = build_csr(&member.private_pem.expose(), "m2.game.fin--acme").unwrap();
        let leaf =
            sign_csr_with_issuer_chain(&csr, &parent.0, &parent.1, &chain.concat(), None).unwrap();
        assert!(verify_ed25519_cert_against_issuer(&leaf.leaf_pem, &parent.2).unwrap());
        assert!(leaf.chain_pem.contains(root_pem.trim()));
        // Billing's CA-chain tests use real certs from here (public parts only).
        if let Ok(out) = std::env::var("IDR_WRITE_CA_HIERARCHY") {
            let fixture = serde_json::json!({
                "_note": "Test-only V1 CA hierarchy from idr-dp v1_hierarchy_device_intermediate_zone_subzone_leaf (IDR_WRITE_CA_HIERARCHY=<path>).",
                "root": levels[0], "device": levels[1], "zone": levels[2], "subzone": levels[3],
                "subzoneSignedLeafPem": leaf.leaf_pem,
            });
            std::fs::write(out, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
        }
        // Deeper than the V1 hierarchy is refused.
        let k = dp_rust_mtls::generate_ed25519().unwrap();
        assert!(
            sign_ca_with_path_len_json(&jwk(&k.public_jwk), &k.ski, &parent.0, &parent.1, 3)
                .is_err()
        );
        // The default stays a leaf-only CA.
        let z = sign_intermediate_ca_json(
            &jwk(&k.public_jwk),
            &k.ski,
            &jwk(&root.private_jwk),
            &root.ski,
        )
        .unwrap();
        assert_eq!(path_len(&z), Some(0));
    }
}
