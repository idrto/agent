//! Per-stream enforcement of the Source policy Presence verified and signed.
//!
//! The policy rides in the Presence-signed offer (`source.policy`), which the
//! Target already verified, so no billing call happens here. Its
//! `allowed_services` name **permanent service IDs** (`[[services]].id`),
//! never service names: a renamed service keeps its grants, and a deleted
//! service re-added under the same name starts with none.

use idr_protocol::webrtc_signaling::SourcePolicy;

/// Whether a stream to the service with permanent ID `id` may open. `require`
/// is `[webrtc.policy].require_source_policy`: Sources without a verified
/// policy are refused. A policy allows the service when it lists its ID or
/// `"*"`; `"!<id>"` is an explicit deny that wins over `"*"`. A service
/// without an ID (built-in) is reachable only through `"*"`.
pub fn service_allowed(
    policy: Option<&SourcePolicy>,
    require: bool,
    id: Option<&str>,
) -> Result<(), &'static str> {
    let id = id.filter(|s| !s.is_empty());
    match policy {
        None if require => Err("this Target only serves verified, enrolled Sources"),
        None => Ok(()),
        Some(p) if id.is_some() && p.allowed_services.iter().any(|s| s.strip_prefix('!') == id) => {
            Err("service denied for this Source")
        }
        Some(p)
            if p.allowed_services
                .iter()
                .any(|s| s == "*" || (id.is_some() && Some(s.as_str()) == id)) =>
        {
            Ok(())
        }
        Some(_) => Err("service not allowed for this Source"),
    }
}

/// The catalog items a Source may see (same rule as opening).
pub fn visible<T>(
    policy: Option<&SourcePolicy>,
    require: bool,
    items: Vec<T>,
    id: impl Fn(&T) -> Option<&str>,
) -> Vec<T> {
    items
        .into_iter()
        .filter(|item| service_allowed(policy, require, id(item)).is_ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(services: &[&str]) -> SourcePolicy {
        SourcePolicy {
            ski: "member".into(),
            zone: Some("zone-a".into()),
            allowed_services: services.iter().map(|s| s.to_string()).collect(),
            policy_version: 2,
        }
    }

    #[test]
    fn zone_policy_allows_only_its_services() {
        let p = zone(&["ollama"]);
        assert!(service_allowed(Some(&p), true, Some("ollama")).is_ok());
        assert!(service_allowed(Some(&p), true, Some("lmstudio")).is_err());
        assert!(
            service_allowed(Some(&p), false, Some("lmstudio")).is_err(),
            "a policy always applies"
        );
        assert!(
            service_allowed(Some(&p), true, Some("http")).is_err(),
            "passthrough is a service too"
        );
        assert!(service_allowed(Some(&zone(&["*"])), true, Some("anything")).is_ok());
    }

    #[test]
    fn explicit_denies_win_over_all() {
        let p = zone(&["*", "!ssh"]);
        assert!(service_allowed(Some(&p), true, Some("ollama")).is_ok());
        assert!(service_allowed(Some(&p), true, Some("future-service")).is_ok());
        assert!(service_allowed(Some(&p), true, Some("ssh")).is_err());
        assert!(service_allowed(Some(&zone(&[])), true, Some("ollama")).is_err());
    }

    #[test]
    fn unverified_sources_depend_on_require_source_policy() {
        assert!(service_allowed(None, false, Some("ollama")).is_ok());
        assert!(service_allowed(None, true, Some("ollama")).is_err());
    }

    /// U-56 (Target side): every (policy, require, service) combination.
    #[test]
    fn u56_truth_table() {
        let cases: &[(Option<&[&str]>, bool, &str, bool)] = &[
            (None, false, "ssh", true),
            (None, true, "ssh", false),
            (Some(&[]), false, "ssh", false),
            (Some(&["ssh"]), true, "ssh", true),
            (Some(&["ssh"]), true, "postgresql", false),
            (Some(&["*"]), true, "postgresql", true),
            (Some(&["*", "!postgresql"]), true, "postgresql", false),
            (Some(&["*", "!postgresql"]), true, "ssh", true),
            (Some(&["!postgresql"]), true, "ssh", false),
            (Some(&["ssh", "!ssh"]), true, "ssh", false),
            (Some(&["ssh"]), true, "", false),
            (Some(&["ssh"]), true, "SSH", false),
        ];
        for (services, require, service, ok) in cases {
            let p = services.map(zone);
            assert_eq!(
                service_allowed(p.as_ref(), *require, Some(service)).is_ok(),
                *ok,
                "{services:?} require={require} service={service:?}"
            );
        }
    }

    #[test]
    fn catalog_lists_only_allowed_services() {
        let p = zone(&["ollama"]);
        let names = vec!["ollama".to_string(), "lmstudio".to_string()];
        assert_eq!(
            visible(Some(&p), true, names.clone(), |n| Some(n.as_str())),
            vec!["ollama"]
        );
        assert_eq!(
            visible(None, false, names.clone(), |n| Some(n.as_str())),
            names
        );
        assert!(visible(None, true, names, |n| Some(n.as_str())).is_empty());
    }

    /// U-52: grants follow the permanent ID, not the name.
    #[test]
    fn grants_name_ids_not_names() {
        let id = "6f1c0e52-2b7a-4c1e-9d55-0a1b2c3d4e5f";
        let p = zone(&[id]);
        assert!(service_allowed(Some(&p), true, Some(id)).is_ok());
        // Same name, new service (new ID): no inherited grant.
        assert!(
            service_allowed(Some(&p), true, Some("0d6b1f00-0000-4000-8000-000000000001")).is_err()
        );
        // A name in the list never matches anything.
        assert!(service_allowed(Some(&zone(&["ssh"])), true, Some(id)).is_err());
        // A service without an ID only through "*".
        assert!(service_allowed(Some(&p), true, None).is_err());
        assert!(service_allowed(Some(&zone(&["*"])), true, None).is_ok());
        assert!(service_allowed(Some(&zone(&["*", "!"])), true, None).is_ok());
    }
}
