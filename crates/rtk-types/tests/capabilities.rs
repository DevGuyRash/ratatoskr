//! The capability registry: stable identifiers whose definitions never change, withdrawn
//! identifiers refused, no fallback.

use proptest::prelude::*;
use rtk_types::capabilities::{self, check_required};
use rtk_types::{CapabilityId, CapabilityKind, Outcome};
use std::collections::{BTreeMap, HashSet};

const GOLDEN: &str = include_str!("golden/capabilities.txt");

/// Fails when a registered definition changes or disappears. A new capability is appended to
/// the golden file; a changed semantics, including a changed bound, needs a new identifier.
#[test]
fn registered_definitions_never_change() {
    let golden: BTreeMap<&str, &str> = GOLDEN
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| (line.split(" | ").next().unwrap_or(line), line))
        .collect();
    let current: BTreeMap<&str, String> = capabilities::all()
        .map(|def| (def.id(), def.definition()))
        .collect();

    for (id, line) in &golden {
        match current.get(id) {
            None => panic!(
                "capability {id} was removed; identifiers are permanent (withdraw it instead)"
            ),
            Some(now) => assert_eq!(
                now, line,
                "capability {id} changed its definition; a changed semantics needs a new identifier"
            ),
        }
    }
    let missing: Vec<&String> = current
        .iter()
        .filter(|(id, _)| !golden.contains_key(*id))
        .map(|(_, line)| line)
        .collect();
    assert!(
        missing.is_empty(),
        "new capabilities must be appended to tests/golden/capabilities.txt:\n{}",
        missing
            .iter()
            .map(|l| l.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn identifiers_are_valid_and_unique() {
    let mut seen = HashSet::new();
    for def in capabilities::all() {
        let id: CapabilityId = def
            .id()
            .parse()
            .unwrap_or_else(|_| panic!("invalid id {}", def.id()));
        assert_eq!(def.capability_id(), id);
        assert_eq!(
            def.capability_id().to_string().parse::<CapabilityId>(),
            Ok(id)
        );
        assert!(seen.insert(def.id()), "duplicate id {}", def.id());
        assert!(!def.semantics().is_empty());
    }
}

#[test]
fn the_prd_example_identifiers_are_registered() {
    for id in [
        "link.l1",
        "link.l3",
        "webhook.ping",
        "consent.manifest",
        "consent.bridge-opt-in",
        "reach.r0",
        "reach.r1",
        "reach.r2",
        "space.direct",
        "space.bridged-pair",
        "space.transparent",
        "locator",
        "register",
        "secret.s1",
        "secret.s2.bound",
        "secret.s2.contained",
        "secret.budget.partitioned",
        "secret.budget.sequenced",
        "controller.set",
        "bridge.email.relay-sealed.hp",
        "bridge.notify.fixed",
        "bridge.platforms/1",
        "journal.authority.first",
        "call.sframe",
        "store.postgres.fenced",
        "template.team",
        "cli.json.inbox",
        "ceremony.cli",
    ] {
        let def = capabilities::lookup(id).unwrap_or_else(|| panic!("{id} not registered"));
        assert!(!def.is_withdrawn(), "{id}");
    }
}

#[test]
fn mandatory_security_capabilities_cover_the_prd_list() {
    let mandatory: Vec<&str> = capabilities::all()
        .filter(|def| def.kind() == CapabilityKind::MandatorySecurity)
        .map(|def| def.id())
        .collect();
    assert_eq!(mandatory.len(), 9, "{mandatory:?}");
    let bounds = capabilities::lookup("core.security-bounds").unwrap();
    for spec in rtk_types::defaults::all() {
        if spec.kind == rtk_types::defaults::BoundKind::Security {
            assert!(
                bounds.bounds().contains(&spec.param),
                "{} not enforced",
                spec.param
            );
        }
    }
}

#[test]
fn withdrawn_identifiers_are_refused_with_their_own_outcome() {
    for id in [
        "bridge.notify",
        "bridge.email.relay-sealed",
        "secret.s2",
        "space.controls/1",
    ] {
        let cap: CapabilityId = id.parse().unwrap();
        let refusal = check_required(&cap).unwrap_err();
        assert_eq!(refusal, Outcome::CapabilityWithdrawn { id: cap.clone() });
        assert_eq!(refusal.to_string(), format!("capability-withdrawn:{id}"));
    }
}

#[test]
fn a_missing_requirement_is_unsupported_and_never_substituted() {
    let cap: CapabilityId = "space.unheard-of".parse().unwrap();
    let refusal = check_required(&cap).unwrap_err();
    assert_eq!(
        refusal.to_string(),
        "unsupported-requirement:space.unheard-of"
    );
    let register: CapabilityId = "register".parse().unwrap();
    assert_eq!(check_required(&register).unwrap().id(), "register");
}

#[test]
fn a_definition_names_the_bounds_its_semantics_include() {
    let def = capabilities::lookup("core.admission-validation").unwrap();
    let line = def.definition();
    assert!(line.contains("kt-max-staleness <= 86400000ms"), "{line}");
    assert!(line.contains("kt-witness-k >= 2"), "{line}");
}

#[test]
fn capability_id_syntax() {
    for good in [
        "register",
        "link.l1",
        "secret.adapter.aws-sigv4",
        "a/1",
        "x_y.z2",
    ] {
        assert_eq!(good.parse::<CapabilityId>().unwrap().as_str(), good);
    }
    for bad in [
        "", "Link.l1", "link..l1", ".link", "link.", "1link", "a b", "link.l1-",
    ] {
        assert!(bad.parse::<CapabilityId>().is_err(), "{bad:?} parsed");
    }
    assert!("a".repeat(129).parse::<CapabilityId>().is_err());
    let json = serde_json::to_string(&"link.l1".parse::<CapabilityId>().unwrap()).unwrap();
    assert_eq!(json, "\"link.l1\"");
}

proptest! {
    #[test]
    fn capability_id_parsing_never_panics_and_is_canonical(text in ".{0,140}") {
        if let Ok(id) = text.parse::<CapabilityId>() {
            prop_assert_eq!(id.to_string(), text);
        }
    }
}
