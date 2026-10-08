use rtk_policy::*;
use rtk_proto::{ConsentAction, PrincipalKind};
use rtk_types::{Confidentiality, DurationMs, EffectClass, OrgId, PrincipalId, SpaceId, Timestamp};

#[test]
fn f3_contact_and_admission_expire_and_foreign_e3_waits_for_approval() {
    let now = Timestamp::from_millis(1000);
    let own = OrgId::from_bytes([1; 16]);
    let policy = AgentConsentPolicy {
        own_org: Some(own),
        allowed_org_roles: [(own, "ops".into())].into_iter().collect(),
        operation_allow_list: ["vendor.deploy".into()].into_iter().collect(),
        ..Default::default()
    };
    let manifest =
        reference_agent_manifest(now, PrincipalId::from_bytes([1; 16]), &policy).unwrap();
    let mut world = ConsentWorld {
        sender: Some(PrincipalId::from_bytes([2; 16])),
        sender_org: Some(own),
        sender_roles: [(SpaceId::from_bytes([1; 16]), "ops".into())]
            .into_iter()
            .collect(),
        sender_rights: [Right::new("invite").unwrap()].into_iter().collect(),
        space_confidentiality: Some(Confidentiality::Sealed),
        ..Default::default()
    };
    for action in [ConsentAction::Contact, ConsentAction::Admission] {
        assert!(
            evaluate_private_consent(
                now,
                Some(&manifest),
                action,
                &world,
                PrincipalKind::Agent,
                Some(&policy)
            )
            .is_allow()
        );
        assert!(
            !evaluate_private_consent(
                now.saturating_add(DurationMs::from_days(31)),
                Some(&manifest),
                action,
                &world,
                PrincipalKind::Agent,
                Some(&policy)
            )
            .is_allow()
        );
        assert!(!default_consent(action, PrincipalKind::Agent, &world, Some(&policy)).is_allow());
        let mut renewed = manifest.clone();
        for rule in &mut renewed.rules {
            *rule =
                renew_allow_rule(rule, now.saturating_add(DurationMs::from_days(29)), now).unwrap();
        }
        assert!(
            evaluate_private_consent(
                now.saturating_add(DurationMs::from_days(31)),
                Some(&renewed),
                action,
                &world,
                PrincipalKind::Agent,
                Some(&policy)
            )
            .is_allow()
        );
    }
    world.sender_org = Some(OrgId::from_bytes([3; 16]));
    world.operation = Some("vendor.deploy".into());
    world.operation_effect_class = Some(EffectClass::E3);
    assert_eq!(
        default_consent(
            ConsentAction::Dispatch,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Ask
    );
}
