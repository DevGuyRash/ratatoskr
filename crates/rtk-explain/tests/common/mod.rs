#![allow(dead_code)]
use rtk_explain::{SnapshotId, consent::PublishedRules, preflight::*};
use rtk_labels::labels::{AdmissionPolicy, KtStatus, OperatorStatementEffects};
use rtk_policy::*;
use rtk_proto::*;
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};

pub fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}
pub fn now() -> Timestamp {
    Timestamp::from_millis(1_000)
}
pub fn publication(decision: ConsentDecision, reveal: bool) -> PublishedRules {
    publication_with_ceiling(decision, reveal, WakeLevel::Interrupt)
}
pub fn publication_with_ceiling(
    decision: ConsentDecision,
    reveal: bool,
    ceiling: WakeLevel,
) -> PublishedRules {
    let rules = [
        ConsentAction::Contact,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
        ConsentAction::Mention,
        ConsentAction::ReplyNotification,
        ConsentAction::Secrets,
    ]
    .into_iter()
    .map(|action| {
        ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            decision,
            Some(ceiling),
            ConsentScope::Global,
            Some(Timestamp::from_millis(100_000)),
            reveal,
            None,
            None,
        )
        .unwrap()
    })
    .collect();
    PublishedRules::new(
        Some(ConsentManifest {
            principal: principal(2),
            version: 1,
            base_version: None,
            rules,
            issued_at: now(),
        }),
        None,
    )
}
pub fn snapshot() -> PolicySnapshot {
    PolicySnapshot {
        id: SnapshotId([7; 32]),
        now: now(),
        source: SnapshotSource::CacheOnly,
        registry: OperationRegistry::core(),
        authority: AuthoritySnapshot {
            principal: principal(1),
            role_rights: [Right::new("send").unwrap()].into(),
            grants: vec![],
            token: None,
            inherited: InheritedConstraints::default(),
            restrictions: MandatoryRestrictions::default(),
            member: None,
            minimums: None,
            revoked: false,
            approval_profile: ApprovalProfile {
                controller_keys: 2,
                separation: ControllerSeparation::Cc2,
                ceremony_completed: true,
                service_key: false,
            },
        },
        recipients: [(
            principal(2),
            RecipientPolicy {
                kind: PrincipalKind::Human,
                published: Some(publication(ConsentDecision::Allow, false)),
                quiet_hours_ceiling: WakeLevel::Interrupt,
                local_policy_ceiling: WakeLevel::Interrupt,
            },
        )]
        .into(),
        wake: WakeSnapshot {
            budgets: rtk_wake::WakeBudgetLedger::new(
                rtk_wake::WakeBudget::new(10, DurationMs::from_secs(60)),
                rtk_wake::WakeBudget::new(10, DurationMs::from_secs(60)),
            ),
            coalescer: rtk_wake::WakeCoalescer::new(DurationMs::from_secs(5)),
            cycles: rtk_wake::WakeCycleDetector::new(DurationMs::from_secs(60), 100, 3),
            rights: rtk_wake::WakeRights {
                ceiling: WakeLevel::Urgent,
                interrupt: true,
                multicast: true,
                targets: rtk_wake::WakeTargetScope::Any,
                sender_limit: None,
                sender_duration: None,
                borrowed: Default::default(),
                valid_from: None,
                valid_until: None,
            },
            group: None,
            role: None,
            message_seq: Some(Seq(1)),
        },
        labels: LabelSnapshot {
            inputs: rtk_labels::LabelInputs {
                broker_readable: false,
                admission: AdmissionPolicy::HostIndependent,
                join_links: vec![],
                roster: vec![],
                plaintext_services: vec![],
                host_parties: BTreeSet::new(),
                standing_host_readable_paths: vec![],
                host_readable_exports_enabled: false,
                kt: KtStatus {
                    head_at: Some(now()),
                    max_staleness: DurationMs::from_hours(1),
                    required_witnesses: 2,
                    independent_witnesses: 2,
                },
                release_trust_independent: true,
                member_embedded_sequencer: false,
                operator: OperatorStatementEffects::default(),
                violated_bounds: BTreeSet::new(),
                profile: Default::default(),
            },
            history: rtk_labels::LabelHistory::new(),
            inventory: rtk_labels::PlaintextInventory {
                destinations: vec![],
                notify: vec![],
                members: vec![],
            },
            exported_objects: rtk_labels::ledger::ExportedObjects {
                live: BTreeMap::new(),
                historical: BTreeMap::new(),
                revoked: BTreeMap::new(),
                host_readable_disclosures: 0,
            },
        },
        combinations: rtk_labels::ConfigFacts {
            witnesses_independent: true,
            ..Default::default()
        },
        bounds: rtk_labels::Bounds::ok(),
        observations: Default::default(),
        approvals: rtk_delivery::ApprovalBook::default(),
        projections: ProjectionStore::default(),
        claims: BTreeMap::new(),
        budgets: BTreeMap::new(),
        admission_policy: None,
    }
}
pub fn action() -> Action {
    let mut operation = OperationRequest::new("send", vec![]);
    operation.space = Some(SpaceId::from_bytes([1; 16]));
    Action {
        operation,
        boundary: Boundary::Dispatch,
        recipients: [(
            principal(2),
            RecipientAction {
                action: ConsentAction::Contact,
                world: ConsentWorld {
                    sender: Some(principal(1)),
                    shared_space: true,
                    ..ConsentWorld::default()
                },
                flags: rtk_wake::NotificationFlags::default(),
            },
        )]
        .into(),
        kind: ActionKind::Send(rtk_wake::WakeRequest::none()),
        burn: None,
        effect: rtk_delivery::EffectDeclaration {
            class: Some(EffectClass::E1),
            stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            internal_transaction_dedup_fence: true,
            synchronous_durability: true,
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(30),
            retry_horizon: DurationMs::from_days(1),
            redrive_horizon: DurationMs::from_days(1),
            clock_skew: DurationMs::from_secs(10),
        },
        approval: None,
        registration: None,
        authors: vec![],
    }
}
