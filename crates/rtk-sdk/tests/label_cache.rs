//! PRD §3.5, §7.5 and §12.6: sequenced evidence and posture expiry start label-history
//! ranges at the observing item, even when evaluation inputs were cached by the prior item.
mod common;

use common::{Member, Pki, WAIT};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_labels::{
    inventory::{Destination, DestinationId, DestinationKind, EgressDeclaration, Placement},
    labels::HistoryRecord,
};
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::{CustodianClass, DurationMs, Generation, Seq, SpaceId};
use std::{collections::BTreeSet, sync::Arc};

struct Space {
    pki: Pki,
    clock: Arc<ManualClock>,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    sender: BrokerClient,
    id: SpaceId,
}
impl Space {
    async fn new(seed: u64, enrollment_host: bool) -> Self {
        let clock = Arc::new(ManualClock::new(SystemClock.now()));
        let pki = Pki::new(clock.clone());
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = if enrollment_host {
            Member::enroll_org_managed(&pki, seed + 1).await
        } else {
            Member::enroll(&pki, seed + 1, PrincipalKind::Human).await
        };
        common::introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let sender = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        sender.connected(WAIT).await.unwrap();
        let id = alice
            .endpoint
            .create_space(pki.unlisted(), SpaceKind::Group)
            .await
            .unwrap();
        common::join(&pki, &alice, &a, &bob, id).await;
        a.close().await;
        let s = Self {
            pki,
            clock,
            broker,
            alice,
            bob,
            sender,
            id,
        };
        // Drain all admission follow-up items and warm the receive-side input cache.
        let seq = s.marker().await;
        s.apply_through(seq).await;
        s
    }
    async fn marker(&self) -> Seq {
        let thread = self
            .bob
            .endpoint
            .space_info(self.id)
            .await
            .unwrap()
            .main_thread;
        let id = self
            .bob
            .endpoint
            .send_text(self.id, thread, "observe label inputs".into())
            .await
            .unwrap();
        self.sender.wait_accepted(id, WAIT).await.unwrap()
    }
    async fn apply_through(&self, through: Seq) {
        let cursor = self
            .alice
            .endpoint
            .space_info(self.id)
            .await
            .unwrap()
            .cursor;
        for delivery in self.broker.log(self.id).await.into_iter().filter(|d| {
            d.annotation.statement.seq > cursor && d.annotation.statement.seq <= through
        }) {
            let reports = self
                .alice
                .endpoint
                .process_delivery(delivery)
                .await
                .unwrap();
            assert_eq!(reports.len(), 1);
            assert!(reports[0].denial.is_none(), "{:?}", reports[0].denial);
        }
        assert_eq!(
            self.alice
                .endpoint
                .space_info(self.id)
                .await
                .unwrap()
                .cursor,
            through
        );
    }
    async fn history(&self) -> Vec<HistoryRecord> {
        self.alice
            .endpoint
            .space_inventories(self.id)
            .await
            .unwrap()
            .history
            .ranges()
            .to_vec()
    }
}

/// PRD §7.5/§3.5 input 3: the host destination appears at its sequenced declaration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequenced_host_destination_starts_history_at_its_own_item() {
    let s = Space::new(11221, false).await;
    // The authority change is sequenced first, as required before host-readable exports.
    let alice = BrokerClient::start(s.alice.endpoint.clone(), s.broker.connector());
    alice.connected(WAIT).await.unwrap();
    let grant = s
        .alice
        .endpoint
        .publish_authority(
            s.id,
            s.bob.principal,
            rtk_sdk::AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let grant_seq = alice.wait_accepted(grant, WAIT).await.unwrap();
    common::eventually(&s.bob.endpoint, || async {
        s.bob.endpoint.space_info(s.id).await.unwrap().cursor >= grant_seq
    })
    .await;
    alice.close().await;
    let before = s.history().await;
    let description = "operator unknown, treated as host-operated cache regression proxy";
    assert!(
        !before
            .last()
            .unwrap()
            .decision
            .open_paths
            .iter()
            .any(|p| p.description == description)
    );
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: "cache regression proxy".into(),
        kind: DestinationKind::CredentialProxy,
        // §3.4 path 4 treats a service with no operator or infrastructure as host-operated.
        placement: Placement::Service {
            operator: None,
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    let info = s.bob.endpoint.space_info(s.id).await.unwrap();
    let mut shortener = destination.clone();
    shortener.kind = DestinationKind::Shortener;
    shortener.placement = Placement::EndpointLocal;
    shortener.id = shortener.expected_id().unwrap();
    let mut local = shortener.clone();
    local.kind = DestinationKind::Delegate {
        class: rtk_types::DelegateClass::D1,
    };
    local.id = local.expected_id().unwrap();
    let id = s
        .bob
        .endpoint
        .publish_egress_declaration(
            EgressDeclaration {
                space: s.id,
                member: s.bob.principal,
                device: s.bob.device,
                policy_generation: info.policy_generation,
                issued_at: s.pki.now(),
                refresh_interval: DurationMs::from_days(1),
                destinations: vec![destination, shortener, local],
                persists_plaintext_to_disk: false,
                user_backup: false,
                backup_includes_custodian_keys: false,
                unmediated_paths: vec![],
                unknown_paths: vec![],
            },
            None,
        )
        .await
        .unwrap();
    let seq = s.sender.wait_accepted(id, WAIT).await.unwrap();
    s.apply_through(seq).await;
    let after = s.history().await;
    assert_eq!(&after[..before.len()], &before);
    let inventory = s.alice.endpoint.space_inventories(s.id).await.unwrap();
    assert_eq!(inventory.exported.host_readable_disclosures, 1);
    assert!(
        !inventory
            .combinations
            .reductions
            .iter()
            .any(|r| r.id.as_str() == "LR-08"),
        "a local delegate does not disclose plaintext to a gateway"
    );
    let reason = inventory
        .combinations
        .reductions
        .iter()
        .find(|r| r.id.to_string() == "LR-15")
        .unwrap();
    assert!(reason.description.contains("shortener"));
    assert!(!reason.description.contains("consent"));
    let path = s
        .bob
        .endpoint
        .declare_backup_paths(s.id, false, true)
        .await
        .unwrap();
    s.apply_through(s.sender.wait_accepted(path, WAIT).await.unwrap())
        .await;
    assert!(
        s.alice
            .endpoint
            .space_inventories(s.id)
            .await
            .unwrap()
            .combinations
            .reductions
            .iter()
            .any(|r| r.id.to_string() == "LR-16")
    );
    let renewed = s
        .bob
        .endpoint
        .refresh_egress_declaration(s.id)
        .await
        .unwrap();
    s.apply_through(s.sender.wait_accepted(renewed, WAIT).await.unwrap())
        .await;
    let inventory = s.alice.endpoint.space_inventories(s.id).await.unwrap();
    assert_eq!(inventory.exported.host_readable_disclosures, 1);
    let current = after.last().unwrap();
    assert_eq!(current.from.seq, seq);
    assert!(
        current
            .decision
            .open_paths
            .iter()
            .any(|p| p.description == description)
    );
    s.sender.close().await;
}

/// PRD §3.8/§3.5 input 3: a verified operator observation affects the next received item.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_statement_starts_history_at_the_first_item_that_observes_it() {
    let s = Space::new(11223, false).await;
    let before = s.history().await;
    assert!(!s.alice.endpoint.automation_paused(s.id).await.unwrap());
    let description = "operator statement: host operates credential proxy";
    assert!(
        !before
            .last()
            .unwrap()
            .decision
            .open_paths
            .iter()
            .any(|p| p.description == description)
    );
    let statement = rtk_kt::OperatorStatement {
        operator: "cache regression operator".into(),
        jurisdiction: "test jurisdiction".into(),
        independence: Default::default(),
        client_ip_retention: "none".into(),
        session_log_retention: "none".into(),
        audit_log_retention: "30 days".into(),
        delivery_record_retention: "30 days".into(),
        link_webhook_log_retention: "30 days".into(),
        join_request_retention: "30 days".into(),
        call_metadata_retention: "none".into(),
        roles: BTreeSet::from([rtk_kt::OperatorRole::Proxy]),
        encryption_layer: None,
        at_rest_encryption: "encrypted disk".into(),
        backup_retention_ms: None,
        legal_demand_policy: "published".into(),
        transparency_report_cadence: "annual".into(),
        gateway_configs: vec![],
    };
    s.alice
        .endpoint
        .record_operator_statement(
            s.id,
            rtk_kt::sign_operator_statement(statement, &s.pki.broker).unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        s.history().await,
        before,
        "observation alone cannot invent a sequenced range"
    );
    let live = s.alice.endpoint.space_inventories(s.id).await.unwrap();
    assert!(live.current.render().contains(description));
    assert!(s.alice.endpoint.automation_paused(s.id).await.unwrap());
    assert!(
        s.alice
            .endpoint
            .verification_answer(s.id)
            .await
            .unwrap()
            .automation_paused
    );
    let seq = s.marker().await;
    s.apply_through(seq).await;
    let after = s.history().await;
    assert_eq!(&after[..before.len()], &before);
    let current = after.last().unwrap();
    assert_eq!(current.from.seq, seq);
    assert!(
        current
            .decision
            .open_paths
            .iter()
            .any(|p| p.description == description)
    );
    s.sender.close().await;
}

/// PRD §3.5 input 2: removing a weakening member changes history at the Remove's epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_removal_starts_history_at_the_remove_item_and_new_epoch() {
    let s = Space::new(11225, true).await;
    let before = s.history().await;
    assert!(
        before
            .last()
            .unwrap()
            .weakening_devices
            .contains(&s.bob.device)
    );
    let receiver = BrokerClient::start(s.alice.endpoint.clone(), s.broker.connector());
    receiver.connected(WAIT).await.unwrap();
    let remove = s
        .alice
        .endpoint
        .remove_device(s.id, s.bob.device)
        .await
        .unwrap();
    let seq = receiver.wait_accepted(remove, WAIT).await.unwrap();
    receiver.close().await;
    s.apply_through(seq).await;
    let after = s.history().await;
    assert_eq!(&after[..before.len()], &before);
    let current = after.last().unwrap();
    assert_eq!(current.from.seq, seq);
    assert!(current.from.epoch > before.last().unwrap().from.epoch);
    assert!(!current.weakening_devices.contains(&s.bob.device));
    assert!(!current.decision.open_paths.iter().any(|p| {
        p.description
            .contains("enrollment (independence from host unknown)")
    }));
    s.sender.close().await;
}

/// PRD §12.6/§7.5: expired org posture falls back to SC-3 on the first observing item.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn posture_expiry_starts_history_at_the_first_item_at_its_deadline() {
    let s = Space::new(11227, false).await;
    let expires = s.pki.now().saturating_add(DurationMs::from_secs(1));
    for member in [&s.alice, &s.bob] {
        let mut posture = member
            .endpoint
            .posture(member.device)
            .await
            .unwrap()
            .unwrap()
            .statement;
        posture.generation = Generation(2);
        posture.declaration.custodian = CustodianClass::Sc2;
        if member.device == s.alice.device {
            posture.expires = expires;
        }
        s.alice
            .endpoint
            .record_posture(Signed::sign(posture, &s.pki.root).unwrap())
            .await
            .unwrap();
    }
    let warm = s.marker().await;
    let next = s.marker().await;
    s.clock
        .set(rtk_types::Timestamp::from_millis(expires.as_millis() - 1));
    s.apply_through(warm).await;
    let before = s.history().await;
    assert!(
        !before
            .last()
            .unwrap()
            .decision
            .open_paths
            .iter()
            .any(|p| p.description.starts_with("LR-19:"))
    );
    s.clock.set(expires);
    s.apply_through(next).await;
    let after = s.history().await;
    assert_eq!(&after[..before.len()], &before);
    let current = after.last().unwrap();
    assert_eq!(current.from.seq, next);
    assert!(
        current
            .decision
            .open_paths
            .iter()
            .any(|p| p.description.starts_with("LR-19:"))
    );
    s.sender.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sequencers_signed_offer_qualifies_e1() {
    let s = Space::new(11239, false).await;
    let reduced = async || {
        s.bob
            .endpoint
            .space_inventories(s.id)
            .await
            .unwrap()
            .combinations
            .reductions
            .iter()
            .any(|r| r.id.to_string() == "LR-22")
    };
    assert!(!reduced().await);
    s.sender.close().await;
    s.broker.async_only();
    let connected = BrokerClient::start(s.bob.endpoint.clone(), s.broker.connector());
    connected.connected(WAIT).await.unwrap();
    assert!(reduced().await);
    connected.close().await;
}

/// PRD §23.3 LR-19. A controller sharing the agent's account says nothing about where the custodian runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_controller_does_not_turn_a_separate_custodian_into_sc3() {
    let s = Space::new(11242, false).await;
    for member in [&s.alice, &s.bob] {
        let mut posture = member
            .endpoint
            .posture(member.device)
            .await
            .unwrap()
            .unwrap()
            .statement;
        posture.generation = Generation(2);
        posture.declaration.custodian = CustodianClass::Sc2;
        posture.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
        s.alice
            .endpoint
            .record_posture(Signed::sign(posture, &s.pki.root).unwrap())
            .await
            .unwrap();
    }
    let inventory = s.alice.endpoint.space_inventories(s.id).await.unwrap();
    let reduction = inventory
        .combinations
        .reductions
        .iter()
        .find(|r| r.id.as_str() == "LR-19")
        .unwrap();
    assert!(reduction.description.contains("CC-3"));
    assert!(!reduction.description.contains("SC-3"));
    s.sender.close().await;
}
