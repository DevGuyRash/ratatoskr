#![cfg(unix)]
//! What the daemon's local API answers when another member's commit ends the epoch in which this
//! device made its own (PRD §7.4), and what becomes of that decision.
//!
//! The delay these tests need holds up every broker of the process, so they have a program of their
//! own.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
mod identity;
#[path = "support/governance.rs"]
mod support;

use identity::{approve_link, confirmation, install, new_device, posture, proposed, reported};
use rtk_api::{dto::*, ops};
use rtk_env::failpoints;
use rtk_types::Outcome;
use rtkd_core::endpoint::EndpointRuntime;
use std::sync::Arc;
use support::{Fixture, WAIT, admit, until};

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// While it lives, every broker holds still for four seconds at one place.
struct Held(&'static str);
impl Held {
    /// Every device hears late what the broker took.
    const UNHEARD: &str = "broker.before_fanout";
    fn at(place: &'static str) -> Self {
        failpoints::set(place, failpoints::Action::Sleep(4000));
        Self(place)
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        failpoints::remove(self.0);
    }
}

/// Alice has two devices that are lost and one that replaces them. The first lost one is in two
/// spaces with the device she still has, and Bob administers one of them.
struct Lost {
    f: Fixture,
    a: api::Api,
    first: Arc<EndpointRuntime>,
    first_api: api::Api,
    second: rtk_types::DeviceId,
    replacement: rtk_types::DeviceId,
    apart: rtk_types::SpaceId,
    others: Vec<(tempfile::TempDir, Arc<EndpointRuntime>, api::Api)>,
    _first_dir: tempfile::TempDir,
}
impl Lost {
    async fn new() -> Self {
        let f = Fixture::new().await;
        let (alice, bob) = (f.members[0].endpoint(), f.members[1].endpoint());
        let principal = f.members[0].principal();
        let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
        let right = rtk_policy::Right::new("space:admin").unwrap();
        let client = f.members[0].sequencer().await.unwrap();
        let bobs = f.members[1].principal();
        let given = alice
            .extend_authority(&client, f.space, bobs, [right].into())
            .await
            .unwrap();
        client.wait_accepted(given, WAIT).await.unwrap();

        let (first_dir, first) = new_device(&f).await;
        let first_api = api::Api::start(first_dir.path(), first.clone()).await;
        let approval = approve_link(&f, &a, &first_api).await;
        let (first, first_api) = install(&f, &first_dir, first_api, first, approval).await;
        f.list(&first).await;
        // Alice's device and Bob's hold the linked one's authenticated facts, and each the postures.
        let facts = first.endpoint().identity_facts(principal).await.unwrap();
        for endpoint in [alice, bob] {
            endpoint.record_principal(facts.clone()).await.unwrap();
        }
        let controllers = alice.controller_set().await.unwrap();
        for (endpoint, device) in [
            (first.endpoint(), first.device()),
            (first.endpoint(), f.members[0].device()),
            (alice, first.device()),
            (bob, first.device()),
        ] {
            endpoint
                .record_posture(posture(&f, principal, device, &controllers, endpoint.now()))
                .await
                .unwrap();
        }
        support::synchronize(
            first.endpoint(),
            &f.broker_signer,
            &f.feeds,
            &f.dirs[0].path().join("broker").join("evidence.db"),
        )
        .await;
        // The first device is in two spaces with Alice's, and Bob administers one of them.
        let team = first
            .release_template(rtk_policy::SpaceTemplate::Team)
            .unwrap();
        let apart = first
            .endpoint()
            .create_space(team, rtk_sdk::SpaceKind::Group)
            .await
            .unwrap();
        first.publish_space(apart).await.unwrap();
        admit(&first, &f.members[0], &first, apart).await;
        let consent = alice.consent_manifest(principal).await.unwrap();
        let policy = rtk_policy::AgentConsentPolicy {
            own_org: Some(facts.credential.statement.org),
            ..Default::default()
        };
        first
            .endpoint()
            .configure_consent(consent.map(|signed| signed.statement), Some(policy))
            .await
            .unwrap();
        admit(&f.members[0], &first, &f.members[0], f.space).await;
        let (second_dir, second) = new_device(&f).await;
        let second_api = api::Api::start(second_dir.path(), second.clone()).await;
        let approval = approve_link(&f, &a, &second_api).await;
        let second_device = approval.decode().unwrap().certificate.statement.device;
        let (d_dir, d_runtime) = new_device(&f).await;
        let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
        let approval = approve_link(&f, &a, &d).await;
        let replacement = approval.decode().unwrap().certificate.statement.device;
        Self {
            f,
            a,
            first,
            first_api,
            second: second_device,
            replacement,
            apart,
            others: vec![(second_dir, second, second_api), (d_dir, d_runtime, d)],
            _first_dir: first_dir,
        }
    }
    fn alice(&self) -> &rtk_sdk::Endpoint {
        self.f.members[0].endpoint()
    }
    fn devices(&self) -> [rtk_types::DeviceId; 2] {
        [self.first.device(), self.second]
    }
    /// Whether the first lost device is in `space` still, as Alice's device sees it.
    async fn is_in(&self, space: rtk_types::SpaceId) -> bool {
        let info = self.alice().space_info(space).await.unwrap();
        info.devices.contains(&self.first.device())
    }
    /// Which of the lost devices are devices of Alice's still.
    async fn left(&self) -> Vec<rtk_types::DeviceId> {
        let principal = self.f.members[0].principal();
        let devices = self.alice().identity_devices(principal).await.unwrap();
        let mut left = self.devices().to_vec();
        left.retain(|lost| devices.iter().any(|held| held.statement.device == *lost));
        left
    }
    /// The recovery from the loss of both, as Alice's person confirmed it.
    async fn recovery(&self) -> ConfirmRequest {
        let recover = RecoverRequest {
            principal: self.f.members[0].principal(),
            lost_devices: self.devices().into(),
        };
        let proposal = proposed(
            self.a.call::<ops::Recover>(&recover).await,
            Outcome::CeremonyRequired,
        );
        let device = &self.f.devices[0];
        ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&self.a, self.alice(), device, proposal).await),
            proposal,
        }
    }
    async fn maintain_until_out(&self) {
        until(async || {
            // It may be on its way back to its broker.
            let _ = rtkd_core::identity::maintain(&self.f.members[0]).await;
            !self.is_in(self.f.space).await && !self.is_in(self.apart).await
        })
        .await;
    }
    async fn close(self) {
        for (_dir, runtime, api) in self.others {
            api.close().await;
            drop(runtime);
        }
        self.first_api.close().await;
        self.a.close().await;
        drop(self.first);
        self.f.close().await;
    }
}

/// Two devices are lost, and another member's commit ends the epoch in which the first is taken out of
/// a space. Both are revoked and the replacement is announced all the same; the space follows with
/// the next round of maintenance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_lost_device_is_revoked_although_a_space_refuses_the_removal_of_the_first() {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let (f, a, alice) = (&lost.f, &lost.a, lost.alice());
    let bob = f.members[1].endpoint();
    let confirm = lost.recovery().await;
    let tip = alice.space_info(f.space).await.unwrap().cursor;
    until(async || {
        let info = bob.space_info(f.space).await.unwrap();
        info.cursor >= tip && info.devices.contains(&lost.first.device())
    })
    .await;
    // Alice's device hears of Bob's commit only once it has tried the removal.
    let unheard = Held::at(Held::UNHEARD);
    let mut group = bob.managed_group_policy(f.space).await.unwrap();
    group.required.insert("link.l2".parse().unwrap());
    let change = rtk_sdk::space_management::PolicyChange {
        group: Some(group),
        ..Default::default()
    };
    let base = bob.space_info(f.space).await.unwrap().policy_generation;
    let (commit, _) = bob
        .change_space_policy(f.space, base, change)
        .await
        .unwrap();
    let client = f.members[1].sequencer().await.unwrap();
    client.flush();
    bob.commit_native_change(&client, commit).await.unwrap();
    // Every step of the recovery waits for that delay.
    let confirmed = a.client.call::<ops::Confirm>(&confirm, WAIT * 3);
    let announced = async {
        until(async || !alice.identity_state().await.unwrap().recoveries.is_empty()).await;
        lost.is_in(lost.apart).await
    };
    let (confirmed, before_the_removals) = tokio::join!(confirmed, announced);
    drop(unheard);

    let left = lost.left().await;
    assert!(left.is_empty(), "still a device of Alice's: {left:?}");
    reported(confirmed.unwrap(), Outcome::DurablyQueued);
    let state = alice.identity_state().await.unwrap();
    let event = state.recoveries.last().unwrap().event.as_ref().unwrap();
    assert_eq!(event.device, Some(lost.replacement));
    assert!(before_the_removals, "the announcement waited for a space");
    // The refusal in one space did not stop the removal in the other.
    assert!(!lost.is_in(lost.apart).await);
    lost.maintain_until_out().await;
    lost.close().await;
}

/// Another device of Alice's removed the first lost one before. That is no reason to leave the
/// second in, and the recovery succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_device_that_is_out_already_does_not_stop_the_recovery() {
    let lost = Lost::new().await;
    let (f, alice) = (&lost.f, lost.alice());
    let gone = DeviceRequest {
        device: lost.second,
    };
    api::completed(lost.first_api.call::<ops::DeviceRevoke>(&gone).await);
    let confirm = lost.recovery().await;
    until(async || {
        rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
        !lost.left().await.contains(&gone.device)
    })
    .await;
    let confirmed = lost.a.client.call::<ops::Confirm>(&confirm, WAIT);
    reported(confirmed.await.unwrap(), Outcome::DurablyQueued);
    assert!(lost.left().await.is_empty());
    let state = alice.identity_state().await.unwrap();
    let event = state.recoveries.last().unwrap().event.as_ref().unwrap();
    assert_eq!(event.device, Some(lost.replacement));
    lost.close().await;
}
