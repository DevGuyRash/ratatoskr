//! Whoever blocks somebody on one device has peace on their others too (PRD §12.9): on one that is
//! online, on one that was away, and on one that is linked later, as soon as it is in their
//! note-to-self (§6.11). The blocked person is told no more than by one device, and nobody but the
//! controllers of the person who blocked lifts it again.
mod common;

use common::broker::JournalPage;
use common::{Member, Pki, SqliteBroker, WAIT, eventually, introduce, join};
use rtk_crypto::{SeededRng, X25519Secret};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    ControlPayload, ControllerStatement, ControllerStatementBody, Payload, PrincipalKind,
    SignedControllerStatement,
};
use rtk_sdk::{BackupPlan, BrokerClient, ControllerWrite, JoinDecision, SpaceKind};
use rtk_types::{DeviceId, DurationMs, PrincipalId, SpaceId};
use std::collections::BTreeSet;

fn rule(subject: ConsentSubject, action: ConsentAction, decision: ConsentDecision) -> ConsentRule {
    let scope = ConsentScope::Global;
    ConsentRule::new(
        subject, action, decision, None, scope, None, false, None, None,
    )
    .unwrap()
}

fn denies(who: PrincipalId) -> [ConsentRule; 2] {
    [ConsentAction::Contact, ConsentAction::Admission].map(|action| {
        rule(
            ConsentSubject::Principal(who),
            action,
            ConsentDecision::Deny,
        )
    })
}

async fn manifest(device: &Member) -> ConsentManifest {
    let held = device.endpoint.consent_manifest(device.principal).await;
    held.unwrap().unwrap().statement
}

async fn blocks(device: &Member, who: PrincipalId) {
    let mut next = manifest(device).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.extend(denies(who));
    device.endpoint.narrow_consent(next).await.unwrap();
}

async fn refuses(device: &Member, who: PrincipalId) -> bool {
    let held = manifest(device).await;
    denies(who).iter().all(|rule| held.rules.contains(rule))
}

async fn comes_to_refuse(device: &Member, who: PrincipalId) {
    eventually(&device.endpoint, || refuses(device, who)).await;
}

async fn online(broker: &SqliteBroker, member: &Member) -> BrokerClient {
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client
}

/// The note-to-self that `desk` makes and lets `phone` into.
async fn note_to_self(pki: &Pki, desk: &Member, client: &BrokerClient, phone: &Member) -> SpaceId {
    let template = pki.template(SpaceTemplate::Solo);
    let made = desk.endpoint.create_space(template, SpaceKind::Solo).await;
    let space = made.unwrap();
    join(pki, desk, client, phone, space).await;
    space
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_holds_on_every_device_of_the_person() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut desk = Member::enroll(&pki, 8_201, PrincipalKind::Human).await;
    let mut phone = desk.link_device(&pki, 8_202).await;
    let bob = Member::enroll(&pki, 8_203, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 8_204, PrincipalKind::Human).await;
    for other in [&phone, &bob, &carol] {
        introduce(&desk, other).await;
    }
    introduce(&phone, &bob).await;
    let (d, p, b) = (
        online(&broker, &desk).await,
        online(&broker, &phone).await,
        online(&broker, &bob).await,
    );
    let shared = common::direct_space(&pki, &bob, &b, &desk).await;
    let alone = desk.endpoint.devices_without_blocks().await.unwrap();
    assert_eq!(alone, vec![phone.device], "it would hear of nothing yet");
    let notes = note_to_self(&pki, &desk, &d, &phone).await;
    assert!(
        desk.endpoint
            .devices_without_blocks()
            .await
            .unwrap()
            .is_empty()
    );

    // The phone asks its person about an invitation of Bob's when they block him at the desk.
    let asks = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Admission,
        ConsentDecision::Ask,
        None,
        ConsentScope::Global,
        // No longer than the allowance it takes the place of.
        Some(pki.now().saturating_add(DurationMs::from_days(29))),
        false,
        None,
        None,
    )
    .unwrap();
    let keep = [
        ConsentAction::Contact,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    phone.narrow_consent(&pki, vec![asks], &keep).await;
    let template = pki.template(SpaceTemplate::Team);
    let team = bob.endpoint.create_space(template, SpaceKind::Group).await;
    let team = team.unwrap();
    let invitation = bob.endpoint.invite(team, desk.principal).await.unwrap();
    let asked = phone.endpoint.consider_invitation(invitation.clone()).await;
    assert!(matches!(asked.unwrap(), JoinDecision::Held { .. }));
    blocks(&desk, bob.principal).await;
    comes_to_refuse(&phone, bob.principal).await;
    assert!(phone.endpoint.airlock().await.unwrap().is_empty());
    // Bob gets the same answer from both, and what he can read says nothing of a block.
    for device in [&desk, &phone] {
        let answer = device
            .endpoint
            .consider_invitation(invitation.clone())
            .await;
        assert!(matches!(answer.unwrap(), JoinDecision::Declined));
    }
    for row in bob.endpoint.history(shared).await.unwrap() {
        let Ok(body) = bob.endpoint.body(row.message).await else {
            continue;
        };
        if let Payload::Control(ControlPayload::Domain { name, .. }) = body.payload {
            assert_ne!(name, CONTROL, "Bob is told");
        }
    }

    // Carol is blocked while the phone is away.
    p.close().await;
    blocks(&desk, carol.principal).await;
    assert!(!refuses(&phone, carol.principal).await);
    let p = online(&broker, &phone).await;
    comes_to_refuse(&phone, carol.principal).await;

    // A tablet that is linked later hears of both once it is let into the note-to-self.
    let tablet = desk.link_device(&pki, 8_205).await;
    introduce(&desk, &tablet).await;
    phone.facts = tablet.facts.clone();
    introduce(&phone, &tablet).await;
    let t = online(&broker, &tablet).await;
    let left_out = desk.endpoint.devices_without_blocks().await.unwrap();
    assert_eq!(left_out, vec![tablet.device]);
    join(&pki, &desk, &d, &tablet, notes).await;
    for blocked in [bob.principal, carol.principal] {
        comes_to_refuse(&tablet, blocked).await;
    }
    for client in [d, p, b, t] {
        client.close().await;
    }
}

const CONTROL: &str = "rtk-sdk.blocks/1";
/// What travels about one block, written down here on its own.
#[derive(serde::Serialize)]
struct Block {
    rule: ConsentRule,
    by: Option<DeviceId>,
    count: u64,
    after: u64,
    lifted: BTreeSet<[u8; 32]>,
}

/// What the controllers sign at `device` to lift its blocks of `who`, made from what is in force there.
async fn lifting(device: &Member, who: PrincipalId) -> SignedControllerStatement {
    let mut next = manifest(device).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.retain(|rule| !denies(who).contains(rule));
    let statement = ControllerStatement {
        principal: device.principal,
        body: ControllerStatementBody::ConsentReplace(next),
        signed_at: device.endpoint.now(),
    };
    let keys = common::controller_keys(device.principal);
    SignedControllerStatement::sign_ed25519(statement, &keys.iter().collect::<Vec<_>>()).unwrap()
}

async fn submits(device: &Member, client: &BrokerClient, signed: SignedControllerStatement) {
    let written = device.endpoint.submit_controller_statement(client, signed);
    assert!(matches!(written.await.unwrap(), ControllerWrite::Applied));
}

async fn no_longer_refuses(device: &Member, who: PrincipalId) {
    eventually(&device.endpoint, || async { !refuses(device, who).await }).await;
}

/// §12.9 `consent:loosen`: a block is lifted by the controllers, on every device, and by nothing that
/// a device says of its own accord. What they signed lifts no block that they had not seen, and none
/// that was made after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_controllers_lift_a_block_and_they_lift_it_everywhere() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let mut desk = Member::enroll(&pki, 8_211, PrincipalKind::Human).await;
    let phone = desk.link_device(&pki, 8_212).await;
    introduce(&desk, &phone).await;
    let (d, p) = (online(&broker, &desk).await, online(&broker, &phone).await);
    let notes = note_to_self(&pki, &desk, &d, &phone).await;
    let [bob, carol] = [21, 22].map(|id| PrincipalId::from_bytes([id; 16]));

    blocks(&desk, bob).await;
    comes_to_refuse(&phone, bob).await;
    // Says at the desk what a changed program on the phone could say.
    let says = async |by: DeviceId, lifted: [u8; 32], count: u64| {
        let said = denies(bob).map(|rule| Block {
            rule,
            by: Some(by),
            count,
            after: 0,
            lifted: [lifted].into(),
        });
        let control = Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(&Vec::from(said)).unwrap(),
        });
        let thread = phone.endpoint.space_info(notes).await.unwrap().main_thread;
        let compose = rtk_sdk::Compose::new(notes, thread, control);
        let sent = phone.endpoint.send(compose).await.unwrap();
        let seq = p.wait_accepted(sent, WAIT).await.unwrap();
        eventually(&desk.endpoint, || async {
            desk.endpoint.space_info(notes).await.unwrap().cursor >= seq
        })
        .await;
    };
    says(desk.device, [7; 32], 5).await;
    assert!(refuses(&desk, bob).await, "no statement lifts it");

    // Signed at the desk. Before it goes out, a block of Carol arrives from the phone.
    let signed = lifting(&desk, bob).await;
    let digest = signed.digest().unwrap();
    blocks(&phone, carol).await;
    comes_to_refuse(&desk, carol).await;
    submits(&desk, &d, signed).await;
    for device in [&desk, &phone] {
        no_longer_refuses(device, bob).await;
        assert!(refuses(device, carol).await, "nobody decided about her");
    }

    // Blocked again, from the phone this time. The old statement does not lift that.
    blocks(&phone, bob).await;
    comes_to_refuse(&desk, bob).await;
    says(phone.device, digest, 50).await;
    assert!(refuses(&desk, bob).await, "it was signed before");
    d.close().await;
    p.close().await;
}

/// §12.9: concurrent narrowings take the stricter of each. While the phone is away, the controllers lift
/// at the desk what its person refuses once more on the phone, or refuses there without knowing that the
/// desk ever did. The lift was not about those decisions, so both refusals stand on both devices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_one_device_blocks_outlasts_what_is_lifted_on_another_meanwhile() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let mut desk = Member::enroll(&pki, 8_221, PrincipalKind::Human).await;
    let phone = desk.link_device(&pki, 8_222).await;
    introduce(&desk, &phone).await;
    let (d, p) = (online(&broker, &desk).await, online(&broker, &phone).await);
    note_to_self(&pki, &desk, &d, &phone).await;
    let [bob, carol, dave] = [31, 32, 33].map(|id| PrincipalId::from_bytes([id; 16]));
    blocks(&desk, bob).await;
    comes_to_refuse(&phone, bob).await;

    p.close().await;
    blocks(&desk, carol).await;
    for who in [bob, carol] {
        let signed = lifting(&desk, who).await;
        submits(&desk, &d, signed).await;
        no_longer_refuses(&desk, who).await;
    }
    let again = phone.endpoint.block_again(denies(bob).to_vec()).await;
    again.unwrap();
    blocks(&phone, carol).await;

    let p = online(&broker, &phone).await;
    for who in [bob, carol] {
        comes_to_refuse(&desk, who).await;
    }
    // Once a later lift holds on the phone, it has read the earlier ones too.
    blocks(&desk, dave).await;
    comes_to_refuse(&phone, dave).await;
    let signed = lifting(&desk, dave).await;
    submits(&desk, &d, signed).await;
    no_longer_refuses(&phone, dave).await;
    for device in [&desk, &phone] {
        assert!(refuses(device, bob).await, "refused once more on the phone");
        assert!(refuses(device, carol).await, "refused on the phone as well");
    }

    // The controllers lift them all the same, once they know of them.
    for who in [bob, carol] {
        let signed = lifting(&desk, who).await;
        submits(&desk, &d, signed).await;
        for device in [&desk, &phone] {
            no_longer_refuses(device, who).await;
        }
    }
    d.close().await;
    p.close().await;
}

/// A backup from before the controllers lifted a block refuses that person again on the device it is
/// restored on (§7.9), until that device hears in the note-to-self that the block was lifted. It does not
/// block them on the others again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_backup_does_not_bring_back_a_block_that_was_lifted() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let mut desk = Member::enroll(&pki, 8_231, PrincipalKind::Human).await;
    let mut phone = desk.link_device(&pki, 8_232).await;
    introduce(&desk, &phone).await;
    let (d, p) = (online(&broker, &desk).await, online(&broker, &phone).await);
    let notes = note_to_self(&pki, &desk, &d, &phone).await;
    let [bob, carol] = [41, 42].map(|id| PrincipalId::from_bytes([id; 16]));
    blocks(&desk, bob).await;
    comes_to_refuse(&phone, bob).await;
    let recovery = || X25519Secret::generate(&mut SeededRng::from_u64(8_233));
    let plan = BackupPlan {
        space: notes,
        history: Vec::new(),
        recovery: Some(recovery().public_key()),
        expires: pki.now().saturating_add(DurationMs::from_days(20)),
    };
    let backup = desk.endpoint.create_backup(plan, None).await.unwrap();
    let signed = lifting(&desk, bob).await;
    submits(&desk, &d, signed).await;
    for device in [&desk, &phone] {
        no_longer_refuses(device, bob).await;
    }

    let tablet = desk.link_device(&pki, 8_234).await;
    introduce(&desk, &tablet).await;
    phone.facts = tablet.facts.clone();
    introduce(&phone, &tablet).await;
    let t = online(&broker, &tablet).await;
    let opened = tablet.endpoint.open_backup(backup.envelope, recovery());
    let restored = tablet.endpoint.restore_backup(opened.await.unwrap()).await;
    assert!(restored.unwrap().consent);
    assert!(refuses(&tablet, bob).await, "it knows of no lift yet");
    join(&pki, &desk, &d, &tablet, notes).await;
    // As its daemon does: the statement was journaled before the tablet was in any space.
    tablet.endpoint.sync_identity(&t).await.unwrap();
    no_longer_refuses(&tablet, bob).await;
    // Once they have heard of a later block from the tablet, they have read what it said before.
    blocks(&tablet, carol).await;
    for device in [&desk, &phone] {
        comes_to_refuse(device, carol).await;
        assert!(!refuses(device, bob).await, "the lift stands");
    }
    for client in [d, p, t] {
        client.close().await;
    }
}
