//! Member reads of the identity journals of the other principals of an endpoint's spaces (§4.6,
//! §12.9, §18.1): one bound per maintenance round for all of them together, taken in turn from
//! where the last round stopped, receipts verified with the key of the broker that homes each
//! principal, and each position moved on only through a page that broker signed.

mod common;

use common::broker::JournalPage;
use common::*;
use rtk_crypto::{KeyClass, SigningKey};
use rtk_proto::PrincipalKind;
use rtk_sdk::BrokerClient;

/// An endpoint and three principals it shares a direct space with, all connected to `broker`.
async fn members(pki: &Pki, broker: &SqliteBroker) -> (Member, BrokerClient, Vec<Member>) {
    let reader = Member::enroll(pki, 9301, PrincipalKind::Human).await;
    let client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let mut others = Vec::new();
    for seed in [9302, 9303, 9304] {
        let other = Member::enroll(pki, seed, PrincipalKind::Human).await;
        introduce(&reader, &other).await;
        let other_client = BrokerClient::start(other.endpoint.clone(), broker.connector());
        other_client.connected(WAIT).await.unwrap();
        direct_space(pki, &reader, &client, &other).await;
        others.push(other);
    }
    (reader, client, others)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_reads_at_most_64_member_pages_in_turn_and_the_next_resumes_after_its_last() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (mut reader, client, others) = members(&pki, &broker).await;
    let mut principals: Vec<_> = others.iter().map(|other| other.principal).collect();
    principals.sort();
    broker.take_identity_reads();
    // Every journal always holds one more page: a round stops at its bound, one page of each
    // member in turn, in principal order.
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    let first = broker.take_identity_reads();
    assert_eq!(first.len(), 64);
    for (index, (principal, org, _)) in first.iter().enumerate() {
        assert_eq!(*principal, principals[index % 3]);
        // Each read names the member's org, for a sequencer that does not home it (§18.1).
        assert_eq!(*org, Some(pki.org));
    }
    // Reopened, the endpoint's next round starts with the member after the one the last round
    // stopped at, and keeps the same bound.
    drop(client);
    reader.reopen(&pki).await;
    let client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    let second = broker.take_identity_reads();
    assert_eq!(second.len(), 64);
    for (index, (principal, ..)) in second.iter().enumerate() {
        assert_eq!(*principal, principals[(64 + index) % 3]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_directory_cannot_reassign_the_local_members_journals() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (reader, client, others) = members(&pki, &broker).await;
    let pages = async || {
        let mut held = 0;
        for other in &others {
            held += reader
                .endpoint
                .identity_events(other.principal)
                .await
                .unwrap()
                .statements
                .len();
        }
        held
    };
    // A directory is a routing hint. It cannot appoint a different signer for the
    // local org, even if it names just one peer and that peer signs every receipt.
    let peer = SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(9305), KeyClass::Broker);
    broker.set_peers(vec![rtk_broker::wire::PeerKey {
        key: peer.verifying_key(),
        orgs: vec![pki.org],
    }]);
    broker.sign_identity_logs_with(peer);
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    assert_eq!(pages().await, 0);
    broker.sign_identity_logs_with(pki.broker.clone());
    // One late page leaves the round to the journals behind it.
    broker.serve_journal_pages(JournalPage::SlowOnce);
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    assert_eq!(pages().await, 64);
    // A failed read consumed nothing and ordinary maintenance keeps reading.
    broker.set_peers(Vec::new());
    broker.sign_identity_logs_with(pki.broker.clone());
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    assert_eq!(pages().await, 128);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_moves_a_members_position_on_only_through_progress_its_journal_broker_signed() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (reader, client, others) = members(&pki, &broker).await;
    let held = async || {
        let mut held = 0;
        for other in &others {
            held += reader
                .endpoint
                .identity_events(other.principal)
                .await
                .unwrap()
                .statements
                .len();
        }
        held
    };
    // A broker on the way that does not hold the journals answers with pages their broker did
    // not sign as they stand: empty, claiming to cover through position 9000; the genuine entry
    // claiming 9000 under its genuine progress; and under progress for 9000 signed with a key
    // nobody names. Each is refused: nothing is recorded, and every member's position stays
    // where it was, so the next read of each starts after position 0 again.
    for pages in [
        JournalPage::EmptyUnsigned { through: 9000 },
        JournalPage::Inflated { through: 9000 },
        JournalPage::Forged { through: 9000 },
    ] {
        broker.serve_journal_pages(pages);
        reader
            .endpoint
            .sync_member_identities(&client)
            .await
            .unwrap();
        let reads = broker.take_identity_reads();
        assert_eq!(reads.len(), 3, "{pages:?}: one refused page of each member");
        assert!(reads.iter().all(|(.., after)| *after == 0), "{pages:?}");
        assert_eq!(held().await, 0, "{pages:?}");
    }
    // The pages as their broker signs them move each position on, one entry at a time.
    broker.serve_journal_pages(JournalPage::Genuine);
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    let reads = broker.take_identity_reads();
    assert_eq!(reads.len(), 64);
    assert!(reads[..3].iter().all(|(.., after)| *after == 0));
    assert!(reads[3..6].iter().all(|(.., after)| *after == 1));
    assert_eq!(held().await, 64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_signed_progress_is_another_turn_even_on_the_last_page() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (reader, client, others) = members(&pki, &broker).await;
    broker.serve_journal_pages(JournalPage::EmptyProgress);
    broker.take_log_requests();
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    let reads = broker.take_log_requests();
    assert_eq!(reads.len(), 64);
    for (index, read) in reads.iter().enumerate() {
        assert_eq!(read.after, (index / others.len()) as u64);
    }
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_route_costs_one_turn_and_the_next_survives_reopen() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let mut reader = Member::enroll(&pki, 9411, PrincipalKind::Agent).await;
    let other = Member::enroll(&pki, 9412, PrincipalKind::Agent).await;
    introduce(&reader, &other).await;
    let peer = BrokerClient::start(other.endpoint.clone(), broker.connector());
    peer.connected(WAIT).await.unwrap();
    let mut client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..6 {
        let space = reader
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Swarm),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        join(&pki, &reader, &client, &other, space).await;
        spaces.push(space);
    }
    spaces.sort();
    broker.take_log_requests();
    broker.serve_journal_pages(JournalPage::Inflated { through: 9000 });
    for space in &spaces[..2] {
        reader
            .endpoint
            .sync_member_identities(&client)
            .await
            .unwrap();
        let reads = broker.take_log_requests();
        assert_eq!(reads.len(), 1);
        assert_eq!((reads[0].space, reads[0].after), (Some(*space), 0));
        client.close().await;
        reader.reopen(&pki).await;
        client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
    }
    broker.serve_journal_pages(JournalPage::Genuine);
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    let reads = broker.take_log_requests();
    assert_eq!(reads.len(), 64);
    for (after, read) in reads.iter().enumerate() {
        assert_eq!((read.space, read.after), (Some(spaces[2]), after as u64));
    }
    client.close().await;
    peer.close().await;
}

/// 64 members have already sent notices, but every one of their journal
/// pages fails verification. The last principal sent no notice at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_round_of_unread_notices_cannot_starve_the_next_member() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let mut reader = Member::enroll(&pki, 9510, PrincipalKind::Agent).await;
    let client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let mut members = Vec::new();
    for seed in 9600..9665 {
        members.push(Member::enroll(&pki, seed, PrincipalKind::Agent).await);
    }
    members.sort_by_key(|member| member.principal);
    let last = members.last().unwrap().principal;
    let mut waiting = Vec::new();
    let mut target = None;
    for mut member in members {
        let other = member.link_device(&pki, member.seed + 1000).await;
        introduce(&reader, &member).await;
        let peer = BrokerClient::start(member.endpoint.clone(), broker.connector());
        peer.connected(WAIT).await.unwrap();
        let space = reader
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Swarm),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        join(&pki, &reader, &client, &member, space).await;
        let change = rtk_identity::DeviceSetChange::Removed {
            removal: other
                .endpoint
                .sign_device_removal(member.device)
                .await
                .unwrap(),
            signer: other.endpoint.device_key(),
        };
        let journaled = |position, change| {
            let record = rtk_identity::IdentityRecord::DeviceSet(change);
            recovery::journaled(&pki, position, pki.now(), record)
        };
        let notice = journaled(2, change);
        if member.principal == last {
            // Only a device that the journal has removes another one.
            let linked = member.facts.chain.last().unwrap().clone();
            let linked = rtk_identity::DeviceSetChange::Admitted {
                certificate: linked.certificate,
                proof: linked.proof,
                signer: linked.signer,
            };
            target = Some((space, member.device, vec![journaled(1, linked), notice]));
        } else {
            let control = rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.identity".into(),
                body: rtk_codec::to_vec(&notice).unwrap(),
            };
            let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
            let sent = member
                .endpoint
                .send(rtk_sdk::Compose::new(
                    space,
                    thread,
                    rtk_proto::Payload::Control(control),
                ))
                .await
                .unwrap();
            peer.wait_accepted(sent, WAIT).await.unwrap();
            eventually(&reader.endpoint, || async {
                !reader.endpoint.departures(space).await.unwrap().is_empty()
            })
            .await;
            waiting.push((space, member.device));
        }
        peer.close().await;
    }
    let (space, device, journal) = target.unwrap();
    broker.serve_journal_pages(JournalPage::EmptyUnsigned { through: 1 });
    broker.take_log_requests();
    reader.endpoint.maintain_members(&client).await.unwrap();
    let failed = broker.take_log_requests();
    assert_eq!(failed.len(), 64);
    let principals: std::collections::BTreeSet<_> = failed.iter().map(|r| r.principal).collect();
    assert_eq!(principals.len(), 64);
    assert!(!principals.contains(&last));
    client.close().await;
    reader.reopen(&pki).await;
    let client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    broker.keep_journal(journal);
    reader.endpoint.maintain_members(&client).await.unwrap();
    let resumed = broker.take_log_requests();
    assert!(resumed.len() <= 64);
    assert_eq!(
        resumed
            .iter()
            .filter(|r| r.principal == last && r.after == 0)
            .count(),
        1
    );
    assert!(
        !reader
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .devices
            .contains(&device)
    );
    for (space, device) in waiting {
        assert!(
            reader
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .devices
                .contains(&device)
        );
    }
    client.close().await;
}

/// The first member of both rosters stays silent. Two expulsions reach the
/// next member six seconds apart. One timer pass must finish both Removes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_removal_turns_fall_before_the_next_maintenance_round() {
    use rtk_types::DurationMs;
    use std::time::Duration;
    let clock = std::sync::Arc::new(OffClock::new(0));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let first = Member::enroll(&pki, 2701, PrincipalKind::Agent).await;
    let second = Member::enroll(&pki, 2702, PrincipalKind::Agent).await;
    introduce(&first, &second).await;
    let a = BrokerClient::start(first.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(second.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let reader = &second.endpoint;
    let mut spaces = Vec::new();
    for seed in [2703, 2704] {
        let lost = Member::enroll(&pki, seed, PrincipalKind::Agent).await;
        introduce(&first, &lost).await;
        introduce(&second, &lost).await;
        let peer = BrokerClient::start(lost.endpoint.clone(), broker.connector());
        peer.connected(WAIT).await.unwrap();
        let space = first
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Swarm),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        join(&pki, &first, &a, &second, space).await;
        join(&pki, &first, &a, &lost, space).await;
        eventually(reader, || async {
            reader
                .space_info(space)
                .await
                .unwrap()
                .devices
                .contains(&lost.device)
        })
        .await;
        let word = rtk_identity::Expulsion {
            device: Some(lost.device),
            principal: lost.principal,
            org: pki.org,
            at: pki.now(),
        };
        let notice = recovery::journaled(
            &pki,
            1,
            pki.now(),
            rtk_identity::IdentityRecord::Expulsion {
                expulsion: rtk_proto::Signed::sign(word, &pki.authority).unwrap(),
                authority: pki.authority_cert.clone(),
            },
        );
        spaces.push((space, lost, peer, notice));
    }
    for (space, lost, peer, notice) in &spaces {
        let thread = lost.endpoint.space_info(*space).await.unwrap().main_thread;
        let control = rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.identity".into(),
            body: rtk_codec::to_vec(notice).unwrap(),
        };
        let sent = lost
            .endpoint
            .send(rtk_sdk::Compose::new(
                *space,
                thread,
                rtk_proto::Payload::Control(control),
            ))
            .await
            .unwrap();
        peer.wait_accepted(sent, WAIT).await.unwrap();
        eventually(reader, || async {
            !reader.departures(*space).await.unwrap().is_empty()
        })
        .await;
        assert!(reader.next_departure_turn().await.unwrap().is_some());
        clock.advance(DurationMs::from_secs(6));
    }
    clock.advance(DurationMs::from_secs(44));
    reader
        .take_departure_turns(&b, Duration::from_secs(60))
        .await;
    for (space, lost, peer, _) in spaces {
        let members = reader.space_info(space).await.unwrap().devices;
        assert!(!members.contains(&lost.device));
        assert!(members.contains(&first.device) && members.contains(&second.device));
        peer.close().await;
    }
    b.close().await;
    a.close().await;
}
