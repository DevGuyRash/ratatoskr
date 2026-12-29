//! Attachment integrity and retained copies (PRD §7.9, §8.5 and P8).
mod common;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose};

async fn attachments<P, J>(
    _clock: &rtk_env::ManualClock,
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4501, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 4502, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let blobs = common::blobs::Blobs::start(pki).await;
    let bytes = b"STREAM attachment plaintext canary; ".repeat(7000);
    let quota = bytes.len() as u64;
    let first = alice
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(bytes.clone()),
            "report.txt".into(),
            "text/plain".into(),
            quota,
            &blobs,
        )
        .await
        .unwrap();
    let info = first.info();
    let second = alice
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(bytes.clone()),
            "report.txt".into(),
            "text/plain".into(),
            quota,
            &blobs,
        )
        .await
        .unwrap();
    assert_ne!(
        info.ciphertext_hash,
        second.info().ciphertext_hash,
        "every attachment gets a fresh key"
    );
    assert!(!blobs.has_plaintext(b"STREAM attachment plaintext canary"));
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "attached".into(),
            supersedes: None,
        }),
    );
    let deadline = pki
        .now()
        .saturating_add(rtk_types::DurationMs::from_hours(2));
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime { at: deadline }]),
        hide_until_floor: false,
    });
    compose.attachments.push(first);
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint.body(message).await.unwrap().attachments,
        vec![info.clone()]
    );
    assert_eq!(
        bob.endpoint
            .read_attachment(message, 0, quota, &blobs)
            .await
            .unwrap()
            .as_slice(),
        bytes
    );
    // A public SDK caller supplies no separate lineage. The prepared copy carries its
    // source and inherits the absolute burn deadline even when sent as ordinary text.
    let copied = alice
        .endpoint
        .copy_stored_attachment(
            message,
            0,
            space,
            "copy.txt".into(),
            "text/plain".into(),
            quota,
            &blobs,
        )
        .await
        .unwrap();
    assert_ne!(copied.info().ciphertext_hash, info.ciphertext_hash);
    let mut forwarded = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "file copy".into(),
            supersedes: None,
        }),
    );
    forwarded.attachments.push(copied);
    let outbox = alice.endpoint.send(forwarded).await.unwrap();
    a.wait_accepted(outbox, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(outbox).await.unwrap();
    let copy = alice.endpoint.body(reference).await.unwrap();
    assert_eq!(copy.lineage.derived_from, [message].into());
    let header = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.message_ref() == reference)
        .unwrap()
        .header;
    assert!(
        header
            .statement
            .burn_class
            .triggers
            .triggers()
            .contains(&rtk_types::BurnTrigger::AtTime { at: deadline })
    );
    let before = blobs.reads();
    let (range, total) = bob
        .endpoint
        .read_attachment_range(message, 0, 65520, 80, &blobs)
        .await
        .unwrap();
    assert_eq!(range.as_slice(), &bytes[65520..65600]);
    assert_eq!(total, quota);
    let chunks = bytes.len().div_ceil(rtk_crypto::CHUNK_SIZE);
    assert_eq!(
        blobs.reads() - before,
        chunks,
        "cold range verifies the full ciphertext once"
    );
    let before = blobs.reads();
    let (range, _) = bob
        .endpoint
        .read_attachment_range(message, 0, 131072, 80, &blobs)
        .await
        .unwrap();
    assert_eq!(range.as_slice(), &bytes[131072..131152]);
    assert_eq!(
        blobs.reads(),
        before,
        "warm ranges reuse verified ciphertext rather than downloading the attachment again"
    );
    blobs.corrupt(space, info.ciphertext_hash, 0);
    assert!(
        bob.endpoint
            .read_attachment(message, 0, quota, &blobs)
            .await
            .is_err()
    );
    assert_eq!(
        bob.endpoint
            .read_attachment_range(message, 0, 0, 1, &blobs)
            .await
            .unwrap()
            .0
            .as_slice(),
        &bytes[..1]
    );
    blobs.corrupt(space, info.ciphertext_hash, 0);
    let header = broker
        .log(space)
        .await
        .into_iter()
        .find(|d| d.annotation.statement.message_ref() == message)
        .unwrap()
        .header;
    let tombstone = rtk_proto::Signed::sign(
        rtk_proto::Tombstone {
            seq: message.seq,
            signed_header: header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(
                alice.endpoint.request_burn(message).await.unwrap(),
            ),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let mut feeds = pki.feeds(2).statement;
    feeds.tombstones.push(tombstone);
    bob.endpoint
        .apply_feeds(rtk_proto::Signed::sign(feeds, &pki.broker).unwrap())
        .await
        .unwrap();
    assert!(
        bob.endpoint
            .read_attachment(message, 0, quota, &blobs)
            .await
            .is_err()
    );
    assert!(
        bob.endpoint
            .read_attachment_range(message, 0, 0, 1, &blobs)
            .await
            .is_err()
    );
    // Applying the burn never exports an association to a transfer adapter.
    assert!(blobs.contains(space, info.ciphertext_hash));
    let other = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(other).await.unwrap().main_thread;
    let mut cross = Compose::new(
        other,
        thread,
        Payload::Text(TextPayload {
            text: "cross-space".into(),
            supersedes: None,
        }),
    );
    cross.attachments.push(second);
    assert!(
        alice.endpoint.send(cross).await.is_err(),
        "an upload cannot be reused across spaces"
    );
    // One human view includes both the body and its attachment, in either order.
    for attachment_first in [false, true] {
        let attachment = alice
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(b"view-once file".to_vec()),
                "one.txt".into(),
                "text/plain".into(),
                64,
                &blobs,
            )
            .await
            .unwrap();
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: "one view".into(),
                supersedes: None,
            }),
        );
        let hash = attachment.info().ciphertext_hash;
        compose.attachments.push(attachment);
        compose.burn = Some(rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]),
            hide_until_floor: false,
        });
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let message = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        let request = bob.endpoint.request_read_claim(message).await.unwrap();
        bob.endpoint
            .apply_read_claim(broker.read_claim(request).await.unwrap())
            .await
            .unwrap();
        if attachment_first {
            blobs.corrupt(space, hash, 0);
            assert!(
                bob.endpoint
                    .read_attachment(message, 0, 64, &blobs)
                    .await
                    .is_err()
            );
            blobs.corrupt(space, hash, 0);
            assert_eq!(
                bob.endpoint
                    .read_attachment(message, 0, 64, &blobs)
                    .await
                    .unwrap()
                    .as_slice(),
                b"view-once file"
            );
        }
        let dispatched = bob.endpoint.dispatch(message).await.unwrap();
        assert!(
            matches!(dispatched.message_value.payload(), rtk_proto::DispatchPayload::Content(Payload::Text(t)) if t.text == "one view")
        );
        if !attachment_first {
            assert_eq!(
                bob.endpoint
                    .read_attachment(message, 0, 64, &blobs)
                    .await
                    .unwrap()
                    .as_slice(),
                b"view-once file"
            );
        }
        assert!(
            bob.endpoint.dispatch(message).await.is_err(),
            "a second body dispatch is not a second component"
        );
        assert!(
            bob.endpoint
                .read_attachment(message, 0, 64, &blobs)
                .await
                .is_err(),
            "no repeated attachment disclosure"
        );
        bob.endpoint.acknowledge(message).await.unwrap();
        assert!(bob.endpoint.dispatch(message).await.is_err());
        use rtk_types::HasOutcome;
        assert_eq!(
            bob.endpoint
                .read_attachment(message, 0, 64, &blobs)
                .await
                .unwrap_err()
                .outcome(),
            rtk_types::Outcome::TargetBurned
        );
    }
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_attachments_over_tls_on_sqlite() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(common::system_pki().now()));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    attachments(&clock, &pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_attachments_over_tls_on_postgresql() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(common::system_pki().now()));
    let pki = Pki::new(clock.clone());
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    attachments(&clock, &pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_overlapping_download_clears_the_verified_cache_marker() {
    use rtk_sdk::BlobTransport;
    use rtk_types::{HasOutcome, MessageRef, Outcome, SpaceId};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    struct RacingBlobHost<'a> {
        inner: &'a common::blobs::Blobs,
        first: AtomicBool,
        offered: Notify,
        release: Notify,
    }
    impl BlobTransport for RacingBlobHost<'_> {
        async fn publication(
            &self,
            space: SpaceId,
        ) -> rtk_sdk::Result<rtk_proto::Signed<rtk_proto::files::SequencerKey>> {
            self.inner.publication(space).await
        }
        async fn put(
            &self,
            space: SpaceId,
            hash: [u8; 32],
            index: u32,
            ciphertext: Vec<u8>,
        ) -> rtk_sdk::Result<()> {
            self.inner.put(space, hash, index, ciphertext).await
        }
        async fn seal(&self, space: SpaceId, hash: [u8; 32], chunks: u32) -> rtk_sdk::Result<()> {
            self.inner.seal(space, hash, chunks).await
        }
        async fn get_for(
            &self,
            message: MessageRef,
            hash: [u8; 32],
            index: u32,
        ) -> rtk_sdk::Result<Vec<u8>> {
            self.get(message.space, hash, index).await
        }
        async fn get(
            &self,
            space: SpaceId,
            hash: [u8; 32],
            index: u32,
        ) -> rtk_sdk::Result<Vec<u8>> {
            let mut bytes = self.inner.get(space, hash, index).await?;
            if !self.first.swap(true, Ordering::SeqCst) {
                self.offered.notify_one();
                self.release.notified().await;
                bytes[0] ^= 1;
            }
            Ok(bytes)
        }
        async fn delete(
            &self,
            space: SpaceId,
            hash: [u8; 32],
            message: MessageRef,
        ) -> rtk_sdk::Result<()> {
            self.inner.delete(space, hash, message).await
        }
    }

    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 4521, PrincipalKind::Human).await;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let blobs = common::blobs::Blobs::start(&pki).await;
    let plaintext = b"attachment verified by the honest overlapping read".to_vec();
    let prepared = member
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(plaintext.clone()),
            "overlap.txt".into(),
            "text/plain".into(),
            plaintext.len() as u64,
            &blobs,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "attached".into(),
            supersedes: None,
        }),
    );
    compose.attachments.push(prepared);
    let id = member.endpoint.send(compose).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let message = member.endpoint.sent_ref(id).await.unwrap();
    client.close().await;
    let race = RacingBlobHost {
        inner: &blobs,
        first: AtomicBool::new(false),
        offered: Notify::new(),
        release: Notify::new(),
    };
    let length = plaintext.len() as u32;
    let (bad, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(
            member
                .endpoint
                .read_attachment_range(message, 0, 0, length, &race),
            async {
                race.offered.notified().await;
                let honest = member
                    .endpoint
                    .read_attachment_range(message, 0, 0, length, &race)
                    .await
                    .unwrap();
                assert_eq!(honest.0.as_slice(), plaintext.as_slice());
                race.release.notify_one();
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(bad.unwrap_err().outcome(), Outcome::DecryptFailed);
    let restored = member
        .endpoint
        .read_attachment_range(message, 0, 0, length, &blobs)
        .await
        .unwrap();
    assert_eq!(restored.0.as_slice(), plaintext.as_slice());
}

/// PRD §5: the host sees the bucket an attachment falls in, not its size, and the reader gets
/// exactly what was attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachment_sizes_are_padded_and_read_back_exactly() {
    use rtk_sdk::BlobTransport;
    use rtk_types::{MessageRef, SpaceId};

    /// Records the ciphertext bytes the host stores for each upload.
    struct Measured<'a> {
        inner: &'a common::blobs::Blobs,
        stored: std::sync::Mutex<usize>,
    }
    impl BlobTransport for Measured<'_> {
        async fn publication(
            &self,
            space: SpaceId,
        ) -> rtk_sdk::Result<rtk_proto::Signed<rtk_proto::files::SequencerKey>> {
            self.inner.publication(space).await
        }
        async fn put(
            &self,
            space: SpaceId,
            hash: [u8; 32],
            index: u32,
            ciphertext: Vec<u8>,
        ) -> rtk_sdk::Result<()> {
            *self.stored.lock().unwrap() += ciphertext.len();
            self.inner.put(space, hash, index, ciphertext).await
        }
        async fn seal(&self, space: SpaceId, hash: [u8; 32], chunks: u32) -> rtk_sdk::Result<()> {
            self.inner.seal(space, hash, chunks).await
        }
        async fn get_for(
            &self,
            message: MessageRef,
            hash: [u8; 32],
            index: u32,
        ) -> rtk_sdk::Result<Vec<u8>> {
            self.get(message.space, hash, index).await
        }
        async fn get(
            &self,
            space: SpaceId,
            hash: [u8; 32],
            index: u32,
        ) -> rtk_sdk::Result<Vec<u8>> {
            self.inner.get(space, hash, index).await
        }
        async fn delete(
            &self,
            space: SpaceId,
            hash: [u8; 32],
            message: MessageRef,
        ) -> rtk_sdk::Result<()> {
            self.inner.delete(space, hash, message).await
        }
    }

    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 4531, PrincipalKind::Human).await;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let inner = common::blobs::Blobs::start(&pki).await;
    const TAG: usize = 16;
    const CHUNK: usize = 64 * 1024;
    for (size, stored) in [
        (0, 256 + TAG),
        (1, 256 + TAG),
        (256, 256 + TAG),
        (257, 1024 + TAG),
        (20_000, CHUNK + TAG),
        (CHUNK, CHUNK + TAG),
        (CHUNK + 1, 2 * (CHUNK + TAG)),
        (3 * CHUNK - 5, 3 * (CHUNK + TAG)),
    ] {
        let blobs = Measured {
            inner: &inner,
            stored: std::sync::Mutex::new(0),
        };
        let bytes: Vec<u8> = (0..size).map(|index| (index % 251) as u8 + 1).collect();
        let prepared = member
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(bytes.clone()),
                "sized".into(),
                "application/octet-stream".into(),
                size as u64,
                &blobs,
            )
            .await
            .unwrap();
        assert_eq!(*blobs.stored.lock().unwrap(), stored, "{size} bytes");
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: "sized".into(),
                supersedes: None,
            }),
        );
        compose.attachments.push(prepared);
        let id = member.endpoint.send(compose).await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        let message = member.endpoint.sent_ref(id).await.unwrap();
        let read = member
            .endpoint
            .read_attachment(message, 0, size as u64, &blobs)
            .await
            .unwrap();
        assert_eq!(*read, bytes, "{size} bytes");
        let (range, total) = member
            .endpoint
            .read_attachment_range(
                message,
                0,
                (size / 2) as u64,
                (size - size / 2) as u32,
                &blobs,
            )
            .await
            .unwrap();
        assert_eq!((&range[..], total), (&bytes[size / 2..], size as u64));
        // A copy in the same space is padded like its original.
        *blobs.stored.lock().unwrap() = 0;
        member
            .endpoint
            .copy_stored_attachment(
                message,
                0,
                space,
                "copy".into(),
                "application/octet-stream".into(),
                size as u64,
                &blobs,
            )
            .await
            .unwrap();
        assert_eq!(
            *blobs.stored.lock().unwrap(),
            stored,
            "{size} bytes, copied"
        );
    }
}
