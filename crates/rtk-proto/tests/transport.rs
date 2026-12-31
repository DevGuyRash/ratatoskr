//! Frames (§4.3) and the bounded frame transport.

mod common;

use common::*;
use futures::FutureExt;
use futures::executor::block_on;
use rtk_proto::*;
use rtk_types::{DurationMs, HasOutcome, Kind, OpClass, Outcome, Seq};

#[test]
fn frames_carry_typed_bodies_under_their_capability_and_operation() {
    let keys = keys();
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("x"),
        &[],
    );
    let frame = Frame::wrap(7, &sent.deliver).unwrap();
    assert_eq!(frame.cap.as_str(), "core.signature-binding");
    assert_eq!(frame.op, "deliver");
    assert_eq!(frame.corr, 7);
    assert!(frame.is::<Deliver>());
    assert_eq!(frame.open::<Deliver>().unwrap(), sent.deliver);
    assert_eq!(
        frame.open::<SendMessage>().unwrap_err(),
        ProtoError::UnexpectedOperation
    );

    let ack = Frame::wrap(
        8,
        &AttemptAck {
            commit: None,
            reconciliation: None,
            attempt_id: attempt(),
            position: 1,
            deduplicated: false,
        },
    )
    .unwrap();
    assert_eq!(ack.cap.as_str(), "journal.evidence");
    let refused = Frame::wrap(
        9,
        &Overloaded {
            retry_after: DurationMs::from_secs(2),
        },
    )
    .unwrap();
    assert_eq!(refused.cap.as_str(), "core.typed-outcomes");
}

#[test]
fn the_memory_transport_carries_encoded_frames_both_ways() {
    let (mut client, mut broker) = MemoryTransport::pair(4, MAX_FRAME_LEN);
    block_on(async {
        let read = CursorRead {
            space: space(),
            after: Seq(10),
            max: 50,
        };
        client.send(Frame::wrap(1, &read).unwrap()).await.unwrap();
        let got = broker.recv().await.unwrap();
        assert_eq!(got.open::<CursorRead>().unwrap(), read);

        let end = CursorEnd {
            e1_available: None,
            space: space(),
            through: Seq(12),
        };
        broker.send(Frame::wrap(1, &end).unwrap()).await.unwrap();
        assert_eq!(
            client.recv().await.unwrap().open::<CursorEnd>().unwrap(),
            end
        );
    });
}

#[test]
fn oversized_frames_are_refused_in_both_directions() {
    let (mut small, _peer) = MemoryTransport::pair(4, 64);
    let big = Frame {
        cap: "core.signature-binding".parse().unwrap(),
        op: "send".to_owned(),
        corr: 1,
        body: vec![0; 128],
    };
    let error = block_on(small.send(big.clone())).unwrap_err();
    assert_eq!(error.outcome(), Outcome::Malformed);
    let bytes = big.encode().unwrap();
    assert_eq!(
        Frame::decode(&bytes, 64).unwrap_err(),
        ProtoError::FrameTooLarge {
            len: bytes.len(),
            limit: 64
        }
    );
    assert_eq!(Frame::decode(&bytes, MAX_FRAME_LEN).unwrap(), big);
}

#[test]
fn a_full_buffer_makes_the_sender_wait() {
    let (mut sender, mut receiver) = MemoryTransport::pair(1, MAX_FRAME_LEN);
    let frame = || Frame::wrap(1, &SessionResume::default()).unwrap();
    // The channel holds its buffer plus one slot per sender, then pushes back.
    let mut accepted = 0;
    while sender.send(frame()).now_or_never().is_some() {
        accepted += 1;
        assert!(accepted < 16, "the buffer is not bounded");
    }
    assert_eq!(accepted, 2);
    // The send that was waiting, then dropped, sent nothing: exactly two frames arrive.
    block_on(async {
        receiver.recv().await.unwrap();
        receiver.recv().await.unwrap();
    });
    assert!(receiver.recv().now_or_never().is_none());
    block_on(async {
        sender.send(frame()).await.unwrap();
        receiver.recv().await.unwrap();
    });
}

#[test]
fn a_closed_peer_is_target_unavailable() {
    let (mut client, broker) = MemoryTransport::pair(1, MAX_FRAME_LEN);
    drop(broker);
    let error = block_on(client.recv()).unwrap_err();
    assert_eq!(error, TransportError::Closed);
    assert_eq!(error.outcome(), Outcome::TargetUnavailable);
    let error =
        block_on(client.send(Frame::wrap(1, &SessionResume::default()).unwrap())).unwrap_err();
    assert_eq!(error, TransportError::Closed);
}
