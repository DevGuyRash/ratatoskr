//! Broker and transparency log rotation through the private store (§7.6).
#![forbid(unsafe_code)]

use rtk_broker::cut::{Cut, CutItem, Vouched};
use rtk_broker::{BrokerKeys, KT_KEY_NAME, KeyLine, ServerKeyRotation};
use rtk_types::{Generation, HasOutcome, HeaderDigest, Outcome, Seq, SpaceId, Timestamp};

#[test]
fn each_new_signer_retires_without_revealing_its_seed_or_changing_the_index() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let first = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    let path = dir.join("broker.seed");
    let original = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
    let mut current = first;
    let vrf = current.transparency_vrf();
    for _ in 0..2 {
        let step = current
            .rotate(
                dir,
                None,
                None,
                &cut(&current),
                Timestamp::from_millis(1000),
            )
            .unwrap();
        let c = step.verify().unwrap();
        assert_eq!(c.previous, current.verifying_key());
        assert_eq!(c.previous_log, current.transparency_key());
        assert_ne!(c.previous, c.broker);
        assert_ne!(c.previous_log, c.log);
        assert!(
            current
                .rotate(
                    dir,
                    None,
                    None,
                    &cut(&current),
                    Timestamp::from_millis(1001)
                )
                .is_err()
        );
        current = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
        assert_eq!(c.broker, current.verifying_key());
        assert_eq!(c.log, current.transparency_key());
        assert_eq!(vrf, current.transparency_vrf());
    }
    let mut bytes = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
    assert!(
        !bytes
            .windows(original.len())
            .any(|w| w == original.as_slice())
    );
    bytes[64] ^= 1;
    std::fs::write(path, bytes.as_slice()).unwrap();
    assert!(BrokerKeys::load_or_create(dir, KT_KEY_NAME).is_err());
}

fn item(seq: u64) -> CutItem {
    CutItem {
        space: SpaceId::from_bytes([7; 16]),
        seq: Seq(seq),
        generation: Generation(1),
        digest: HeaderDigest::from_bytes([seq as u8; 32]),
        at: Timestamp::from_millis(seq),
        epoch: 0,
    }
}

fn cut(keys: &BrokerKeys) -> Cut {
    Cut::new(
        keys.verifying_key(),
        (1..=3).map(|seq| Vouched::Item(item(seq))).collect(),
    )
}

/// Whoever takes the stores over reads the changes beside them, and older private keys can't
/// bring the server back to a key it left.
#[test]
fn the_public_line_outlives_the_private_keys_and_refuses_older_ones() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let (seed, line) = (dir.join("broker.seed"), dir.join("key-line.rce"));
    let keys = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    assert!(!line.exists());
    let older = std::fs::read(&seed).unwrap();
    keys.rotate(dir, None, None, &cut(&keys), Timestamp::from_millis(1000))
        .unwrap();
    let written = std::fs::read(&line).unwrap();
    // A change that stopped before the file was written gets it at the next start.
    std::fs::remove_file(&line).unwrap();
    BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    assert_eq!(std::fs::read(&line).unwrap(), written);
    std::fs::write(&seed, older).unwrap();
    let refused = BrokerKeys::load_or_create(dir, KT_KEY_NAME).err().unwrap();
    assert_eq!(refused.outcome(), Outcome::Fenced);
}

/// The old key alone, the new key alone, or a step out of order moves nobody.
#[test]
fn a_change_needs_both_keys_and_leads_only_onwards() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut steps = Vec::new();
    let first = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    for _ in 0..2 {
        let keys = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
        steps.push(
            keys.rotate(dir, None, None, &cut(&keys), Timestamp::from_millis(1000))
                .unwrap(),
        );
    }
    let last = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    let line = last.line();
    // Somebody who was away through both changes takes both, and whoever is there takes none.
    assert_eq!(line.since(&first.verifying_key()).unwrap(), &steps[..]);
    assert!(line.since(&last.verifying_key()).unwrap().is_empty());
    // A key that the line doesn't name gets no proof from it.
    let other = BrokerKeys::from_seed(&[9; 32], KT_KEY_NAME).unwrap();
    assert!(line.since(&other.verifying_key()).is_err());
    let reversed = KeyLine::new(vec![steps[1].clone(), steps[0].clone()]);
    assert!(reversed.since(&first.verifying_key()).is_err());

    // Put the second step's signatures under the first step's change, one at a time.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Open {
        change: rtk_broker::KeyChange,
        outgoing: rtk_crypto::Signature,
        incoming: rtk_crypto::Signature,
        old_note: rtk_kt::CheckpointNote,
        new_note: rtk_kt::CheckpointNote,
    }
    let open = |step: &ServerKeyRotation| -> Open {
        rtk_codec::from_slice(&rtk_codec::to_vec(step).unwrap()).unwrap()
    };
    let closed = |open: &Open| -> ServerKeyRotation {
        rtk_codec::from_slice(&rtk_codec::to_vec(open).unwrap()).unwrap()
    };
    let swaps: [fn(&mut Open, Open); 4] = [
        |step, by| step.outgoing = by.outgoing,
        |step, by| step.incoming = by.incoming,
        |step, by| step.old_note = by.old_note,
        |step, by| step.new_note = by.new_note,
    ];
    for swap in swaps {
        let mut forged = open(&steps[0]);
        swap(&mut forged, open(&steps[1]));
        assert!(closed(&forged).verify().is_err());
    }
    // Neither can the cut be widened afterwards.
    let mut widened = open(&steps[0]);
    widened.change.cut.size += 1;
    assert!(closed(&widened).verify().is_err());
}

/// The nodes of a cluster keep their own signers and change the shared log key once.
#[test]
fn every_node_of_a_cluster_follows_the_first_ones_log_key() {
    let nodes = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let shared = zeroize::Zeroizing::new([5; 32]);
    for node in &nodes {
        let mut file = rtk_crypto::private_fs::create(node.path().join("cluster.seed")).unwrap();
        std::io::Write::write_all(&mut file, shared.as_slice()).unwrap();
    }
    let [first, second] =
        [0, 1].map(|n: usize| BrokerKeys::load_or_create(nodes[n].path(), KT_KEY_NAME).unwrap());
    let at = Timestamp::from_millis(1000);
    let made = first
        .rotate(nodes[0].path(), None, None, &cut(&first), at)
        .unwrap();
    // The second node's step leads to the first one's log key, and to a signer of its own.
    let given = nodes[0].path().join("cluster.seed");
    let step = second
        .rotate(nodes[1].path(), Some(&given), None, &cut(&second), at)
        .unwrap();
    let (made, step) = (made.verify().unwrap(), step.verify().unwrap());
    assert_eq!(made.log, step.log);
    assert_ne!(made.broker, step.broker);
    for (node, change) in nodes.iter().zip([made, step]) {
        let keys = BrokerKeys::load_or_create(node.path(), KT_KEY_NAME).unwrap();
        assert_eq!(keys.verifying_key(), change.broker);
        assert_eq!(keys.transparency_key(), change.log);
    }
    // The same file a second time starts from a log key this node no longer holds.
    let second = BrokerKeys::load_or_create(nodes[1].path(), KT_KEY_NAME).unwrap();
    assert!(
        second
            .rotate(nodes[1].path(), Some(&given), None, &cut(&second), at)
            .is_err()
    );
}
