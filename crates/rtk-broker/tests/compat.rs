//! Records and frames written before a field was added keep decoding byte for byte
//! (architecture §4.2, §19): a space roster stored before device-key rotations and join-consents,
//! a membership commit sent before them, identity-journal submissions and reads sent before an
//! identity authority's access, an identity-journal page sent before pages were signed, and a KT
//! publication signed before journal positions. The earlier shapes
//! are spelled out here independently of the current types; `tests/golden/compat.txt` pins the
//! bytes of both shapes (`RTK_BLESS_GOLDEN=1` rewrites it).

use std::collections::BTreeMap;

use rtk_broker::wire::{
    AuthorityAccess, IdentityAuthorityAccess, IdentityLog, IdentityLogEntry, IdentityLogProgress,
    IdentityLogRead, IdentitySequenced, IdentitySubmit, JoinEvidence, KeyRotation, KtPublication,
    MembershipCommit, Roster, RosterEntry,
};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::IdentityAuthorityKeyCertificate;
use rtk_proto::{
    Admitter, AuthorityEvent, ControllerStatement, ControllerStatementBody, DeviceCertificate,
    Frame, FrameBody, Signed, SignedControllerStatement, SignedHeader,
};
use rtk_types::{ClientClass, DeviceId, KeyCustody, OrgId, PrincipalId, Seq, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct LegacyRosterEntry {
    principal: PrincipalId,
    certificate: Signed<DeviceCertificate>,
    joined_at: Seq,
}

#[derive(Serialize)]
struct LegacyRoster {
    epoch: u64,
    members: BTreeMap<DeviceId, LegacyRosterEntry>,
}

#[derive(Serialize, Deserialize)]
struct LegacyMembershipCommit {
    device_generation: u64,
    header: SignedHeader,
    #[serde(with = "serde_bytes")]
    mls: Vec<u8>,
    adds: Vec<Signed<DeviceCertificate>>,
    removes: Vec<DeviceId>,
    #[serde(with = "serde_bytes")]
    welcome: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct LegacyIdentitySubmit {
    event: AuthorityEvent,
}

#[derive(Serialize, Deserialize)]
struct LegacyIdentityLogRead {
    principal: PrincipalId,
    after: u64,
}

#[derive(Serialize)]
struct LegacyIdentityLog {
    entries: Vec<IdentityLogEntry>,
    through: u64,
}

// The earlier frames travel under the same capability and operation as the current ones.
impl FrameBody for LegacyMembershipCommit {
    const CAP: &'static str = <MembershipCommit as FrameBody>::CAP;
    const OP: &'static str = <MembershipCommit as FrameBody>::OP;
}
impl FrameBody for LegacyIdentitySubmit {
    const CAP: &'static str = <IdentitySubmit as FrameBody>::CAP;
    const OP: &'static str = <IdentitySubmit as FrameBody>::OP;
}
impl FrameBody for LegacyIdentityLogRead {
    const CAP: &'static str = <IdentityLogRead as FrameBody>::CAP;
    const OP: &'static str = <IdentityLogRead as FrameBody>::OP;
}

#[derive(Serialize)]
struct LegacyKtPublication {
    org: OrgId,
    entry: rtk_kt::KtEntry,
    previous: Option<[u8; 32]>,
    issued_at: Timestamp,
}

impl rtk_proto::Statement for LegacyKtPublication {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.kt-publication",
            rtk_crypto::KeyClass::IdentityAuthority,
        )
    }
}

/// The deterministic inputs every vector is built from.
struct Sample {
    principal: PrincipalId,
    org: OrgId,
    device: DeviceId,
    device_key: SigningKey,
    authority: SigningKey,
    root: SigningKey,
    certificate: Signed<DeviceCertificate>,
    header: SignedHeader,
    at: Timestamp,
}

fn key(seed: u64, class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed), class)
}

fn sample() -> Sample {
    // Pin the header these legacy commits actually carried. The protocol crate's current
    // header vector can change its sample inputs without changing these retained records.
    let vectors = include_str!("golden/compat-signed-header.txt");
    let header = vectors
        .lines()
        .find_map(|line| line.strip_prefix("signed-header "))
        .unwrap();
    let header: SignedHeader =
        rtk_codec::from_slice(&data_encoding::HEXLOWER.decode(header.as_bytes()).unwrap()).unwrap();
    let (principal, device) = (
        PrincipalId::from_bytes([1; 16]),
        DeviceId::from_bytes([2; 16]),
    );
    let device_key = key(11, KeyClass::Device);
    let at = Timestamp::from_millis(1_790_000_000_000);
    let certificate = Signed::sign(
        DeviceCertificate {
            device,
            principal,
            device_key: device_key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(device),
            issued_at: at,
        },
        &device_key,
    )
    .unwrap();
    Sample {
        principal,
        org: OrgId::from_bytes([3; 16]),
        device,
        device_key,
        authority: key(12, KeyClass::IdentityAuthority),
        root: key(13, KeyClass::OrgRoot),
        certificate,
        header,
        at,
    }
}

fn event(s: &Sample) -> AuthorityEvent {
    AuthorityEvent::ControllerVeto(SignedControllerStatement {
        statement: ControllerStatement {
            principal: s.principal,
            body: ControllerStatementBody::Veto { change: [9; 32] },
            signed_at: s.at,
        },
        signatures: Vec::new(),
    })
}

fn kt_entry(s: &Sample) -> rtk_kt::KtEntry {
    rtk_kt::KtEntry {
        principal: s.principal,
        devices: vec![s.certificate.statement.clone()],
        custodian_keys: Vec::new(),
        credentials: Vec::new(),
        controller_set: None,
        attributes: Vec::new(),
    }
}

fn access(s: &Sample) -> AuthorityAccess {
    AuthorityAccess {
        access: Signed::sign(
            IdentityAuthorityAccess {
                org: s.org,
                principal: s.principal,
                issued_at: s.at,
            },
            &s.authority,
        )
        .unwrap(),
        authority: IdentityAuthorityKeyCertificate::sign(
            s.org,
            s.authority.verifying_key(),
            s.at,
            Timestamp::from_millis(s.at.as_millis() + 86_400_000),
            &s.root,
        )
        .unwrap(),
    }
}

/// The join-consent the sample device signed for a space.
fn consent(s: &Sample) -> Signed<rtk_proto::JoinConsent> {
    Signed::sign(
        rtk_proto::JoinConsent {
            space: rtk_types::SpaceId::from_bytes([5; 16]),
            key_package_ref: rtk_proto::KeyPackageRef([6; 32]),
            inviter_principal: PrincipalId::from_bytes([7; 16]),
            expiry: s.at,
            redemption: None,
        },
        &s.device_key,
    )
    .unwrap()
}

fn rotation(s: &Sample) -> KeyRotation {
    let next = key(14, KeyClass::Device);
    KeyRotation {
        rotation: rtk_identity::DeviceKeyRotation::sign(
            s.principal,
            s.device,
            &s.device_key,
            &next,
            s.at,
        )
        .unwrap(),
        certificate: Signed::sign(
            DeviceCertificate {
                device_key: next.verifying_key(),
                ..s.certificate.statement.clone()
            },
            &next,
        )
        .unwrap(),
    }
}

/// The strict decoder the broker reads stored records with.
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, rtk_codec::Error> {
    rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: bytes.len(),
            ..rtk_codec::Limits::DEFAULT
        },
    )
}

/// A frame as a client written before the field sent it, opened as the current body `B`.
fn reopened<B: FrameBody>(legacy: &impl FrameBody) -> B {
    Frame::wrap(0, legacy).unwrap().open().unwrap()
}

#[test]
fn records_and_frames_written_before_a_field_decode_byte_for_byte() {
    let s = sample();
    let mut vectors = Vec::new();

    // A roster stored before rotations: every entry reads back as unrotated, and stores again
    // exactly as it was.
    let legacy = rtk_codec::to_vec(&LegacyRoster {
        epoch: 3,
        members: BTreeMap::from([(
            s.device,
            LegacyRosterEntry {
                principal: s.principal,
                certificate: s.certificate.clone(),
                joined_at: Seq(0),
            },
        )]),
    })
    .unwrap();
    let roster: Roster = decode(&legacy).unwrap();
    let entry = &roster.members[&s.device];
    assert_eq!(
        (entry.principal, entry.joined_at, entry.rotated_from),
        (s.principal, Seq(0), None)
    );
    assert_eq!(entry.certificate, s.certificate);
    assert_eq!(rtk_codec::to_vec(&roster).unwrap(), legacy);
    vectors.push(("legacy-roster", legacy));
    let mut rotated = roster.clone();
    rotated.members.get_mut(&s.device).unwrap().rotated_from = Some(s.device_key.verifying_key());
    let bytes = rtk_codec::to_vec(&rotated).unwrap();
    assert_eq!(decode::<Roster>(&bytes).unwrap(), rotated);
    vectors.push(("roster-rotated", bytes));
    // An entry keeps the join-consent its device signed for the space.
    let mut consented = roster.clone();
    consented.members.get_mut(&s.device).unwrap().consent = Some(consent(&s));
    let bytes = rtk_codec::to_vec(&consented).unwrap();
    let decoded = decode::<Roster>(&bytes).unwrap();
    assert_eq!(decoded, consented);
    assert_eq!(
        decoded.members[&s.device].evidence(),
        Some(JoinEvidence {
            certificate: s.certificate.clone(),
            consent: consent(&s),
        })
    );
    vectors.push(("roster-consent", bytes));
    let mut pending = roster.clone();
    pending
        .members
        .get_mut(&s.device)
        .unwrap()
        .journal_admission = Some(rtk_broker::wire::JournalAdmission::Pending);
    let bytes = rtk_codec::to_vec(&pending).unwrap();
    assert_eq!(decode::<Roster>(&bytes).unwrap(), pending);
    vectors.push(("roster-journal-pending", bytes));
    let broker_key = key(8200, KeyClass::Broker);
    let permission = Signed::sign(
        rtk_broker::identity_admission::JournalPermission {
            home: None,
            principal: s.principal,
            org: s.org,
            device: s.device,
            space: consent(&s).statement.space,
            sequencer: rtk_proto::BrokerId::from_key(&broker_key.verifying_key()),
            expires: s.at.saturating_add(rtk_types::DurationMs::from_hours(1)),
            consent: Some(consent(&s)),
        },
        &s.device_key,
    )
    .unwrap();
    let validation = Signed::sign(
        rtk_broker::identity_admission::ValidatedAdmission {
            home_nonce: None,
            certificate: s.certificate.clone(),
            permission,
        },
        &broker_key,
    )
    .unwrap();
    let receipt = Signed::sign(
        rtk_broker::identity_admission::AdmissionReceipt {
            validation,
            generation: rtk_types::Generation(1),
            joined_at: Seq(1),
            accepted_at: s.at,
        },
        &broker_key,
    )
    .unwrap();
    let mut admitted = roster.clone();
    admitted
        .members
        .get_mut(&s.device)
        .unwrap()
        .journal_admission = Some(rtk_broker::wire::JournalAdmission::Admitted(Box::new(
        receipt,
    )));
    let bytes = rtk_codec::to_vec(&admitted).unwrap();
    assert_eq!(decode::<Roster>(&bytes).unwrap(), admitted);
    vectors.push(("roster-journal-admitted", bytes));
    // A device a commit removed keeps the stay it had.
    let mut departed = roster.clone();
    departed.remove(s.device, Seq(9), None, Seq(0));
    assert!(departed.members.is_empty());
    assert_eq!(departed.departed[&s.device].until, Seq(9));
    let bytes = rtk_codec::to_vec(&departed).unwrap();
    assert_eq!(decode::<Roster>(&bytes).unwrap(), departed);
    vectors.push(("roster-departed", bytes));

    // A membership commit sent before rotations, framed as the commit operation.
    let commit = LegacyMembershipCommit {
        device_generation: 7,
        header: s.header.clone(),
        mls: vec![1, 2, 3],
        adds: vec![s.certificate.clone()],
        removes: vec![DeviceId::from_bytes([4; 16])],
        welcome: vec![5, 6],
    };
    let legacy = rtk_codec::to_vec(&commit).unwrap();
    let decoded: MembershipCommit = reopened(&commit);
    assert_eq!(
        decoded,
        MembershipCommit {
            device_generation: 7,
            header: s.header.clone(),
            mls: vec![1, 2, 3],
            adds: vec![s.certificate.clone()],
            removes: vec![DeviceId::from_bytes([4; 16])],
            welcome: vec![5, 6],
            rotation: None,
            consents: Vec::new(),
            permissions: Vec::new(),
            rests_on: None,
        }
    );
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), legacy);
    let legacy_commit = vectors.len();
    vectors.push(("legacy-membership-commit", legacy));
    let rotating = MembershipCommit {
        rotation: Some(Box::new(rotation(&s))),
        ..decoded.clone()
    };
    let bytes = rtk_codec::to_vec(&rotating).unwrap();
    assert_eq!(decode::<MembershipCommit>(&bytes).unwrap(), rotating);
    vectors.push(("membership-commit-rotation", bytes));
    // A commit carries the join-consent of the device it adds.
    let consenting = MembershipCommit {
        consents: vec![consent(&s)],
        ..decoded
    };
    let bytes = rtk_codec::to_vec(&consenting).unwrap();
    assert_eq!(decode::<MembershipCommit>(&bytes).unwrap(), consenting);
    vectors.push(("membership-commit-consents", bytes));
    let permitted = MembershipCommit {
        permissions: vec![
            Signed::sign(
                rtk_broker::identity_admission::JournalPermission {
                    home: None,
                    principal: s.principal,
                    org: s.org,
                    device: s.device,
                    space: consenting.header.statement.space,
                    sequencer: rtk_proto::BrokerId::from_key(
                        &key(8100, KeyClass::Broker).verifying_key(),
                    ),
                    expires: s.at,
                    consent: Some(consent(&s)),
                },
                &s.device_key,
            )
            .unwrap(),
        ],
        ..consenting
    };
    let bytes = rtk_codec::to_vec(&permitted).unwrap();
    assert_eq!(decode::<MembershipCommit>(&bytes).unwrap(), permitted);
    vectors.push(("membership-commit-permissions", bytes));
    // A commit that rests on a right says what its committer knew.
    let resting = MembershipCommit {
        rests_on: Some(rtk_broker::wire::CommitBasis {
            after: Seq(4),
            until: Some(s.at),
        }),
        ..decode::<MembershipCommit>(&vectors[legacy_commit].1).unwrap()
    };
    let bytes = rtk_codec::to_vec(&resting).unwrap();
    assert_eq!(decode::<MembershipCommit>(&bytes).unwrap(), resting);
    vectors.push(("membership-commit-rests-on", bytes));

    // Identity-journal submissions and reads sent before an identity authority's access.
    let submit = LegacyIdentitySubmit { event: event(&s) };
    let legacy = rtk_codec::to_vec(&submit).unwrap();
    let decoded: IdentitySubmit = reopened(&submit);
    assert_eq!((&decoded.event, &decoded.authority), (&event(&s), &None));
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), legacy);
    vectors.push(("legacy-identity-submit", legacy));
    let bytes = rtk_codec::to_vec(&IdentitySubmit {
        event: event(&s),
        authority: Some(access(&s)),
    })
    .unwrap();
    assert_eq!(
        decode::<IdentitySubmit>(&bytes).unwrap().authority,
        Some(access(&s))
    );
    vectors.push(("identity-submit-authority", bytes));
    let read = LegacyIdentityLogRead {
        principal: s.principal,
        after: 5,
    };
    let legacy = rtk_codec::to_vec(&read).unwrap();
    let decoded: IdentityLogRead = reopened(&read);
    assert_eq!(
        decoded,
        IdentityLogRead {
            principal: s.principal,
            after: 5,
            authority: None,
            space: None,
            org: None,
        }
    );
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), legacy);
    vectors.push(("legacy-identity-log-read", legacy));
    let bytes = rtk_codec::to_vec(&IdentityLogRead {
        authority: Some(access(&s)),
        ..decoded
    })
    .unwrap();
    assert_eq!(
        decode::<IdentityLogRead>(&bytes).unwrap().authority,
        Some(access(&s))
    );
    vectors.push(("identity-log-read-authority", bytes));
    // A member reads another principal's journal through a space they share.
    let space = rtk_types::SpaceId::from_bytes([3; 16]);
    let bytes = rtk_codec::to_vec(&IdentityLogRead {
        space: Some(space),
        ..decoded.clone()
    })
    .unwrap();
    assert_eq!(
        decode::<IdentityLogRead>(&bytes).unwrap().space,
        Some(space)
    );
    vectors.push(("identity-log-read-space", bytes));
    // It names the principal's org, so a sequencer that does not home the principal reaches
    // the broker that does.
    let org = rtk_types::OrgId::from_bytes([4; 16]);
    let bytes = rtk_codec::to_vec(&IdentityLogRead {
        space: Some(space),
        org: Some(org),
        ..decoded
    })
    .unwrap();
    assert_eq!(decode::<IdentityLogRead>(&bytes).unwrap().org, Some(org));
    vectors.push(("identity-log-read-org", bytes));
    // A page sent before pages were signed reads back with no progress, and is written again
    // exactly as it was; a signed page carries what it covers.
    let broker = key(15, KeyClass::Broker);
    let entries = vec![IdentityLogEntry {
        receipt: Signed::sign(
            IdentitySequenced {
                principal: s.principal,
                position: 7,
                event: event(&s).dedup_key().unwrap().0,
                sequenced_at: s.at,
            },
            &broker,
        )
        .unwrap(),
        event: event(&s),
    }];
    let legacy = rtk_codec::to_vec(&LegacyIdentityLog {
        entries: entries.clone(),
        through: 9,
    })
    .unwrap();
    let decoded: IdentityLog = decode(&legacy).unwrap();
    assert_eq!(
        decoded,
        IdentityLog {
            entries: entries.clone(),
            through: 9,
            progress: None,
        }
    );
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), legacy);
    vectors.push(("legacy-identity-log", legacy));
    let progress = Signed::sign(
        IdentityLogProgress {
            read_at: None, // The original signed shape must still round-trip.
            principal: s.principal,
            after: 5,
            through: 9,
            receipts: IdentityLogProgress::receipts(&entries).unwrap(),
        },
        &broker,
    )
    .unwrap();
    let bytes = rtk_codec::to_vec(&IdentityLog {
        progress: Some(progress.clone()),
        ..decoded
    })
    .unwrap();
    assert_eq!(
        decode::<IdentityLog>(&bytes).unwrap().progress,
        Some(progress)
    );
    vectors.push(("identity-log-progress", bytes));

    // A KT publication signed before journal positions reflects the empty journal, and its
    // signature still verifies over the shape it was signed in.
    let signed = Signed::sign(
        LegacyKtPublication {
            org: s.org,
            entry: kt_entry(&s),
            previous: Some([7; 32]),
            issued_at: s.at,
        },
        &s.authority,
    )
    .unwrap();
    let legacy = rtk_codec::to_vec(&signed).unwrap();
    let decoded: Signed<KtPublication> = decode(&legacy).unwrap();
    let publication = decoded.verify(&s.authority.verifying_key()).unwrap();
    assert_eq!(publication.journal, 0);
    assert_eq!(publication.entry, kt_entry(&s));
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), legacy);
    vectors.push(("legacy-kt-publication", legacy));
    let current = Signed::sign(
        KtPublication {
            journal: 4,
            ..decoded.statement
        },
        &s.authority,
    )
    .unwrap();
    let bytes = rtk_codec::to_vec(&current).unwrap();
    let decoded: Signed<KtPublication> = decode(&bytes).unwrap();
    assert_eq!(
        decoded
            .verify(&s.authority.verifying_key())
            .unwrap()
            .journal,
        4
    );
    vectors.push(("kt-publication-journal", bytes));

    let rendered: String = vectors
        .iter()
        .map(|(name, bytes)| format!("{name} {}\n", data_encoding::HEXLOWER.encode(bytes)))
        .collect();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/compat.txt");
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(rendered, std::fs::read_to_string(path).unwrap());
}

#[test]
fn a_newer_field_written_with_its_default_or_an_unknown_field_is_refused() {
    let s = sample();
    // The current shape with the newer field holding its default is not canonical.
    #[derive(Serialize)]
    struct DefaultedRead {
        principal: PrincipalId,
        after: u64,
        authority: Option<AuthorityAccess>,
    }
    let bytes = rtk_codec::to_vec(&DefaultedRead {
        principal: s.principal,
        after: 5,
        authority: None,
    })
    .unwrap();
    assert!(decode::<IdentityLogRead>(&bytes).is_err());
    #[derive(Serialize)]
    struct DefaultedEntry {
        principal: PrincipalId,
        certificate: Signed<DeviceCertificate>,
        joined_at: Seq,
        rotated_from: Option<rtk_crypto::VerifyingKey>,
    }
    let bytes = rtk_codec::to_vec(&DefaultedEntry {
        principal: s.principal,
        certificate: s.certificate.clone(),
        joined_at: Seq(0),
        rotated_from: None,
    })
    .unwrap();
    assert!(decode::<RosterEntry>(&bytes).is_err());
    // A field neither shape has, or a missing field of the earlier shape, is refused.
    #[derive(Serialize)]
    struct Unknown {
        after: u64,
        principal: PrincipalId,
        reader: u64,
    }
    let bytes = rtk_codec::to_vec(&Unknown {
        after: 5,
        principal: s.principal,
        reader: 1,
    })
    .unwrap();
    assert!(decode::<IdentityLogRead>(&bytes).is_err());
    #[derive(Serialize)]
    struct Missing {
        principal: PrincipalId,
    }
    let bytes = rtk_codec::to_vec(&Missing {
        principal: s.principal,
    })
    .unwrap();
    assert!(decode::<IdentityLogRead>(&bytes).is_err());
    let mut bytes = rtk_codec::to_vec(&LegacyIdentityLogRead {
        principal: s.principal,
        after: 5,
    })
    .unwrap();
    bytes.push(0);
    assert!(decode::<IdentityLogRead>(&bytes).is_err());
}
