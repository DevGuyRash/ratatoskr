//! What a space's sequencer and the publisher of its policy sign for a custodian (§7.11 "Using a
//! secret" steps 3 and 4), put together here from the public statements alone.
use super::*;
use rtk_custodian::protocol::GateCall;
use rtk_proto::custody::{
    ANDON_CONTROL, AndonScope, AttemptProof, Behind, ControlMark, CustodyHead, CustodyMember,
    EffectOpening, GrantAnchor, Openings, ROLE_CONTROL, Shift, UseGrants,
};
use rtk_proto::endpoint_feeds::{AuthorityFeeds, FeedCursor, FeedQuery, FeedSnapshot};
use rtk_proto::{AndonControl, AttemptCommit, AttemptEvent, AttemptRecord, EvidenceEvent, ExtKey};
use rtk_types::{RequestId, Seq};
use std::sync::LazyLock;

/// Every member's device signs with this key; which member it is, the roster says.
pub static DEVICE: LazyLock<SigningKey> =
    LazyLock::new(|| SigningKey::generate(&mut OsRng, KeyClass::Device));
const MEMBERS: std::ops::RangeInclusive<u8> = 1..=9;
/// The member who may stop work, and whose device signs the grants.
pub const OPERATOR: u8 = 1;

pub fn device_of(member: u8) -> DeviceId {
    DeviceId::from_bytes([member; 16])
}

/// A space as its latest page shows it: everybody may use and share secrets, and one may stop work.
#[derive(Clone)]
pub struct SignedSpace {
    pub grants: UseGrants,
    pub members: BTreeMap<DeviceId, CustodyMember>,
    pub anchored_by: DeviceId,
    /// The position up to which the grants take everything in.
    pub anchored_at: Seq,
    /// More controls follow on the next page.
    /// How many controls the sequencer tells on one page.
    pub per_page: usize,
    pub controls: Vec<(ControlMark, Vec<u8>)>,
}
impl Default for SignedSpace {
    fn default() -> Self {
        let everybody: BTreeMap<_, _> = MEMBERS.map(|n| (principal(n), None)).collect();
        Self {
            grants: UseGrants {
                generation: Generation(1),
                users: everybody.clone(),
                sharers: everybody,
                approvers: BTreeMap::new(),
                operators: [(principal(OPERATOR), None)].into(),
                approvals_on_e3: false,
                threshold: 1,
                stops: BTreeMap::new(),
                devices: MEMBERS.map(device_of).collect(),
                editors: [(principal(OPERATOR), None)].into(),
                rests_on: BTreeMap::new(),
                changed: Seq(0),
                policy_signature: DEVICE
                    .sign(
                        rtk_crypto::StatementClass::new("fixture.policy", KeyClass::Device),
                        b"policy",
                    )
                    .unwrap(),
                succession: None,
                administrators: BTreeMap::new(),
            },
            members: MEMBERS.map(|n| (device_of(n), member(n, 1))).collect(),
            anchored_by: device_of(OPERATOR),
            anchored_at: Seq(5),
            per_page: usize::MAX,
            controls: vec![],
        }
    }
}
/// The member `n`, in the space since `since`.
pub fn member(n: u8, since: u64) -> CustodyMember {
    CustodyMember {
        principal: principal(n),
        key: DEVICE.verifying_key(),
        since: Seq(since),
    }
}
/// The signed header of a message that `sender` sent.
fn header(
    sender: u8,
    kind: rtk_types::Kind,
    op_class: rtk_types::OpClass,
    request_id: RequestId,
) -> rtk_proto::PublicHeader {
    rtk_proto::PublicHeader {
        space: space(),
        thread: rtk_types::ThreadId::from_bytes([8; 16]),
        sender_device: device_of(sender),
        file_commitment: None,
        kind,
        op_class,
        request_id,
        parent_request: None,
        ancestry_digest: rtk_proto::AncestryDigest::root(&space(), &request_id),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket: rtk_proto::SizeBucket(4096),
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake_requested: rtk_types::WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: rtk_proto::HeaderBurnClass::default(),
        retention_class: rtk_types::RetentionClass::default(),
        effect_class: None,
        idempotency_key: rtk_proto::IdempotencyKey(random16()),
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: rtk_proto::ChainLink::GENESIS,
    }
}
impl SignedSpace {
    /// `editor` changes a role: that takes it from `loses`, and gives somebody something.
    pub fn role(&mut self, editor: u8, loses: &[u8], gives: bool, at: Timestamp) {
        let shift = Shift {
            loses: loses.iter().map(|n| principal(*n)).collect(),
            gives,
            seen: Seq(0),
            approvals: None,
        };
        let body = shift.wrap(b"what members read").unwrap();
        self.control(editor, ROLE_CONTROL, body, at);
    }

    /// New grants that take in every control so far, and name `stops`.
    pub fn sign_again(&mut self, stops: BTreeMap<AndonScope, rtk_proto::custody::Andon>) {
        self.anchored_at = self.last();
        self.grants.stops = stops;
    }

    /// What `member` may do rests on a grant by a device of `issuer`.
    pub fn granted(&mut self, member: u8, issuer: u8) {
        self.grants.rests_on.insert(
            principal(member),
            [Behind {
                issuer: principal(issuer),
                device: Some(device_of(issuer)),
            }]
            .into(),
        );
    }

    fn last(&self) -> Seq {
        self.controls.last().map_or(Seq(0), |(mark, _)| mark.seq)
    }

    /// A control whose header says that it takes something away, sequenced after the grants.
    pub fn control(&mut self, sender: u8, name: &str, body: Vec<u8>, at: Timestamp) {
        let request = RequestId::from_bytes(random16());
        let sealed = rtk_proto::SealedBody::new(
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: name.into(),
                body,
            }),
            rtk_crypto::FrankingKey::from_bytes(random32()),
        );
        let (bucket, padded) = sealed.to_plaintext(&[4096]).unwrap();
        let (kind, class) = (rtk_types::Kind::Control, rtk_types::OpClass::Control);
        let mut header = header(sender, kind, class, request);
        header.size_bucket = bucket;
        header.content_commitment = rtk_crypto::commit(
            &sealed.franking_key,
            &header.commitment_input().unwrap(),
            &sealed.encode().unwrap(),
        );
        self.controls.push((
            ControlMark {
                seq: Seq(6 + self.controls.len() as u64),
                at,
                sender: principal(sender),
                header: Signed::sign(header, &DEVICE).unwrap(),
            },
            padded.to_vec(),
        ));
    }

    /// `sender` stops the work of `scope`, or lets it go on.
    pub fn stop(&mut self, sender: u8, scope: AndonScope, raised: bool, at: Timestamp) {
        let change = (scope, AndonControl::StopExecution, raised);
        self.control(
            sender,
            ANDON_CONTROL,
            rtk_codec::to_vec(&change).unwrap(),
            at,
        );
    }

    /// What the sequencer says to somebody who asked for the controls behind `after`.
    pub fn head(&self, space: SpaceId, after: Option<Seq>) -> CustodyHead {
        let after = match after {
            Some(Seq(u64::MAX)) | None => self.anchored_at,
            Some(after) => after,
        };
        let behind = || {
            let marks = self.controls.iter().map(|(mark, _)| mark);
            marks.filter(|mark| mark.seq > after)
        };
        let controls: Vec<_> = behind().take(self.per_page).cloned().collect();
        let more = controls.len() < behind().count();
        let anchor = GrantAnchor {
            space,
            through: self.anchored_at,
            grants: self.grants.digest().unwrap(),
            issuer: self.anchored_by,
        };
        CustodyHead {
            anchor: Signed::sign(anchor, &DEVICE).unwrap(),
            members: self.members.clone(),
            through: match controls.last() {
                Some(mark) if more => mark.seq,
                _ => self.last(),
            },
            controls,
            more,
        }
    }

    /// The sequencer's page, which commits to all of it.
    pub fn snapshot(&self, q: FeedQuery, broker: &SigningKey, now: Timestamp) -> Vec<u8> {
        let head = rtk_proto::FeedHead {
            position: 1,
            hash: [4; 32],
        };
        let space = q.spaces[0];
        let snapshot = FeedSnapshot {
            custody: Some(self.head(space, q.control_after)),
            home: None,
            nonce: q.nonce,
            device: q.device,
            spaces: q.spaces,
            after: q.cursors,
            cursors: vec![FeedCursor {
                scope: rtk_proto::Scope::Space(space),
                position: 1,
                hash: rtk_proto::EntryHash([3; 32]),
            }],
            feeds: Some(
                Signed::sign(
                    AuthorityFeeds {
                        revocation_head: Some((head, now)),
                        burn_head: Some((head, now)),
                        revoked_tokens: vec![],
                        tombstones: vec![],
                        kt_head: None,
                        kt_at: None,
                    },
                    broker,
                )
                .unwrap(),
            ),
            revoked_secrets: vec![],
            burns: vec![],
            logs: vec![(space, Seq(5 + self.controls.len() as u64))],
        };
        rtk_codec::to_vec(&Signed::sign(snapshot, broker).unwrap()).unwrap()
    }

    /// What an honest gate shows beside the page.
    pub fn openings(&self) -> Box<Openings> {
        Box::new(Openings {
            grants: self.grants.clone(),
            controls: self
                .controls
                .iter()
                .map(|(mark, padded)| (mark.seq, padded.clone().into()))
                .collect(),
        })
    }

    pub fn page(
        &self,
        handle: SecretHandleId,
        q: FeedQuery,
        broker: &SigningKey,
        now: Timestamp,
    ) -> GateCall {
        GateCall::ApplyFeed {
            handle,
            snapshot: self.snapshot(q, broker, now),
            openings: Some(self.openings()),
            admission: None,
        }
    }
}

/// One attempt of a journaled use, as the executor's endpoint records and shows it. A test changes
/// what it wants to be wrong before [`Attempt::shown`] signs it.
pub struct Attempt {
    pub executor: u8,
    pub op: String,
    pub args: Vec<u8>,
    pub time: Timestamp,
    pub request: RequestId,
    pub class: EffectClass,
    pub epoch: u64,
    pub approvals: Vec<Signed<rtk_proto::Approval>>,
    pub scope: rtk_proto::ApprovalScope,
    /// The use the attempt committed to.
    pub uses: Option<[u8; 32]>,
    /// Who sent the request.
    pub requester: u8,
}
impl Attempt {
    pub fn of(call: &UseCall, now: Timestamp) -> Self {
        let request = &call.passport.statement;
        let params: ParamMap = rtk_codec::from_slice(&request.parameters).unwrap();
        let uses =
            rtk_custodian::adapter::use_digest(request.handle, &request.use_name, &params).unwrap();
        Self {
            executor: AGENT,
            op: "secret.use".into(),
            args: rtk_codec::to_vec(&(request.handle, &request.use_name, params)).unwrap(),
            time: now,
            request: request.request_id,
            class: EffectClass::E3,
            epoch: 0,
            approvals: vec![],
            scope: rtk_proto::ApprovalScope::Resolved(vec![(
                Seq(4),
                rtk_types::HeaderDigest::from_bytes([4; 32]),
            )]),
            uses: Some(uses),
            requester: AGENT,
        }
    }

    /// `call` for this attempt, under a passport of the same cell that names it.
    pub fn shown(self, mut call: UseCall, cell: &Cell, broker: &SigningKey) -> UseCall {
        const TARGET: &str = "https://destination.test";
        let key = rtk_crypto::EffectKey::from_bytes(random32());
        let effect = rtk_crypto::effect_id(&space(), &self.request, b"0");
        let attempt_id = rtk_types::AttemptId::from_bytes(random16());
        let record = AttemptRecord {
            attempt_id,
            effect_id: effect,
            request_id: self.request,
            claim_generation: Generation(1),
            effect_class: self.class,
            executor: device_of(self.executor),
            time: self.time,
            disclosure_ref: None,
            args_commitment: rtk_proto::ArgsCommitment(
                rtk_crypto::args_commitment(
                    &key,
                    &self.op,
                    self.args.as_slice(),
                    &rtk_proto::custody::bound_target(TARGET, self.uses.as_ref()),
                    &effect,
                )
                .unwrap(),
            ),
        };
        let approvals = self
            .approvals
            .iter()
            .map(|approval| approval.digest().unwrap())
            .collect();
        let event =
            AttemptEvent::new(Signed::sign(record, &DEVICE).unwrap(), None, approvals).unwrap();
        let commit = AttemptCommit {
            space: space(),
            position: 7,
            event: EvidenceEvent::Attempt(Box::new(event.clone()))
                .dedup_key()
                .unwrap(),
        };
        call.attempt = Some(Box::new(AttemptProof {
            space: space(),
            event,
            position: 7,
            commit: Signed::sign(commit, broker).unwrap().signature,
            opening: EffectOpening::new(
                &key,
                self.epoch,
                self.op,
                self.args,
                TARGET.into(),
                self.uses,
            ),
            request: Signed::sign(
                header(
                    self.requester,
                    rtk_types::Kind::Request,
                    rtk_types::OpClass::Act,
                    self.request,
                ),
                &DEVICE,
            )
            .unwrap(),
            approvals: self.approvals,
            scope: Some(self.scope),
        }));
        call.passport.statement.effect = UseEffect::Journaled {
            class: match self.class {
                EffectClass::E2 => rtk_proto::ExternalClass::E2,
                _ => rtk_proto::ExternalClass::E3,
            },
            attempt_id,
            claim_generation: Some(Generation(1)),
            ext_key: ExtKey(rtk_crypto::ext_key(&key, &effect, self.epoch)),
        };
        let key = &cell.of(&call).key;
        call.passport = Signed::sign(call.passport.statement, key).unwrap();
        call
    }
}

/// `call` with a journaled attempt that is exactly it.
pub fn journaled_call(call: UseCall, cell: &Cell, broker: &SigningKey, now: Timestamp) -> UseCall {
    Attempt::of(&call, now).shown(call, cell, broker)
}
