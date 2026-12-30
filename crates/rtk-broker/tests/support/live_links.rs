//! PRD §§13.4, 15.3. Create signed, journal-backed link fixtures over the broker protocol.
#![allow(dead_code)]
use super::common::{self, *};
use rtk_links::{
    LinkLevel, LinkVerb, RetrievalMode, endpoint, linkbox, machine::*, urls::Fragment,
};
use rtk_proto::{EvidenceEvent, Frame, LedgerId, Refused, Scope, Signed};
use rtk_store::{JournalStore, SequencerLease};
use rtk_types::{DurationMs, Generation, LinkId, Outcome, Seq};
use std::collections::BTreeSet;
pub struct Made {
    pub declaration: Declaration,
    pub creation: Signed<rtk_links::wire::CreateRequest>,
    pub ciphertext: Vec<u8>,
}

/// A creator-signed link of `level` with `mode`, whose attempt is appended to the space's
/// evidence journal exactly as the endpoint's EffectRunner would.
pub async fn make<J>(
    evidence: &J,
    space: rtk_types::SpaceId,
    id: &Identity,
    broker: rtk_proto::BrokerId,
    level: LinkLevel,
    mode: RetrievalMode,
    journal: bool,
) -> Made
where
    J: JournalStore,
{
    let spec = view_spec(space, id, level, mode);
    let (live, event) = attempted(evidence, spec, id, broker, journal).await;
    let declaration = live.declaration().clone();
    let fragment = fragment();
    let ciphertext = linkbox::seal(
        &fragment,
        None,
        linkbox::Provenance {
            link: declaration.link,
            creator: id.principal,
            device: id.device,
            created_at: declaration.created_at,
            source_label: rtk_types::ConfidentialityLabel::Sealed,
            level,
            view_kind: None,
            content_digest: [0; 32],
        },
        b"a snapshot",
        &id.key,
        &mut rtk_crypto::OsRng,
    )
    .unwrap();
    let row = NewLink::new(live, Some(ciphertext.clone()), None).unwrap();
    let creation = row.into_request(vec![1, 2, 3], event, &id.key).unwrap();
    Made {
        declaration,
        creation,
        ciphertext,
    }
}

/// A creator-signed L1 drop box that the creator receives from, and the fragment that opens it.
#[allow(dead_code)]
pub async fn make_box<J>(
    evidence: &J,
    space: rtk_types::SpaceId,
    id: &Identity,
    broker: rtk_proto::BrokerId,
    secret: bool,
) -> (
    Signed<rtk_links::wire::CreateRequest>,
    Declaration,
    Fragment,
)
where
    J: JournalStore,
{
    let key = age::x25519::Identity::generate().to_public();
    let spec = CreateSpec {
        verb: LinkVerb::Post,
        mode: None,
        uses: Some(9),
        sources: Vec::new(),
        receiver: Some(DropReceiver {
            principal: id.principal,
            age_recipient: key.to_string(),
            secret,
        }),
        ..view_spec(space, id, LinkLevel::L1, RetrievalMode::Repeatable)
    };
    let (live, event) = attempted(evidence, spec, id, broker, true).await;
    let declaration = live.declaration().clone();
    let fragment = fragment();
    let descriptor = rtk_links::dropbox::seal_box(
        &declaration,
        &fragment,
        None,
        &id.key,
        &mut rtk_crypto::OsRng,
    )
    .unwrap();
    let row = NewLink::dropbox(live, descriptor).unwrap();
    let creation = row.into_request(vec![1, 2, 3], event, &id.key).unwrap();
    (creation, declaration, fragment)
}

fn fragment() -> Fragment {
    Fragment::generate(rtk_net::Origin::parse("https://localhost").unwrap())
}

fn view_spec(
    space: rtk_types::SpaceId,
    id: &Identity,
    level: LinkLevel,
    mode: RetrievalMode,
) -> CreateSpec {
    CreateSpec {
        id: LinkId::from_bytes(random16()),
        creator: id.principal,
        device: id.device,
        space,
        ledger: LedgerId::from_bytes(random16()),
        level,
        verb: LinkVerb::View,
        mode: Some(mode),
        expiry: Some(common::now().saturating_add(DurationMs::from_mins(5))),
        uses: None,
        sources: vec![SnapshotSource {
            message: rtk_types::MessageRef {
                space,
                seq: Seq(1),
                header_digest: rtk_types::HeaderDigest::from_bytes([3; 32]),
            },
            kind: rtk_types::Kind::Text,
            derivative_allowed: true,
            per_principal_burn: false,
            burn_at: None,
            ceiling_at: None,
        }],
        gateway: None,
        shortener: None,
        approve_on_redeem: false,
        join_target: None,
        guest_threads: BTreeSet::new(),
        enrollment_org: None,
        receiver: None,
        reader: rtk_types::ReachClass::R2,
        admission_key: None,
    }
}

/// `spec` activated by an attempt that `evidence` holds, if `journal`.
async fn attempted<J>(
    evidence: &J,
    spec: CreateSpec,
    id: &Identity,
    broker: rtk_proto::BrokerId,
    journal: bool,
) -> (LedgeredLink, rtk_proto::AttemptEvent)
where
    J: JournalStore,
{
    let (now, space, level) = (common::now(), spec.space, spec.level);
    let rights = [format!("link:create:{level:?}"), "declassify".into()]
        .into_iter()
        .map(|r| rtk_policy::Right::new(r).unwrap())
        .collect();
    let plan = prepare(
        spec,
        &CreationAuthority {
            rights,
            level_enabled: true,
            creator_active: true,
            creator_revocation_ids: vec![vec![1]],
            source_label: rtk_types::ConfidentialityLabel::Sealed,
            ceiling_at: None,
            locked: false,
            gateway_accepted: false,
            approval_required: false,
            approved_scope: None,
            confirmed_scope: None,
        },
        now,
        &rtk_policy::OperationRegistry::core(),
    )
    .unwrap();
    let key = rtk_crypto::EffectKey::generate(&mut rtk_crypto::OsRng);
    let attempt = rtk_proto::AttemptRecord {
        attempt_id: rtk_types::AttemptId::from_bytes(random16()),
        effect_id: rtk_types::EffectId::from_bytes(rtk_crypto::sha256(&random16())),
        request_id: rtk_types::RequestId::from_bytes(random16()),
        claim_generation: Generation(1),
        effect_class: rtk_types::EffectClass::E2,
        executor: id.device,
        time: now,
        disclosure_ref: None,
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
    };
    let event = plan.disclosure_event(attempt, &key, &id.key).unwrap();
    let journal_event = EvidenceEvent::Attempt(Box::new(event.clone()));
    let scope = Scope::Space(space);
    let head = evidence.head(scope).await.unwrap();
    let position = if journal {
        evidence
            .append_cas(
                scope,
                head.position + 1,
                SequencerLease::new(head.generation, broker),
                head.hash,
                journal_event.dedup_key().unwrap(),
                journal_event.to_body().unwrap(),
            )
            .await
            .unwrap();
        head.position + 1
    } else {
        head.position + 1
    };
    let mut ledger = rtk_labels::DisclosureLedger::new(space);
    ledger
        .replay_for_exported_object(
            event.clone(),
            rtk_labels::ledger::ExportedObjectId::Link(plan.declaration().link),
            Seq(position),
            &mut rtk_labels::LabelHistory::new(),
        )
        .unwrap();
    (plan.activate(&ledger, &key, now).unwrap(), event)
}

fn frame(client: &mut Client, level: LinkLevel, op: &str, body: Vec<u8>) -> Frame {
    client.corr_frame(Frame {
        cap: endpoint::capability(level).parse().unwrap(),
        op: op.into(),
        corr: 0,
        body,
    })
}

pub async fn call<T: serde::de::DeserializeOwned + serde::Serialize>(
    client: &mut Client,
    level: LinkLevel,
    op: &str,
    body: Vec<u8>,
) -> Result<T, Outcome> {
    let request = frame(client, level, op, body);
    let reply = client.call_frame(request).await;
    if reply.is::<Refused>() {
        return Err(reply.open::<Refused>().unwrap().outcome);
    }
    Ok(rtk_codec::from_slice(&reply.body).unwrap())
}

pub fn url(link: LinkId) -> String {
    format!("/l/{}", data_encoding::BASE32_NOPAD.encode(link.as_bytes()))
}
