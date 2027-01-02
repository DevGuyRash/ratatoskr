//! §§23.3–23.4. A two-requirement session and authenticated space per parameter pair.
use super::*;
mod actions;
use rtk_labels::evidence::PairCoverage;
use rtk_mls::{DeviceSigner, GroupSnapshot};
use rtk_proto::{
    BrokerChallenge, BrokerId, CapabilityOffer, ClientHello, DerivativePolicy, DerivativeValue,
    SessionId, SessionProof, mandatory, negotiate, transcript,
};
use rtk_types::{CapabilityId, ClientClass, CustodianClass, RegistrationId};

const ADAPTER: &str = "secret.adapter.";

pub(super) fn axes(pair: &PairCoverage) -> [(&CapabilityId, &str); 2] {
    [
        (&pair.first, &pair.first_class),
        (&pair.second, &pair.second_class),
    ]
}

pub(super) fn client(pair: &PairCoverage) -> Result<ClientClass, Error> {
    for (id, class) in axes(pair) {
        if id.as_str() == "core.admission-validation" {
            return class.parse().map_err(|_| Error::Malformed);
        }
    }
    Ok(ClientClass::Native)
}

pub(super) fn session(
    pair: &PairCoverage,
    device: &DeviceSigner,
    rng: &mut SeededRng,
    now: Timestamp,
) -> Result<BTreeSet<CapabilityId>, Error> {
    let broker = SigningKey::generate(rng, KeyClass::Broker);
    let ephemeral = SigningKey::generate(rng, KeyClass::Session);
    let controls = rtk_types::capabilities::SPACE_CONTROLS
        .parse::<CapabilityId>()
        .map_err(|_| Error::Malformed)?;
    let ids = mandatory().map(|def| def.capability_id()).chain([
        controls,
        pair.first.clone(),
        pair.second.clone(),
    ]);
    let hello = ClientHello {
        device: d(2),
        session_key: ephemeral.verifying_key(),
        nonce: rtk_crypto::sha256(&rtk_codec::to_vec(&axes(pair))?),
        offer: CapabilityOffer::local(ids)?,
    };
    let offer = CapabilityOffer::local(
        rtk_types::capabilities::all()
            .filter(|c| !c.is_withdrawn())
            .map(|c| c.capability_id()),
    )?;
    let selection = negotiate(&hello.offer, &offer)?;
    let session = SessionId([2; 16]);
    let challenge = Signed::sign(
        BrokerChallenge {
            broker: BrokerId::from_key(&broker.verifying_key()),
            session,
            hello: hello.digest()?,
            nonce: rtk_crypto::sha256(&ephemeral.verifying_key().to_bytes()),
            offer,
            selection,
            issued_at: now,
            key_changes: Vec::new(),
        },
        &broker,
    )?;
    let checked = challenge.verify(&broker.verifying_key())?;
    checked.check(&hello)?;
    let proof = device.sign_statement(SessionProof {
        device: hello.device,
        session,
        session_key: hello.session_key,
        transcript: transcript(&hello, &challenge)?,
        tls_exporter: None,
        expires: now.saturating_add(DurationMs::from_hours(1)),
    })?;
    let verified = proof.verify(&device.verifying_key()?)?;
    verified.check(&hello, &challenge, None)?;
    for (id, _) in axes(pair) {
        let mut peer = checked.offer.clone();
        peer.ids.remove(id);
        let reduced = negotiate(&hello.offer, &peer).and_then(|selected| {
            rtk_proto::check_requirements(&selected.ids, [&pair.first, &pair.second])
        });
        if !refused(reduced, Outcome::UnsupportedRequirement { id: id.clone() }) {
            return Err(Error::Malformed);
        }
        let mut stripped = challenge.clone();
        if !stripped.statement.selection.ids.remove(id)
            || stripped.verify(&broker.verifying_key()).is_ok()
            || verified.check(&hello, &stripped, None).is_ok()
        {
            return Err(Error::Malformed);
        }
    }
    Ok(checked.selection.ids.clone())
}

pub(super) fn services(
    backend: &crate::coverage::PairServices<'_>,
    session: crate::coverage::PairSession<'_>,
) -> Result<(), Error> {
    let requires = |id| {
        session
            .snapshot
            .policy
            .required
            .iter()
            .any(|c| c.as_str() == id)
    };
    let digest = rtk_crypto::sha256(session.request);
    if requires("identity.device-code") {
        (backend.enrollment)(backend.runtime, digest)?;
    }
    let received = if requires("call.sframe") {
        (backend.media)(&session)?
    } else {
        digest
    };
    if received != digest {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Only the persisted ciphertext reaches MLS processing on PostgreSQL. The
/// successor reads the prior writer's record after the generation change.
pub(super) fn persist(
    backend: &crate::coverage::PairServices<'_>,
    request: &[u8],
    wire: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    use rtk_store::{DedupKey, PrimaryStore, SequencedTxn, SequencerLease, StoreError};
    let digest = rtk_crypto::sha256(request);
    let space = SpaceId::from_bytes(digest[..16].try_into().map_err(|_| Error::Malformed)?);
    let store = backend.store.ok_or(Error::Malformed)?;
    backend.runtime.block_on(async {
        let first = SequencerLease::new(Generation(1), BrokerId(digest));
        let second = SequencerLease::new(Generation(2), BrokerId([7; 32]));
        store
            .advance_generation(space, first.generation, first.holder)
            .await?;
        let mut tx = store.sequenced(space, first).await?;
        tx.append_ciphertext(DedupKey(digest), wire.clone()).await?;
        tx.commit().await?;
        store
            .advance_generation(space, second.generation, second.holder)
            .await?;
        if !matches!(store.sequenced(space, first).await, Err(StoreError::Fenced))
            || !matches!(
                store
                    .advance_generation(space, first.generation, first.holder)
                    .await,
                Err(StoreError::Fenced)
            )
        {
            return Err(Error::Malformed);
        }
        let rows = store.read_space_from(space, Seq(1), 2).await?;
        let [row]: [rtk_store::SequencedItem; 1] = rows.try_into().map_err(|_| Error::Malformed)?;
        if row.seq != Seq(1)
            || row.generation != first.generation
            || row.ciphertext != wire
            || row.dedup_key != DedupKey(digest)
        {
            return Err(Error::Malformed);
        }
        Ok(row.ciphertext)
    })
}

// A stale projection or SC-3 path must refuse use even after successful negotiation.
pub(super) fn dispatch(
    payload: &[u8],
    group: &GroupSnapshot,
    now: Timestamp,
    signer: &DeviceSigner,
    backend: &crate::coverage::PairServices<'_>,
) -> Result<Vec<Option<Outcome>>, Error> {
    use rtk_labels::{
        Epoch,
        inventory::{AdmissionProvenance, Member},
        labels::evaluate,
    };
    use rtk_policy::{
        ConsentProjection, DerivativeExportDecision, DerivativeKind, ProjectionStore,
        evaluate_derivative_export_kind,
    };
    use rtk_secrets::custody::{CarryMode, check_recipient};
    let member = group
        .members
        .iter()
        .find(|c| c.device == d(2))
        .ok_or(Error::Malformed)?;
    let request: [(CapabilityId, String); 2] = rtk_codec::from_slice(payload)?;
    let controls = rtk_types::capabilities::SPACE_CONTROLS
        .parse()
        .map_err(|_| Error::Malformed)?;
    if !group.active
        || group.policy.required != [controls, request[0].0.clone(), request[1].0.clone()].into()
    {
        return Err(Error::Malformed);
    }
    let digest = rtk_crypto::sha256(payload);
    let reference = MessageRef {
        space: group.space,
        seq: Seq(group.epoch),
        header_digest: HeaderDigest::from_bytes(digest),
    };
    let mut rng = SeededRng::from_seed(digest);
    let find = |prefix: &str| {
        request
            .iter()
            .find(|(id, _)| id.as_str().starts_with(prefix))
            .map(|(_, class)| class.as_str())
    };
    let level: rtk_types::LinkLevel = find("link.")
        .unwrap_or("L1")
        .parse()
        .map_err(|_| Error::Malformed)?;
    let reader: rtk_types::ReachClass = find("reach.")
        .unwrap_or("R2")
        .parse()
        .map_err(|_| Error::Malformed)?;
    let allowed = find("consent.") != Some("stale");
    let unsupported = request.iter().any(|(_, class)| class == "SC-3");
    let secret = request.iter().any(|(id, _)| {
        matches!(
            id.as_str(),
            "secret.s1" | "secret.s2.bound" | "secret.s2.contained" | "core.secret-handle-gate"
        )
    });
    let relay = find("bridge.email.").is_some();
    // Check the whole class before either decision, then use a member of it for consent.
    let platform = find(rtk_types::capabilities::BRIDGE_PLATFORMS)
        .map(actions::platforms)
        .transpose()?;
    let mut consent = Ok(());
    if find("journal.").is_some() {
        let pg = if find("store.postgres.").is_some() {
            Some((backend.runtime, backend.store.ok_or(Error::Malformed)?))
        } else {
            None
        };
        actions::journals(&group.policy.required, member, signer, digest, now, pg)?;
    }
    let mut facts = rtk_labels::combinations::ConfigFacts::default();
    let mut violations = BTreeSet::new();
    let relay_index = request
        .iter()
        .position(|(id, _)| id.as_str() == "bridge.email.relay-sealed.hp");
    let mut decisions = Vec::with_capacity(2);
    for (id, class) in request {
        let decision = match id.as_str() {
            "core.admission-validation" => {
                let mut inputs = label_input(now);
                inputs.roster.push(Member {
                    certificate: member.clone(),
                    custodian_class: CustodianClass::Sc1,
                    admission: AdmissionProvenance::new(
                        Epoch(group.epoch),
                        "invitation".into(),
                        true,
                        false,
                    ),
                });
                let bridged = matches!(
                    group.policy.membership,
                    rtk_mls::MembershipLock::BridgedPair { .. }
                );
                let expected = if class == "native" && !bridged {
                    ConfidentialityLabel::HostConfidential
                } else {
                    ConfidentialityLabel::Sealed
                };
                let mut label = evaluate(&inputs, now).presentable_label();
                if bridged {
                    let kind = rtk_sdk::SpaceKind::BridgedPair {
                        bridge: p(1),
                        platform: "chat".into(),
                        platform_user: "member".into(),
                        linked_principal: None,
                        counterpart: member.principal,
                    };
                    kind.verify_membership(p(1), &group.policy)?;
                    label = kind.bridged_label(p(1))?.map(|(label, _)| label);
                }
                if member.client_class.as_str() != class || label != Some(expected) {
                    return Err(Error::Malformed);
                }
                None
            }
            "secret.s2.bound" | "secret.s2.contained" => {
                let (evidence, mut path) = super::access::recipient();
                path.agent = false;
                path.mode = if id.as_str() == "secret.s2.bound" {
                    CarryMode::S2Bound
                } else {
                    CarryMode::S2Contained
                };
                path.custody.class = class.parse().map_err(|_| Error::Malformed)?;
                check_recipient(&evidence, path)
                    .err()
                    .map(|err| err.outcome())
            }
            "consent.manifest" | "consent.bridge-opt-in" => {
                let registration = RegistrationId::from_bytes([11; 16]);
                let mut projections = ProjectionStore::default();
                projections.accept(ConsentProjection {
                    principal: member.principal,
                    space: group.space,
                    cg: 1,
                    value: DerivativeValue::Allow,
                    bridge_attachments: [registration].into(),
                    published_at: now,
                    bridge_threads: Default::default(),
                })?;
                let limit = freshness_limit(rtk_types::Param::ConsentFreshness)?;
                let edge = now.saturating_add(limit);
                let at = match class.as_str() {
                    "fresh" => edge,
                    "stale" => edge.saturating_add(DurationMs::from_millis(1)),
                    _ => return Err(Error::Malformed),
                };
                let name = platform.unwrap_or("email");
                let policy = DerivativePolicy {
                    snapshot: DerivativeValue::Allow,
                    cross_post: DerivativeValue::Allow,
                    bridge_platforms: [name.to_owned()].into(),
                    ..Default::default()
                };
                let (kind, attachment) =
                    if relay || platform.is_some() || id.as_str() == "consent.bridge-opt-in" {
                        (
                            DerivativeKind::Bridge {
                                platform: name.into(),
                                thread: None,
                            },
                            Some(registration),
                        )
                    } else {
                        (DerivativeKind::Snapshot, None)
                    };
                let result = evaluate_derivative_export_kind(
                    at,
                    member.principal,
                    group.space,
                    &policy,
                    &projections,
                    kind,
                    attachment,
                    limit,
                );
                match result {
                    Ok(DerivativeExportDecision::Allowed) => None,
                    Ok(_) => return Err(Error::Malformed),
                    Err(error) => {
                        consent = Err(error.outcome());
                        Some(error.outcome())
                    }
                }
            }
            "identity.device-code" => {
                // A successful reply also requires the authority's signed approval.
                facts.ceremony_completed = true;
                facts.conforming_ceremony_client = true;
                None
            }
            "ceremony.cli" => {
                actions::ceremony(member, signer, group, now)?;
                None
            }
            "link.l0" | "link.l1" | "link.l2" | "link.l3" | "reach.r0" | "reach.r1"
            | "reach.r2" => {
                let (own_level, own_reader) = if id.as_str().starts_with("link.") {
                    (class.parse().map_err(|_| Error::Malformed)?, reader)
                } else {
                    (level, class.parse().map_err(|_| Error::Malformed)?)
                };
                // Check the actual link inputs against the requested axis, including
                // two different levels or two reader classes in one request.
                if !class.eq_ignore_ascii_case(if id.as_str().starts_with("link.") {
                    own_level.as_str()
                } else {
                    own_reader.as_str()
                }) {
                    return Err(Error::Malformed);
                }
                actions::link(own_level, own_reader, now)?;
                consent.as_ref().err().cloned()
            }
            "locator" => {
                if super::exports::locate(reference, &mut rng)? != reference {
                    return Err(Error::Malformed);
                }
                None
            }
            rtk_types::capabilities::BRIDGE_PLATFORMS => None,
            "bridge.notify.fixed" => {
                actions::notify(reference, &mut rng)?;
                None
            }
            "bridge.email.relay-sealed.hp" => {
                facts.relay_sealed_email = true;
                violations.insert("PC-37");
                None
            }
            "webhook.ping" => {
                actions::ping(reference, now)?;
                None
            }
            "register" => {
                let mut reg = rtk_delivery::Register::new("pair");
                reg.write(Seq(1), payload.to_vec(), None)?;
                if !refused(
                    reg.write(Seq(2), Vec::new(), Some(Seq(0))),
                    Outcome::CasConflict,
                ) || !reg.current().is_some_and(|v| v.value == payload)
                {
                    return Err(Error::Malformed);
                }
                None
            }
            "secret.s1" | "core.secret-handle-gate" => {
                actions::secret(payload, now, &mut rng)?;
                None
            }
            "secret.budget.partitioned" | "secret.budget.sequenced" => {
                if !unsupported {
                    actions::budget(class == "partitioned", digest)?;
                }
                None
            }
            "core.verification-states" => {
                let verified = rtk_kt::VerificationState::Verified { at: now };
                let age = DurationMs::from_millis(1);
                rtk_kt::gate_send(&verified, now, Some(age))?;
                let later = now.saturating_add(DurationMs::from_millis(2));
                let stale = rtk_kt::refresh_state(&verified, later, age);
                if !refused(
                    rtk_kt::gate_send(&stale, later, Some(age)),
                    Outcome::VerificationStale,
                ) {
                    return Err(Error::Malformed);
                }
                None
            }
            "core.security-bounds" => {
                let param = rtk_types::Param::ConsentFreshness;
                let too_long = freshness_limit(param)?.saturating_add(DurationMs::from_millis(1));
                facts.bound_violated = param
                    .check(rtk_types::defaults::Value::Duration(too_long))
                    .is_err();
                facts.bound_parameter = Some(param);
                violations.insert("PC-08");
                None
            }
            "controller.set" => {
                actions::controller(member.principal, now, &mut rng)?;
                facts.controller_set_change = true;
                violations.insert("PC-31");
                None
            }
            "journal.authority.first" => {
                facts.authority_acknowledged_or_applied = true;
                violations.insert("PC-17");
                None
            }
            "journal.evidence" => {
                facts.attempt_acknowledged = true;
                violations.insert("PC-16");
                None
            }
            "call.sframe" => {
                facts.forwarder_holds_media_keys = true;
                violations.insert("PC-70");
                None
            }
            "store.postgres.fenced" | rtk_types::capabilities::STORE_E1 => {
                facts.e1_claim = true;
                facts.replicated_store = true;
                violations.insert("PC-19");
                None
            }
            "ceremony.frontend" => {
                // No frontend completes a decision before this build's manifest proves its review.
                if !refused(
                    rtk_labels::require_capability(id.as_str(), None),
                    Outcome::CapabilityAbsent,
                ) {
                    return Err(Error::Malformed);
                }
                facts.ceremony_claimed_without_completion = true;
                violations.insert("PC-68");
                None
            }
            "identity.recovery" => {
                actions::recovery(member, signer, now, &mut rng)?;
                None
            }
            "reporting.franking" => {
                actions::franking(payload, &mut rng)?;
                None
            }
            "store.restore" => {
                actions::restore(digest, now)?;
                None
            }
            "store.succession" => {
                actions::succession(&mut rng)?;
                None
            }
            "tls.renewal" => {
                (backend.renewal)()?;
                None
            }
            rtk_types::capabilities::FILE_USE => {
                actions::file_use(now, &mut rng)?;
                None
            }
            rtk_types::capabilities::WAKE_JOIN => {
                actions::wake_join(now, &mut rng)?;
                None
            }
            name if name.starts_with(ADAPTER) => {
                // Its uses are not opaque before an independent review is recorded.
                actions::adapter(name.trim_start_matches(ADAPTER))?;
                facts.opaque_bound_use_claim = true;
                violations.insert("PC-46");
                None
            }
            "space.bridged-pair" => {
                facts.bridge_pair_described_direct = true;
                violations.insert("PC-28");
                None
            }
            "space.transparent" => {
                // Prose travels in the clear, bound to its device; the same header with another
                // body, and a control, do not (§6.2).
                let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
                let mut clear = |kind: rtk_types::Kind, said: &str| -> Result<_, Error> {
                    let body = rtk_proto::SealedBody::new(
                        rtk_proto::Payload::Text(rtk_proto::TextPayload {
                            text: said.into(),
                            supersedes: None,
                        }),
                        rtk_crypto::FrankingKey::from_bytes(digest),
                    );
                    let (bucket, padded) = body.to_plaintext(&[])?;
                    let mut header = super::retention::request_header(&mut rng, now)?;
                    header.space = group.space;
                    header.kind = kind;
                    header.effect_class = None;
                    header.size_bucket = bucket;
                    header.content_commitment = rtk_crypto::commit(
                        &body.franking_key,
                        &header.commitment_input()?,
                        &body.encode()?,
                    );
                    let header = rtk_proto::Signed::sign(header, &key)?;
                    let sent =
                        rtk_proto::ClearMessage::sign(&header, group.epoch, padded.to_vec(), &key)?;
                    Ok((header, sent))
                };
                let (header, said) = clear(rtk_types::Kind::Text, "said")?;
                let (_, other) = clear(rtk_types::Kind::Text, "not said")?;
                let (control, hidden) = clear(rtk_types::Kind::Control, "said")?;
                let key = key.verifying_key();
                if !group.policy.is_transparent()
                    || said.open(&header, &key).is_err()
                    || other.open(&header, &key).is_ok()
                    || hidden.open(&control, &key).is_ok()
                {
                    return Err(Error::Malformed);
                }
                None
            }
            rtk_types::capabilities::SPACE_CONTROLS => {
                // Even the same principal's second device must reject a stripped policy.
                let kind = rtk_sdk::SpaceKind::Solo;
                let (mut solo, _) = kind.initial_group(member.principal, true)?;
                if !solo.required.remove(&id)
                    || !refused(
                        kind.verify_membership(member.principal, &solo),
                        Outcome::UnsupportedRequirement { id },
                    )
                {
                    return Err(Error::Malformed);
                }
                None
            }
            "space.direct" => {
                facts.direct_space_bridge = true;
                violations.insert("PC-27");
                None
            }
            "core.signature-binding" => {
                let signed = signer.sign_statement(member.clone())?;
                let mut changed = signed.clone();
                changed.statement.device = d(4);
                signed.verify(&member.device_key)?;
                if changed.verify(&member.device_key).is_ok() {
                    return Err(Error::Malformed);
                }
                None
            }
            "core.typed-outcomes" => {
                let failure = Outcome::UnsupportedRequirement { id };
                if failure.to_string().parse::<Outcome>().ok() != Some(failure) {
                    return Err(Error::Malformed);
                }
                None
            }
            _ => return Err(Error::Malformed),
        };
        decisions.push(decision);
    }
    if let Some(index) = relay_index {
        use rtk_delivery::{BridgeAuthorization, BridgeRoute, bridge_route};
        let direct = matches!(group.policy.membership, rtk_mls::MembershipLock::Pair(..));
        let route = bridge_route(
            &BridgeAuthorization {
                attachment: Ok(()),
                approval: Ok(()),
                operator_declared: true,
                direct_space: direct,
                secret,
                per_principal_burn: false,
                consent,
                burn: Ok(()),
                authority: Ok(()),
                network: Ok(()),
                relay_header_protection: true,
            },
            true,
        );
        match route {
            BridgeRoute::NotBridged(Outcome::PolicyDenied) if direct => {
                decisions[index] = Some(Outcome::PolicyDenied);
                facts.mirror_on_direct_space = true;
                violations.insert("PC-29");
            }
            BridgeRoute::Placeholder(Outcome::PolicyDenied) if secret => {
                decisions[index] = Some(Outcome::PolicyDenied);
            }
            BridgeRoute::Placeholder(Outcome::PolicyStaleSyncRequired) if !allowed => {
                decisions[index] = Some(Outcome::PolicyStaleSyncRequired);
            }
            BridgeRoute::Content if !direct && !secret && allowed => {
                let (key, at) = super::surfaces::mail_recipient()?;
                let content = data_encoding::HEXLOWER.encode(&digest);
                let mail = rtk_bridges::email::protect(
                    "bridge@example.test",
                    "reader@example.test",
                    "Tue, 17 Jun 2025 00:00:00 +0000",
                    "Pair rehearsal",
                    &content,
                    &[],
                    &key,
                    at,
                    &mut rng,
                    None,
                )?;
                if mail
                    .bytes()
                    .windows(content.len())
                    .any(|part| part == content.as_bytes())
                {
                    return Err(Error::Malformed);
                }
            }
            _ => return Err(Error::Malformed),
        }
    }
    let report = rtk_labels::combinations::validate(&facts);
    if report
        .prohibited
        .iter()
        .map(|v| v.id.as_str())
        .collect::<BTreeSet<_>>()
        != violations
        || rtk_labels::combinations::reject(&facts).is_ok() != violations.is_empty()
    {
        return Err(Error::Malformed);
    }
    Ok(decisions)
}

pub(super) fn expected(pair: &PairCoverage) -> [Option<Outcome>; 2] {
    let expected_for = |id: &str, class: &str, other: &str, other_class: &str| match (
        id,
        class,
        other,
        other_class,
    ) {
        (_, "SC-3", _, _) => Some(Outcome::UnsupportedForRecipient),
        (_, "stale", _, _) => Some(Outcome::PolicyStaleSyncRequired),
        (
            "bridge.email.relay-sealed.hp",
            _,
            "space.direct"
            | "secret.s1"
            | "secret.s2.bound"
            | "secret.s2.contained"
            | "core.secret-handle-gate",
            _,
        ) => Some(Outcome::PolicyDenied),
        (
            "bridge.email.relay-sealed.hp"
            | "link.l0"
            | "link.l1"
            | "link.l2"
            | "link.l3"
            | "reach.r0"
            | "reach.r1"
            | "reach.r2",
            _,
            _,
            "stale",
        ) => Some(Outcome::PolicyStaleSyncRequired),
        _ => None,
    };
    let [(a, x), (b, y)] = axes(pair);
    [
        expected_for(a.as_str(), x, b.as_str(), y),
        expected_for(b.as_str(), y, a.as_str(), x),
    ]
}
