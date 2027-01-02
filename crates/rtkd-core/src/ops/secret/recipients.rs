//! Whom a new secret or a relay is sealed to, decided before anything is sealed (PRD §7.11,
//! §7.6, §12.9, §25 F2): each recipient's custodian as KT proves it and its device signed it, whether its class and
//! enforcement meet the policy, and whether the recipient's own endpoint takes such a secret.
use super::*;
use rtk_env::log::{Step, note};
use rtk_sdk::SecretRecipient;
use rtk_secrets::custody::{ClassBasis, Custody, check_s2};
use rtk_types::{PrincipalId, SpaceId};

/// How long a recipient's endpoint has to answer. One that is away answers when it returns, and
/// the caller asks again.
const ANSWER: std::time::Duration = std::time::Duration::from_secs(30);
/// Recipients one secret names.
pub(super) const MAX: usize = 16;

/// The custodian of each of `principals` in `space`, in order.
pub(super) async fn custodians(
    endpoint: &crate::endpoint::EndpointRuntime,
    space: SpaceId,
    principals: &[PrincipalId],
    devices: &BTreeMap<PrincipalId, rtk_types::DeviceId>,
) -> Result<Vec<SecretRecipient>> {
    if principals.is_empty() {
        return Ok(Vec::new());
    }
    let source = endpoint.kt_reader().await.ok();
    let mut found = Vec::with_capacity(principals.len());
    let sdk = endpoint.endpoint();
    for principal in principals {
        let mut recipient = sdk
            .secret_recipient_on(
                space,
                *principal,
                devices.get(principal).copied(),
                source.as_ref(),
            )
            .await;
        // What the device signed about its custodian may not be read here yet.
        if matches!(&recipient, Err(error) if error.outcome() == Outcome::PolicyInputStale) {
            let client = endpoint.sequencer().await?;
            let read = if *principal == endpoint.principal() {
                sdk.sync_identity(&client).await.map(drop)
            } else {
                sdk.sync_member_identities(&client).await
            };
            read.map_err(domain)?;
            recipient = sdk
                .secret_recipient_on(
                    space,
                    *principal,
                    devices.get(principal).copied(),
                    source.as_ref(),
                )
                .await;
        }
        found.push(recipient.map_err(|error| {
            Error::refused(
                error.outcome(),
                "no custodian to seal to that the key log names and the recipient's own device signed for",
            )
        })?);
    }
    Ok(found)
}

/// Whether every one of `recipients` has `custodian` for its own.
pub(super) async fn own_custodian(
    custodian: &crate::custody::CustodianPeer,
    recipients: &[SecretRecipient],
) -> Result<bool> {
    let own = custodian.describe().await?.identity;
    Ok(recipients.iter().all(|recipient| {
        recipient.custodian_key == own.custodian_key
            || own.earlier.contains(&recipient.custodian_key)
    }))
}

/// What its creator can do instead (§7.11): carry it onward (S1), or let it be read (S3).
pub(crate) const ALTERNATIVES: &str = "can't be given a secret to use: its agent could read the value, or its uses pass no gate. If it only has to carry the secret to somebody else, name that person or agent as the recipient, and let this one pass the sealed message on with `rtk secret forward`. It could never read it. If it may read the value, its controller can choose that, and you can send it as an ordinary message. Advisory, no bound: being told not to read a value is an instruction, not a control.";

/// Whether `recipient` meets the custody floor of every use of
/// `policy`: `unsupported-for-recipient` otherwise (§7.11: never to X0 or SC-3).
pub(crate) fn floor(policy: &UsePolicy, recipient: &SecretRecipient) -> Result<()> {
    let evidence = rtk_custodian::adapter::observed_capabilities(policy);
    check_s2(
        policy,
        &evidence,
        recipient.agent,
        recipient.enforcement,
        Custody {
            class: recipient.class,
            basis: ClassBasis::Declared,
        },
    )
    .map_err(|error| match error.outcome() {
        Outcome::UnsupportedForRecipient => Error::Explained {
            outcome: Outcome::UnsupportedForRecipient,
            reason: format!("{} {ALTERNATIVES}", recipient.principal),
        },
        outcome => Error::refused(outcome, "secret recipient custody class"),
    })
}

/// Whether each recipient's custody and enforcement allow a secret of `policy`, and then, by its
/// own endpoint's answer, whether it takes one from its creator, who made it from `nonce`.
pub(super) async fn admit(
    client: &rtk_sdk::BrokerClient,
    space: SpaceId,
    policy: &UsePolicy,
    nonce: [u8; 32],
    recipients: &[SecretRecipient],
) -> Result<()> {
    // Another device of the creator's own principal takes what its creator puts there, as this
    // one does: its custodian uses it from a confined cell alone where it has no better class,
    // and asking the device would only fail while it is away.
    let recipients: Vec<_> = recipients
        .iter()
        .filter(|recipient| recipient.principal != policy.creator)
        .collect();
    if recipients.is_empty() {
        return Ok(());
    }
    // What is known of a recipient without it is decided without asking anyone.
    for recipient in &recipients {
        floor(policy, recipient)?;
    }
    let devices = recipients
        .iter()
        .map(|recipient| (recipient.principal, recipient.device))
        .collect();
    consents(client, space, policy, nonce, devices, None, None)
        .await
        .map(drop)
}

/// What other people's devices said yes to. Everything between the yes and the sealing may wait, so
/// whoever seals asks [`Self::stands`] right before.
pub(super) struct Agreed {
    space: SpaceId,
    devices: Vec<(PrincipalId, rtk_types::DeviceId)>,
    offered: rtk_sdk::OfferedSecret,
}
impl Agreed {
    pub(super) async fn stands(&self, sdk: &rtk_sdk::Endpoint) -> Result<()> {
        sdk.secret_consents_stand(self.space, self.devices.clone(), self.offered.clone())
            .await
            .map_err(|error| {
                Error::refused(error.outcome(), "secret recipient consent, before sealing")
            })
    }
}

async fn consents(
    client: &rtk_sdk::BrokerClient,
    space: SpaceId,
    policy: &UsePolicy,
    nonce: [u8; 32],
    devices: Vec<(PrincipalId, rtk_types::DeviceId)>,
    transfer: Option<rtk_types::RequestId>,
    authority: Option<rtk_proto::Signed<rtk_proto::SecretAuthority>>,
) -> Result<(Vec<rtk_sdk::SecretConsent>, Agreed)> {
    let offered = rtk_sdk::OfferedSecret {
        carried_from: policy
            .carry_key
            .as_ref()
            .map(|_| rtk_proto::secret_scope(policy.handle, policy.generation))
            .transpose()
            .map_err(domain)?,
        transfer,
        authority,
        custodians: policy
            .recipients
            .iter()
            .filter_map(|r| {
                Some((
                    r.device?,
                    rtk_crypto::X25519Public::from_bytes(r.custodian.0),
                ))
            })
            .collect(),
        handle: policy.handle,
        nonce,
        generation: policy.generation,
        creator: policy.creator,
        uses: policy
            .uses
            .iter()
            .map(|clause| (clause.name.clone(), clause.class))
            .collect(),
    };
    let (space, consents) = client
        .secret_consents_with_space(space, devices.clone(), offered.clone(), ANSWER)
        .await
        .map_err(|error| {
            if policy.carry_key.is_some() && error.outcome() == Outcome::PolicyInputStale {
                Error::refused(Outcome::UnsupportedForRecipient, "the recipient did not confirm support for signed revocation updates in the direct conversation")
            } else {
                Error::refused(error.outcome(), "secret recipient consent")
            }
        })?;
    match consents.iter().find_map(|consent| consent.refusal.clone()) {
        Some(Outcome::PolicyDenied) if transfer.is_some() => Err(Error::refused(
            Outcome::PolicyDenied,
            "The recipient already has this generation or another transfer is pending. No uses moved.",
        )),
        Some(outcome) => Err(Error::refused(outcome, "secret recipient consent")),
        None => {
            rtk_env::failpoints::rendezvous("secret.recipient.agreed").await;
            Ok((
                consents,
                Agreed {
                    space,
                    devices,
                    offered,
                },
            ))
        }
    }
}

/// Refuse, before anybody is asked to confirm, what `custodian` will refuse whatever they confirm: a
/// key it is named without an authority that says whose it is.
pub(super) async fn checkable(
    endpoint: &crate::endpoint::EndpointRuntime,
    custodian: &crate::custody::CustodianPeer,
) -> Result<()> {
    custodian.checks_named_keys()?;
    if custodian.stands_apart()
        && !endpoint
            .endpoint()
            .deciding_device_named()
            .await
            .map_err(domain)?
    {
        return Err(Error::absent(
            "your organization has not said which device you decide on, so this custodian cannot check whose key it is named; link one with `rtk enroll --add-device` if you have none, and otherwise read the value at its source, where it was issued",
        ));
    }
    Ok(())
}

/// A system installation without an administrator admission needs the
/// same independent authority and log evidence as a remote custodian.
pub(super) async fn check_import_device(
    endpoint: &crate::endpoint::EndpointRuntime,
    custodian: &crate::custody::CustodianPeer,
) -> Result<()> {
    match checkable(endpoint, custodian).await {
        Err(error) if error.outcome() == Outcome::CapabilityAbsent => Err(Error::absent(
            "the installed custodian cannot check your confirming device. Link one with rtk enroll --add-device and have the administrator run rtkd device admit --service NAME --code CODE. For an existing device repeat its admission with the original answer and code, or install the organization's --broker and --kt-trust files and wait for its device declaration",
        )),
        result => result,
    }
}

/// The evidence for whose key the key of `principal`'s `device` is, which a custodian apart from
/// this daemon checks itself (§7.11 zero-trust table).
pub(crate) async fn evidence(
    endpoint: &crate::endpoint::EndpointRuntime,
    principal: PrincipalId,
    device: rtk_types::DeviceId,
) -> Result<rtk_custodian::KeyEvidence> {
    let source = endpoint.kt_reader().await.ok();
    let mut retried = false;
    loop {
        let named = endpoint
            .endpoint()
            .named_key(principal, device, source.as_ref())
            .await
            .map_err(|error| Error::refused(error.outcome(), "evidence of whose key it is"))?;
        let sdk = endpoint.endpoint();
        let (root, rotations) = sdk
            .org_root_with_rotations(named.authority.org)
            .await
            .map_err(domain)?;
        let proof = rtk_custodian::KeyEvidence {
            rotations,
            acceptance: None,
            authority: named.authority,
            named: named.named,
            checkpoint: named.proof.checkpoint,
            lookup: named.proof.lookup,
        };
        match proof.check_publication(&root, principal, device, sdk.now()) {
            Ok(()) => return Ok(proof),
            Err(error)
                if error.outcome == Outcome::PolicyInputStale && !retried && source.is_some() =>
            {
                retried = true;
            }
            Err(error) => {
                return Err(Error::Explained {
                    outcome: error.outcome,
                    reason: format!(
                        "{} for principal {principal}, device {device}",
                        error.reason
                    ),
                });
            }
        }
    }
}

/// The yes of everybody else a made secret is for. It asks again where the last one lapsed while a
/// person decided or the secret waited. The recipient's device signature, not a status from this
/// endpoint, travels.
async fn asked(
    endpoint: &crate::endpoint::EndpointRuntime,
    record: &crate::secret_state::Record,
) -> Result<Option<(Vec<rtk_sdk::SecretConsent>, Agreed)>> {
    let policy = &record.policy;
    let devices = policy
        .recipients
        .iter()
        .filter(|recipient| recipient.principal != policy.creator)
        .map(|recipient| {
            recipient
                .device
                .map(|device| (recipient.principal, device))
                .ok_or_else(|| {
                    Error::refused(Outcome::CeremonyRequired, "confirm the recipient device")
                })
        })
        .collect::<Result<Vec<_>>>()?;
    if devices.is_empty() {
        return Ok(None);
    }
    let authority = record
        .authority
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::PolicyInputStale, "missing secret authority"))?;
    let client = endpoint.sequencer().await?;
    consents(
        &client,
        record.space,
        policy,
        authority.statement.nonce,
        devices,
        None,
        None,
    )
    .await
    .map(Some)
}

/// Whether a sealed secret may go out to those it is for: it may have waited for the server, or for
/// its exchange, since they said yes (§12.9).
pub(crate) async fn still_agreed(
    endpoint: &crate::endpoint::EndpointRuntime,
    record: &crate::secret_state::Record,
) -> Result<()> {
    asked(endpoint, record).await.map(drop)
}

/// Evidence for the deciding device and each remote recipient. An installed
/// custodian can use its own admission for imports that stay with the creator.
/// Recheck the recipients’ consent immediately before sealing.
pub(super) async fn activation_evidence(
    endpoint: &crate::endpoint::EndpointRuntime,
    custodian: &crate::custody::CustodianPeer,
    record: &crate::secret_state::Record,
    device: rtk_types::DeviceId,
) -> Result<(rtk_custodian::ingest::Delivery, Option<Agreed>)> {
    let mut delivery = rtk_custodian::ingest::Delivery::default();
    let policy = &record.policy;
    let own = custodian.describe().await?.identity;
    let others: Vec<_> = policy
        .recipients
        .iter()
        .filter(|recipient| {
            recipient.principal != policy.creator
                || recipient.custodian != own.custodian_key.into()
                    && !own
                        .earlier
                        .iter()
                        .any(|key| recipient.custodian == (*key).into())
        })
        .collect();
    if others.is_empty() && custodian.ingests_locally().is_ok() {
        if !custodian.needs_import_evidence(policy.creator)?
            || !matches!(
                creation_origin(record)?,
                IngestOrigin::Import | IngestOrigin::ImportFromDevice
            ) && !super::creation::mints(record)?
        {
            // The administrator may have admitted this device long ago. The log says whether it
            // still stands, and the custodian decides what follows from its silence.
            if custodian.stands_apart() && custodian.checks_named_keys().is_ok() {
                match evidence(endpoint, policy.creator, device).await {
                    Ok(proof) => delivery.named.push(proof),
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Custodian,
                            "no log evidence for the confirming device; the custodian decides without it",
                            creator = policy.creator,
                            device,
                            outcome = error.outcome()
                        );
                    }
                }
            }
            return Ok((delivery, None));
        }
        check_import_device(endpoint, custodian).await?;
    }
    let mut proofs = BTreeMap::new();
    let mut agreed = None;
    if let Some((answers, yes)) = asked(endpoint, record).await? {
        agreed = Some(yes);
        for consent in answers {
            if let Some(proof) = consent.acceptance {
                proofs.insert((proof.statement.recipient, proof.statement.device), proof);
            }
        }
    }
    if custodian.stands_apart() {
        delivery
            .named
            .push(evidence(endpoint, policy.creator, device).await?);
    }
    for recipient in others {
        let device = recipient.device.ok_or_else(|| {
            Error::refused(Outcome::CeremonyRequired, "confirm the recipient device")
        })?;
        let contact = contact(
            endpoint,
            record.space,
            recipient.principal,
            policy.carry_key.is_some(),
        )
        .await?;
        let [current] = &custodians(
            endpoint,
            contact,
            &[recipient.principal],
            &BTreeMap::from([(recipient.principal, device)]),
        )
        .await?[..] else {
            return Err(Error::refused(
                Outcome::PolicyInputStale,
                "missing recipient",
            ));
        };
        if recipient.principal != policy.creator {
            floor(policy, current)?;
        }
        if recipient.custodian != current.custodian_key.into() {
            let source = endpoint.kt_reader().await.ok();
            let signer = endpoint
                .endpoint()
                .custodian_statement_key(
                    recipient.principal,
                    rtk_crypto::X25519Public::from_bytes(recipient.custodian.0),
                    source.as_ref(),
                )
                .await
                .map_err(domain)?;
            if signer != current.statement_key {
                return Err(Error::refused(
                    Outcome::PolicyInputStale,
                    "recipient changed custodians",
                ));
            }
        }
        if custodian.stands_apart() {
            let mut proof = evidence(endpoint, recipient.principal, device).await?;
            proof.acceptance = proofs.remove(&(recipient.principal, device));
            delivery.named.push(proof);
        } else {
            delivery.local.push(CustodianRecipient {
                principal: recipient.principal,
                device,
                custodian_key: current.custodian_key,
            });
        }
    }
    if let Some(agreed) = &agreed {
        agreed.stands(endpoint.endpoint()).await?;
    }
    Ok((delivery, agreed))
}

/// Require consent to the child, with the original maker and this relayer
/// identified separately. A separate custodian checks the proof again.
pub(super) async fn relay_evidence(
    endpoint: &crate::endpoint::EndpointRuntime,
    peer: &crate::custody::CustodianPeer,
    client: &rtk_sdk::BrokerClient,
    child: &UsePolicy,
    recipient: &SecretRecipient,
    request_id: rtk_types::RequestId,
    authority: rtk_proto::Signed<rtk_proto::SecretAuthority>,
) -> Result<(Option<Box<rtk_custodian::KeyEvidence>>, Agreed)> {
    floor(child, recipient)?;
    let (answers, agreed) = consents(
        client,
        authority.statement.space,
        child,
        authority.statement.nonce,
        vec![(recipient.principal, recipient.device)],
        Some(request_id),
        Some(authority),
    )
    .await?;
    let acceptance = answers
        .into_iter()
        .next()
        .and_then(|a| a.acceptance)
        .ok_or_else(|| Error::refused(Outcome::PolicyInputStale, "relay consent"))?;
    if !peer.stands_apart() {
        return Ok((None, agreed));
    }
    let mut proof = evidence(endpoint, recipient.principal, recipient.device).await?;
    proof.acceptance = Some(acceptance);
    Ok((Some(Box::new(proof)), agreed))
}

/// An S1 recipient outside the source answers privately, with the same
/// roster, custody floor, publication and device checks as a member.
pub(super) async fn contact(
    endpoint: &crate::endpoint::EndpointRuntime,
    space: SpaceId,
    peer: PrincipalId,
    carry: bool,
) -> Result<SpaceId> {
    if !carry {
        return Ok(space);
    }
    endpoint.endpoint().direct_space(peer).await.map_err(domain)?.ok_or_else(||
        Error::refused(Outcome::UnsupportedForRecipient, "open a direct conversation with the final recipient for signed consent and revocation support"))
}
