//! Secret creation through the ingest API (§7.11 "create", Appendix F, §25 F2): `generate`
//! (the value never exists outside the custodian), `exchange` (the custodian performs the
//! issuance through the network policy), `import` (`rtk secret put`: the value goes from the CLI
//! straight to this socket; never an argument; the endpoint never receives it) and import from
//! another device (accepted through the use API's `Accept`).
//!
//! Every path records its creation path and importer, never claims opacity toward the
//! importer, registers the value's keyed fingerprint (CI-3′: fp(v) = HMAC(K_fp, v)) in one
//! anchored, V-authorized write that joins, rotates or mints its lineage, and seals the value
//! to each recipient's custodian key bound to the creator-signed policy. A cross-register
//! import enters one uniform "imported, pending-activation" state and becomes usable only after
//! a separate authorization ceremony.
use crate::custodian::Custodian;
use crate::envelope::{self, PolicyBundle};
use crate::error::{Error, Result};
use crate::protocol::{
    CreatorContext, ExchangeSpec, GenerateSpec, IngestAnswer, SecretText, ValueSource,
};
use crate::state::PendingImport;
use crate::value::SecretValue;
use rtk_env::log::{Step, note};
use rtk_proto::{
    CeremonyConfirmation, CustodianRecipient, IngestOrigin, IngestRequest, SecretPayload, Signed,
};
use rtk_secrets::registry::{Fingerprint, Registration, RegistrationResult};
use rtk_secrets::{VersionId, machine::UseState};
use rtk_types::HasOutcome;
use rtk_types::{MraClass, Outcome, SecretHandle, SecretHandleId, Timestamp, UseClass};
use zeroize::Zeroizing;

/// The public keys the service administrator admitted for its own imports (§17.5).
/// Read from the installation, never from the endpoint's delivery evidence.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ImportDevice {
    pub principal: rtk_types::PrincipalId,
    pub device: rtk_types::DeviceId,
    pub key: rtk_crypto::VerifyingKey,
    pub controllers: Vec<rtk_proto::KeyMaterial>,
    /// When the administrator admitted it. A custodian that can read the log takes this admission
    /// alone for `kt-max-staleness`, until the log lists the device, and asks the log from then on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_at: Option<Timestamp>,
}

#[derive(Clone, Copy)]
pub(crate) enum Entry<'a> {
    Local(Option<&'a ImportDevice>),
    #[cfg(feature = "remote-custodian")]
    Remote,
}

/// Where to seal after confirmation (§4.5). A separated installation
/// independently resolves the keys from the device and KT evidence.
#[derive(Clone, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct Delivery {
    pub named: Vec<crate::KeyEvidence>,
    pub local: Vec<CustodianRecipient>,
}

/// Confirmation required before creating a value for another device or principal (§7.11).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct CreationApproval {
    pub confirmation: Signed<CeremonyConfirmation>,
    pub device_key: rtk_crypto::VerifyingKey,
    pub grants: Vec<rtk_secrets::policy::SignedGrant>,
    pub delivery: Delivery,
}

/// The exposure list `rtk secret put` prints for the path used (§7.11 "import").
pub fn exposure(source: ValueSource, unconfined_same_user_agent: bool) -> Vec<String> {
    let mut out = vec!["the rtk process, which held the value in a zeroizing buffer".to_owned()];
    out.push(match source {
        ValueSource::Terminal => "the terminal it was typed into, with echo off".to_owned(),
        ValueSource::Stdin => "whatever process produced standard input".to_owned(),
        ValueSource::File => {
            "the file it was read from, and every backup or copy of that file".to_owned()
        }
    });
    out.push("any process that can inspect the rtk process".to_owned());
    if unconfined_same_user_agent {
        out.push("an agent running unconfined as the same OS user can see this import; prefer generate, exchange, or an import from another device".to_owned());
    }
    out
}

/// The public reference to the exact import policy shown for activation (§20.1).
pub fn proposal_id(policy: &rtk_secrets::policy::UsePolicy) -> Result<rtk_types::ProposalId> {
    let mut id = [0; 16];
    id.copy_from_slice(&policy.digest()?[..16]);
    Ok(rtk_types::ProposalId::from_bytes(id))
}

/// The version identity of a handle's generation (CI-3′ versions; twins name it in policies).
pub fn version_id(handle: SecretHandleId, generation: rtk_types::Generation) -> VersionId {
    let digest = rtk_proto::tagged_digest("ratatoskr.secret.version", &(handle, generation))
        .unwrap_or([0; 32]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    VersionId(id)
}

/// A redeemed credential with the key it is bound to, if the issuer binds one, its lifetime in
/// seconds and its scope, as the issuer states them.
type Issued = (SecretValue, Option<u64>, Option<crate::state::IssuerScope>);

/// The staging binding a pending import's value is sealed under, to this custodian only.
pub(crate) fn staging(policy: &rtk_secrets::policy::UsePolicy) -> rtk_secrets::policy::UsePolicy {
    let mut staged = policy.clone();
    staged.uses.clear();
    staged
}

impl Custodian {
    /// `rtk secret put`: `value` came straight from the CLI on the ingest socket.
    pub async fn put(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        value: Zeroizing<Vec<u8>>,
    ) -> IngestAnswer {
        let exposure = exposure(creator.source, creator.unconfined_same_user_agent);
        self.put_with_exposure(creator, request, value, exposure)
            .await
    }

    /// §7.11 "Custodian-side unwrap": the first line is the passphrase of the OpenSSH key after it.
    /// Only the key is kept, as a secret of its own. `None` for any other value.
    async fn unwrapped(&self, value: &Zeroizing<Vec<u8>>) -> Result<Option<Zeroizing<Vec<u8>>>> {
        const HEADER: &[u8] = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----").as_bytes();
        let Some(end) = value.iter().position(|byte| *byte == b'\n') else {
            return Ok(None);
        };
        if value.starts_with(HEADER) || !value[end + 1..].starts_with(HEADER) {
            return Ok(None);
        }
        let given = value.clone();
        let seed = self
            .compute(move || rtk_crypto::unwrap_ssh_key(&given[..end], &given[end + 1..]))
            .await??;
        Ok(Some(Zeroizing::new(seed.to_vec())))
    }

    pub(crate) async fn put_with_exposure(
        &self,
        creator: &CreatorContext,
        mut request: IngestRequest,
        mut value: Zeroizing<Vec<u8>>,
        mut exposure: Vec<String>,
    ) -> IngestAnswer {
        if value.len() as u64 != request.value_len {
            return IngestAnswer::Refused(Outcome::Malformed);
        }
        if !matches!(
            request.origin,
            IngestOrigin::Import | IngestOrigin::ImportFromDevice
        ) {
            return IngestAnswer::Refused(Outcome::PolicyDenied);
        }
        let unwraps = matches!(
            request.kind,
            rtk_types::SecretKind::SshKey | rtk_types::SecretKind::SigningKey
        );
        let unwrapped = match unwraps {
            true => match self.unwrapped(&value).await {
                Ok(unwrapped) => unwrapped,
                Err(error) => return IngestAnswer::Refused(error.outcome),
            },
            false => None,
        };
        if let Some(key) = unwrapped {
            value = key;
            request.value_len = value.len() as u64;
            exposure.push(
                "the passphrase opened the key once, inside the custodian, which does not keep it"
                    .to_owned(),
            );
        }
        let estimated = match crate::envelope::PolicyBundle::decode(&request.policy) {
            Ok(bundle) => crate::entropy::estimate_for_policy(&value, request.kind, &bundle.policy),
            Err(_) => crate::entropy::estimate_kind(&value, request.kind),
        };
        self.create(
            creator,
            request,
            SecretValue::new(value),
            Some(estimated),
            false,
            None,
            exposure,
        )
        .await
        .unwrap_or_else(|e| IngestAnswer::Refused(e.outcome))
    }

    /// Check the signature and binding for this creation (§20.1). The caller checks the
    /// deciding device or security key against the evidence for that channel.
    pub(crate) fn confirmed_creation<'a>(
        &self,
        creator: &CreatorContext,
        policy: &rtk_secrets::policy::UsePolicy,
        approval: &'a CreationApproval,
    ) -> Result<&'a CeremonyConfirmation> {
        let statement = approval
            .confirmation
            .verify(&approval.device_key)
            .map_err(|_| Error::from(Outcome::SignatureInvalid))?;
        if statement.class != rtk_proto::CeremonyClass::SecretActivation
            || statement.confirmed_at > self.now()
            || !activates(statement, policy, &approval.grants)
            || statement.rendered != activation_grant_digest(policy, &approval.grants)
            || creator.principal != policy.creator
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        Ok(statement)
    }

    pub(crate) async fn creation_targets(
        &self,
        creator: &CreatorContext,
        request: &IngestRequest,
        approval: Option<&CreationApproval>,
    ) -> Result<Option<Vec<CustodianRecipient>>> {
        let bundle = PolicyBundle::decode(&request.policy)?;
        self.check_request(creator, request, &bundle)?;
        let policy = bundle.policy;
        let local = !self.names_others(creator.principal, &request.recipients)
            && !policy
                .recipients
                .iter()
                .any(|r| r.device.is_some() && r.principal != creator.principal);
        if local && !policy.acknowledgments.accept_unevidenced_recovery {
            return Ok(None);
        }
        if !local {
            self.can_check_named_keys()?;
        }
        let approval = approval.ok_or_else(|| Error::from(Outcome::CeremonyRequired))?;
        let statement = self.confirmed_creation(creator, &policy, approval)?;
        policy.validate(self.now())?;
        if local {
            if crate::named::touches(statement) {
                self.touching_person(
                    creator.principal,
                    statement,
                    &approval.device_key,
                    &approval.delivery.named,
                )
                .await?;
            }
            return Ok(None);
        }
        self.delivery_targets(
            creator,
            &policy,
            request.space,
            &request.recipients,
            statement,
            &approval.device_key,
            &approval.grants,
            &approval.delivery,
            Entry::Local(None),
        )
        .await
        .map(Some)
    }

    /// `generate`: the custodian creates the value; only its public part leaves.
    pub async fn generate(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        spec: GenerateSpec,
    ) -> IngestAnswer {
        self.generate_confirmed(creator, request, spec, None).await
    }

    /// Verify a shared creation before generating a value or contacting its issuer.
    pub async fn generate_confirmed(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        spec: GenerateSpec,
        approval: Option<&CreationApproval>,
    ) -> IngestAnswer {
        if request.origin != IngestOrigin::Generate {
            return IngestAnswer::Refused(Outcome::PolicyDenied);
        }
        if !spec.creates(request.kind) {
            return IngestAnswer::Refused(Outcome::PolicyDenied);
        }
        let targets = match self.creation_targets(creator, &request, approval).await {
            Ok(targets) => targets,
            Err(error) => return IngestAnswer::Refused(error.outcome),
        };
        let (value, entropy, public) = match spec {
            GenerateSpec::Ed25519SigningKey => {
                let seed: Zeroizing<[u8; 32]> = Zeroizing::new(self.random());
                let public = ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec();
                (Zeroizing::new(seed.to_vec()), 256, Some(public))
            }
            GenerateSpec::Token { bytes } if (16..=64).contains(&bytes) => {
                let mut raw = Zeroizing::new(vec![0u8; usize::from(bytes)]);
                self.rng().fill_bytes(&mut raw);
                let hex = Zeroizing::new(data_encoding::HEXLOWER.encode(&raw).into_bytes());
                (hex, u32::from(bytes) * 8, None)
            }
            GenerateSpec::MacKey => {
                let key: Zeroizing<[u8; 32]> = Zeroizing::new(self.random());
                (Zeroizing::new(key.to_vec()), 256, None)
            }
            GenerateSpec::Token { .. } => return IngestAnswer::Refused(Outcome::Malformed),
        };
        let answer = self
            .create_from(
                creator,
                creator.principal,
                request,
                targets,
                SecretValue::new(value),
                Some(entropy),
                true,
                None,
                vec!["nothing outside the custodian: the value was generated inside it".to_owned()],
            )
            .await
            .unwrap_or_else(|e| IngestAnswer::Refused(e.outcome));
        match answer {
            IngestAnswer::Sealed {
                payload,
                exposure,
                twin,
                ..
            } => IngestAnswer::Sealed {
                payload,
                exposure,
                public,
                twin,
            },
            other => other,
        }
    }

    /// `exchange`: the custodian redeems an authorization code at the issuer (§7.11; §10.6 row 9:
    /// E3 at-most-once). A lost answer is `outcome-unknown` and is never redeemed again.
    pub async fn exchange(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        spec: ExchangeSpec,
    ) -> IngestAnswer {
        self.exchange_confirmed(creator, request, spec, None).await
    }

    /// Verify a shared creation before generating a value or contacting its issuer.
    pub async fn exchange_confirmed(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        spec: ExchangeSpec,
        approval: Option<&CreationApproval>,
    ) -> IngestAnswer {
        self.exchange_inner(creator, request, spec, approval)
            .await
            .unwrap_or_else(|e| IngestAnswer::Refused(e.outcome))
    }

    async fn exchange_inner(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        spec: ExchangeSpec,
        approval: Option<&CreationApproval>,
    ) -> Result<IngestAnswer> {
        if request.origin != IngestOrigin::Exchange {
            return Err(Error::policy("exchange path"));
        }
        if spec
            .settlement_url
            .as_ref()
            .is_some_and(|url| !crate::settle::closes_at_issuer(url, &spec.token_url))
        {
            return Err(Error::malformed("exchange settlement"));
        }
        let policy = PolicyBundle::decode(&request.policy)?.policy;
        let pair = crate::pair::clause(&policy)?;
        if pair.is_some() != spec.twin.is_some() {
            return Err(Outcome::CapabilityAbsent.into());
        }
        if let (Some(clause), Some(second)) = (pair, &spec.twin) {
            if !self.twin_reviewed(clause, Some(&spec.token_url)) || spec.settlement_url.is_none() {
                return Err(Outcome::CapabilityAbsent.into());
            }
            let other = PolicyBundle::decode(&second.request.policy)?;
            self.check_request(creator, &second.request, &other)?;
            crate::pair::validate(&policy, &other.policy)?;
            if second.request.recipients != request.recipients
                || second.request.space != request.space
                || second.request.origin != IngestOrigin::Exchange
            {
                return Err(Error::policy("another twin delivery"));
            }
        }
        let targets = self.creation_targets(creator, &request, approval).await?;
        // Whoever closes the key at the issuer does it only once this call is over.
        let _in_flight = match crate::settle::InFlight::hold(&self.inner, spec.ext_key.0) {
            Ok(held) => held,
            Err(busy) => {
                let bound = self
                    .read(|state, _| Ok(state.attempts.contains_key(&spec.ext_key.0)))
                    .await?;
                return Err(match busy {
                    // It never left, now or under this key before.
                    crate::settle::Busy::Full if !bound => Error::from(Outcome::Overloaded),
                    _ => Error::unknown("the exchange may be under way"),
                });
            }
        };
        self.check_bridge_policy(&policy, request.origin)?;
        let handle = policy.handle;
        // Each half of a pair replaces in its own slot, so each has its own recovery sum.
        let mut replacing = vec![(handle, policy.acknowledgments.recovery)];
        if let Some(twin) = &spec.twin {
            let other = PolicyBundle::decode(&twin.request.policy)?.policy;
            replacing.push((other.handle, other.acknowledgments.recovery));
        }
        let digest = if let Some(twin) = &spec.twin {
            rtk_proto::tagged_digest(
                "ratatoskr.secret.pair-exchange/1",
                &(
                    &request,
                    &twin.request,
                    &spec.token_url,
                    &spec.client_id,
                    &spec.redirect_uri,
                    &spec.settlement_url,
                ),
            )?
        } else {
            rtk_crypto::sha256(&request.policy)
        };
        // E3 at-most-once: bind the creation to the endpoint's journaled effect key first. A
        // retry under the same key answers the stored result, calls again only after a failure
        // before sending, and is `outcome-unknown` once the code may have reached the issuer.
        let stored = self
            .transact(|txn, _| {
                if let Some(binding) = txn.attempt(&spec.ext_key.0).cloned() {
                    if binding.handle != handle
                        || binding.request != digest
                        || binding.caller != creator.principal
                    {
                        return Err(Error::policy("external key is bound to another creation"));
                    }
                    match binding.stage {
                        crate::state::AttemptStage::Done { output, .. } => return Ok(Some(output)),
                        crate::state::AttemptStage::RetryReady => {}
                        crate::state::AttemptStage::FailedDefinite { outcome } => {
                            return Err(Error::new(outcome, "exchange refused by the issuer"));
                        }
                        _ => {
                            return Err(Error::unknown(
                                "exchange may have reached the issuer; reconcile there",
                            ));
                        }
                    }
                }
                // Only a retry under a bound key answers without its code; a first redemption
                // needs one.
                if spec.code.expose().is_empty()
                    || spec.twin.as_ref().is_some_and(|t| {
                        t.code.expose().is_empty() || t.code.expose() == spec.code.expose()
                    })
                {
                    return Err(Error::malformed("an exchange needs its authorization code"));
                }
                // The last moment at which a refusal leaves nothing behind at the issuer.
                for (slot, shown) in &replacing {
                    txn.registry()
                        .admits_replacement(*slot, *shown, self.now())?;
                }
                txn.put_attempt(
                    spec.ext_key.0,
                    crate::state::AttemptBinding {
                        release: None,
                        handle,
                        use_name: crate::settle::EXCHANGE.to_owned(),
                        pair: spec.twin.as_ref().map(|_| Default::default()),
                        change: None,
                        created: None,
                        caller: creator.principal,
                        class: rtk_proto::ExternalClass::E3,
                        attempt: spec.attempt_id,
                        request: digest,
                        stamp: rtk_secrets::budget::SpendStamp::Uncounted,
                        stage: crate::state::AttemptStage::Calling,
                        settlement_url: spec.settlement_url.clone(),
                        issued_versions: Vec::new(),
                        settlement_client: spec
                            .settlement_url
                            .as_ref()
                            .map(|_| rtk_crypto::sha256(spec.client_id.as_bytes())),
                    },
                );
                Ok(None)
            })
            .await?;
        if let Some(output) = stored {
            return rtk_codec::from_slice(&output)
                .map_err(|_| Error::failed("stored exchange answer"));
        }
        rtk_env::failpoint!("custodian.exchange.after_bind")?;
        let issued = self
            .redeem_code(
                &spec,
                &policy,
                spec.ext_key,
                spec.code.expose(),
                spec.code_verifier.as_ref().map(SecretText::expose),
            )
            .await;
        let issued = match issued {
            Ok(v) => v,
            Err(e) => {
                let stage = crate::state::AttemptStage::after(
                    crate::net::external_result(&e),
                    e.outcome.clone(),
                );
                let _ = self
                    .transact(|txn, _| {
                        if let Some(b) = txn.attempt_mut(&spec.ext_key.0) {
                            b.stage = stage.clone();
                        }
                        Ok(())
                    })
                    .await;
                return Err(e);
            }
        };
        // From here on the issuer has issued: what fails leaves a credential that nobody holds.
        self.keep_exchanged(creator, request, &spec, issued, targets)
            .await
            .map_err(|error| {
                if matches!(
                    &error.outcome,
                    Outcome::TwinNotIndependent | Outcome::TwinNotDistinct
                ) {
                    return error;
                }
                note!(
                    Warn,
                    Step::Custodian,
                    "an issued credential was not kept",
                    outcome = error.outcome
                );
                Error::unknown("a credential was issued and is not held here")
            })
    }

    /// Seal what an exchange issued, and keep the answer under its external key.
    async fn keep_exchanged(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        spec: &ExchangeSpec,
        (value, expires_in, issuer_scope): Issued,
        targets: Option<Vec<CustodianRecipient>>,
    ) -> Result<IngestAnswer> {
        let issuer_expires =
            expires_in.and_then(|s| self.now().checked_add(rtk_types::DurationMs::from_secs(s)));
        let twin = match &spec.twin {
            Some(twin) => {
                self.transact(|txn, _| {
                    let pair = txn
                        .attempt_mut(&spec.ext_key.0)
                        .and_then(|b| b.pair.as_mut())
                        .ok_or_else(|| Error::policy("missing pair attempt"))?;
                    pair.first_issued = true;
                    Ok(())
                })
                .await?;
                rtk_env::failpoint!("custodian.exchange.before_second")?;
                Some((
                    twin.request.clone(),
                    self.redeem_code(
                        spec,
                        &PolicyBundle::decode(&twin.request.policy)?.policy,
                        crate::settle::companion_key(spec.ext_key)?,
                        twin.code.expose(),
                        twin.code_verifier.as_ref().map(SecretText::expose),
                    )
                    .await?,
                ))
            }
            None => None,
        };
        let entropy = crate::entropy::estimate_kind(value.expose(), request.kind);
        let exposure =
            vec!["the issuer and the custodian, and nothing on the agent's side".to_owned()];
        if let Some((_, (other, _, scope))) = &twin {
            self.transact(|txn, _| {
                let pair = txn
                    .attempt_mut(&spec.ext_key.0)
                    .and_then(|b| b.pair.as_mut())
                    .ok_or_else(|| Error::policy("missing pair attempt"))?;
                pair.second_issued = true;
                Ok(())
            })
            .await?;
            if self.inner.keys.fingerprint(value.expose())
                == self.inner.keys.fingerprint(other.expose())
            {
                return Err(Outcome::TwinNotDistinct.into());
            }
            if !issuer_scope.as_ref().is_some_and(|s| {
                s.subject.is_some() && !s.scopes.is_empty() && Some(s) == scope.as_ref()
            }) {
                return Err(Outcome::TwinNotIndependent.into());
            }
        }
        let answer = self
            .create_from(
                creator,
                creator.principal,
                request,
                targets.clone(),
                value,
                Some(entropy),
                true,
                issuer_expires,
                exposure.clone(),
            )
            .await?;
        let mut until = issuer_expires.unwrap_or(Timestamp::from_millis(u64::MAX));
        let twin_payload = match twin {
            Some((twin_request, (twin_value, twin_expiry, twin_scope))) => {
                if let Some(seconds) = twin_expiry {
                    until = until.min(
                        self.now()
                            .saturating_add(rtk_types::DurationMs::from_secs(seconds)),
                    );
                }
                let twin_version = version_id(
                    PolicyBundle::decode(&twin_request.policy)?.policy.handle,
                    PolicyBundle::decode(&twin_request.policy)?
                        .policy
                        .generation,
                );
                let entropy = crate::entropy::estimate_kind(twin_value.expose(), twin_request.kind);
                match self
                    .create_from(
                        creator,
                        creator.principal,
                        twin_request,
                        targets,
                        twin_value,
                        Some(entropy),
                        true,
                        twin_expiry.and_then(|s| {
                            self.now().checked_add(rtk_types::DurationMs::from_secs(s))
                        }),
                        exposure,
                    )
                    .await?
                {
                    IngestAnswer::Sealed { payload, .. } => {
                        if let Some(scope) = twin_scope {
                            self.transact(|txn, _| {
                                txn.put_issuer_scope(twin_version, scope.clone());
                                Ok(())
                            })
                            .await?;
                        }
                        Some(payload)
                    }
                    _ => None,
                }
            }
            None => None,
        };
        if let (Some(scope), IngestAnswer::Sealed { payload, .. }) = (issuer_scope, &answer) {
            let policy = PolicyBundle::decode(&payload.policy)?.policy;
            self.transact(|txn, _| {
                txn.put_issuer_scope(version_id(policy.handle, policy.generation), scope.clone());
                Ok(())
            })
            .await?;
        }
        let mut answer = match answer {
            IngestAnswer::Sealed {
                payload,
                exposure,
                public,
                ..
            } => IngestAnswer::Sealed {
                payload,
                exposure,
                public,
                twin: twin_payload,
            },
            other => other,
        };
        if spec.twin.is_some() {
            let IngestAnswer::Sealed {
                payload,
                twin: Some(companion),
                ..
            } = &mut answer
            else {
                return Err(Error::unknown("incomplete pair"));
            };
            self.bind_pair(payload, companion, &spec.token_url, until)?;
        }
        // The answer holds envelopes and the handle, never the value: it is stored so a lost
        // answer can be returned again under the same key.
        let output = rtk_codec::to_vec(&answer)?;
        let mut issued_versions = Vec::new();
        if let IngestAnswer::Sealed { payload, twin, .. } = &answer {
            for sealed in std::iter::once(payload).chain(twin.iter()) {
                let p = PolicyBundle::decode(&sealed.policy)?.policy;
                issued_versions.push(version_id(p.handle, p.generation));
            }
        }
        self.transact(|txn, _| {
            if let Some(b) = txn.attempt_mut(&spec.ext_key.0) {
                b.issued_versions.clone_from(&issued_versions);
                b.stage = crate::state::AttemptStage::Done {
                    output: output.clone(),
                    echo_detected: false,
                };
            }
            Ok(())
        })
        .await?;
        Ok(answer)
    }

    /// One OAuth 2.0 authorization-code redemption (RFC 6749 §4.1.3) through rtk-net, with a
    /// proof key for the issuer to bind the token to (RFC 9449 §5) if every use can show one.
    async fn redeem_code(
        &self,
        spec: &ExchangeSpec,
        policy: &rtk_secrets::policy::UsePolicy,
        key: rtk_proto::ExtKey,
        code: &str,
        verifier: Option<&str>,
    ) -> Result<Issued> {
        let network = self
            .network(None)
            .ok_or_else(|| Error::new(Outcome::CapabilityAbsent, "no network configured"))?;
        let destination = rtk_net::Destination::parse(&spec.token_url)?;
        let issuer = destination.origin().clone();
        let mut form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}",
            form_encode(code),
            form_encode(&spec.redirect_uri),
            form_encode(&spec.client_id)
        );
        if let Some(v) = verifier {
            form.push_str(&format!("&code_verifier={}", form_encode(v)));
        }
        let form = Zeroizing::new(form.into_bytes());
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("application/json"),
        );
        if spec.settlement_url.is_some() {
            headers.insert(
                "idempotency-key",
                http::HeaderValue::from_str(&crate::settle::external(&key))
                    .map_err(|_| Error::malformed("external key"))?,
            );
        }
        let proof_key = crate::dpop::carried_by(policy, |adapter| {
            let adapter = self.inner.adapters.get(adapter)?;
            Some(adapter.manifest().placement)
        })
        .then(crate::dpop::ProofKey::generate)
        .transpose()?;
        let mut nonce = None;
        let response = loop {
            let mut request =
                rtk_net::HttpRequest::new(http::Method::POST, destination.clone(), form.clone());
            request.headers = headers.clone();
            if let Some(key) = &proof_key {
                crate::dpop::offer(
                    &mut request.headers,
                    key,
                    &request.method,
                    destination.url(),
                    nonce.as_ref(),
                    self.now(),
                )?;
            }
            let progress = rtk_net::SendProgress::default();
            let response = match network
                .send(request, rtk_net::Limits::default(), progress.clone())
                .await
            {
                Ok(r) => r,
                Err(e) if e.is_pre_send() && !progress.first_byte_written() => {
                    return Err(Error::new(e.outcome(), crate::net::NOT_SENT));
                }
                Err(_) => return Err(Error::unknown("the issuer may have issued a credential")),
            };
            // An issuer that wants its nonce in the proof has not looked at the code (RFC 9449 §8).
            if proof_key.is_some()
                && nonce.is_none()
                && let Some(asked) = crate::dpop::asked_nonce(response.status, &response.headers)
            {
                nonce = Some(asked);
                continue;
            }
            break response;
        };
        if !response.status.is_success() {
            // Any other answer, such as a 500, does not say that nothing was issued (§17.3).
            return Err(
                if rtk_delivery::definite_refusal(response.status.as_u16()) {
                    Error::policy("issuer refused the exchange")
                } else {
                    Error::unknown("the issuer's answer does not say whether it issued")
                },
            );
        }
        // It issued something, and nobody holds it.
        let token = crate::issuer::decode(&response.body)
            .map_err(|_| Error::unknown("the issuer's credential cannot be read"))?;
        // A subject is needed for twin comparison, never for the custody floor.
        if token.scope.as_ref().is_some_and(|scope| {
            self.inner.designations.unsigned_minting_scope(
                &issuer,
                scope.as_str(),
                &policy.evidence,
            )
        }) {
            return Err(Error::unknown(
                "issuer reported minting authority outside the signed floor",
            ));
        }
        let scope = token.scope.as_ref().map(|scope| {
            crate::state::IssuerScope::new(
                &issuer,
                scope.as_str(),
                token.subject.as_ref().map(|s| s.as_str()),
            )
        });
        let bound = token
            .token_type
            .as_ref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("DPoP"));
        if bound && proof_key.is_none() {
            return Err(Error::unknown(
                "the issuer bound its credential to a key nobody offered",
            ));
        }
        note!(
            Info,
            Step::Custodian,
            "an issuer redeemed an authorization code",
            sender_constrained = bound
        );
        Ok((
            SecretValue::new(Zeroizing::new(token.value.as_bytes().to_vec()))
                .with_proof_key(proof_key.filter(|_| bound)),
            token.expires_in,
            scope,
        ))
    }

    /// The separate authorization ceremony that makes a pending import usable (CI-3′). The
    /// confirmation must come from the submitter's confirming device over this exact proposal,
    /// and with the creator controller's pass-through grants the same device rendered.
    pub async fn activate(
        &self,
        creator: &CreatorContext,
        handle: SecretHandleId,
        confirmation: &Signed<CeremonyConfirmation>,
        device_key: &rtk_crypto::VerifyingKey,
        grants: &[rtk_secrets::policy::SignedGrant],
    ) -> IngestAnswer {
        self.activate_named(creator, handle, confirmation, device_key, grants, &[])
            .await
    }

    /// [`Self::activate`] with evidence for the keys it rests on, which a custodian apart from its
    /// endpoint needs before it seals an import to another custodian: whose key the confirming
    /// device's is and whose each recipient custodian's. The person then confirmed exactly those
    /// recipients on a device no agent reaches.
    pub async fn activate_named(
        &self,
        creator: &CreatorContext,
        handle: SecretHandleId,
        confirmation: &Signed<CeremonyConfirmation>,
        device_key: &rtk_crypto::VerifyingKey,
        grants: &[rtk_secrets::policy::SignedGrant],
        evidence: &[crate::KeyEvidence],
    ) -> IngestAnswer {
        self.activate_delivery(
            creator,
            handle,
            confirmation,
            device_key,
            grants,
            &Delivery {
                named: evidence.to_vec(),
                local: vec![],
            },
            None,
        )
        .await
    }

    /// Activation with the current keys certified for the selected devices.
    /// Only the installed service may supply its administrator's admission.
    #[allow(clippy::too_many_arguments)]
    pub async fn activate_delivery(
        &self,
        creator: &CreatorContext,
        handle: SecretHandleId,
        confirmation: &Signed<CeremonyConfirmation>,
        device_key: &rtk_crypto::VerifyingKey,
        grants: &[rtk_secrets::policy::SignedGrant],
        delivery: &Delivery,
        admitted: Option<&ImportDevice>,
    ) -> IngestAnswer {
        self.activate_inner(
            creator,
            handle,
            confirmation,
            device_key,
            grants,
            delivery,
            Entry::Local(admitted),
        )
        .await
        .unwrap_or_else(|e| IngestAnswer::Refused(e.outcome))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn activate_inner(
        &self,
        creator: &CreatorContext,
        handle: SecretHandleId,
        confirmation: &Signed<CeremonyConfirmation>,
        device_key: &rtk_crypto::VerifyingKey,
        grants: &[rtk_secrets::policy::SignedGrant],
        delivery: &Delivery,
        entry: Entry<'_>,
    ) -> Result<IngestAnswer> {
        let mut pending = self
            .read(|state, _| {
                state
                    .pending
                    .get(&handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "no pending import"))
            })
            .await?;
        self.check_bridge_policy(&pending.bundle.policy, pending.origin)?;
        let statement = confirmation
            .verify(device_key)
            .map_err(|_| Error::new(Outcome::CeremonyRequired, "confirmation signature"))?;
        let ceremony = activates(statement, &pending.bundle.policy, grants)
            && pending.principal == creator.principal;
        let targets = self
            .delivery_targets(
                creator,
                &pending.bundle.policy,
                pending.space,
                &pending.recipients,
                statement,
                device_key,
                grants,
                delivery,
                entry,
            )
            .await?;
        let activation = rtk_proto::tagged_digest(
            "ratatoskr.secret.import-confirmation",
            &(confirmation, device_key, grants),
        )
        .map_err(|_| Error::malformed("import confirmation"))?;
        if !ceremony
            || creator.root != pending.creator_root
            || pending.activation.is_some_and(|saved| saved != activation)
        {
            return Err(Error::new(
                Outcome::CeremonyRequired,
                "activation confirmation binding",
            ));
        }
        let local = pending.origin != IngestOrigin::ImportFromDevice;
        if local && pending.activation.is_none() {
            // A crash after redeeming the authorization may resume sealing, but only
            // for the exact confirmation committed with the registry transition.
            self.transact_v(
                |state, _| {
                    Self::register_current(state)?;
                    if state.pending.get(&handle) != Some(&pending) {
                        return Err(Outcome::EpochStale.into());
                    }
                    Ok(vec![(
                        state
                            .registry
                            .activation_command(pending.version, creator.principal)?,
                        None,
                    )])
                },
                |txn, durable, grants| {
                    let mut verifier = txn
                        .verifier
                        .take()
                        .unwrap_or_else(|| durable.verifier.clone());
                    let (authorization, proof) = crate::verifier::next_grant(grants)?;
                    txn.registry_mut().activate(
                        pending.version,
                        creator.principal,
                        ceremony,
                        &mut verifier,
                        &authorization,
                        Some(&proof),
                    )?;
                    txn.verifier = Some(verifier);
                    let mut confirmed = pending.clone();
                    confirmed.activation = Some(activation);
                    txn.put_pending(handle, confirmed);
                    Ok(())
                },
            )
            .await?;
            pending.activation = Some(activation);
            rtk_env::failpoint!("custodian.ingest.after_activation")?;
        }
        let now = self.now();
        pending.bundle.policy.validate(now)?;
        let importer = self
            .read(|state, _| {
                if state.pending.get(&handle) != Some(&pending) {
                    return Err(Outcome::EpochStale.into());
                }
                if local {
                    Self::register_current(state)?;
                    Ok(state.registry.usable(pending.version, now)?.importer)
                } else {
                    Ok(pending.principal)
                }
            })
            .await?;
        let payload = match pending.sealed.take() {
            Some(payload) => payload,
            None => {
                let payload = self.seal_pending(&pending, importer, &targets).await?;
                self.transact(|txn, _| {
                    // A burn, rotation or another confirmation may have won while sealing.
                    if txn.pending(&handle) != Some(&pending) {
                        return Err(Outcome::EpochStale.into());
                    }
                    let mut confirmed = pending.clone();
                    confirmed.activation = Some(activation);
                    if let Some(staged) = confirmed.staged.take() {
                        self.keep_delivery(
                            txn,
                            &confirmed.bundle.policy,
                            confirmed.principal,
                            &staged,
                            &payload.envelopes,
                        )?;
                    }
                    confirmed.sealed = Some(payload.clone());
                    txn.put_pending(handle, confirmed);
                    Ok(())
                })
                .await?;
                payload
            }
        };
        Ok(IngestAnswer::Sealed {
            payload,
            exposure: pending.exposure,
            public: None,
            twin: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn delivery_targets(
        &self,
        creator: &CreatorContext,
        policy: &rtk_secrets::policy::UsePolicy,
        space: rtk_types::SpaceId,
        recipients: &[CustodianRecipient],
        statement: &CeremonyConfirmation,
        device_key: &rtk_crypto::VerifyingKey,
        grants: &[rtk_secrets::policy::SignedGrant],
        delivery: &Delivery,
        entry: Entry<'_>,
    ) -> Result<Vec<CustodianRecipient>> {
        let evidence = &delivery.named;
        let mut targets = recipients.to_vec();
        let others = self.names_others(creator.principal, recipients);
        let (remote_entry, admitted) = match entry {
            Entry::Local(device) => (false, device),
            #[cfg(feature = "remote-custodian")]
            Entry::Remote => (true, None),
        };
        let own_import = !others && self.stands_apart();
        if !remote_entry && self.takes_named_keys() {
            for target in &mut targets {
                if let Some(current) = delivery
                    .local
                    .iter()
                    .find(|r| r.principal == target.principal && r.device == target.device)
                {
                    target.custodian_key = current.custodian_key;
                }
            }
        } else if remote_entry || own_import || others || crate::named::touches(statement) {
            if !activates(statement, policy, grants)
                || statement.rendered != activation_grant_digest(policy, grants)
            {
                return Err(Error::new(
                    Outcome::CeremonyRequired,
                    "confirmation must show the policy and grants, on a separate device or to a security key",
                ));
            }
            let confirming = evidence
                .iter()
                .find(|e| e.named.statement.device == statement.device);
            let named = if crate::named::touches(statement) {
                self.touching_person(creator.principal, statement, device_key, evidence)
                    .await?
            } else {
                self.deciding_device(
                    creator.principal,
                    statement.device,
                    device_key,
                    confirming,
                    admitted.filter(|pin| own_import && pin.principal == creator.principal),
                )
                .await?
            };
            if (remote_entry || own_import)
                && (statement.class != rtk_proto::CeremonyClass::SecretActivation
                    || statement.proposal != proposal_id(policy)?)
            {
                return Err(Outcome::CeremonyRequired.into());
            }
            if remote_entry || own_import || crate::named::touches(statement) {
                for grant in grants {
                    if !grant.covers(policy)
                        || !named.controllers.iter().any(|key| {
                            (crate::named::touches(statement)
                                || matches!(key, rtk_proto::KeyMaterial::Ed25519(_)))
                                && grant.verify(key).is_ok()
                        })
                    {
                        return Err(Error::policy(
                            "grant not signed by a controller of the deciding device",
                        ));
                    }
                }
            }
            for recipient in &mut targets {
                if !self.names_others(creator.principal, std::slice::from_ref(recipient)) {
                    continue;
                }
                // The person confirmed the policy: whom it names, not whom the request did.
                if !policy.recipients.iter().any(|named| {
                    named.principal == recipient.principal
                        && named.device == Some(recipient.device)
                        && named.custodian == recipient.custodian_key.into()
                }) {
                    return Err(Error::policy(
                        "the confirmed policy names another recipient for this custodian",
                    ));
                }
                recipient.custodian_key = self
                    .named_recipient(recipient, policy, space, creator.principal, evidence)
                    .await?;
            }
        }
        Ok(targets)
    }

    async fn seal_pending(
        &self,
        pending: &PendingImport,
        importer: rtk_types::PrincipalId,
        targets: &[CustodianRecipient],
    ) -> Result<SecretPayload> {
        let staged = pending
            .staged
            .clone()
            .ok_or_else(|| Error::failed("missing staged import"))?;
        let staged_policy = staging(&pending.bundle.policy);
        let value = self.open_envelope(staged, staged_policy).await?;
        self.seal_payload(
            &value,
            &pending.bundle,
            targets,
            pending.space,
            &pending.display_name,
            pending.origin,
            importer,
        )
        .await
    }

    /// Validate, register and seal one value the creator supplies or has made.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn create(
        &self,
        creator: &CreatorContext,
        request: IngestRequest,
        value: SecretValue,
        estimated: Option<u32>,
        independent: bool,
        issuer_expires: Option<Timestamp>,
        exposure: Vec<String>,
    ) -> Result<IngestAnswer> {
        let importer = creator.principal;
        self.create_from(
            creator,
            importer,
            request,
            None,
            value,
            estimated,
            independent,
            issuer_expires,
            exposure,
        )
        .await
    }

    /// The receiver's age recipient for the secret drop box its creator names `drop_box` (§13.5): derived from this
    /// custodian's own key, which alone opens what is sealed to it.
    pub fn drop_box_recipient(&self, drop_box: &[u8; 32]) -> Result<String> {
        Ok(self.inner.keys.drop_box(drop_box)?.recipient())
    }

    /// Import one deposit of a secret drop box: `ciphertext` as the depositor posted it, under
    /// the box's declared policy, with creation path `import` and `depositor` recorded as the
    /// importer (§13.5, §7.11). Like every import it is usable only after the creator's
    /// activation. The same deposit imported again is the same pending secret.
    ///
    /// `Refused` is a verdict on the deposit, which no later attempt changes. Everything that
    /// keeps this custodian from deciding (it is halted, fenced or busy, a write failed, its
    /// import allowance is used up) is the error, and says nothing about the deposit.
    pub async fn import_deposit(
        &self,
        creator: &CreatorContext,
        mut request: IngestRequest,
        drop_box: &[u8; 32],
        depositor: rtk_types::PrincipalId,
        ciphertext: &[u8],
    ) -> Result<IngestAnswer> {
        let receiver = self.inner.keys.drop_box(drop_box)?;
        let bundle = PolicyBundle::decode(&request.policy)?;
        let handle = bundle.policy.handle;
        let version = version_id(handle, bundle.policy.generation);
        let (pending, registered) = self
            .read(move |state, _| {
                Ok((
                    state
                        .pending
                        .get(&handle)
                        .is_some_and(|import| import.activation.is_none()),
                    state.registry.version(version).is_some(),
                ))
            })
            .await?;
        if pending {
            return Ok(IngestAnswer::PendingActivation {
                exposure: Vec::new(),
            });
        }
        if registered {
            // Its creator activated or withdrew it since.
            return Ok(IngestAnswer::Refused(Outcome::PolicyDenied));
        }
        let Ok(value) = receiver.open_sealed(ciphertext) else {
            return Ok(IngestAnswer::Refused(Outcome::DecryptFailed));
        };
        if value.is_empty() || value.len() as u64 > crate::serve::MAX_VALUE_BYTES {
            return Ok(IngestAnswer::Refused(Outcome::Malformed));
        }
        request.value_len = value.len() as u64;
        let estimated = crate::entropy::estimate_for_policy(&value, request.kind, &bundle.policy);
        let value = SecretValue::new(value);
        if request.origin != IngestOrigin::Import {
            return Ok(IngestAnswer::Refused(Outcome::PolicyDenied));
        }
        if let Err(error) = self.check_creation(creator, &request, &bundle, &value) {
            return Ok(IngestAnswer::Refused(error.outcome));
        }
        self.create_from(
            creator,
            depositor,
            request,
            None,
            value,
            Some(estimated),
            false,
            None,
            vec!["the depositor, and whatever it ran before sealing the value".to_owned()],
        )
        .await
    }

    /// What a creation's request, policy and value have to agree on, whatever this custodian holds.
    fn check_creation(
        &self,
        creator: &CreatorContext,
        request: &IngestRequest,
        bundle: &PolicyBundle,
        value: &SecretValue,
    ) -> Result<()> {
        self.check_request(creator, request, bundle)?;
        crate::entropy::corroborates(value.expose(), request.kind)?;
        Ok(())
    }

    pub(crate) fn check_request(
        &self,
        creator: &CreatorContext,
        request: &IngestRequest,
        bundle: &PolicyBundle,
    ) -> Result<()> {
        let policy = &bundle.policy;
        if bundle.pair.is_some()
            || (crate::pair::clause(policy)?.is_some() && request.origin != IngestOrigin::Exchange)
        {
            return Err(Outcome::CapabilityAbsent.into());
        }
        self.check_bridge_policy(policy, request.origin)?;
        self.inner.designations.require_signed(policy)?;
        policy.validate(self.now())?;
        crate::adapter::slack_sockets::check(&policy.uses)?;
        if policy.creator != creator.principal || policy.evidence.kind != request.kind {
            return Err(Error::policy(
                "policy creator or kind differs from the request",
            ));
        }
        if request.display_name.is_empty() || request.display_name.len() > 256 {
            return Err(Error::malformed("display name"));
        }
        // The token must be signed under the creator's capability root (§4.10).
        rtk_policy::CapabilityToken::from_bytes(bundle.token.clone())?
            .revocation_ids(creator.root)?;
        let recipients = &policy.recipients;
        if request.recipients.len() != recipients.len()
            || request.recipients.iter().any(|r| {
                !recipients.iter().any(|named| {
                    named.custodian == r.custodian_key.into()
                        && match named.device {
                            Some(device) => device == r.device && named.principal == r.principal,
                            None => !self.stands_apart() || named.principal == r.principal,
                        }
                })
            })
        {
            return Err(Error::policy(
                "recipients differ from the policy's custodians",
            ));
        }
        Ok(())
    }

    /// A different principal still owes consent when it shares this installation's
    /// custodian. A policy may name this custodian by an earlier key.
    fn names_others(
        &self,
        creator: rtk_types::PrincipalId,
        recipients: &[CustodianRecipient],
    ) -> bool {
        let mut own = self.inner.keys.earlier_keys();
        own.push(self.inner.keys.custodian_key());
        recipients.iter().any(|recipient| {
            !own.contains(&recipient.custodian_key)
                || self.stands_apart() && recipient.principal != creator
        })
    }

    /// Validate, register and seal one value (all creation paths).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn create_from(
        &self,
        creator: &CreatorContext,
        importer: rtk_types::PrincipalId,
        request: IngestRequest,
        targets: Option<Vec<CustodianRecipient>>,
        value: SecretValue,
        estimated: Option<u32>,
        independent: bool,
        issuer_expires: Option<Timestamp>,
        exposure: Vec<String>,
    ) -> Result<IngestAnswer> {
        let now = self.now();
        let bundle = PolicyBundle::decode(&request.policy)?;
        let policy = &bundle.policy;
        let entropy = if request.origin == IngestOrigin::Generate {
            estimated.unwrap_or(0)
        } else {
            rtk_secrets::ledger::import_entropy(request.declared_entropy_bits, estimated)
        };
        let value = value
            .with_entropy(entropy)
            .with_issuer_expires(issuer_expires);
        self.check_creation(creator, &request, &bundle, &value)?;
        if self.names_others(creator.principal, &request.recipients) {
            // Imported values wait for activation. Created values need prior approval.
            match request.origin {
                IngestOrigin::Import | IngestOrigin::ImportFromDevice => {
                    self.can_check_named_keys()?;
                }
                IngestOrigin::Generate | IngestOrigin::Exchange => {
                    if targets.is_none() {
                        return Err(Outcome::CeremonyRequired.into());
                    }
                }
            }
        }
        // Check the value before staging even when only the receiving device will
        // register it. This reveals nothing about any existing lineage (§7.11).
        if matches!(
            request.origin,
            IngestOrigin::Import | IngestOrigin::ImportFromDevice
        ) && let Some(cap) = policy.q_l
        {
            let bound = if request.origin == IngestOrigin::ImportFromDevice {
                entropy.min(crate::entropy::estimate_kind(value.expose(), request.kind))
            } else {
                entropy
            };
            if let Err(outcome) = rtk_types::defaults::check_q_l(
                cap,
                None,
                bound,
                self.inner.bounds.residual_security_margin(),
            ) {
                return Ok(IngestAnswer::Refused(outcome));
            }
        }
        let version = version_id(policy.handle, policy.generation);
        let pending = |staged| PendingImport {
            version,
            principal: creator.principal,
            creator_root: creator.root,
            display_name: request.display_name.clone(),
            space: request.space,
            kind: request.kind,
            origin: request.origin,
            bundle: bundle.clone(),
            recipients: request.recipients.clone(),
            staged: Some(staged),
            activation: None,
            sealed: None,
            exposure: exposure.clone(),
        };
        let staged = if matches!(
            request.origin,
            IngestOrigin::Import | IngestOrigin::ImportFromDevice
        ) {
            // Held sealed to this custodian alone until the activation ceremony.
            Some(envelope::seal(
                &value,
                &staging(policy),
                &CustodianRecipient {
                    principal: creator.principal,
                    device: rtk_types::DeviceId::from_bytes([0; 16]),
                    custodian_key: self.inner.keys.custodian_key(),
                },
                request.space,
            )?)
        } else {
            None
        };
        if request.origin == IngestOrigin::ImportFromDevice {
            // Import from another device: this device only passes the value on. Once its creator
            // activates it, it is sealed to the recipient custodians named from KT, and each of
            // those registers it and checks the same activation before it is usable there.
            let staged = staged.ok_or_else(|| Error::failed("staged import"))?;
            self.transact(|txn, _| {
                if staged.custodian_key != self.keys().custodian_key() {
                    return Err(Outcome::EpochStale.into());
                }
                txn.put_pending(policy.handle, pending(staged.clone()));
                Ok(())
            })
            .await?;
            return Ok(IngestAnswer::PendingActivation { exposure });
        }
        let fingerprint = self.inner.keys.fingerprint(value.expose());
        let registration = Registration {
            version,
            slot: policy.handle,
            principal: creator.principal,
            proposed_lineage: policy.lineage,
            origin: request.origin,
            declared_entropy: request.declared_entropy_bits,
            estimated_entropy: estimated,
            independent,
            replaces: None,
            issuer_expires,
            creator_authenticated: true,
            accept_unevidenced_recovery: policy.acknowledgments.accept_unevidenced_recovery,
        };
        let result = self
            .transact_v(
                |state, verifier| {
                    Self::register_current(state)?;
                    if let Some(shown) = policy.acknowledgments.recovery
                        && (!independent
                            || shown != state.registry.recovery(policy.handle, now).disclosure())
                    {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    Ok(vec![(
                        state.registry.registration_command(
                            &registration,
                            &Fingerprint::from_hmac(fingerprint),
                            verifier.epoch(),
                        )?,
                        None,
                    )])
                },
                |txn, durable, grants| {
                    if staged
                        .as_ref()
                        .is_some_and(|e| e.custodian_key != self.keys().custodian_key())
                    {
                        return Err(Outcome::EpochStale.into());
                    }
                    let fp = Fingerprint::from_hmac(fingerprint);
                    let mut verifier = txn
                        .verifier
                        .take()
                        .unwrap_or_else(|| durable.verifier.clone());
                    let (authorization, proof) = crate::verifier::next_grant(grants)?;
                    let result = txn.registry_mut().register(
                        registration.clone(),
                        &fp,
                        &mut verifier,
                        &authorization,
                        Some(&proof),
                        now,
                    )?;
                    txn.registry_mut().record_importer(version, importer);
                    txn.verifier = Some(verifier);
                    // A value that joined another lineage lowers that one's ceiling once its secret
                    // is accepted, and never the ceiling of the lineage its policy only proposes.
                    let own = txn
                        .registry()
                        .version(version)
                        .is_some_and(|registered| registered.lineage == policy.lineage);
                    if own
                        && let Some(ledger) =
                            txn.registry_mut().ledgers_mut().get_mut(&policy.lineage)
                    {
                        crate::accept::apply_policy_cap(ledger, policy)?;
                    }
                    if let (RegistrationResult::ImportedPendingActivation, Some(staged)) =
                        (&result, &staged)
                    {
                        txn.put_pending(policy.handle, pending(staged.clone()));
                    }
                    Ok(result)
                },
            )
            .await?;
        rtk_env::failpoint!("custodian.ingest.after_register")?;
        match result {
            RegistrationResult::ImportedPendingActivation => {
                Ok(IngestAnswer::PendingActivation { exposure })
            }
            RegistrationResult::Registered(_) => {
                let payload = self
                    .seal_payload(
                        &value,
                        &bundle,
                        targets.as_deref().unwrap_or(&request.recipients),
                        request.space,
                        &request.display_name,
                        request.origin,
                        importer,
                    )
                    .await?;
                self.stage_delivery(&value, request.space, &bundle.policy, &payload.envelopes)
                    .await?;
                Ok(IngestAnswer::Sealed {
                    payload,
                    exposure,
                    public: None,
                    twin: None,
                })
            }
        }
    }

    /// Seal the value to every recipient custodian and build the `secret` message payload.
    #[allow(clippy::too_many_arguments)]
    async fn seal_payload(
        &self,
        value: &SecretValue,
        bundle: &PolicyBundle,
        recipients: &[CustodianRecipient],
        space: rtk_types::SpaceId,
        display_name: &str,
        origin: IngestOrigin,
        importer: rtk_types::PrincipalId,
    ) -> Result<SecretPayload> {
        self.inner.designations.require_signed(&bundle.policy)?;
        let now = self.now();
        let mut envelopes = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            // The policy may have been signed for a key this custodian has rotated since.
            let mut recipient = recipient.clone();
            if self
                .inner
                .keys
                .earlier_keys()
                .contains(&recipient.custodian_key)
            {
                recipient.custodian_key = self.inner.keys.custodian_key();
            }
            envelopes.push(envelope::seal(value, &bundle.policy, &recipient, space)?);
        }
        let state = UseState::new(&bundle.policy, now)?;
        let basis = rtk_secrets::custody::KindBasis::observed(crate::entropy::corroborates(
            value.expose(),
            bundle.policy.evidence.kind,
        )?);
        let version = version_id(bundle.policy.handle, bundle.policy.generation);
        let labels = self
            .read(|held, _| {
                Ok(self.published_labels(held, bundle, version, origin, importer, basis))
            })
            .await?;
        let handle = creation_handle(&bundle.policy, &state, display_name, labels);
        Ok(SecretPayload {
            handle,
            envelopes,
            policy: bundle.encode()?,
            authority: None,
        })
    }
}

/// The labels recording a secret's creation path and importer (§7.11: every path records both,
/// opacity is never claimed toward the importer, and containment starts at sealing).
pub(crate) fn creation_labels(
    origin: IngestOrigin,
    importer: rtk_types::PrincipalId,
) -> Vec<String> {
    let path = match origin {
        IngestOrigin::Generate => "generate",
        IngestOrigin::Exchange => "exchange",
        IngestOrigin::Import => "import",
        IngestOrigin::ImportFromDevice => "import from another device",
    };
    let mut labels = vec![format!(
        "creation path {path}; importer {importer}; opacity not claimed toward the importer"
    )];
    if matches!(origin, IngestOrigin::Import) {
        labels.push("the value was exposed to the importing path before sealing".to_owned());
    }
    labels
}

/// The handle a new secret shows before any custodian evidence accrues.
fn creation_handle(
    policy: &rtk_secrets::policy::UsePolicy,
    state: &UseState,
    display_name: &str,
    labels: Vec<String>,
) -> SecretHandle {
    SecretHandle::new(
        policy.handle,
        display_name.to_owned(),
        policy.evidence.kind,
        policy
            .uses
            .iter()
            .map(|u| rtk_types::HandleUse {
                name: u.name.clone(),
                class: u.class,
                enforcement: rtk_types::EnforcementClass::X1,
            })
            .collect(),
        policy
            .budget
            .carry
            .is_none()
            .then(|| state.remaining_count(None))
            .flatten(),
        policy.expires,
        labels,
    )
}

/// Whether `confirmed` names a channel that can separate a person from their agents (§20.1). Whether
/// it did is for whoever knows that person: [`Custodian::deciding_device`] for a separate device,
/// [`Custodian::touching_person`] for a security key.
fn claims_separation(confirmed: &CeremonyConfirmation) -> bool {
    confirmed.channel != rtk_proto::CeremonyChannel::SharedShell
}

/// Whether `confirmed` is the creator's separate ceremony over this exact import (CI-3′), where
/// it was staged and at every custodian it is sealed to. A pass-through use is granted at
/// activation, so its confirmation must show the whole policy and the controller's grants; the
/// bare activation digest covers neither the destinations, the uses nor the lifetime (§20.1 "what
/// is shown is what is signed").
pub(crate) fn activates(
    confirmed: &CeremonyConfirmation,
    policy: &rtk_secrets::policy::UsePolicy,
    grants: &[rtk_secrets::policy::SignedGrant],
) -> bool {
    let pass_through = policy
        .uses
        .iter()
        .any(|clause| clause.class == UseClass::Mediated(MraClass::Mra4));
    confirmed.decision == rtk_proto::CeremonyDecision::Confirm
        && claims_separation(confirmed)
        && (confirmed.rendered == activation_grant_digest(policy, grants)
            || !pass_through
                && policy
                    .recipients
                    .iter()
                    .all(|recipient| recipient.device.is_none())
                && confirmed.rendered
                    == activation_digest(
                        policy.handle,
                        version_id(policy.handle, policy.generation),
                        policy.creator,
                    ))
}

/// The rendered-proposal digest an activation confirmation signs.
pub fn activation_digest(
    handle: SecretHandleId,
    version: VersionId,
    principal: rtk_types::PrincipalId,
) -> rtk_proto::RenderedDigest {
    rtk_proto::RenderedDigest(
        rtk_proto::tagged_digest(
            "ratatoskr.secret.activate-import",
            &(handle, version, principal),
        )
        .unwrap_or([0; 32]),
    )
}

/// Activation with the exact D4 grants rendered at the confirming device. The complete
/// owner-signed policy binds the recipient, generation, destinations, uses and lifetime; the
/// controller-signed grants bind who granted each pass-through use. One device's signature over
/// this digest attests both the activation and the grants.
pub fn activation_grant_digest(
    policy: &rtk_secrets::policy::UsePolicy,
    grants: &[rtk_secrets::policy::SignedGrant],
) -> rtk_proto::RenderedDigest {
    rtk_proto::RenderedDigest(
        rtk_proto::tagged_digest(
            "ratatoskr.secret.activate-import-with-grants",
            &(policy, grants),
        )
        .unwrap_or([0; 32]),
    )
}

pub(crate) fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
