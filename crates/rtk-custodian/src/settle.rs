//! What this custodian can say about a call whose outcome its endpoint does not know (PRD §10.2,
//! §10.6). It keeps how each journaled call under an external key ended, so an endpoint that lost
//! the answer asks for it here, and nothing is called again. For an `exchange` that ended
//! ambiguously here too, it asks an issuer that offers it to close the key: to revoke what it issued
//! under the key and to issue nothing under it later.
use crate::custodian::{Custodian, Inner};
use crate::error::{Error, Result};
use crate::protocol::{AttemptReport, ExchangeEnd};
use crate::state::AttemptStage;
use rtk_proto::ExtKey;
use rtk_types::{Outcome, PrincipalId};
use std::sync::Arc;
use zeroize::Zeroizing;

/// The use name an `exchange` is bound under.
pub(crate) const EXCHANGE: &str = "exchange";
/// The use that has a cloud provider issue a token (`adapter/cloud.rs`).
pub const ISSUE: &str = "bound:assertion-exchange:exchange";
/// A new token's policy ends within this. Either provider's token lives an hour at least by default,
/// often stated as a second less, and the policy must not outlast it.
pub const SHORTEST_TOKEN: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(59);

/// What a completed [`ISSUE`] says where no sealed answer waits. The use shows only a phase.
fn issued(output: &[u8]) -> AttemptReport {
    let phase = crate::adapter::built("assertion-exchange")
        .and_then(|manifest| manifest.operation("exchange").ok())
        .and_then(|operation| operation.decode_charged(output).ok())
        .and_then(|answer| match answer.get("phase") {
            Some(crate::adapter::ProjectedValue::Text(phase)) => Some(phase.clone()),
            _ => None,
        });
    match phase.as_deref() {
        // The issuer issued nothing, or what it issued is sealed for nobody until it is dead.
        Some("rejected" | "issuance-aborted") => AttemptReport::Refused(Outcome::PolicyDenied),
        // The endpoint has fetched it and said so.
        Some("ready") => AttemptReport::Done { created: None },
        _ => AttemptReport::Unknown,
    }
}

/// A same-process retry cannot overtake the owner between admission and the Calling write.
/// The owned use task releases this guard on completion; the persisted stage governs later retries.
pub(crate) struct InFlight {
    inner: Arc<Inner>,
    key: [u8; 32],
}
impl InFlight {
    /// Hold `key` while its call runs.
    pub(crate) fn hold(inner: &Arc<Inner>, key: [u8; 32]) -> std::result::Result<Self, Busy> {
        let mut active = inner
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if active.contains(&key) {
            return Err(Busy::Running);
        }
        if active.len() >= crate::serve::MAX_CONNECTIONS {
            return Err(Busy::Full);
        }
        active.insert(key);
        Ok(Self {
            inner: inner.clone(),
            key,
        })
    }
}
/// Why a call's key cannot be held.
pub(crate) enum Busy {
    /// The call runs already.
    Running,
    /// Too many calls run.
    Full,
}
impl Drop for InFlight {
    fn drop(&mut self) {
        self.inner
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// The external key as the outside sees it: the `Idempotency-Key` of a request.
pub(crate) fn external(key: &ExtKey) -> String {
    data_encoding::HEXLOWER.encode(&key.0)
}

/// A pair has one journal permit but two independently closable issuer requests.
pub(crate) fn companion_key(key: ExtKey) -> Result<ExtKey> {
    Ok(ExtKey(rtk_proto::tagged_digest(
        "ratatoskr.secret.twin-redemption/1",
        &key,
    )?))
}

/// Whether `url` is an HTTPS endpoint of the issuer at `token_url`: the key goes to nobody else.
pub fn closes_at_issuer(url: &str, token_url: &str) -> bool {
    let (Ok(close), Ok(token)) = (
        rtk_net::Destination::parse(url),
        rtk_net::Destination::parse(token_url),
    ) else {
        return false;
    };
    close.protocol() == rtk_net::Protocol::Https
        && close.url() == url
        && close.origin() == token.origin()
}

#[derive(serde::Deserialize)]
struct Closed {
    idempotency_key: String,
    credential: Credential,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Credential {
    Revoked,
    NeverIssued,
}

/// Exact public projection of webhook-v1. Policy validation ties the use name to the adapter.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SinkAnswer {
    status: u16,
}

impl Custodian {
    /// How the call `principal` made under `ext_key` ended, by this custodian's own record. It
    /// calls nobody and spends nothing. Only a webhook's status is evidence of delivery.
    ///
    /// A use needs explicit proof of non-delivery. Older failures lack it.
    pub async fn attempt_report(
        &self,
        principal: PrincipalId,
        ext_key: ExtKey,
    ) -> Result<AttemptReport> {
        self.read(|state, _| {
            let Some(binding) = state
                .attempts
                .get(&ext_key.0)
                .filter(|binding| binding.caller == principal)
            else {
                return Ok(AttemptReport::Absent);
            };
            let exchange = binding.use_name == EXCHANGE;
            if binding.class == rtk_proto::ExternalClass::E2
                && let Some(release) = binding.release
                && state.releases.stored(release).is_some()
                && let Some(record) = state.handles.get(&binding.handle)
            {
                return Ok(AttemptReport::Kept {
                    until: record.bundle.policy.expires,
                });
            }
            if binding.use_name == ISSUE
                && let Some(answer) = &binding.created
            {
                // Sealed before the use itself finished, so this holds after a crash as well.
                return Ok(AttemptReport::Done {
                    created: Some(Box::new(
                        rtk_codec::from_slice(answer).map_err(Error::unreadable)?,
                    )),
                });
            }
            Ok(match &binding.stage {
                AttemptStage::Done {
                    output,
                    echo_detected,
                } if binding.use_name == "bound:webhook-v1:deliver_event" => {
                    match serde_json::from_slice::<SinkAnswer>(output) {
                        Ok(answer) if !echo_detected && binding.release.is_none() => {
                            AttemptReport::Webhook {
                                status: answer.status,
                            }
                        }
                        _ => AttemptReport::Unknown,
                    }
                }
                AttemptStage::Done { output, .. } if binding.use_name == ISSUE => issued(output),
                AttemptStage::Done { output, .. } => AttemptReport::Done {
                    created: exchange
                        .then(|| rtk_codec::from_slice(output).ok().map(Box::new))
                        .flatten(),
                },
                AttemptStage::ExchangeRetired if exchange => AttemptReport::Done { created: None },
                AttemptStage::ExchangeRevoked if exchange => AttemptReport::ExchangeRevoked,
                AttemptStage::UseRefused { outcome } if !exchange => {
                    AttemptReport::Refused(outcome.clone())
                }
                AttemptStage::FailedDefinite { outcome } if exchange => {
                    AttemptReport::Refused(outcome.clone())
                }
                _ => AttemptReport::Unknown,
            })
        })
        .await
    }

    /// Once the endpoint owns the answer, or has ended its handle, keep only a
    /// receipt. A lost acknowledgement can be repeated but never redeems the code.
    pub(crate) async fn retire_exchange(
        &self,
        principal: PrincipalId,
        handle: rtk_types::SecretHandleId,
        ext_key: ExtKey,
    ) -> Result<()> {
        self.transact(|txn, _| {
            let binding = txn
                .attempt(&ext_key.0)
                .filter(|b| b.caller == principal)
                .ok_or_else(|| Error::denied("unknown exchange"))?;
            if binding.use_name == ISSUE {
                // The binding is the key's. Its envelopes go, and what the use answered stays.
                if let Some(binding) = txn.attempt_mut(&ext_key.0) {
                    binding.created = None;
                }
                return Ok(());
            }
            if binding.handle != handle || binding.use_name != EXCHANGE {
                return Err(Error::denied("unknown exchange"));
            }
            match binding.stage {
                AttemptStage::Done { .. } => {
                    if let Some(binding) = txn.attempt_mut(&ext_key.0) {
                        binding.stage = AttemptStage::ExchangeRetired;
                    }
                }
                AttemptStage::ExchangeRetired | AttemptStage::ExchangeRevoked => {}
                _ => return Err(Error::denied("exchange has no sealed result")),
            }
            Ok(())
        })
        .await
    }

    /// PRD §7.11 R-IND′. A creator's report is provisional. Only the
    /// settlement endpoint bound at issuance can confirm revocation.
    pub(crate) async fn retire_replaced(
        &self,
        principal: PrincipalId,
        handle: rtk_types::SecretHandleId,
        generation: rtk_types::Generation,
        client_id: Option<&str>,
        tell: Option<Box<(rtk_types::SpaceId, rtk_secrets::policy::UsePolicy)>>,
    ) -> Result<()> {
        use rtk_secrets::registry::DeathEvidence;
        let version = crate::ingest::version_id(handle, generation);
        let Some(client_id) = client_id else {
            return self
                .transact(|txn, _| {
                    let registry = txn.registry_mut();
                    if !registry.replaced(version, handle, principal) {
                        return Err(Error::policy("not a replaced credential"));
                    }
                    registry.record_death(version, DeathEvidence::ClaimedRevoked, self.now())?;
                    Ok(())
                })
                .await;
        };
        let (key, url) = self
            .read(|state, _| {
                if !state.registry.replaced(version, handle, principal) {
                    return Err(Error::policy("not a replaced credential"));
                }
                state
                    .attempts
                    .iter()
                    .find_map(|(key, binding)| {
                        if binding.caller != principal
                            || binding.handle != handle
                            || binding.issued_versions.first() != Some(&version)
                            || binding.settlement_client
                                != Some(rtk_crypto::sha256(client_id.as_bytes()))
                        {
                            return None;
                        }
                        Some((ExtKey(*key), binding.settlement_url.clone()?))
                    })
                    .ok_or_else(|| Error::from(Outcome::CapabilityAbsent))
            })
            .await?;
        match self.close_exchange(principal, key, &url, client_id).await? {
            ExchangeEnd::Revoked => {}
            _ => return Err(Error::from(Outcome::TargetUnavailable)),
        }
        let Some((space, policy)) = tell
            .map(|tell| *tell)
            .filter(|(_, policy)| policy.handle == handle && policy.creator == principal)
        else {
            return Ok(());
        };
        let entry = crate::UseLedgerEntry {
            receipt: None,
            readers: crate::state::ledger_readers(&policy),
            scope: Some(crate::LedgerScope {
                space,
                principal,
                generation,
                grantee: None,
                grant_digest: None,
            }),
            seq: 0,
            handle,
            use_class: None,
            event: crate::LedgerEvent::IssuerConfirmed,
            use_name: String::new(),
            destination: String::new(),
            stamp: None,
            at: self.now(),
            outcome: None,
            reveal_equivalent: false,
            echo_detected: false,
            attempt: None,
            on_behalf_of: None,
        };
        self.transact(|txn, durable| {
            let told = durable.state.ledger.values().any(|signed| {
                let held = &signed.statement;
                held.event == entry.event
                    && held.handle == entry.handle
                    && held.scope == entry.scope
                    && held.readers == entry.readers
            });
            if !told {
                let signed = txn.record(&self.inner.keys, entry.clone())?;
                txn.put_unposted(signed.statement.seq, principal);
            }
            Ok(())
        })
        .await
    }

    /// The issuer confirmed to the creator's custodian that a value held here is revoked. The
    /// endpoint read that custodian's key from KT; its creator alone can say so.
    pub(crate) async fn issuer_confirmed(
        &self,
        entry: &rtk_proto::Signed<crate::UseLedgerEntry>,
        key: &rtk_crypto::VerifyingKey,
    ) -> Result<()> {
        let said = entry
            .verify(key)
            .map_err(|_| Error::new(Outcome::SignatureInvalid, "issuer confirmation"))?;
        let scope = said
            .scope
            .filter(|_| said.event == crate::LedgerEvent::IssuerConfirmed)
            .ok_or_else(|| Error::malformed("issuer confirmation"))?;
        let version = crate::ingest::version_id(said.handle, scope.generation);
        self.transact(|txn, _| {
            let registry = txn.registry_mut();
            if !registry
                .version(version)
                .is_some_and(|held| held.slot == said.handle && held.principal == scope.principal)
            {
                return Err(Outcome::NotFound.into());
            }
            registry.record_death(
                version,
                rtk_secrets::registry::DeathEvidence::IssuerConfirmed {
                    authenticated: true,
                },
                self.now(),
            )?;
            Ok(())
        })
        .await
    }

    /// Have the issuer close `ext_key` at `settlement_url` (docs/operations.md, "When an exchange
    /// ends without an answer"). Only an exchange of `principal` that is not running here and
    /// that either has no known outcome or belongs to a terminated handle can be closed.
    /// Only the issuer's own word about this very key settles it. Asking again is safe.
    pub async fn close_exchange(
        &self,
        principal: PrincipalId,
        ext_key: ExtKey,
        settlement_url: &str,
        client_id: &str,
    ) -> Result<ExchangeEnd> {
        let Ok(_in_flight) = InFlight::hold(&self.inner, ext_key.0) else {
            return Ok(ExchangeEnd::Unknown);
        };
        enum Closure {
            Unknown,
            Issued,
            Revoked,
        }
        let stage = self
            .read(|state, _| {
                let Some(binding) = state.attempts.get(&ext_key.0).filter(|binding| {
                    binding.caller == principal
                        && binding.use_name == EXCHANGE
                        && binding.settlement_url.as_deref() == Some(settlement_url)
                        && binding
                            .settlement_client
                            .is_none_or(|hash| hash == rtk_crypto::sha256(client_id.as_bytes()))
                }) else {
                    return Ok(None);
                };
                // Never close a known success while it can still be installed or used.
                Ok(match binding.stage {
                    AttemptStage::Calling | AttemptStage::OutcomeUnknown => Some(Closure::Unknown),
                    AttemptStage::ExchangeRevoked => Some(Closure::Revoked),
                    AttemptStage::Done { .. } | AttemptStage::ExchangeRetired
                        if binding.issued_versions.first().is_some_and(|v| {
                            state.registry.replaced(*v, binding.handle, principal)
                        }) || state.registry.slot_terminated(binding.handle)
                            || state
                                .handles
                                .get(&binding.handle)
                                .is_some_and(|h| h.revoked || h.envelope.is_none()) =>
                    {
                        Some(Closure::Issued)
                    }
                    _ => None,
                })
            })
            .await?;
        let issued = match stage {
            None => return Ok(ExchangeEnd::Unknown),
            Some(Closure::Revoked) => return Ok(ExchangeEnd::Revoked),
            Some(Closure::Unknown) => false,
            Some(Closure::Issued) => true,
        };
        let pair = self
            .read(|state, _| Ok(state.attempts.get(&ext_key.0).and_then(|b| b.pair.clone())))
            .await?;
        let end = if let Some(pair) = &pair {
            let mut results = [pair.first_closed, pair.second_closed];
            for (index, key) in [ext_key, companion_key(ext_key)?].into_iter().enumerate() {
                if results[index].is_some() {
                    continue;
                }
                let end = self
                    .close_one(
                        key,
                        settlement_url,
                        client_id,
                        issued
                            || if index == 0 {
                                pair.first_issued
                            } else {
                                pair.second_issued
                            },
                    )
                    .await?;
                if end == ExchangeEnd::Unknown {
                    continue;
                }
                self.transact(|txn, _| {
                    let pair = txn
                        .attempt_mut(&ext_key.0)
                        .and_then(|b| b.pair.as_mut())
                        .ok_or_else(|| Error::policy("missing pair attempt"))?;
                    if index == 0 {
                        pair.first_closed = Some(end)
                    } else {
                        pair.second_closed = Some(end)
                    }
                    Ok(())
                })
                .await?;
                results[index] = Some(end);
            }
            if results.contains(&None) {
                return Ok(ExchangeEnd::Unknown);
            }
            if results.contains(&Some(ExchangeEnd::Revoked)) {
                ExchangeEnd::Revoked
            } else {
                ExchangeEnd::NeverIssued
            }
        } else {
            self.close_one(ext_key, settlement_url, client_id, issued)
                .await?
        };
        if (issued || pair.is_some()) && end == ExchangeEnd::Revoked {
            self.transact(|txn, _| {
                if let Some(binding) = txn.attempt_mut(&ext_key.0) {
                    binding.stage = AttemptStage::ExchangeRevoked;
                    let versions = binding.issued_versions.clone();
                    for version in versions {
                        txn.registry_mut().record_death(
                            version,
                            rtk_secrets::registry::DeathEvidence::IssuerConfirmed {
                                authenticated: true,
                            },
                            self.now(),
                        )?;
                    }
                }
                Ok(())
            })
            .await?;
        }
        Ok(end)
    }

    async fn close_one(
        &self,
        ext_key: ExtKey,
        settlement_url: &str,
        client_id: &str,
        issued: bool,
    ) -> Result<ExchangeEnd> {
        let network = self
            .network(None)
            .ok_or_else(|| Error::new(Outcome::CapabilityAbsent, "no network configured"))?;
        let key = external(&ext_key);
        let form = format!(
            "idempotency_key={key}&client_id={}",
            crate::ingest::form_encode(client_id)
        );
        let mut request = rtk_net::HttpRequest::new(
            http::Method::POST,
            rtk_net::Destination::parse(settlement_url)?,
            Zeroizing::new(form.into_bytes()),
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        request.headers.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("application/json"),
        );
        let limits = rtk_net::Limits {
            response_bytes: 4096,
            ..rtk_net::Limits::default()
        };
        let Ok(response) = network
            .send(request, limits, rtk_net::SendProgress::default())
            .await
        else {
            return Ok(ExchangeEnd::Unknown);
        };
        if response.status != http::StatusCode::OK {
            return Ok(ExchangeEnd::Unknown);
        }
        let end = match serde_json::from_slice::<Closed>(&response.body) {
            Ok(closed) if closed.idempotency_key == key => match closed.credential {
                Credential::Revoked => ExchangeEnd::Revoked,
                Credential::NeverIssued if !issued => ExchangeEnd::NeverIssued,
                Credential::NeverIssued => ExchangeEnd::Unknown,
            },
            _ => ExchangeEnd::Unknown,
        };
        Ok(end)
    }
}
