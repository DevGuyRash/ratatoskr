//! The access tokens a bridge's credential only asks for: a Teams client secret's and a GitHub
//! App key's. Each is a session of that credential for the calls its own policy allows (PRD §7.11,
//! "downstream artifacts … inherit the parent's policy and stay sealed"), so nobody decides about
//! each one, as a person does about a cloud token that becomes a secret of its own. The rest of the
//! issuance rules hold: the intent is durable before the platform is asked, an answer that got lost
//! shows on the credential as a possible orphan until it is dead, and the end of the credential ends
//! its tokens at the platform where that offers it.
//!
//! The tokens live in custodian memory only, are never returned, and are dropped before they
//! expire, when the platform refuses one, and when their credential ends.
use super::*;
use rtk_env::log::{Step, note};
use rtk_net::SendProgress;
use rtk_secrets::issuance::{EmittedHandle, Intent, IssuanceAction, IssuanceProtocol, PolicyStep};
use rtk_secrets::{AuthorityHandleId, IssuanceId};
use rtk_types::{DurationMs, LineageId};
use std::collections::BTreeSet;

/// A token is not used in its last five minutes.
const LAST: DurationMs = DurationMs::from_mins(5);
/// Nor longer than a day, whatever the platform says.
const REUSED: DurationMs = DurationMs::from_mins(24 * 60);
/// How long the end of a credential waits for its platform to end the tokens.
const ENDING: std::time::Duration = std::time::Duration::from_secs(10);
const MINT: &str = "mint";

/// The credential a session belongs to, as its use was admitted.
#[derive(Clone)]
pub(crate) struct Parent {
    pub handle: SecretHandleId,
    pub generation: Generation,
    pub lineage: LineageId,
    pub policy: [u8; 32],
}
/// What a platform mints, as it documents it.
pub(super) struct Kind {
    pub issuer: String,
    pub name: &'static str,
    /// The longest any of them lives.
    pub longest: DurationMs,
    /// The API that ends a token on its holder's request, where the platform has one.
    pub ends_at: Option<Destination>,
}
#[derive(Clone)]
pub(super) struct Token {
    value: Zeroizing<String>,
    until: Timestamp,
    id: AuthorityHandleId,
    ends_at: Option<Destination>,
}
/// One credential's token. Only calls with the same credential wait for its mint.
pub(super) struct Slot {
    handle: SecretHandleId,
    generation: Generation,
    token: Arc<tokio::sync::Mutex<Option<Token>>>,
}
/// By the digest of the exchange that mints it.
pub(super) type Tokens = BTreeMap<[u8; 32], Slot>;

impl Custodian {
    /// The access token that `exchange` yields for this credential toward `dest`, reused while it
    /// may be. `asked` tells whether the request that mints has left.
    pub(super) async fn minted(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        kind: Kind,
        asked: SendProgress,
        exchange: impl Future<Output = Result<(Zeroizing<String>, DurationMs)>>,
    ) -> Result<Zeroizing<String>> {
        let parent = plan.parent.as_ref().ok_or_else(outside)?;
        let mut identity = Zeroizing::new(rtk_codec::to_vec(&(
            dest,
            &plan.platform,
            &plan.account,
            &plan.gateway,
            plan.gateway_pin,
        ))?);
        identity.extend_from_slice(value.expose());
        let key = rtk_crypto::sha256(&identity);
        // Retirement can detach a slot while its mint is in flight, without repopulating it.
        let slot = {
            let mut tokens = self.inner.platform_sessions.1.lock().await;
            let now = self.now();
            tokens.retain(|_, slot| {
                Arc::strong_count(&slot.token) > 1
                    || slot
                        .token
                        .try_lock()
                        .is_ok_and(|held| held.as_ref().is_some_and(|token| now < token.until))
            });
            tokens
                .entry(key)
                .or_insert_with(|| Slot {
                    handle: parent.handle,
                    generation: parent.generation,
                    token: Default::default(),
                })
                .token
                .clone()
        };
        let mut cached = slot.lock().await;
        if let Some(token) = cached.as_ref()
            && self.now() < token.until
        {
            return Ok(token.value.clone());
        }
        let token = self.session(parent, kind, asked, exchange).await?;
        *cached = Some(token.clone());
        Ok(token.value)
    }

    /// Mint one token under a durable record of it.
    async fn session(
        &self,
        parent: &Parent,
        kind: Kind,
        asked: SendProgress,
        exchange: impl Future<Output = Result<(Zeroizing<String>, DurationMs)>>,
    ) -> Result<Token> {
        let now = self.now();
        let id = IssuanceId(self.random());
        let protocol = IssuanceProtocol {
            issuer: kind.issuer.clone(),
            initial: "new".into(),
            states: BTreeSet::from(["new".into(), "sealed".into()]),
            terminal: BTreeSet::from(["sealed".into()]),
            transitions: BTreeMap::from([(("new".into(), MINT.into()), "sealed".into())]),
            emitted_types: BTreeSet::from([kind.name.into()]),
            retrieval_operations: BTreeSet::from([MINT.into()]),
            enumerable: false,
            idempotency: false,
            issuer_supports_expiry: true,
            revocable_with_evidence: kind.ends_at.is_some(),
            scope_confined: true,
            authority_lifetime: Some(kind.longest),
            longest_lifetime: Some(kind.longest),
        };
        self.transact(|txn, _| {
            let book = &mut txn.issuance_mut().book;
            book.start_session(
                Intent {
                    instance: id,
                    issuer: kind.issuer.clone(),
                    idempotency_key: None,
                    lineage: parent.lineage,
                },
                protocol.clone(),
                parent.policy,
                now,
            )?;
            match book.step(id, MINT, PolicyStep::Fresh, parent.policy)? {
                IssuanceAction::Execute(_) => Ok(()),
                _ => Err(outside()),
            }
        })
        .await?;
        rtk_env::failpoint!("custodian.session.after_intent")?;
        let (value, lives) = match exchange.await {
            Ok(minted) => minted,
            Err(error) => {
                let refused = matches!(error.outcome, Outcome::PolicyDenied);
                self.transact(|txn, _| {
                    let book = &mut txn.issuance_mut().book;
                    if refused || !asked.first_byte_written() {
                        book.rejected(id)?;
                    } else {
                        book.unknown_outcome(id)?;
                    }
                    Ok(())
                })
                .await?;
                return Err(error);
            }
        };
        let authority = AuthorityHandleId(self.random());
        let now = self.now();
        let ended = self
            .transact(|txn, _| {
                let ended = match txn.handle(&parent.handle) {
                    None => true,
                    Some(record) => {
                        record.revoked
                            || record.envelope.is_none()
                            || record.bundle.policy.digest()? != parent.policy
                    }
                };
                let emitted = vec![EmittedHandle {
                    id: authority,
                    declared_type: Some(kind.name.into()),
                    authority: true,
                    issuer_expires: Some(now.saturating_add(lives)),
                    confirmed_revoked: false,
                }];
                let book = &mut txn.issuance_mut().book;
                if ended {
                    book.step(id, MINT, PolicyStep::RevokedOrNarrowed, parent.policy)?;
                    book.seal_during_abort(id, emitted, &[], now)?;
                    book.abort_completed(id, true)?;
                } else {
                    book.complete(id, emitted, &[], now)?;
                }
                Ok(ended)
            })
            .await?;
        let token = Token {
            value,
            until: now.saturating_add(DurationMs::from_millis(
                lives
                    .min(REUSED)
                    .as_millis()
                    .saturating_sub(LAST.as_millis()),
            )),
            id: authority,
            ends_at: kind.ends_at,
        };
        if ended {
            self.end_tokens(vec![token]).await;
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(token)
    }

    /// End what a credential's platform sessions hold, once the credential itself has ended.
    pub(crate) async fn retire_platform(
        &self,
        handle: SecretHandleId,
        through: Generation,
    ) -> Result<()> {
        self.inner.platform_sessions.retire(handle, through).await?;
        let slots: Vec<_> = {
            let mut tokens = self.inner.platform_sessions.1.lock().await;
            let ended: Vec<_> = tokens
                .iter()
                .filter(|(_, slot)| slot.handle == handle && slot.generation <= through)
                .map(|(key, _)| *key)
                .collect();
            ended.iter().filter_map(|key| tokens.remove(key)).collect()
        };
        let mut held = Vec::new();
        for slot in slots {
            // A mint in flight sees by itself that its credential has ended.
            if let Ok(mut token) = slot.token.try_lock() {
                held.extend(token.take());
            }
        }
        self.end_tokens(held).await;
        Ok(())
    }

    /// Ask the platform to end each token. One it does not end lives until it expires, which its
    /// record shows.
    async fn end_tokens(&self, tokens: Vec<Token>) {
        for token in tokens {
            let Some(api) = &token.ends_at else { continue };
            let ended = tokio::time::timeout(ENDING, async {
                self.end_token(api, &token.value).await?;
                self.transact(|txn, _| {
                    txn.issuance_mut()
                        .book
                        .confirm_revoked(token.id, true)
                        .map_err(Error::from)
                })
                .await
            });
            let outcome = match ended.await {
                Ok(Ok(())) => continue,
                Ok(Err(error)) => error.outcome,
                Err(_) => Outcome::TimedOut,
            };
            note!(
                Warn,
                Step::Custodian,
                "a platform did not confirm the end of an access token",
                outcome = outcome
            );
        }
    }
    #[cfg(not(feature = "adapter-platform-github"))]
    async fn end_token(&self, _: &Destination, _: &str) -> Result<()> {
        Err(outside())
    }
}
