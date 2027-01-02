//! Gateway reception, issuer continuity and retirement (PRD §7.11, §17.4).
use super::{Delivery, Gate, verify, waits};
use crate::{Endpoint, KtSource, Result, SdkError, SealedLocal, SecretGift, SecretStanding};
use rtk_custodian::protocol::{CustodianIdentity, GateAnswer, GateCall};
use rtk_env::log::{Step, note};
use rtk_policy::CapabilityIssuer;
use rtk_types::{HasOutcome, Outcome, SecretHandleId, SpaceId};

const ISSUER: &str = "gateway-secret-issuer";
const WRAP: &[u8] = b"ratatoskr.gateway.recipient-issuer/1";
const ACTIVE: &str = "gateway-secret-active";
const HELD: &str = "gateway-secret-held";

impl Endpoint {
    /// The recipient root may already be pinned after a lost acceptance answer.
    /// Persist its wrapped seed before asking the custodian, including across rotations.
    pub(super) async fn recipient_issuer(
        &self,
        handle: SecretHandleId,
    ) -> Result<CapabilityIssuer> {
        self.run(move |ctx| {
            let store = ctx.inner.keystore.clone();
            let keys = store.as_ref();
            let bytes = match ctx.tx.get::<SealedLocal>(ISSUER, handle.as_bytes())? {
                Some(sealed) => crate::keys::open_local(keys, &sealed, WRAP, handle.as_bytes())?,
                None => {
                    let bytes = zeroize::Zeroizing::new(ctx.random::<32>().to_vec());
                    let sealed =
                        crate::keys::seal_local(keys, ctx.rng, WRAP, handle.as_bytes(), &bytes)?;
                    ctx.tx.put(ISSUER, handle.as_bytes(), &sealed)?;
                    bytes
                }
            };
            let seed = bytes
                .as_slice()
                .try_into()
                .map_err(|_| crate::store::corrupt("recipient issuer"))?;
            Ok(CapabilityIssuer::from_bytes(seed))
        })
        .await
    }

    /// Only the current, accepted generation in this space can be handed to a delegate.
    pub async fn gateway_secret(&self, space: SpaceId, handle: SecretHandleId) -> Result<Delivery> {
        self.run(move |ctx| {
            let delivery = ctx
                .tx
                .get::<Delivery>(HELD, handle.as_bytes())?
                .filter(|d| d.space() == space)
                .ok_or(Outcome::NotFound)?;
            crate::secret_standing::require(ctx, &delivery.gift)?;
            Ok(delivery)
        })
        .await
    }

    async fn admit_gift(
        &self,
        gate: &impl Gate,
        identity: CustodianIdentity,
        given: &crate::GivenSecret,
        source: &KtSource,
    ) -> Result<()> {
        let current = identity.custodian_key;
        let mut delivery = verify(self, identity, given.gift, given.message, Some(source)).await?;
        let gift = delivery.gift;
        self.require_secret_standing(gift).await?;
        if delivery
            .payload
            .envelopes
            .iter()
            .any(|e| e.custodian_key != current)
        {
            self.request_secret_delivery(given.message, current).await?;
            return Err(Outcome::PolicyInputStale.into());
        }
        delivery.facts.recipient_root = Some(self.recipient_issuer(gift.handle).await?.root()?);
        delivery.facts.held_before = self
            .run(move |ctx| {
                Ok(ctx.tx.get::<SecretGift>(ACTIVE, gift.handle.as_bytes())? == Some(gift))
            })
            .await?;
        match gate
            .ask(GateCall::Accept {
                payload: delivery.payload.clone(),
                facts: delivery.facts.clone(),
            })
            .await?
        {
            GateAnswer::Accepted(handle) if handle.id() == gift.handle => {}
            GateAnswer::Refused(outcome) => return Err(outcome.into()),
            _ => return Err(Outcome::Malformed.into()),
        }
        delivery.facts.held_before = true;
        // Track acceptance even when an end raced the reply. Every read checks
        // standing and the next upkeep retires the generation in custody.
        self.run_changed(move |ctx| {
            ctx.tx.put(HELD, gift.handle.as_bytes(), &delivery)?;
            ctx.tx.put(ACTIVE, gift.handle.as_bytes(), &gift)
        })
        .await
    }

    /// The gateway's single upkeep task drives this after refreshing the space feeds.
    pub async fn receive_gateway_secrets(
        &self,
        gate: &impl Gate,
        identity: CustodianIdentity,
        source: &KtSource,
    ) -> Result<()> {
        let active = self
            .run(|ctx| ctx.tx.scan::<SecretGift>(ACTIVE, &[]))
            .await?;
        let mut refused = None;
        for (_, gift) in active {
            if matches!(self.secret_standing(gift).await?, SecretStanding::Ended(_)) {
                // Standing already blocks use. Keep this generation for another
                // pass, and still hand unrelated retirements and gifts to custody.
                if let Err(error) = retire(gate, gift).await {
                    refused.get_or_insert(error);
                    continue;
                }
                self.run_changed(move |ctx| {
                    if ctx.tx.get::<SecretGift>(ACTIVE, gift.handle.as_bytes())? == Some(gift) {
                        ctx.tx.delete(HELD, gift.handle.as_bytes())?;
                        ctx.tx.delete(ACTIVE, gift.handle.as_bytes())?;
                    }
                    Ok(())
                })
                .await?;
            }
        }
        for given in self.received_secrets().await? {
            let message = given.message;
            let gift = given.gift;
            match self
                .admit_gift(gate, identity.clone(), &given, source)
                .await
            {
                Ok(()) => {
                    if let Err(error) = self.secret_accepted(given).await {
                        note!(
                            Warn,
                            Step::Reception,
                            "receipt for an admitted secret waits for the next pass",
                            space = message.space,
                            handle = gift.handle,
                            outcome = error.outcome()
                        );
                    }
                    continue;
                }
                Err(error)
                    if waits(&error.outcome())
                        || (message.space == gift.space
                            && error.outcome() == Outcome::UnsupportedForRecipient) =>
                {
                    continue;
                }
                Err(error) => self.record_secret_refusal(message, error.outcome()).await?,
            }
            // An invalid envelope must never retire another creator’s handle.
            self.secret_handed_over(message).await?;
        }
        refused.map_or(Ok(()), Err)
    }
}

async fn retire(gate: &impl Gate, gift: SecretGift) -> Result<()> {
    match gate
        .ask(GateCall::Retire {
            handle: gift.handle,
            generation: gift.generation,
        })
        .await?
    {
        GateAnswer::Done | GateAnswer::Refused(Outcome::NotFound) => Ok(()),
        GateAnswer::Refused(outcome) => Err(SdkError::Outcome(outcome)),
        _ => Err(Outcome::Malformed.into()),
    }
}
