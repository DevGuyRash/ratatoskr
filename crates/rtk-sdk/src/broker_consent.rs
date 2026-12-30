//! The broker-enforced consent subset (PRD §12.9 "Where consent lives", placement 3; spec 10
//! §3.15). A principal opts chosen coarse rules of its own manifest into an attenuated Biscuit
//! consent filter that its broker evaluates at the broker boundary (wake ceilings, dispatch
//! denials, rate limits), so unwanted traffic stops before it reaches the endpoint. The broker
//! then learns those rules: every rule opted in is reported as disclosed to host. The broker
//! journals each filter as an authority event; publishing an empty selection removes the subset.
//! The endpoint keeps applying its whole manifest whatever the broker does.
use std::collections::BTreeSet;
use std::time::Duration;

use rtk_policy::{BrokerConsentFilter, CapabilityIssuer, RuleRef};
use rtk_proto::{ConsentManifest, ConsentRule};
use rtk_types::{DurationMs, Outcome};
use serde::{Deserialize, Serialize};

use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result, SdkError};

const DISCLOSED: &[u8] = b"broker-consent-filter";
/// The rules themselves, which a reference alone does not tell apart.
const DISCLOSED_RULES: &[u8] = b"broker-consent-rules";

/// The rules of this principal's manifest its broker enforces, which the broker therefore
/// knows: each is disclosed to host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerConsentDisclosure {
    /// The filter version the broker journaled.
    pub version: u64,
    /// The manifest version the rules were taken from.
    pub manifest_version: u64,
    /// The rules disclosed to host.
    pub rules: Vec<RuleRef>,
    /// The rate limit the broker counts, if one was opted in.
    pub rate_limit: Option<(u64, DurationMs)>,
}

pub(crate) fn disclosed(tx: &crate::store::Tx<'_>) -> Result<bool> {
    Ok(tx
        .get::<BrokerConsentDisclosure>(kind::SINGLETON, DISCLOSED)?
        .is_some_and(|filter| !filter.rules.is_empty() || filter.rate_limit.is_some()))
}

impl Endpoint {
    /// The rules of the latest subset this device gave its broker, sent or about to be, with the
    /// version of that subset: what the host was told last.
    pub async fn rules_told_to_broker(&self) -> Result<Option<(u64, Vec<ConsentRule>)>> {
        self.run(|ctx| {
            let Some(disclosure) = ctx
                .tx
                .get::<BrokerConsentDisclosure>(kind::SINGLETON, DISCLOSED)?
            else {
                return Ok(None);
            };
            let rules = ctx
                .tx
                .get(kind::SINGLETON, DISCLOSED_RULES)?
                .ok_or_else(|| crate::store::missing("rules told to the broker"))?;
            Ok(Some((disclosure.version, rules)))
        })
        .await
    }

    /// Opt the manifest rules at `rules` (positions in this principal's current manifest) into
    /// the broker-enforced subset, replacing any earlier selection; an empty selection removes
    /// it. Returns what the broker now knows.
    pub async fn publish_broker_consent(
        &self,
        client: &BrokerClient,
        rules: BTreeSet<usize>,
        rate_limit: Option<(u64, DurationMs)>,
    ) -> Result<BrokerConsentDisclosure> {
        let (submit, disclosure) = self
            .run_changed(move |ctx| {
                if !rules.is_empty() {
                    crate::withdrawal::require_named(ctx.tx, "consent.manifest")?;
                }
                let manifest = ctx
                    .tx
                    .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                if manifest.principal != ctx.principal()? {
                    return Err(Outcome::PolicyDenied.into());
                }
                // Only the selected rules leave the endpoint: a rule left out stays private even
                // when it shares its reference with a selected one.
                let selected = rules
                    .iter()
                    .map(|index| {
                        manifest
                            .rules
                            .get(*index)
                            .cloned()
                            .ok_or(SdkError::Outcome(Outcome::Malformed))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let opt_in: BTreeSet<RuleRef> = selected.iter().map(RuleRef::from_rule).collect();
                let version = ctx
                    .tx
                    .get::<BrokerConsentDisclosure>(kind::SINGLETON, DISCLOSED)?
                    .map_or(Some(1), |previous| previous.version.checked_add(1))
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?;
                // The broker versions the projection it holds: each publication is the next one.
                let projected = ConsentManifest {
                    version,
                    rules: selected.clone(),
                    ..manifest.clone()
                };
                // The filter's root key only binds this one filter; the broker verifies the
                // token against the root it carries, for this principal, device and broker.
                let seed = zeroize::Zeroizing::new(ctx.random::<32>());
                let filter = BrokerConsentFilter::issue(
                    &projected,
                    &opt_in,
                    &CapabilityIssuer::from_bytes(&seed),
                    ctx.now,
                    data_encoding::HEXLOWER
                        .encode(rtk_proto::BrokerId::from_key(&ctx.inner.trust.broker).as_bytes()),
                    ctx.inner.keys().verifying_key().to_bytes(),
                    rate_limit,
                    &mut *ctx.rng,
                )?;
                let disclosure = BrokerConsentDisclosure {
                    version,
                    manifest_version: manifest.version,
                    rules: opt_in.into_iter().collect(),
                    rate_limit,
                };
                // Recorded before it is sent: if the broker took it and the reply was lost, the
                // rules count as disclosed and the next publication takes the next version.
                ctx.tx.put(kind::SINGLETON, DISCLOSED, &disclosure)?;
                ctx.tx.put(kind::SINGLETON, DISCLOSED_RULES, &selected)?;
                Ok((
                    rtk_broker::wire::ConsentFilterSubmit {
                        version,
                        projection: filter.to_wire(),
                    },
                    disclosure,
                ))
            })
            .await?;
        let _: rtk_broker::wire::AuthorityAck =
            client.request(&submit, Duration::from_secs(30)).await?;
        Ok(disclosure)
    }
}
