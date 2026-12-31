//! What a custodian that serves one bridge accepts (PRD §17.5, §17.6): bound uses alone, for the
//! bridge's own principal. On another machine its operator also names the bridge there, because
//! the bridge's machine proposes the policy of the credential they type.
use crate::{Custodian, Error, Result, adapter::schema::outside};
use rtk_proto::IngestOrigin;
use rtk_secrets::policy::{Destination, ParameterRule, UseClause, UseForm, UsePolicy};
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The one bridge whose credentials a custodian on another machine takes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedBridge {
    pub principal: PrincipalId,
    pub platform: String,
    /// The platform accounts its credentials may act as, as a policy names them.
    pub accounts: BTreeSet<String>,
    /// Everywhere its credentials may go: the exact origins, and gateways as a policy names them.
    pub destinations: BTreeSet<String>,
}

impl ServedBridge {
    /// Take each origin the way policies write it. A gateway with a path stays as it was given.
    pub fn new(
        principal: PrincipalId,
        platform: &str,
        accounts: impl IntoIterator<Item = String>,
        destinations: impl IntoIterator<Item = String>,
    ) -> Result<Self> {
        let accounts: BTreeSet<_> = accounts.into_iter().collect();
        let destinations: BTreeSet<_> = destinations
            .into_iter()
            .map(|named| {
                if named == crate::adapter::slack_sockets::SLACK_SOCKETS {
                    return Ok(named);
                }
                rtk_net::Destination::parse(&named)
                    .map_err(|_| Error::malformed("bridge destination"))?;
                Ok(rtk_net::Origin::parse(&named)
                    .map_or(named, |origin| origin.as_str().to_owned()))
            })
            .collect::<Result<_>>()?;
        if accounts.is_empty() || destinations.is_empty() {
            return Err(Error::malformed("the bridge's accounts and destinations"));
        }
        Ok(Self {
            principal,
            platform: platform.to_owned(),
            accounts,
            destinations,
        })
    }

    fn check(&self, clause: &UseClause) -> Result<()> {
        let UseForm::Bound {
            adapter, operation, ..
        } = &clause.form
        else {
            return Err(outside());
        };
        // Its verdict on a delivery is given here, and nothing is sent.
        if adapter == "webhook-verify" {
            return Ok(());
        }
        let fixed = |name: &str| match clause.parameters.get(name) {
            Some(ParameterRule::Enumeration(values)) if values.len() == 1 => {
                values.first().map(String::as_str)
            }
            _ => None,
        };
        if adapter != "bridge-platform"
            || fixed("platform") != Some(&self.platform)
            || !fixed("account").is_some_and(|account| self.accounts.contains(account))
        {
            return Err(Error::policy(
                "this custodian keeps the credentials of another bridge or account",
            ));
        }
        if operation == "verify" {
            return Ok(());
        }
        let Destination::Origin { origin, .. } = &clause.destination else {
            return Err(outside());
        };
        // Other gateways are a telephone number or a room.
        let reached = fixed("gateway").is_some_and(|gateway| {
            !gateway.contains("://")
                || gateway.trim_start().starts_with('{')
                || self.destinations.contains(gateway)
        });
        if !reached || !self.destinations.contains(origin) {
            return Err(Error::policy(
                "this custodian's operator did not name that destination for the bridge",
            ));
        }
        Ok(())
    }
}

impl crate::protocol::EntryPreview {
    /// Whose credential this is and everywhere it goes, in words, before a person types it.
    pub fn bridge_notice(&self) -> Option<String> {
        let bridge = self.bridge.as_ref()?;
        let mut text = format!(
            "This custodian serves the {} bridge {} alone.\nCredential: {:?}\nSpace: {}",
            bridge.platform, bridge.principal, self.display_name, self.space
        );
        for clause in &self.policy.uses {
            let (UseForm::Bound { operation, .. }, Destination::Origin { origin, .. }) =
                (&clause.form, &clause.destination)
            else {
                continue;
            };
            text.push_str(&format!("\nTo {operation}: {origin}"));
            for name in ["account", "gateway"] {
                if let Some(ParameterRule::Enumeration(values)) = clause.parameters.get(name) {
                    for value in values {
                        text.push_str(&format!(", {name} {value:?}"));
                    }
                }
            }
        }
        Some(text)
    }
}

impl Custodian {
    /// Set once by the role launcher, before accepting calls (§17.5).
    pub fn serve_bridge(&self) {
        let _ = self.inner.bridge.set(None);
    }

    /// Serve `bridge` and nobody else, as the operator of a custodian on another machine named it.
    /// Set once, before accepting calls.
    pub fn serve_only(&self, bridge: ServedBridge) {
        let _ = self.inner.bridge.set(Some(bridge));
    }

    pub(crate) fn serves_bridge(&self) -> bool {
        self.inner.bridge.get().is_some()
    }

    #[cfg(feature = "remote-custodian")]
    pub(crate) fn served_bridge(&self) -> Option<&ServedBridge> {
        self.inner.bridge.get()?.as_ref()
    }

    pub(crate) fn check_bridge_policy(
        &self,
        policy: &UsePolicy,
        origin: IngestOrigin,
    ) -> Result<()> {
        let Some(served) = self.inner.bridge.get() else {
            return Ok(());
        };
        if origin == IngestOrigin::ImportFromDevice
            || policy.depth != 0
            || policy.recipients.len() != 1
            || policy.recipients.iter().any(|recipient| {
                recipient.principal != policy.creator
                    || recipient.custodian != self.inner.keys.named_in(policy)
            })
        {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        if served
            .as_ref()
            .is_some_and(|bridge| bridge.principal != policy.creator)
        {
            return Err(Error::policy(
                "this custodian keeps the credentials of another bridge",
            ));
        }
        self.check_bridge_uses(&policy.uses)
    }

    pub(crate) fn check_bridge_uses(&self, uses: &[UseClause]) -> Result<()> {
        let Some(served) = self.inner.bridge.get() else {
            return Ok(());
        };
        if uses
            .iter()
            .any(|clause| !matches!(clause.form, UseForm::Bound { .. }))
        {
            return Err(outside());
        }
        served
            .iter()
            .flat_map(|bridge| uses.iter().map(|clause| bridge.check(clause)))
            .collect()
    }
}
