//! Fetcher-selected relays authenticated by release/org lists and gateway registration.

use crate::{GatewayKeyConfigCache, KtError, ReleaseSignature, ReleaseSignerSet};
use rtk_crypto::{KeyClass, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_types::Timestamp;
use serde::{Deserialize, Serialize};

const RELEASE_RELAYS: StatementClass =
    StatementClass::new("ratatoskr.kt.release-relays", KeyClass::ReleaseSigner);
const ORG_RELAYS: StatementClass =
    StatementClass::new("ratatoskr.kt.org-relays", KeyClass::OrgRoot);
const RELAY_REGISTRATION: StatementClass =
    StatementClass::new("ratatoskr.kt.relay-registration", KeyClass::Broker);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRecord {
    pub id: String,
    pub endpoint: String,
    pub operator: Option<String>,
    pub infrastructure: Option<String>,
    /// The relay operator's key pinned by the signed list.
    pub registration_key: VerifyingKey,
}

/// A source carries its signed input and configured trust anchor, never a caller-asserted label.
pub enum RelaySource<'a> {
    ReleaseChannel {
        relays: &'a [RelayRecord],
        signatures: &'a [ReleaseSignature],
        signers: &'a ReleaseSignerSet,
    },
    OrgConfiguration {
        relays: &'a [RelayRecord],
        signature: &'a ReleaseSignature,
        org_key: &'a VerifyingKey,
    },
}
pub fn sign_relay_list(
    key: &SigningKey,
    relays: &[RelayRecord],
) -> Result<ReleaseSignature, KtError> {
    let class = match key.class() {
        KeyClass::ReleaseSigner => RELEASE_RELAYS,
        KeyClass::OrgRoot => ORG_RELAYS,
        _ => return Err(KtError::SignatureInvalid),
    };
    Ok(ReleaseSignature {
        signer: key.verifying_key(),
        signature: key.sign(class, relays)?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegistration {
    pub broker: [u8; 32],
    pub relay_endpoint: String,
    pub gateway: String,
}
impl Statement for RelayRegistration {
    fn statement_class(&self) -> StatementClass {
        RELAY_REGISTRATION
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayChoice {
    Automatic,
    Off,
    Endpoint(String),
    UserSet(String),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayLabel {
    Oblivious,
    UserSet,
    DirectFetchEquivalent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FetchDisclosure {
    HostSeesIp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySelection {
    pub relay: Option<String>,
    pub label: RelayLabel,
    pub disclosure: Option<FetchDisclosure>,
}
fn direct() -> RelaySelection {
    RelaySelection {
        relay: None,
        label: RelayLabel::DirectFetchEquivalent,
        disclosure: Some(FetchDisclosure::HostSeesIp),
    }
}

pub fn select_relay(
    sources: &[RelaySource<'_>],
    choice: RelayChoice,
    registrations: &[Signed<RelayRegistration>],
    gateway: &GatewayKeyConfigCache,
    target_operator: Option<&str>,
    target_infrastructure: Option<&str>,
    now: Timestamp,
) -> Result<RelaySelection, KtError> {
    if choice == RelayChoice::Off {
        return Ok(direct());
    }
    let mut candidates = Vec::new();
    for source in sources {
        let relays = match source {
            RelaySource::ReleaseChannel {
                relays,
                signatures,
                signers,
            } => {
                signers.verify(RELEASE_RELAYS, *relays, signatures)?;
                *relays
            }
            RelaySource::OrgConfiguration {
                relays,
                signature,
                org_key,
            } => {
                if &signature.signer != *org_key {
                    return Err(KtError::SignatureInvalid);
                }
                org_key.verify(ORG_RELAYS, *relays, &signature.signature)?;
                *relays
            }
        };
        candidates.extend(relays);
    }
    let requested = match &choice {
        RelayChoice::Endpoint(endpoint) | RelayChoice::UserSet(endpoint) => Some(endpoint.as_str()),
        _ => None,
    };
    let Some(config) = gateway.current(now) else {
        return Ok(direct());
    };
    if let Some(endpoint) = requested {
        if !candidates
            .iter()
            .any(|candidate| candidate.endpoint == endpoint)
        {
            return if matches!(choice, RelayChoice::UserSet(_)) && !endpoint.trim().is_empty() {
                Ok(RelaySelection {
                    relay: Some(endpoint.to_owned()),
                    label: RelayLabel::UserSet,
                    disclosure: Some(FetchDisclosure::HostSeesIp),
                })
            } else {
                Err(KtError::RelayNotAllowed)
            };
        }
    }
    for candidate in candidates {
        if requested.is_some_and(|endpoint| candidate.endpoint != endpoint) {
            continue;
        }
        let accepted = registrations.iter().any(|registration| {
            registration.verify(&candidate.registration_key).is_ok()
                && registration.statement.relay_endpoint == candidate.endpoint
                && registration.statement.gateway == config.gateway
                && registration.statement.broker == config.broker
        });
        if !accepted {
            continue;
        }
        let operator = candidate
            .operator
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let infrastructure = candidate
            .infrastructure
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let separated = target_operator.is_some_and(|s| !s.trim().is_empty())
            && target_infrastructure.is_some_and(|s| !s.trim().is_empty())
            && operator.is_some()
            && infrastructure.is_some()
            && operator != target_operator
            && infrastructure != target_infrastructure;
        if !separated && requested.is_none() {
            continue;
        }
        return Ok(RelaySelection {
            relay: Some(candidate.endpoint.clone()),
            label: if separated {
                RelayLabel::Oblivious
            } else {
                RelayLabel::DirectFetchEquivalent
            },
            disclosure: (!separated).then_some(FetchDisclosure::HostSeesIp),
        });
    }
    Ok(direct())
}
