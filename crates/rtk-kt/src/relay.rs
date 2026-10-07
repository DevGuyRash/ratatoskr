//! Client-chosen relay selection and the explicit direct-fetch disclosure.

use crate::error::KtError;
use serde::{Deserialize, Serialize};

/// Where a relay candidate came from. The broker-facing API has no free-form relay field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelaySource {
    /// Release-channel signed default list.
    ReleaseChannel,
    /// Org-signed configuration.
    OrgConfiguration,
    /// Explicit hand-entered user setting.
    UserSet,
}

/// A relay candidate with declared separation facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRecord {
    /// Stable endpoint identifier.
    pub id: String,
    /// URL/endpoint.
    pub endpoint: String,
    /// Declared operator (empty means no declaration).
    pub operator: Option<String>,
    /// Declared infrastructure (empty means no declaration).
    pub infrastructure: Option<String>,
    /// Signed source classification.
    pub source: RelaySource,
}

/// The label and disclosure the UI must show for a fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayLabel {
    /// Relay is an independent signed source.
    Oblivious,
    /// Explicit user choice; does not earn an oblivious guarantee.
    UserSet,
    /// Relay is operated by the target host or has no declaration.
    DirectFetchEquivalent,
}

/// Disclosure required before a direct fetch is started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FetchDisclosure {
    /// The target host sees the client's fetch IP first.
    HostSeesIp,
}

/// Client selection result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySelection {
    /// Chosen relay, or `None` for direct.
    pub relay: Option<RelayRecord>,
    /// Assurance label.
    pub label: RelayLabel,
    /// Disclosure shown before a direct fetch.
    pub disclosure: Option<FetchDisclosure>,
}

/// Select only from release/org signed candidates, with an explicit user-set escape hatch.
pub fn select_relay(
    candidates: &[RelayRecord],
    user_choice: Option<&str>,
    target_operator: Option<&str>,
    target_infrastructure: Option<&str>,
) -> Result<RelaySelection, KtError> {
    if let Some(choice) = user_choice {
        if let Some(candidate) = candidates
            .iter()
            .find(|candidate| candidate.endpoint == choice)
        {
            return Ok(RelaySelection {
                relay: Some(candidate.clone()),
                label: RelayLabel::UserSet,
                disclosure: None,
            });
        }
        // A hand-entered relay is usable but cannot earn an oblivious label.
        return Ok(RelaySelection {
            relay: Some(RelayRecord {
                id: "user-set".to_owned(),
                endpoint: choice.to_owned(),
                operator: None,
                infrastructure: None,
                source: RelaySource::UserSet,
            }),
            label: RelayLabel::UserSet,
            disclosure: None,
        });
    }
    for candidate in candidates {
        if candidate.source == RelaySource::UserSet {
            continue;
        }
        let direct = candidate.operator.is_none()
            || candidate.infrastructure.is_none()
            || candidate.operator == target_operator.map(str::to_owned)
            || candidate.infrastructure == target_infrastructure.map(str::to_owned);
        if direct {
            continue;
        }
        return Ok(RelaySelection {
            relay: Some(candidate.clone()),
            label: RelayLabel::Oblivious,
            disclosure: None,
        });
    }
    Ok(RelaySelection {
        relay: None,
        label: RelayLabel::DirectFetchEquivalent,
        disclosure: Some(FetchDisclosure::HostSeesIp),
    })
}
