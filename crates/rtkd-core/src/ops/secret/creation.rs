//! Secret creation paths other than import, through the local API (PRD §7.11 "Lifecycle:
//! create", Appendix F; spec 07). `generate` has the custodian create the value itself once the
//! creator's confirming device has activated the policy and granted its pass-through uses; only
//! the value's public part ever leaves the custodian.
//!
//! An import's activation proposal carries the bare policy (CI-3′). Any other path's carries a
//! [`CreationDecision`], so the confirming device renders what will be created and proposals
//! made before this path existed still decode.
use super::*;
use rtk_custodian::protocol::{GenerateSpec, IngestAnswer};
use serde::{Deserialize, Serialize};

/// What an activation proposal decides when the value does not come from an import.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreationDecision {
    /// How the value is created.
    pub creation: Creation,
    /// The secret's display name.
    pub display_name: String,
    /// The creator's policy for it.
    pub policy: UsePolicy,
}

/// A creation path the custodian performs at activation.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum Creation {
    /// The custodian generates the value (§7.11 "generate").
    Generate(GenerateSpec),
}

impl Creation {
    /// What the confirming device shows for this path.
    pub(super) fn rendered(&self) -> String {
        match self {
            Self::Generate(spec) => format!(
                "The custodian generates the value ({}); nothing but its public part leaves it, and no one sees the value.",
                match spec {
                    GenerateSpec::Ed25519SigningKey => "an Ed25519 signing key".to_owned(),
                    GenerateSpec::Token { bytes } => format!("a random token of {bytes} bytes"),
                    GenerateSpec::MacKey => "a random 32-byte MAC key".to_owned(),
                }
            ),
        }
    }
}

/// The policy an activation proposal decides, with its creation path (`None` for an import).
pub fn activation_decision(decision: &[u8]) -> Result<(UsePolicy, Option<CreationDecision>)> {
    if let Ok(policy) = rtk_codec::from_slice::<UsePolicy>(decision) {
        return Ok((policy, None));
    }
    let created: CreationDecision = rtk_codec::from_slice(decision)
        .map_err(|_| Error::malformed("secret activation decision"))?;
    Ok((created.policy.clone(), Some(created)))
}

/// How a secret this endpoint created got its value, for the handle's creation-path label.
#[cfg(all(target_os = "linux", feature = "egress-proxy"))]
pub(crate) fn origin(record: &crate::secret_state::Record) -> Result<IngestOrigin> {
    Ok(match activation_decision(&record.proposal.decision)?.1 {
        None => IngestOrigin::Import,
        Some(created) => match created.creation {
            Creation::Generate(_) => IngestOrigin::Generate,
        },
    })
}

pub(super) fn generate_spec(input: rtk_api::dto::SecretGenerateInput) -> GenerateSpec {
    match input {
        rtk_api::dto::SecretGenerateInput::Ed25519SigningKey {} => GenerateSpec::Ed25519SigningKey,
        rtk_api::dto::SecretGenerateInput::Token { bytes } => GenerateSpec::Token { bytes },
        rtk_api::dto::SecretGenerateInput::MacKey {} => GenerateSpec::MacKey,
    }
}

/// Create the value of an activated proposal in the creator's custodian, sealed under the
/// creator's signed policy to the recipient custodians it names.
pub(super) async fn create(
    record: &crate::secret_state::Record,
    decision: CreationDecision,
    context: &Arc<DispatchContext>,
) -> Result<IngestAnswer> {
    let endpoint = context.endpoint()?;
    let custodian = peer(context)?;
    let info = custodian.describe().await?;
    let request = IngestRequest {
        space: record.space,
        display_name: decision.display_name,
        kind: record.policy.evidence.kind,
        origin: match decision.creation {
            Creation::Generate(_) => IngestOrigin::Generate,
        },
        declared_entropy_bits: None,
        policy: crate::secret_state::policy_bundle(
            &context.state_dir,
            record,
            endpoint.endpoint().now(),
        )?,
        recipients: vec![CustodianRecipient {
            principal: record.creator.principal,
            device: endpoint.device(),
            custodian_key: info.identity.custodian_key,
        }],
        value_len: 0,
    };
    match decision.creation {
        Creation::Generate(spec) => {
            custodian
                .generate(record.creator.clone(), request, spec)
                .await
        }
    }
}
