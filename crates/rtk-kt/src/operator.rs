//! Signed operator statements and A4's dated gateway-key configuration rule.

use crate::crypto::{TransparencyPublicKey, TransparencySigningKey};
use crate::error::KtError;
use crate::log::verify_inclusion;
use crate::witness::validate_staleness_bound;
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A gateway key configuration valid for one UTC day only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayKeyConfig {
    /// Broker identity (opaque digest).
    pub broker: [u8; 32],
    /// UTC day number since the Unix epoch.
    pub utc_day: u64,
    /// Exactly one gateway endpoint.
    pub gateway: String,
    /// Digest of the gateway's OHTTP key configuration.
    pub key_config_digest: [u8; 32],
    /// Publication time; must precede the UTC day start.
    pub published_at: Timestamp,
    /// Revocation state.
    pub revoked: bool,
}

/// The signed operator statement carried in the release transparency log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorStatement {
    /// Operator identity.
    pub operator: String,
    /// Jurisdiction statement.
    pub jurisdiction: String,
    /// Client-IP retention statement.
    pub client_ip_retention: String,
    /// Other Ratatoskr roles held by this operator.
    pub roles: Vec<String>,
    /// At-rest encryption declaration.
    pub at_rest_encryption: String,
    /// Backup retention declaration in milliseconds.
    pub backup_retention_ms: Option<u64>,
    /// One or more dated gateway configurations; verification enforces at most one per day.
    pub gateway_configs: Vec<GatewayKeyConfig>,
    /// Sequenced time.
    pub sequenced_at: Timestamp,
}

/// Signed, but not yet log-proven, operator statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOperatorStatement {
    /// Statement value.
    pub statement: OperatorStatement,
    /// Signer name.
    pub signer: String,
    /// Signer key ID.
    pub key_id: u32,
    /// Signature over the canonical statement digest.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl OperatorStatement {
    /// Canonical digest used by the signature and release log leaf.
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        Ok(rtk_crypto::sha256(&rtk_codec::to_vec(self)?))
    }
}

/// Sign an operator statement with a dedicated operator/release key.
pub fn sign_operator_statement(
    statement: OperatorStatement,
    signer: &TransparencySigningKey,
) -> Result<SignedOperatorStatement, KtError> {
    let digest = statement.digest()?;
    Ok(SignedOperatorStatement {
        statement,
        signer: signer.name().to_owned(),
        key_id: signer.public_key().key_id(),
        signature: signer.sign_message(&operator_message(&digest)).to_vec(),
    })
}

fn operator_message(digest: &[u8; 32]) -> Vec<u8> {
    [b"ratatoskr-operator-statement/v1\n".as_slice(), digest].concat()
}

/// Verify the operator signature and exact release-log inclusion leaf.
pub fn verify_operator_statement(
    signed: &SignedOperatorStatement,
    key: &TransparencyPublicKey,
    log_head: &crate::log::LogHead,
    log_index: u64,
    log_leaf: &[u8],
    inclusion_proof: &[u8],
) -> Result<(), KtError> {
    validate_gateway_configs(&signed.statement.gateway_configs)?;
    let digest = signed.statement.digest()?;
    if signed.signer != key.name()
        || signed.key_id != key.key_id()
        || !key.verify_message(&operator_message(&digest), &signed.signature)
        || log_leaf != digest.as_slice()
    {
        return Err(KtError::SignatureInvalid);
    }
    verify_inclusion(log_head, log_index, log_leaf, inclusion_proof)
        .map_err(|_| KtError::ReleaseNotLogged)
}

/// Check the A4 operator-statement invariant: one non-revoked gateway/key configuration per UTC
/// day, published before that day starts.
pub fn validate_gateway_configs(configs: &[GatewayKeyConfig]) -> Result<(), KtError> {
    let mut days = std::collections::BTreeSet::new();
    for config in configs {
        if config.gateway.is_empty()
            || config.published_at.as_millis() / 86_400_000 >= config.utc_day
            || !days.insert(config.utc_day)
        {
            return Err(KtError::GatewayKeyConfigInvalid);
        }
    }
    Ok(())
}

/// Cache enforcing one current gateway configuration per broker and UTC day.
#[derive(Clone, Debug, Default)]
pub struct GatewayKeyConfigCache {
    by_day: BTreeMap<u64, GatewayKeyConfig>,
    suspended_until: Option<u64>,
}

impl GatewayKeyConfigCache {
    /// Create an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept today's witnessed configuration. A duplicate or revocation suspends until next day.
    pub fn accept(
        &mut self,
        config: GatewayKeyConfig,
        today: u64,
        head_age: DurationMs,
        max_staleness: DurationMs,
    ) -> Result<(), KtError> {
        validate_staleness_bound(max_staleness)?;
        if config.utc_day != today
            || config.gateway.is_empty()
            || config.revoked
            || head_age > max_staleness
            || config.published_at.as_millis() / 86_400_000 >= today
        {
            if config.utc_day == today && config.revoked {
                self.suspended_until = Some(today.saturating_add(1));
            }
            return Err(KtError::GatewayKeyConfigInvalid);
        }
        if self.by_day.contains_key(&today) {
            self.suspended_until = Some(today.saturating_add(1));
            return Err(KtError::ObliviousFetchSuspended);
        }
        self.by_day.insert(today, config);
        Ok(())
    }

    /// Record a revocation and suspend today's oblivious path.
    pub fn revoke_today(&mut self, today: u64) {
        self.suspended_until = Some(today.saturating_add(1));
    }

    /// Return the usable current-day configuration, if any.
    pub fn current(&self, today: u64) -> Option<&GatewayKeyConfig> {
        if self.suspended_until.is_some_and(|day| today < day) {
            return None;
        }
        self.by_day.get(&today)
    }

    /// Whether the cache is suspended through the current day.
    pub fn is_suspended(&self, today: u64) -> bool {
        self.suspended_until.is_some_and(|day| today < day)
    }
}
