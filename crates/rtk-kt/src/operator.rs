//! Signed operator statements and witnessed daily gateway configurations (§3.8, A4).

use crate::{
    CheckpointNote, FreshHead, KtError, KtFreshness, TransparencyPublicKey, WitnessPolicy,
    evaluate_freshness, verify_consistency, verify_inclusion,
};
use rtk_crypto::{KeyClass, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const OPERATOR_STATEMENT: StatementClass =
    StatementClass::new("ratatoskr.kt.operator-statement", KeyClass::Broker);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayKeyConfig {
    pub broker: [u8; 32],
    pub utc_day: u64,
    pub gateway: String,
    pub key_config_digest: [u8; 32],
    pub revoked: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperatorRole {
    ReleaseSigner,
    ReleaseLogOperator,
    EnrollmentService,
    KtWitness,
    Verifier,
    Proxy,
    Custodian,
    Gateway,
    Bridge,
    ObliviousRelay,
    OpaqueServer,
    MediaForwarder,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorStatement {
    pub operator: String,
    pub jurisdiction: String,
    pub independence: crate::IndependenceStatement,
    pub client_ip_retention: String,
    pub session_log_retention: String,
    pub audit_log_retention: String,
    pub delivery_record_retention: String,
    pub link_webhook_log_retention: String,
    pub join_request_retention: String,
    pub call_metadata_retention: String,
    pub roles: BTreeSet<OperatorRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_layer: Option<EncryptionLayer>,
    pub at_rest_encryption: String,
    pub backup_retention_ms: Option<u64>,
    pub legal_demand_policy: String,
    pub transparency_report_cadence: String,
    pub gateway_configs: Vec<GatewayKeyConfig>,
}
/// Which layer the operator says encrypts metadata (§19). Omission means unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncryptionLayer {
    Volume,
    StorageLayer,
    None,
}

impl EncryptionLayer {
    pub fn name(self) -> &'static str {
        match self {
            Self::Volume => "volume",
            Self::StorageLayer => "storage-layer",
            Self::None => "none",
        }
    }
}

impl std::str::FromStr for EncryptionLayer {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        [Self::Volume, Self::StorageLayer, Self::None]
            .into_iter()
            .find(|layer| layer.name() == value)
            .ok_or("expected volume, storage-layer or none")
    }
}

/// Signed operator statements describe practice. They do not attest to disk encryption.
pub struct StorageDeclaration<'a> {
    layer: Option<EncryptionLayer>,
    method: &'a str,
    retention_ms: Option<u64>,
}

impl<'a> StorageDeclaration<'a> {
    /// Default of older server configurations when no method was supplied.
    pub const UNDECLARED: &'static str = "not declared by the operator";

    pub const MAX_DAYS: u64 = 36_525;

    pub fn new(layer: Option<EncryptionLayer>, method: &'a str, retention_ms: Option<u64>) -> Self {
        Self {
            layer,
            method,
            retention_ms,
        }
    }

    pub fn qualified(&self) -> bool {
        // Older examples included the layer in the text. Reject the program's
        // own defaults and examples without interpreting an operator's prose.
        let method = self
            .method
            .rsplit_once(':')
            .map_or(self.method, |(_, name)| name)
            .trim();
        matches!(
            self.layer,
            Some(EncryptionLayer::Volume | EncryptionLayer::StorageLayer)
        ) && self
            .retention_ms
            .is_some_and(|ms| ms <= Self::MAX_DAYS * 86_400_000)
            && self.method.len() <= 512
            && !self.method.chars().any(char::is_control)
            && !method.is_empty()
            && ![
                Self::UNDECLARED,
                "operating system storage",
                "METHOD",
                "<METHOD>",
            ]
            .iter()
            .any(|default| method.eq_ignore_ascii_case(default))
    }
}

impl std::fmt::Display for StorageDeclaration<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = if self.qualified() {
            "declared"
        } else {
            "unqualified"
        };
        write!(
            f,
            "§19 storage: {status}. operator reports encryption layer {}, method {:?}. ",
            self.layer.map_or("unknown", EncryptionLayer::name),
            self.method
        )?;
        match self.retention_ms {
            Some(ms) if ms.is_multiple_of(86_400_000) => write!(
                f,
                "broker backups may retain ciphertext and file associations for up to {} days after deletion.",
                ms / 86_400_000
            ),
            Some(ms) => write!(
                f,
                "broker backups may retain ciphertext and file associations for up to {ms} milliseconds after deletion."
            ),
            None => f.write_str("backup retention after deletion: unknown."),
        }
    }
}

pub type SignedOperatorStatement = Signed<OperatorStatement>;
impl Statement for OperatorStatement {
    fn statement_class(&self) -> StatementClass {
        OPERATOR_STATEMENT
    }
}
impl OperatorStatement {
    pub fn storage(&self) -> StorageDeclaration<'_> {
        StorageDeclaration::new(
            self.encryption_layer,
            &self.at_rest_encryption,
            self.backup_retention_ms,
        )
    }

    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        Ok(rtk_crypto::sha256(&rtk_crypto::signed_bytes(
            OPERATOR_STATEMENT,
            self,
        )?))
    }
}
pub fn sign_operator_statement(
    statement: OperatorStatement,
    signer: &SigningKey,
) -> Result<SignedOperatorStatement, KtError> {
    Ok(Signed::sign(statement, signer)?)
}

/// Verify the exact statement against an authenticated current head of `release_origin`. The
/// driver pins the release log key in evaluate_freshness; another log's fresh head cannot qualify.
pub fn verify_operator_statement(
    signed: &SignedOperatorStatement,
    key: &VerifyingKey,
    freshness: &KtFreshness,
    log_index: u64,
    inclusion_proof: &[u8],
    release_origin: &str,
    now: Timestamp,
) -> Result<(), KtError> {
    signed.verify(key)?;
    validate_gateway_configs(&signed.statement.gateway_configs)?;
    let fresh = freshness.require_fresh(now)?;
    if fresh.head().origin != release_origin {
        return Err(KtError::ReleaseNotLogged);
    }
    verify_inclusion(
        fresh.head(),
        log_index,
        &signed.statement.digest()?,
        inclusion_proof,
    )
    .map_err(|_| KtError::ReleaseNotLogged)
}
pub fn validate_gateway_configs(configs: &[GatewayKeyConfig]) -> Result<(), KtError> {
    let mut seen = BTreeSet::new();
    for config in configs {
        if config.gateway.trim().is_empty() || !seen.insert((config.broker, config.utc_day)) {
            return Err(KtError::GatewayKeyConfigInvalid);
        }
    }
    Ok(())
}

/// One broker's pinned trust and observed daily configurations. A signed, included contradictory
/// configuration suspends the day even when it is late or its witnesses are now stale.
pub struct GatewayKeyConfigCache {
    broker: [u8; 32],
    operator_key: VerifyingKey,
    origin: String,
    log_key: TransparencyPublicKey,
    witnesses: WitnessPolicy,
    by_day: BTreeMap<u64, (GatewayKeyConfig, Timestamp)>,
    suspended: BTreeSet<u64>,
}
impl GatewayKeyConfigCache {
    pub fn new(
        broker: [u8; 32],
        operator_key: VerifyingKey,
        origin: impl Into<String>,
        log_key: TransparencyPublicKey,
        witnesses: WitnessPolicy,
    ) -> Result<Self, KtError> {
        witnesses.validate()?;
        Ok(Self {
            broker,
            operator_key,
            origin: origin.into(),
            log_key,
            witnesses,
            by_day: BTreeMap::new(),
            suspended: BTreeSet::new(),
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn accept(
        &mut self,
        signed: &SignedOperatorStatement,
        publication: &CheckpointNote,
        index: u64,
        inclusion: &[u8],
        current: &CheckpointNote,
        consistency: &[u8],
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Result<(), KtError> {
        crate::validate_staleness_bound(max_staleness)?;
        signed.verify(&self.operator_key)?;
        if publication.head().origin != self.origin {
            return Err(KtError::SignatureInvalid);
        }
        publication.verify_log_signature(&self.log_key)?;
        verify_inclusion(
            publication.head(),
            index,
            &signed.statement.digest()?,
            inclusion,
        )?;
        let today = now.as_millis() / 86_400_000;
        self.by_day.retain(|day, _| *day >= today);
        self.suspended.retain(|day| *day >= today);
        let configs = signed
            .statement
            .gateway_configs
            .iter()
            .filter(|c| c.broker == self.broker && c.utc_day == today)
            .collect::<Vec<_>>();
        if self.suspended.contains(&today) {
            return Err(KtError::ObliviousFetchSuspended);
        }
        if configs.len() > 1
            || configs.iter().any(|config| config.revoked)
            || configs.first().is_some_and(|config| {
                self.by_day
                    .get(&today)
                    .is_some_and(|(old, _)| old != *config)
            })
        {
            self.suspended.insert(today);
            return Err(KtError::ObliviousFetchSuspended);
        }
        let config = configs.first().ok_or(KtError::GatewayKeyConfigInvalid)?;
        validate_gateway_configs(&signed.statement.gateway_configs)?;
        // Actual quorum timestamps establish prepublication; the operator's own timestamp is
        // deliberately absent. Requiring an old inclusion plus consistency proves current use.
        let before_day = Timestamp::from_millis(
            today
                .checked_mul(86_400_000)
                .and_then(|t| t.checked_sub(1))
                .ok_or(KtError::GatewayKeyConfigInvalid)?,
        );
        // Publication has only an upper time bound (A4-5). Freshness is required of the current
        // read below (A4-6), not of the historical proof that the configuration was published. That
        // it was published before the day is an order, so the minute by which a cosignature may be
        // ahead of a reader's clock is taken off again.
        if self.witnesses.count_independent(
            publication,
            before_day
                .checked_sub(rtk_types::defaults::CLOCK_LEAD)
                .ok_or(KtError::GatewayKeyConfigInvalid)?,
            DurationMs::from_millis(u64::MAX),
        ) < usize::from(self.witnesses.k)
        {
            return Err(KtError::GatewayKeyConfigInvalid);
        }
        let freshness = evaluate_freshness(
            current,
            None,
            &[],
            &self.witnesses,
            now,
            max_staleness,
            &self.origin,
            &self.log_key,
        )?;
        let fresh: &FreshHead = freshness
            .require_fresh(now)
            .map_err(|_| KtError::GatewayKeyConfigInvalid)?;
        verify_consistency(publication.head(), fresh.head(), consistency)
            .map_err(|_| KtError::GatewayKeyConfigInvalid)?;
        self.by_day
            .insert(today, ((*config).clone(), fresh.expires_at()));
        Ok(())
    }
    pub fn current(&self, now: Timestamp) -> Option<&GatewayKeyConfig> {
        let day = now.as_millis() / 86_400_000;
        if self.suspended.contains(&day) {
            return None;
        }
        self.by_day
            .get(&day)
            .filter(|(_, expires)| now <= *expires)
            .map(|(config, _)| config)
    }
    pub fn is_suspended(&self, now: Timestamp) -> bool {
        self.suspended.contains(&(now.as_millis() / 86_400_000))
    }
}
