//! Authenticated broker operator effects for confidentiality labels (PRD §3.5 input 3, §3.8).
//! The operator statement can only lower claims. Release-log inclusion is verified by rtk-kt;
//! an unlogged signed statement remains explicitly flagged and still opens its declared paths.
use crate::{Endpoint, ReleaseTrust, Result};
use rtk_types::{Outcome, SpaceId};
impl Endpoint {
    /// The service assembler records whether this endpoint's sequencer is its own broker
    /// process (PRD §3.5, §7.6). This deployment fact grants no witness independence.
    pub async fn record_member_embedded_sequencer(&self, embedded: bool) -> Result<()> {
        self.run_changed(move |ctx| ctx.tx.put("label-member-embedded", b"current", &embedded))
            .await
    }
    /// Was the most recently authenticated sequencer this member's own process (§17.5)?
    pub async fn member_embedded_sequencer(&self) -> Result<bool> {
        self.run(|ctx| embedded(ctx.tx)).await
    }

    /// The parties that operate this endpoint's broker, as its authenticated statements name them.
    pub async fn broker_operating_parties(
        &self,
    ) -> Result<std::collections::BTreeSet<rtk_types::OperatingParty>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .get("label-operator-parties", b"broker")?
                .unwrap_or_default())
        })
        .await
    }

    pub async fn record_operator_statement(
        &self,
        space: SpaceId,
        signed: rtk_kt::SignedOperatorStatement,
        inclusion: Option<rtk_broker::OperatorInclusion>,
        release: Option<ReleaseTrust>,
    ) -> Result<()> {
        self.run_changed(move |ctx| record(ctx, Some(space), signed, inclusion, release))
            .await
    }
    /// Record the authenticated statement for this endpoint's pinned broker. The same
    /// observation applies to existing spaces and to spaces created after it (PRD §3.8).
    pub async fn record_broker_operator_statement(
        &self,
        signed: rtk_kt::SignedOperatorStatement,
        inclusion: Option<rtk_broker::OperatorInclusion>,
        release: Option<ReleaseTrust>,
    ) -> Result<()> {
        self.run_changed(move |ctx| record(ctx, None, signed, inclusion, release))
            .await
    }
}
/// PRD §3.5/§3.8: preserve broker-authenticated operator observations across admission.
pub(crate) fn observations(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
) -> Result<Vec<rtk_kt::SignedOperatorStatement>> {
    let mut statements = std::collections::BTreeMap::new();
    for storage in [space.as_bytes().as_slice(), b"broker".as_slice()] {
        for (_, signed) in ctx
            .tx
            .scan::<rtk_kt::SignedOperatorStatement>("label-operator-statement", storage)?
        {
            statements.insert(signed.statement.digest()?, signed);
        }
    }
    Ok(statements.into_values().collect())
}
pub(crate) fn record(
    ctx: &crate::endpoint::Ctx<'_>,
    space: Option<SpaceId>,
    signed: rtk_kt::SignedOperatorStatement,
    inclusion: Option<rtk_broker::OperatorInclusion>,
    release: Option<ReleaseTrust>,
) -> Result<()> {
    if let Some(space) = space {
        crate::space::load(ctx.tx, space)?;
    }
    let storage = space
        .as_ref()
        .map_or(b"broker".as_slice(), |s| s.as_bytes());
    let signer = signer(ctx, space, &signed)?;
    let logged = match (inclusion, release) {
        (Some(inclusion), Some(trust)) => {
            if inclusion.origin != trust.origin {
                return Err(Outcome::SignatureInvalid.into());
            }
            trust.witnesses.validate()?;
            let freshness = rtk_kt::evaluate_freshness(
                &inclusion.checkpoint,
                None,
                &[],
                &trust.witnesses,
                ctx.now,
                trust.max_staleness,
                &trust.origin,
                &trust.log_key,
            )?;
            rtk_kt::verify_operator_statement(
                &signed,
                &signer,
                &freshness,
                inclusion.log_index,
                &inclusion.inclusion_proof,
                &trust.origin,
                ctx.now,
            )?;
            true
        }
        (None, _) => false,
        _ => return Err(Outcome::PolicyInputStale.into()),
    };
    let statement = &signed.statement;
    use rtk_kt::OperatorRole;
    let mut effects = rtk_labels::labels::OperatorStatementEffects {
        statements: vec![format!(
            "{} operator statement {} ({})",
            statement.operator,
            statement
                .digest()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            if logged { "logged" } else { "unlogged" }
        )],
        declares_release_signer: statement.roles.contains(&OperatorRole::ReleaseSigner),
        declares_enrollment_service: statement.roles.contains(&OperatorRole::EnrollmentService),
        declares_plaintext_services: statement
            .roles
            .iter()
            .filter_map(|role| match role {
                OperatorRole::Proxy => Some("credential proxy"),
                OperatorRole::Custodian => Some("custodian"),
                OperatorRole::Gateway => Some("gateway"),
                OperatorRole::Bridge => Some("bridge"),
                OperatorRole::OpaqueServer => Some("OPAQUE server"),
                _ => None,
            })
            .map(str::to_owned)
            .collect(),
    };
    if let Some(previous) = ctx
        .tx
        .get::<rtk_labels::labels::OperatorStatementEffects>("label-operator-effects", storage)?
    {
        // A new self-description cannot retract an already declared host path. Actual
        // removal needs independent policy/service evidence, not the host's omission.
        effects.declares_release_signer |= previous.declares_release_signer;
        effects.declares_enrollment_service |= previous.declares_enrollment_service;
        effects
            .declares_plaintext_services
            .extend(previous.declares_plaintext_services);
        effects.declares_plaintext_services.sort();
        effects.declares_plaintext_services.dedup();
    }
    let mut parties: std::collections::BTreeSet<rtk_types::OperatingParty> = ctx
        .tx
        .get("label-operator-parties", storage)?
        .unwrap_or_default();
    for party in std::iter::once(&statement.operator)
        .chain(std::iter::once(&statement.independence.controlling_entity))
        .chain(std::iter::once(&statement.independence.hosting_account))
        .chain(statement.independence.infrastructure.iter())
    {
        if party.trim().is_empty() {
            continue;
        }
        parties.insert(
            party
                .parse::<rtk_types::OperatingParty>()
                .map_err(|_| crate::SdkError::from(Outcome::Malformed))?,
        );
    }
    let digest = statement.digest()?;
    ctx.tx.put(
        "label-operator-statement",
        &[storage, &digest].concat(),
        &signed,
    )?;
    if space.is_none() {
        // Admission carries a set of historical statements in digest order. Only a direct
        // observation from the pinned broker can update what we last heard from it.
        remember_storage(ctx, statement)?;
    }
    ctx.tx.put("label-operator-parties", storage, &parties)?;
    ctx.tx.put("label-operator-effects", storage, &effects)
}

/// Which broker made `signed`: this endpoint's own or, in a space, also the one that sequences it or
/// a listed partner's (§18.1). Two brokers handle the traffic of a space with members at both, and a
/// member that lets somebody in hands on what each of them said of itself.
fn signer(
    ctx: &crate::endpoint::Ctx<'_>,
    space: Option<SpaceId>,
    signed: &rtk_kt::SignedOperatorStatement,
) -> Result<rtk_crypto::VerifyingKey> {
    let mut keys = vec![ctx.inner.trust.broker];
    if let Some(space) = space {
        keys.push(crate::sequencer::key(ctx, space)?);
        for org in crate::partner::orgs(ctx.tx)? {
            keys.extend(crate::partner::find(ctx.tx, org)?.map(|partner| partner.broker.broker));
        }
    }
    keys.into_iter()
        .find(|key| signed.verify(key).is_ok())
        .ok_or_else(|| Outcome::SignatureInvalid.into())
}

pub(crate) fn embedded(tx: &crate::store::Tx<'_>) -> Result<bool> {
    Ok(tx
        .get("label-member-embedded", b"current")?
        .unwrap_or(false))
}

/// Called only after authenticating a direct observation with the pinned broker key.
pub(crate) fn remember_storage(
    ctx: &crate::endpoint::Ctx<'_>,
    statement: &rtk_kt::OperatorStatement,
) -> Result<()> {
    ctx.tx.put(
        "broker-storage",
        &ctx.inner.trust.broker.to_bytes(),
        &(&statement.at_rest_encryption, statement.backup_retention_ms),
    )
}

/// Advisory declarations (§3.8, §19). Never apply a home broker's bound to another sequencer.
pub(crate) fn storage_facts(ctx: &crate::endpoint::Ctx<'_>, space: SpaceId) -> Result<Vec<String>> {
    let home = ctx.inner.trust.broker;
    let sequencer = crate::sequencer::key(ctx, space)?;
    let direct = ctx
        .tx
        .get::<(String, Option<u64>)>("broker-storage", &home.to_bytes())?;
    let mut facts = Vec::new();
    let brokers = if home == sequencer {
        vec![("home broker and sequencer", home)]
    } else {
        vec![("home broker", home), ("space sequencer", sequencer)]
    };
    for (role, key) in brokers {
        let observed;
        let statement = if key == home
            && let Some((method, retention)) = &direct
        {
            Some((method.as_str(), *retention))
        } else {
            // No ordering is authenticated for relayed statements. A conflict is unknown.
            observed = observations(ctx, space)?;
            let mut statements = observed.iter().filter(|s| s.verify(&key).is_ok());
            let first = statements.next();
            first.filter(|_| statements.next().is_none()).map(|s| {
                (
                    s.statement.at_rest_encryption.as_str(),
                    s.statement.backup_retention_ms,
                )
            })
        };
        let encryption = statement
            .map(|(method, _)| method.trim())
            .filter(|v| {
                !matches!(
                    *v,
                    "" | "not declared by the operator" | "operating system storage"
                )
            })
            .filter(|v| !v.chars().any(char::is_control))
            .unwrap_or("unknown");
        let backup = match statement.and_then(|(_, retention)| retention) {
            Some(ms) if ms.is_multiple_of(86_400_000) => format!(
                "broker backups may retain ciphertext for up to {} days after deletion",
                ms / 86_400_000
            ),
            Some(ms) => format!(
                "broker backups may retain ciphertext for up to {ms} milliseconds after deletion"
            ),
            None => "backup retention after deletion: unknown".into(),
        };
        let source = if statement.is_some() {
            "last known signed declaration, advisory"
        } else {
            "no unambiguous declaration held"
        };
        facts.push(format!(
            "{role} ({source}) — metadata encryption at rest: {encryption}. {backup}."
        ));
    }
    Ok(facts)
}
