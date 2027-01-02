//! Authenticated broker operator effects for confidentiality labels (PRD §3.5 input 3, §3.8).
//! The operator statement can only lower claims. Release-log inclusion is verified by rtk-kt;
//! an unlogged signed statement remains explicitly flagged and still opens its declared paths.
use crate::endpoint::Ctx;
use crate::{Endpoint, ReleaseTrust, Result};
use rtk_crypto::VerifyingKey;
use rtk_labels::labels::OperatorStatementEffects;
use rtk_proto::{BrokerId, DeviceCertificate};
use rtk_types::{Outcome, SpaceId};
use std::collections::BTreeSet;
pub(crate) const FORWARDERS: &str = "label-forwarders";
pub(crate) const HOME_ORIGIN: &str = "label-broker-origin";

impl Endpoint {
    /// Keep the sequencer's observations of intermediate brokers (§18.7).
    /// These keys can lower a label but cannot authenticate a member or a journal.
    pub async fn refresh_forwarders(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
    ) -> Result<()> {
        let federated = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                Ok(record.is_operational()
                    && (ctx
                        .tx
                        .any_with_prefix(crate::store::kind::PARTNER_ORG, &[])?
                        || crate::sequencer::partner(ctx.tx, space)?.is_some()))
            })
            .await?;
        if !federated {
            return Ok(());
        }
        let observed: rtk_broker::wire::Forwarders = client
            .request(
                &rtk_broker::wire::ForwardersRead { space },
                std::time::Duration::from_secs(5),
            )
            .await?;
        self.run(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            let mut known = ctx
                .tx
                .get::<rtk_broker::wire::Forwarders>(FORWARDERS, space.as_bytes())?
                .unwrap_or_default();
            for operator in observed.operators {
                operator.statement.verify(&operator.key)?;

                if !known.operators.contains(&operator) {
                    if known.operators.len() >= 32 {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    // A different statement cannot retract a previously reported path.
                    describe(
                        &operator.statement.statement,
                        operator.key,
                        false,
                        &mut BTreeSet::new(),
                    )?;
                    known.operators.push(operator);
                }
            }
            if !known.operators.is_empty() {
                ctx.tx.put(FORWARDERS, space.as_bytes(), &known)?;
            }
            Ok(())
        })
        .await
    }

    /// The service assembler records whether this endpoint's sequencer is its own broker
    /// process (PRD §3.5, §7.6). This deployment fact grants no witness independence.
    pub async fn record_member_embedded_sequencer(&self, embedded: bool) -> Result<()> {
        self.run_changed(move |ctx| ctx.tx.put("label-member-embedded", b"current", &embedded))
            .await
    }
    /// Remember the authenticated home route for space labels, even when the
    /// statement itself is temporarily unavailable (§3.8).
    pub async fn record_broker_origin(&self, origin: &str) -> Result<()> {
        let origin = rtk_net::Origin::parse(origin)?.as_str().to_owned();
        if !origin.starts_with("https://") {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            ctx.tx
                .put(HOME_ORIGIN, &ctx.inner.trust.broker.to_bytes(), &origin)
        })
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

    /// The provisioned origin serves an appointed sequencer. A home or
    /// partner signature at this address cannot speak for the replacement.
    pub async fn record_successor_operator(
        &self,
        space: SpaceId,
        signed: rtk_kt::SignedOperatorStatement,
        origin: String,
    ) -> Result<()> {
        let origin = rtk_net::Origin::parse(&origin)
            .map_err(|_| crate::SdkError::from(Outcome::Malformed))?;
        let origin = origin.as_str().to_owned();
        self.run_changed(move |ctx| {
            let key = crate::succession::current(ctx.tx, space)?.ok_or(Outcome::Fenced)?;
            signed.verify(&key)?;
            save(ctx, Some(space), key, signed, None, None)?;
            ctx.tx
                .put("label-successor-origin", space.as_bytes(), &(key, origin))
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
/// §18.7. A listed partner is on this route only while it
/// sequences the space or has a member in the current MLS roster.
pub(crate) struct Route {
    home: VerifyingKey,
    home_reference: String,
    sequencer: VerifyingKey,
    others: Vec<(VerifyingKey, String)>,
    appointed: bool,
    dedicated: bool,
    origin: Option<String>,
    /// What the server that members appointed to a partner's space said of itself.
    shown: Vec<rtk_broker::wire::Forwarder>,
    forwarders: Vec<rtk_broker::wire::Forwarder>,
}

impl Route {
    pub(crate) fn current(
        ctx: &Ctx<'_>,
        space: SpaceId,
        roster: Option<&[DeviceCertificate]>,
    ) -> Result<Self> {
        let home = ctx.inner.trust.broker;
        let sequencer = crate::sequencer::key(ctx, space)?;
        let mut others = Vec::new();
        if ctx
            .tx
            .any_with_prefix(crate::store::kind::PARTNER_ORG, &[])?
        {
            // Label evaluation already has the roster. Other readers use the
            // membership index maintained at the same epoch boundary.
            let mut people = BTreeSet::new();
            if let Some(roster) = roster {
                people.extend(roster.iter().map(|cert| cert.principal));
            } else if let Some(devices) = ctx
                .tx
                .get::<BTreeSet<rtk_types::DeviceId>>("label-current-devices", space.as_bytes())?
            {
                for device in devices {
                    people.extend(crate::facts::principal_at(ctx.tx, device)?);
                }
            }
            let mut orgs = BTreeSet::new();
            for person in people {
                if let Some(facts) = crate::facts::load(ctx.tx, person)? {
                    orgs.insert(facts.credential.statement.org);
                }
            }
            if let Some(partner) = crate::sequencer::partner(ctx.tx, space)? {
                // A replacement key does not inherit the old space. Where members appointed one,
                // the listed server is the lost one. The appointed one shows its own statement.
                orgs.remove(&partner.org);
                if crate::sequencer::lists(ctx.tx, &partner)? {
                    orgs.insert(partner.org);
                }
            }
            for org in orgs {
                if let Some(connection) = crate::partner::find(ctx.tx, org)? {
                    let key = crate::server_keys::newest(ctx.tx, connection.broker.broker)?;
                    if key != home && !others.iter().any(|(known, _)| *known == key) {
                        others.push((key, connection.broker.origin()));
                    }
                }
            }
        }
        let pair = crate::pair_service::original(ctx.tx, space)?;
        let dedicated = pair.is_some();
        let appointed = sequencer != home
            && pair != Some(sequencer)
            && crate::succession::session_key(ctx.tx, space)? == Some(sequencer);
        let origin = if appointed || dedicated {
            ctx.tx
                .get::<(VerifyingKey, String)>("label-successor-origin", space.as_bytes())?
                .filter(|(key, _)| *key == sequencer)
                .map(|(_, origin)| origin)
        } else {
            None
        };
        let home_reference = match ctx.tx.get::<String>(HOME_ORIGIN, &home.to_bytes())? {
            Some(origin) => format!("{origin}/v1/operator-statement"),
            None => ctx
                .tx
                .get::<crate::OperatorObservation>(
                    crate::transparency::OPERATORS,
                    &home.to_bytes(),
                )?
                .map_or_else(|| "/v1/operator-statement".to_owned(), |o| o.reference),
        };
        let mut forwarders = ctx
            .tx
            .get::<rtk_broker::wire::Forwarders>(FORWARDERS, space.as_bytes())?
            .unwrap_or_default()
            .operators;
        let mut shown = Vec::new();
        for operator in &mut forwarders {
            let key = crate::server_keys::newest(ctx.tx, operator.key)?;
            if key == sequencer {
                operator.key = key;
            }
        }
        if let Some(partner) = crate::sequencer::partner(ctx.tx, space)?
            && !crate::sequencer::lists(ctx.tx, &partner)?
        {
            shown = forwarders
                .extract_if(.., |operator| operator.key == sequencer)
                .collect();
        } else {
            // Its statement came over its own address, or from the installed list.
            forwarders.retain(|operator| operator.key != sequencer);
        }
        Ok(Self {
            home,
            home_reference,
            sequencer,
            others,
            appointed,
            dedicated,
            origin,
            shown,
            forwarders,
        })
    }

    fn keys(&self) -> impl Iterator<Item = VerifyingKey> + '_ {
        std::iter::once(self.home)
            .chain((self.sequencer != self.home).then_some(self.sequencer))
            .chain(
                self.others
                    .iter()
                    .map(|(key, _)| *key)
                    .filter(|key| *key != self.sequencer),
            )
    }

    fn statements(
        &self,
        ctx: &Ctx<'_>,
        space: SpaceId,
    ) -> Result<Vec<(VerifyingKey, rtk_kt::SignedOperatorStatement, bool)>> {
        let mut active = Vec::new();
        for (index, signed) in ctx
            .tx
            .scan::<rtk_kt::SignedOperatorStatement>("label-operator-statement", space.as_bytes())?
        {
            if index.len() == b"broker".len() + 32 {
                continue;
            }
            // Earlier stores kept the signed bytes but no signer index.
            let known = ctx
                .tx
                .get::<(VerifyingKey, bool)>("label-operator-signer", &index)?;
            if let Some(key) = self.keys().find(|key| match known {
                Some((signer, _)) => signer == *key,
                None => signed.verify(key).is_ok(),
            }) {
                active.push((key, signed, known.is_some_and(|(_, logged)| logged)));
            }
        }
        Ok(active)
    }
    pub(crate) fn effects(
        &self,
        ctx: &Ctx<'_>,
        space: SpaceId,
    ) -> Result<(
        OperatorStatementEffects,
        BTreeSet<rtk_types::OperatingParty>,
    )> {
        let mut effects = OperatorStatementEffects::default();
        let mut parties = BTreeSet::new();
        for (key, signed, logged) in self.statements(ctx, space)? {
            let mut observed = describe(&signed.statement, key, logged, &mut parties)?;
            effects.statements.append(&mut observed.statements);
            merge(&mut effects, observed);
        }
        for forwarder in self.shown.iter().chain(&self.forwarders) {
            let mut observed = describe(
                &forwarder.statement.statement,
                forwarder.key,
                false,
                &mut parties,
            )?;
            effects.statements.append(&mut observed.statements);
            merge(&mut effects, observed);
        }
        Ok((effects, parties))
    }

    pub(crate) fn disclosure(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let id = BrokerId::from_key(&self.sequencer);
        let home = BrokerId::from_key(&self.home);
        let origin = self.origin.as_deref().unwrap_or("");
        let shared = !self.others.is_empty() || !self.forwarders.is_empty();
        // The lines on a server of the space's own don't say what the partners' servers see.
        if shared && (self.dedicated || self.appointed) {
            lines.push(format!(
                "You share this space with another organization. {PARTNER_EXPOSURE} {GUEST_ROUTE}"
            ));
        }
        if self.dedicated {
            let role = if self.appointed {
                "Member-appointed replacement"
            } else {
                "Dedicated pair server"
            };
            lines.push(format!(
                "{role} {id:?} sees membership, who writes and when, and sealed control headers. Operator statement {origin}/v1/operator-statement"
            ));
            lines.push(format!(
                "Your home broker {home:?} continues to serve other spaces. Operator statement {}",
                self.home_reference
            ));
        } else if self.appointed {
            // The provisioned address now serves the successor's statement.
            lines.push(format!(
                "The members appointed a replacement in your organization. It runs this space as sequencer {id:?}. It sees membership, who writes and when, and sealed control headers."
            ));
            lines.push(format!(
                "Appointed sequencer {id:?} — operator statement {origin}/v1/operator-statement"
            ));
            lines.push(format!(
                "Your home broker {home:?} is retired from this space."
            ));
        } else {
            if self.home != self.sequencer || shared {
                lines.push(exposure(self.home != self.sequencer, id));
            }
            let role = if self.home == self.sequencer {
                "Your home broker and sequencer"
            } else {
                "Your home broker"
            };
            lines.push(format!(
                "{role} {home:?} — operator statement {}",
                self.home_reference
            ));
        }
        for (key, origin) in &self.others {
            let role = if *key == self.sequencer {
                "Sequencer"
            } else {
                "Member home broker"
            };
            lines.push(format!(
                "{role} {:?} — operator statement {origin}/v1/operator-statement",
                BrokerId::from_key(key)
            ));
        }
        // The peer TLS name need not be a public HTTPS origin. Link the
        // signed public bytes directly, without making a member contact it.
        let appointed = self
            .shown
            .iter()
            .map(|relay| ("Sequencer that the members appointed", relay));
        let seen = self
            .forwarders
            .iter()
            .map(|relay| ("Observed forwarding broker", relay));
        for (role, relay) in appointed.chain(seen) {
            if let Ok(bytes) = rtk_codec::to_vec(&relay.statement) {
                lines.push(format!("{role} {:?} ({:?}) — signed operator statement data:application/vnd.ratatoskr.operator-statement;base64,{}",
                    BrokerId::from_key(&relay.key), relay.statement.statement.operator, data_encoding::BASE64.encode(&bytes)));
            }
        }
        lines
    }
}

/// Whether the server that runs `space` signed a statement of what it runs that is held here.
pub(crate) fn sequencer_stated(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let sequencer = crate::sequencer::key(ctx, space)?;
    Ok(observations(ctx, space)?
        .iter()
        .any(|statement| statement.verify(&sequencer).is_ok()))
}

pub(crate) fn observations(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<Vec<rtk_kt::SignedOperatorStatement>> {
    let mut statements = std::collections::BTreeMap::new();
    for (key, signed, _) in Route::current(ctx, space, None)?.statements(ctx, space)? {
        statements.insert(
            (BrokerId::from_key(&key), signed.statement.digest()?),
            signed,
        );
    }
    for (index, signed) in ctx
        .tx
        .scan::<rtk_kt::SignedOperatorStatement>("label-operator-statement", b"broker")?
    {
        // A space ID can itself start with the home record prefix.
        if index.len() != b"broker".len() + 32 {
            continue;
        }
        statements.insert(
            (
                BrokerId::from_key(&ctx.inner.trust.broker),
                signed.statement.digest()?,
            ),
            signed,
        );
    }
    Ok(statements.into_values().collect())
}

/// Information visible during guest ticket redemption (§13.8, §18.7).
pub const GUEST_ROUTE: &str = "For a partner link, the issuing server sees your network address and ticket redemption. Your home server sees the destination and your identity. The ticket is sealed to the issuing server together with your identity card.";

/// What the operators and the people they invite are told before
/// sharing a space (§18.7), also shown on the space label.
pub const PARTNER_EXPOSURE: &str = "The sequencer sees metadata for the entire space, including membership, who writes and when. Each member's home broker and any forwarding broker see the headers of traffic they handle, including sealed control messages. Both servers see the space and device named in a feed query, cursor positions, revocation identifiers and timing. The sequencer sees these for the whole space. Feed queries carry no secret values. With journal witnessing enabled, each partner can keep sealed copies of both journals and learns the identifiers of all your spaces, people and organizations, even outside shared spaces, the type, position, size and hash of each entry, who witnesses the logs and when activity and recovery occur. A copy may contain only a prefix.";

pub(crate) fn exposure(foreign: bool, id: BrokerId) -> String {
    let who = if foreign {
        "Another organization's broker"
    } else {
        "Your home broker"
    };
    format!("{who} runs this space as sequencer {id:?}. {PARTNER_EXPOSURE} {GUEST_ROUTE}")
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
    let signer = signer(ctx, space, &signed)?;
    save(ctx, space, signer, signed, inclusion, release)
}

/// Older invitations can include observations from a broker the recipient
/// does not pin. They are no evidence here and cannot veto admission.
pub(crate) fn import(
    ctx: &Ctx<'_>,
    space: SpaceId,
    members: &[DeviceCertificate],
    statements: &[rtk_kt::SignedOperatorStatement],
) -> Result<()> {
    let route = Route::current(ctx, space, Some(members))?;
    for signed in statements {
        if let Some(key) = route.keys().find(|key| signed.verify(key).is_ok()) {
            save(ctx, Some(space), key, signed.clone(), None, None)?;
        }
    }
    Ok(())
}

fn save(
    ctx: &Ctx<'_>,
    space: Option<SpaceId>,
    signer: VerifyingKey,
    signed: rtk_kt::SignedOperatorStatement,
    inclusion: Option<rtk_broker::OperatorInclusion>,
    release: Option<ReleaseTrust>,
) -> Result<()> {
    let storage = space
        .as_ref()
        .map_or(b"broker".as_slice(), |s| s.as_bytes());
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
        // A later signature-only read cannot erase a monitor's proof of
        // this exact declaration. Nor can a different declaration inherit it.
        (None, _) => ctx
            .tx
            .get::<crate::OperatorObservation>(crate::transparency::OPERATORS, &signer.to_bytes())?
            .is_some_and(|observed| observed.statement == signed),
        _ => return Err(Outcome::PolicyInputStale.into()),
    };
    let statement = &signed.statement;
    let digest = statement.digest()?;
    let mut parties = if space.is_none() {
        ctx.tx
            .get("label-operator-parties", storage)?
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    let mut effects = describe(statement, signer, logged, &mut parties)?;
    // Equal declarations by two brokers have the same digest but different signatures.
    let index = if space.is_some() {
        [storage, &signer.to_bytes(), &digest].concat()
    } else {
        [storage, &digest].concat()
    };
    ctx.tx.put("label-operator-statement", &index, &signed)?;
    if space.is_some() {
        ctx.tx
            .put("label-operator-signer", &index, &(signer, logged))?;
        return Ok(());
    }
    remember_storage(ctx, statement)?;
    if let Some(previous) = ctx.tx.get("label-operator-effects", storage)? {
        merge(&mut effects, previous);
    }
    ctx.tx.put("label-operator-parties", storage, &parties)?;
    ctx.tx.put("label-operator-effects", storage, &effects)
}

pub(crate) fn merge(effects: &mut OperatorStatementEffects, previous: OperatorStatementEffects) {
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

fn describe(
    statement: &rtk_kt::OperatorStatement,
    signer: VerifyingKey,
    logged: bool,
    parties: &mut BTreeSet<rtk_types::OperatingParty>,
) -> Result<OperatorStatementEffects> {
    use rtk_kt::OperatorRole;
    let effects = rtk_labels::labels::OperatorStatementEffects {
        statements: vec![format!(
            "{:?} {} operator statement {} ({}). Media forwarder declared: {}. Call metadata retention: {:?}",
            BrokerId::from_key(&signer),
            statement.operator,
            statement
                .digest()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            if logged { "logged" } else { "unlogged" },
            statement.roles.contains(&OperatorRole::MediaForwarder),
            statement.call_metadata_retention,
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
        held: false,
    };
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
    Ok(effects)
}

/// Which broker made `signed`: this endpoint's own or, in a space, also the one that sequences it or
/// a listed partner's (§18.1). Two brokers handle the traffic of a space with members at both, and a
/// member that lets somebody in hands on what each of them said of itself.
fn signer(
    ctx: &crate::endpoint::Ctx<'_>,
    space: Option<SpaceId>,
    signed: &rtk_kt::SignedOperatorStatement,
) -> Result<VerifyingKey> {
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
        "broker-storage-v2",
        &ctx.inner.trust.broker.to_bytes(),
        &(
            statement.encryption_layer,
            &statement.at_rest_encryption,
            statement.backup_retention_ms,
        ),
    )
}

/// Advisory declarations (§3.8, §19). Never apply a home broker's bound to another sequencer.
pub(crate) fn storage_facts(ctx: &crate::endpoint::Ctx<'_>, space: SpaceId) -> Result<Vec<String>> {
    let home = ctx.inner.trust.broker;
    let sequencer = crate::sequencer::key(ctx, space)?;
    let direct = ctx
        .tx
        .get::<(Option<rtk_kt::EncryptionLayer>, String, Option<u64>)>(
            "broker-storage-v2",
            &home.to_bytes(),
        )?;
    let mut facts = vec![rtk_broker::blob::FILE_DISCLOSURE.to_owned()];
    let brokers = if home == sequencer {
        vec![("home broker and sequencer", home)]
    } else {
        vec![("home broker", home), ("space sequencer", sequencer)]
    };
    for (role, key) in brokers {
        let observed;
        let statement = if key == home
            && let Some((layer, method, retention)) = &direct
        {
            Some((*layer, method.as_str(), *retention))
        } else {
            // No ordering is authenticated for relayed statements. A conflict is unknown.
            observed = observations(ctx, space)?;
            let mut statements = observed.iter().filter(|s| s.verify(&key).is_ok());
            let first = statements.next();
            first.filter(|_| statements.next().is_none()).map(|s| {
                (
                    s.statement.encryption_layer,
                    s.statement.at_rest_encryption.as_str(),
                    s.statement.backup_retention_ms,
                )
            })
        };
        let (layer, method, retention) = statement.unwrap_or_default();
        let storage = rtk_kt::StorageDeclaration::new(layer, method, retention);
        let source = if statement.is_some() {
            "last known signed declaration, advisory"
        } else {
            "no unambiguous declaration held"
        };
        facts.push(format!("{role} ({source}) — {storage}"));
    }
    Ok(facts)
}
