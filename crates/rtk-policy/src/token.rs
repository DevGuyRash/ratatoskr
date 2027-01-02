//! The only Biscuit integration point in the crate.
//!
//! Biscuit is deliberately hidden behind the types in this module. Callers receive an opaque,
//! zeroizing token and a deterministic verification result; they never build Datalog or call
//! `Authorizer` directly. All time and randomness enter through function arguments.

use crate::authority::{Constraint, OperationRequest, Right};
use crate::error::PolicyError;
use crate::operation::OperationRegistry;
use biscuit_auth::builder::{Algorithm, Rule, Term};
use biscuit_auth::datalog::SymbolTable;
use biscuit_auth::{
    Authorizer, AuthorizerBuilder, AuthorizerLimits, Biscuit, PrivateKey, PublicKey,
};
use rtk_crypto::Rng;
use rtk_types::{DurationMs, EffectClass, Generation, Param, Timestamp, WakeLevel, defaults};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::time::Duration;
use zeroize::Zeroizing;

/// Hard parser cap applied before `biscuit-auth` decodes protobuf bytes.
pub const MAX_TOKEN_BYTES: usize = 64 * 1024;
/// Bounded Datalog fact limit used for every authorization.
pub const MAX_FACTS: u64 = 1_000;
/// Bounded Datalog iteration limit used for every authorization.
pub const MAX_ITERATIONS: u64 = 100;
/// Each query or final authorization may match a full fact set. The wrapper
/// does not generate Cartesian products of arbitrary holder or rights facts.
pub const MAX_STEPS: u64 = MAX_FACTS;
/// A finite deadline large enough that Biscuit's monotonic watchdog cannot affect a decision.
pub const MAX_TIME: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// Public root key used to verify capability tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CapabilityRoot([u8; 32]);

impl CapabilityRoot {
    /// Build a root key from an Ed25519 public key.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw public key bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The hint a token carries about which root signed it, so a verifier that knows several
    /// picks its key without trying them all. It is no evidence of anything.
    pub fn hint(&self) -> u32 {
        let [a, b, c, d, ..] = self.0;
        u32::from_be_bytes([a, b, c, d])
    }
}

/// An issuer key. The private seed is zeroized and never formatted or serialized.
pub struct CapabilityIssuer {
    seed: Zeroizing<[u8; 32]>,
}

impl CapabilityIssuer {
    /// Construct an issuer from a key-store seed.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            seed: Zeroizing::new(*bytes),
        }
    }

    /// Derive the corresponding public verification key.
    pub fn root(&self) -> Result<CapabilityRoot, PolicyError> {
        let key = PrivateKey::from_bytes(self.seed.as_ref(), Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        Ok(CapabilityRoot(
            key.public()
                .to_bytes()
                .try_into()
                .map_err(|_| PolicyError::InvalidToken)?,
        ))
    }

    /// Issue a §13.5 ticket for one link. Its private proof stays inside the age box.
    /// This profile grants no operation rights.
    pub fn mint_ticket(
        &self,
        issuer: rtk_types::PrincipalId,
        audience: rtk_types::LinkId,
        expiry: Timestamp,
        rng: &mut dyn Rng,
    ) -> Result<CapabilityToken, PolicyError> {
        let private = PrivateKey::from_bytes(self.seed.as_ref(), Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        let bytes = Biscuit::builder()
            .root_key_id(self.root()?.hint())
            .code_with_params(
                "ticket({issuer}, {audience}, {expiry});",
                ticket_params(issuer, audience, expiry),
                HashMap::new(),
            )
            .map_err(|_| PolicyError::InvalidToken)?
            .build_with_key_pair(&private, SymbolTable::default(), &next_key(rng)?)
            .and_then(|token| token.to_vec())
            .map_err(|_| PolicyError::InvalidToken)?;
        CapabilityToken::from_bytes(bytes)
    }

    /// Mint a holder-bound token using the caller's injected RNG.
    pub fn mint(
        &self,
        registry: &OperationRegistry,
        now: Timestamp,
        claims: &CapabilityClaims,
        rng: &mut dyn Rng,
    ) -> Result<CapabilityToken, PolicyError> {
        self.mint_bound(registry, now, claims, rng, None)
    }

    pub(crate) fn mint_bound(
        &self,
        registry: &OperationRegistry,
        now: Timestamp,
        claims: &CapabilityClaims,
        rng: &mut dyn Rng,
        consent: Option<[u8; 32]>,
    ) -> Result<CapabilityToken, PolicyError> {
        validate_claims(registry, now, claims)?;
        let private = PrivateKey::from_bytes(self.seed.as_ref(), Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        let mut params = HashMap::new();
        params.insert("issuer".to_owned(), Term::Str(claims.issuer.clone()));
        params.insert("audience".to_owned(), Term::Str(claims.audience.clone()));
        params.insert("holder".to_owned(), Term::Bytes(claims.holder.to_vec()));
        params.insert(
            "issued".to_owned(),
            Term::Date(claims.issued_at.as_millis() / 1_000),
        );
        params.insert(
            "expires".to_owned(),
            Term::Date(claims.expires.as_millis() / 1_000),
        );
        let mut source = String::from(
            r#"
                issuer({issuer});
                audience({audience});
                holder({holder});
                issued_at({issued});
                expires({expires});
                check if time($now), expires($e), $now <= $e;
            "#,
        );
        for right in &claims.rights {
            source.push_str(&format!("right(\"{}\");\n", escape(right.as_str())));
        }
        for scope in &claims.scopes {
            source.push_str(&format!("scope(\"{}\");\n", escape(scope)));
        }
        for constraint in &claims.constraints {
            source.push_str(&format!(
                "constraint(\"{}\");\n",
                escape(&constraint_text(constraint))
            ));
        }
        if let Some(class) = claims.bearer_class {
            source.push_str(&format!(
                "bearer(\"{}\");\n",
                match class {
                    BearerClass::Link => "link",
                    BearerClass::Gateway => "gateway",
                }
            ));
        }
        if let Some(digest) = consent {
            params.insert("consent".into(), Term::Bytes(digest.to_vec()));
            source.push_str("broker_consent({consent});\n");
        }
        if claims.authority_generation > first_generation() {
            let generation = i64::try_from(claims.authority_generation.0)
                .map_err(|_| PolicyError::InvalidToken)?;
            params.insert("generation".into(), Term::Integer(generation));
            source.push_str("authority_generation({generation});\n");
        }
        let builder = biscuit_auth::Biscuit::builder()
            .root_key_id(self.root()?.hint())
            .code_with_params(source, params, HashMap::new())
            .map_err(|_| PolicyError::InvalidToken)?;
        let biscuit = builder
            .build_with_key_pair(&private, SymbolTable::default(), &next_key(rng)?)
            .map_err(|_| PolicyError::InvalidToken)?;
        let bytes = biscuit.to_vec().map_err(|_| PolicyError::InvalidToken)?;
        CapabilityToken::from_bytes(bytes)
    }
}

fn ticket_params(
    issuer: rtk_types::PrincipalId,
    audience: rtk_types::LinkId,
    expiry: Timestamp,
) -> HashMap<String, Term> {
    HashMap::from([
        ("issuer".into(), Term::Bytes(issuer.as_bytes().to_vec())),
        ("audience".into(), Term::Bytes(audience.as_bytes().to_vec())),
        (
            "expiry".into(),
            Term::Bytes(expiry.as_millis().to_be_bytes().to_vec()),
        ),
    ])
}

impl CapabilityToken {
    /// Append the digest of the signed device presentation and remove the append key.
    pub fn present_ticket(
        &self,
        root: CapabilityRoot,
        proof: [u8; 32],
        rng: &mut dyn Rng,
    ) -> Result<Self, PolicyError> {
        let block = biscuit_auth::BlockBuilder::new()
            .code_with_params(
                "redeeming({proof});",
                HashMap::from([("proof".into(), Term::Bytes(proof.to_vec()))]),
                HashMap::new(),
            )
            .map_err(|_| PolicyError::InvalidToken)?;
        let bytes = self
            .parse(root)?
            .append_with_key(&next_key(rng)?, block)
            .and_then(|b| b.seal())
            .and_then(|b| b.to_vec())
            .map_err(|_| PolicyError::InvalidToken)?;
        Self::from_bytes(bytes)
    }

    /// Match the signed row and the one holder block. The row enforces the exact deadline
    /// at reservation time and separately controls recovery of an already consumed enrollment.
    pub fn verify_ticket(
        &self,
        root: CapabilityRoot,
        issuer: rtk_types::PrincipalId,
        audience: rtk_types::LinkId,
        expiry: Timestamp,
        proof: [u8; 32],
    ) -> Result<(), PolicyError> {
        let biscuit = self.parse(root)?;
        if biscuit.block_count() != 2 {
            return Err(PolicyError::InvalidToken);
        }
        let mut authorizer = AuthorizerBuilder::new()
            .code_with_params(
                "allow if ticket({issuer}, {audience}, {expiry});",
                ticket_params(issuer, audience, expiry),
                HashMap::new(),
            )
            .map_err(|_| PolicyError::InvalidToken)?
            .set_limits(limits())
            .build(&biscuit)
            .map_err(|_| PolicyError::InvalidToken)?;
        authorizer
            .authorize_with_limits(limits())
            .map_err(|_| PolicyError::PolicyDenied)?;
        let holders: Vec<(Vec<u8>,)> = authorizer
            .query_all_with_limits("x($x) <- redeeming($x)", limits())
            .map_err(|_| PolicyError::InvalidToken)?;
        if holders != [(proof.to_vec(),)] {
            return Err(PolicyError::HolderMismatch);
        }
        Ok(())
    }
}

/// Claims placed in the Biscuit authority block at mint time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityClaims {
    /// Issuer identifier.
    pub issuer: String,
    /// Audience identifier.
    pub audience: String,
    /// Holder session public key.
    pub holder: [u8; 32],
    /// Rights carried by the token.
    pub rights: BTreeSet<Right>,
    /// Optional scope strings, e.g. `space:<id>` or `thread:<id>`.
    pub scopes: BTreeSet<String>,
    /// Issuance time.
    pub issued_at: Timestamp,
    /// Expiry.
    pub expires: Timestamp,
    /// Accumulated constraints.
    pub constraints: BTreeSet<Constraint>,
    /// Optional bearer class, which activates the link/gateway rights ceiling.
    #[serde(default)]
    pub bearer_class: Option<BearerClass>,
    /// The authority generation the issuer minted under (§12.2). Replacement authority refuses
    /// a token of an older generation for new work; generation 1 is the generation of a token
    /// that names none.
    #[serde(default = "first_generation")]
    pub authority_generation: Generation,
}

fn first_generation() -> Generation {
    Generation(1)
}

/// Bearer classes with a hard rights ceiling at the capability boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BearerClass {
    Link,
    Gateway,
}

impl CapabilityClaims {
    /// Construct claims with no scope or inherited constraints.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        holder: [u8; 32],
        rights: impl IntoIterator<Item = Right>,
        issued_at: Timestamp,
        expires: Timestamp,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            holder,
            rights: rights.into_iter().collect(),
            scopes: BTreeSet::new(),
            issued_at,
            expires,
            constraints: BTreeSet::new(),
            bearer_class: None,
            authority_generation: first_generation(),
        }
    }

    /// Mark these claims as a link or gateway bearer; the ceiling is enforced at mint and verify.
    pub fn with_bearer_class(mut self, class: BearerClass) -> Self {
        self.bearer_class = Some(class);
        self
    }

    /// Whether any right needs the one-hour lifetime ceiling.
    pub fn sensitive(&self, registry: &OperationRegistry) -> bool {
        self.rights
            .iter()
            .any(|right| registry.right_requires_sensitive_lifetime(right))
    }
}

/// A Biscuit token that is opaque to the rest of the crate.
pub struct CapabilityToken {
    bytes: Zeroizing<Vec<u8>>,
}

impl CapabilityToken {
    /// Validate the size cap and hold raw token bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, PolicyError> {
        if bytes.is_empty() {
            return Err(PolicyError::InvalidToken);
        }
        if bytes.len() > MAX_TOKEN_BYTES {
            return Err(PolicyError::TokenTooLarge);
        }
        Ok(Self {
            bytes: Zeroizing::new(bytes),
        })
    }

    /// Copy the token bytes for transport. The internal buffer remains zeroizing.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    /// Verify and remove the private proof for transport in a public header (§22.6).
    /// The bearer itself must never be returned, even for an already sealed token.
    pub fn sealed_bytes(&self, root: CapabilityRoot) -> Result<Vec<u8>, PolicyError> {
        let sealed = self
            .parse(root)?
            .seal()
            .and_then(|token| token.to_vec())
            .map_err(|_| PolicyError::InvalidToken)?;
        if sealed.as_slice() == self.bytes.as_slice() {
            return Err(PolicyError::InvalidToken);
        }
        Ok(sealed)
    }

    fn parse(&self, root: CapabilityRoot) -> Result<Biscuit, PolicyError> {
        let public = PublicKey::from_bytes(root.as_bytes(), Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        Biscuit::from(self.bytes.as_slice(), public).map_err(|_| PolicyError::InvalidToken)
    }

    /// The unverified hint about which root signed this token ([`CapabilityRoot::hint`]).
    pub fn root_hint(&self) -> Option<u32> {
        biscuit_auth::UnverifiedBiscuit::from(self.bytes.as_slice())
            .ok()?
            .root_key_id()
    }

    pub(crate) fn consent_claims(
        &self,
        root: CapabilityRoot,
        digest: [u8; 32],
    ) -> Result<CapabilityClaims, PolicyError> {
        let biscuit = self.parse(root)?;
        let mut authorizer = AuthorizerBuilder::new()
            .set_limits(limits())
            .build(&biscuit)
            .map_err(|_| PolicyError::InvalidToken)?;
        if one_authority_bytes(&mut authorizer, "broker_consent($x)")? != digest {
            return Err(PolicyError::InvalidToken);
        }
        let holders = token_holders(&mut authorizer, biscuit.block_count())?;
        Ok(token_claims_with_holders(&mut authorizer, &holders)?.claims)
    }

    /// The claims a token carries, after verifying its signature against `root` (§12.3): what a
    /// record that names the token must agree with.
    pub fn claims(&self, root: CapabilityRoot) -> Result<CapabilityClaims, PolicyError> {
        let biscuit = self.parse(root)?;
        let mut authorizer = AuthorizerBuilder::new()
            .set_limits(limits())
            .build(&biscuit)
            .map_err(|_| PolicyError::InvalidToken)?;
        let holders = token_holders(&mut authorizer, biscuit.block_count())?;
        Ok(token_claims_with_holders(&mut authorizer, &holders)?.claims)
    }

    /// Return the token's revocation identifiers after signature verification.
    pub fn revocation_ids(&self, root: CapabilityRoot) -> Result<Vec<Vec<u8>>, PolicyError> {
        Ok(self.parse(root)?.revocation_identifiers())
    }

    /// Who issued this token and for which audience, after signature verification, whatever its
    /// age. It says what the root signed and is no authority: every action still takes
    /// [`verify_capability`].
    pub fn signed_for(&self, root: CapabilityRoot) -> Result<(String, String), PolicyError> {
        let biscuit = self.parse(root)?;
        let mut authorizer = AuthorizerBuilder::new()
            .set_limits(limits())
            .build(&biscuit)
            .map_err(|_| PolicyError::InvalidToken)?;
        Ok((
            one_authority_string(&mut authorizer, "issuer($x)")?,
            one_authority_string(&mut authorizer, "audience($x)")?,
        ))
    }

    /// Attenuate with a proof from the current holder and bind the child to an existing public
    /// session key. The caller must possess the current holder's private key; a public key or a
    /// delegate seed is never accepted as proof. Delegation is non-exclusive: proven ancestors
    /// can still present the child, subject to every child restriction. It does not revoke their
    /// parent authority; revocation identifiers are the separate revocation mechanism.
    pub fn attenuate_to(
        &self,
        root: CapabilityRoot,
        delegator: &PrivateKey,
        delegate_holder: [u8; 32],
        attenuation: &Attenuation,
        rng: &mut dyn Rng,
    ) -> Result<Self, PolicyError> {
        let biscuit = self.parse(root)?;
        let mut authorizer = biscuit
            .authorizer()
            .map_err(|_| PolicyError::InvalidToken)?;
        let current = token_holders(&mut authorizer, biscuit.block_count())?;
        let delegator_holder: [u8; 32] = delegator
            .public()
            .to_bytes()
            .try_into()
            .map_err(|_| PolicyError::InvalidToken)?;
        if !current.contains(&delegator_holder) {
            return Err(PolicyError::HolderMismatch);
        }
        let parsed = token_claims_with_holders(&mut authorizer, &current)?;
        let claims = parsed.claims;
        validate_attenuation(&claims, attenuation)?;
        let _delegate = PublicKey::from_bytes(&delegate_holder, Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        let source =
            attenuation_source(attenuation, delegate_holder, claims.expires, &claims.rights)?;
        let block = biscuit_auth::BlockBuilder::new()
            .code(source)
            .map_err(|_| PolicyError::InvalidToken)?;
        let third_party = biscuit
            .third_party_request()
            .map_err(|_| PolicyError::InvalidToken)?
            .create_block(delegator, block)
            .map_err(|_| PolicyError::InvalidToken)?;
        let child = biscuit
            .append_third_party_with_key(delegator.public(), third_party, next_key(rng)?)
            .map_err(|_| PolicyError::InvalidToken)?;
        CapabilityToken::from_bytes(child.to_vec().map_err(|_| PolicyError::InvalidToken)?)
    }
}

/// Attenuation constraints accepted by Biscuit delegation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attenuation {
    /// Restrict rights to this subset.
    pub rights: Option<BTreeSet<Right>>,
    /// Add scope strings.
    pub scopes: BTreeSet<String>,
    /// Earlier expiry.
    pub expires: Option<Timestamp>,
    /// Additional inherited constraints.
    pub constraints: BTreeSet<Constraint>,
}

/// A verified capability result used by the six-conjunct authority function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenVerification {
    /// Rights that survived all Biscuit checks.
    pub rights: BTreeSet<Right>,
    /// Scope strings carried by the token.
    pub scopes: BTreeSet<String>,
    /// Inherited constraints carried by token blocks.
    pub constraints: BTreeSet<Constraint>,
    /// Issuer fact.
    pub issuer: String,
    /// Audience fact.
    pub audience: String,
    /// Issuance time.
    pub issued_at: Timestamp,
    /// Expiry time.
    pub expires: Timestamp,
    /// The authority generation the token was minted under (§12.2).
    pub authority_generation: Generation,
    scope_groups: Vec<BTreeSet<String>>,
}

impl TokenVerification {
    /// Check all required rights and operation scope.
    pub fn allows_all(&self, required: &BTreeSet<Right>, operation: &OperationRequest) -> bool {
        required
            .iter()
            .all(|required| self.rights.iter().any(|granted| granted.covers(required)))
            && self.scopes_operation(operation)
    }

    /// Check token scope against a request.
    pub fn scopes_operation(&self, operation: &OperationRequest) -> bool {
        if self.scope_groups.is_empty() {
            scopes_allow(&self.scopes, operation)
        } else {
            self.scope_groups
                .iter()
                .all(|group| scopes_allow(group, operation))
        }
    }
}

/// Read monotone restrictions from a signature-verified token for a passive request projection (PRD §14.9).
/// This returns no authority decision: expiry, revocation freshness, holder, scope and current policy still require `verify_capability` at every execution boundary (§12.1).
pub fn capability_constraints(
    token: &CapabilityToken,
    root: CapabilityRoot,
) -> Result<BTreeSet<Constraint>, PolicyError> {
    Ok(passive_claims(token, root)?.constraints)
}

/// Effective signed lifetime including attenuation. This grants no rights.
pub fn capability_expiry(
    token: &CapabilityToken,
    root: CapabilityRoot,
) -> Result<Timestamp, PolicyError> {
    Ok(passive_claims(token, root)?.expires)
}

fn passive_claims(
    token: &CapabilityToken,
    root: CapabilityRoot,
) -> Result<CapabilityClaims, PolicyError> {
    let biscuit = token.parse(root)?;
    let mut authorizer = AuthorizerBuilder::new()
        .set_limits(limits())
        .build(&biscuit)
        .map_err(|_| PolicyError::InvalidToken)?;
    let holders = token_holders(&mut authorizer, biscuit.block_count())?;
    Ok(token_claims_with_holders(&mut authorizer, &holders)?.claims)
}

/// Verify a token at one action boundary. Time facts are injected into the authorizer; no wall
/// clock is read by this function. Any proven ancestor or delegate holder may present the token;
/// all receive the same intersected child authority, never the ancestor's broader rights.
#[allow(clippy::too_many_arguments)]
pub fn verify_capability(
    registry: &OperationRegistry,
    token: &CapabilityToken,
    root: CapabilityRoot,
    now: Timestamp,
    operation: &OperationRequest,
    audience: &str,
    holder: [u8; 32],
    revoked: &[Vec<u8>],
    revocation_as_of: Timestamp,
) -> Result<TokenVerification, PolicyError> {
    verify_capability_within(
        registry,
        token,
        root,
        now,
        operation,
        audience,
        holder,
        revoked,
        revocation_as_of,
        defaults::REVOCATION_FEED_FRESHNESS,
    )
}

/// [`verify_capability`] where `freshness` says how old the revocations may be: what the
/// deployment, or the use policy of a secret, chose within the bound of §3.9.
#[allow(clippy::too_many_arguments)]
pub fn verify_capability_within(
    registry: &OperationRegistry,
    token: &CapabilityToken,
    root: CapabilityRoot,
    now: Timestamp,
    operation: &OperationRequest,
    audience: &str,
    holder: [u8; 32],
    revoked: &[Vec<u8>],
    revocation_as_of: Timestamp,
    freshness: DurationMs,
) -> Result<TokenVerification, PolicyError> {
    Right::new(operation.op.as_str()).map_err(|_| PolicyError::InvalidOperation)?;
    let descriptor = registry.resolve(&operation.op);
    let required = operation.required_rights(&descriptor)?;
    let biscuit = token.parse(root)?;
    let ids = biscuit.revocation_identifiers();
    if ids
        .iter()
        .any(|id| revoked.iter().any(|revoked_id| revoked_id == id))
    {
        return Err(PolicyError::TokenRevoked);
    }
    if !revocation_as_of.is_fresh(now, freshness) {
        return Err(PolicyError::PolicyInputStale);
    }
    let mut params = HashMap::new();
    params.insert("now".to_owned(), Term::Date(now.as_millis() / 1_000));
    params.insert("holder".to_owned(), Term::Bytes(holder.to_vec()));
    params.insert("audience".to_owned(), Term::Str(audience.to_owned()));
    params.insert("operation".to_owned(), Term::Str(operation.op.clone()));
    let mut source = String::from(
        r#"
            time({now});
            request_holder({holder});
            request_audience({audience});
            operation({operation});
        "#,
    );
    if let Some(space) = operation.space {
        params.insert(
            "request_space".to_owned(),
            Term::Bytes(space.as_bytes().to_vec()),
        );
        source.push_str("request_space({request_space});\n");
    }
    if let Some(thread) = operation.thread {
        params.insert(
            "request_thread".to_owned(),
            Term::Bytes(thread.as_bytes().to_vec()),
        );
        source.push_str("request_thread({request_thread});\n");
    }
    if let Some(target) = operation.target {
        params.insert(
            "request_target".to_owned(),
            Term::Bytes(target.as_bytes().to_vec()),
        );
        source.push_str("request_target({request_target});\n");
    }
    params.insert(
        "request_wake".to_owned(),
        Term::Integer(wake_value(operation.wake_requested)),
    );
    source.push_str("request_wake({request_wake});\n");
    params.insert(
        "request_effect".to_owned(),
        Term::Integer(effect_value(descriptor.effect_class)),
    );
    source.push_str("request_effect({request_effect});\n");
    if let Some(budget) = &operation.budget {
        params.insert("request_budget".to_owned(), Term::Str(budget.clone()));
        source.push_str("request_budget({request_budget});\n");
    }
    source.push_str("allow if true;\n");
    let mut authorizer = AuthorizerBuilder::new()
        .code_with_params(source, params, HashMap::new())
        .map_err(|_| PolicyError::InvalidToken)?
        .set_limits(limits())
        .build(&biscuit)
        .map_err(|_| PolicyError::InvalidToken)?;
    let holders = token_holders(&mut authorizer, biscuit.block_count())?;
    let parsed = token_claims_with_holders(&mut authorizer, &holders)?;
    let claims = parsed.claims;
    if !within_bearer_ceiling(registry, claims.bearer_class, &claims.rights) {
        return Err(PolicyError::PolicyDenied);
    }
    if claims.audience != audience {
        return Err(PolicyError::PolicyDenied);
    }
    if claims.expires < now {
        return Err(PolicyError::PolicyDenied);
    }
    if claims.expires < claims.issued_at {
        return Err(PolicyError::InvalidToken);
    }
    enforce_lifetime(registry, claims.issued_at, claims.expires, &claims.rights)?;

    if !required
        .iter()
        .all(|required| claims.rights.iter().any(|granted| granted.covers(required)))
    {
        return Err(PolicyError::PolicyDenied);
    }
    // Holder discovery already charged its own bounded queries. Give the final checks
    // their own budget, independent of how many delegations preceded them.
    authorizer
        .authorize_with_limits(limits())
        .map_err(|_| PolicyError::PolicyDenied)?;

    if !holders.contains(&holder) {
        return Err(PolicyError::HolderMismatch);
    }
    let verification = TokenVerification {
        rights: claims.rights,
        scopes: claims.scopes,
        constraints: claims.constraints,
        issuer: claims.issuer,
        audience: claims.audience,
        issued_at: claims.issued_at,
        expires: claims.expires,
        authority_generation: claims.authority_generation,
        scope_groups: parsed.scope_groups,
    };
    if !verification.scopes_operation(operation)
        || !crate::authority::InheritedConstraints::new(verification.constraints.clone())
            .permits_without_member(operation, descriptor.effect_class)
    {
        return Err(PolicyError::PolicyDenied);
    }
    Ok(verification)
}

fn validate_claims(
    registry: &OperationRegistry,
    now: Timestamp,
    claims: &CapabilityClaims,
) -> Result<(), PolicyError> {
    if claims.issuer.trim().is_empty()
        || claims.audience.trim().is_empty()
        || claims.rights.is_empty()
        || claims.expires < claims.issued_at
        || claims.issued_at > now
    {
        return Err(PolicyError::InvalidToken);
    }
    if !within_bearer_ceiling(registry, claims.bearer_class, &claims.rights) {
        return Err(PolicyError::PolicyDenied);
    }
    claims
        .scopes
        .iter()
        .try_for_each(|scope| validate_scope(scope))?;
    enforce_lifetime(registry, claims.issued_at, claims.expires, &claims.rights)
}

fn validate_scope(scope: &str) -> Result<(), PolicyError> {
    let (kind, value) = scope.split_once(':').ok_or(PolicyError::InvalidToken)?;
    if value.is_empty()
        || !matches!(kind, "space" | "thread" | "op")
        || value.contains('"')
        || value.contains('\\')
    {
        return Err(PolicyError::InvalidToken);
    }
    Ok(())
}

fn scopes_allow(scopes: &BTreeSet<String>, operation: &OperationRequest) -> bool {
    if scopes.is_empty() {
        return true;
    }
    let mut spaces = BTreeSet::new();
    let mut threads = BTreeSet::new();
    let mut operations = BTreeSet::new();
    for scope in scopes {
        let Some((kind, value)) = scope.split_once(':') else {
            return false;
        };
        match kind {
            "space" => {
                spaces.insert(value);
            }
            "thread" => {
                threads.insert(value);
            }
            "op" => {
                operations.insert(value);
            }
            _ => return false,
        }
    }
    let space_string = operation.space.map(|space| space.to_string());
    let thread_string = operation.thread.map(|thread| thread.to_string());
    let space_ok = spaces.is_empty()
        || space_string
            .as_deref()
            .is_some_and(|space| spaces.contains(space));
    let thread_ok = threads.is_empty()
        || thread_string
            .as_deref()
            .is_some_and(|thread| threads.contains(thread))
        || (threads.is_empty() && space_ok);
    let op_ok = operations.is_empty()
        || operations.contains(operation.op.as_str())
        || operations.iter().any(|value| *value == "*");
    space_ok && thread_ok && op_ok
}

fn wake_value(level: WakeLevel) -> i64 {
    match level {
        WakeLevel::None => 0,
        WakeLevel::Normal => 1,
        WakeLevel::Urgent => 2,
        WakeLevel::Interrupt => 3,
    }
}

fn effect_value(effect: EffectClass) -> i64 {
    match effect {
        EffectClass::E1 => 1,
        EffectClass::E2 => 2,
        EffectClass::E3 => 3,
    }
}

/// Whether a token for `rights` has the one-hour bound of §3.9: any of them starts effects, uses
/// secrets, spends, admits or attaches.
pub fn sensitive_lifetime(registry: &OperationRegistry, rights: &BTreeSet<Right>) -> bool {
    rights
        .iter()
        .any(|right| registry.right_requires_sensitive_lifetime(right))
}

fn enforce_lifetime(
    registry: &OperationRegistry,
    issued_at: Timestamp,
    expires: Timestamp,
    rights: &BTreeSet<Right>,
) -> Result<(), PolicyError> {
    let lifetime = expires.saturating_since(issued_at);
    let max = if rights
        .iter()
        .any(|right| registry.right_requires_sensitive_lifetime(right))
    {
        defaults::CAPABILITY_TOKEN_LIFETIME
    } else {
        defaults::CAPABILITY_TOKEN_LIFETIME
            .checked_mul(24)
            .unwrap_or(defaults::CAPABILITY_TOKEN_LIFETIME)
    };
    if lifetime > max {
        let parameter = if rights
            .iter()
            .any(|right| registry.right_requires_sensitive_lifetime(right))
        {
            Param::CapabilityTokenLifetimeSensitive
        } else {
            Param::CapabilityTokenLifetime
        };
        return Err(PolicyError::BoundViolated(parameter));
    }
    Ok(())
}

fn validate_attenuation(
    claims: &CapabilityClaims,
    attenuation: &Attenuation,
) -> Result<(), PolicyError> {
    if let Some(rights) = &attenuation.rights
        && !rights.iter().all(|candidate| {
            claims
                .rights
                .iter()
                .any(|granted| contains_right(granted, candidate))
        })
    {
        return Err(PolicyError::PolicyDenied);
    }
    for scope in &attenuation.scopes {
        validate_scope(scope)?;
    }
    if let Some(expires) = attenuation.expires
        && (expires < claims.issued_at || expires > claims.expires)
    {
        return Err(PolicyError::PolicyDenied);
    }
    Ok(())
}

fn attenuation_source(
    attenuation: &Attenuation,
    holder: [u8; 32],
    parent_expiry: Timestamp,
    parent_rights: &BTreeSet<Right>,
) -> Result<String, PolicyError> {
    let mut source = format!("delegate_to({});\n", bytes_literal(&holder));
    if let Some(rights) = &attenuation.rights {
        for right in rights {
            parent_rights
                .iter()
                .find(|candidate| contains_right(candidate, right))
                .ok_or(PolicyError::PolicyDenied)?;
            source.push_str(&format!(
                "attenuation_right(\"{}\");\n",
                escape(right.as_str())
            ));
        }
    }
    for scope in &attenuation.scopes {
        source.push_str(&format!("scope(\"{}\");\n", escape(scope)));
    }
    if let Some(expires) = attenuation.expires {
        if expires > parent_expiry {
            return Err(PolicyError::PolicyDenied);
        }
        source.push_str(&format!(
            "attenuation_expires(\"{}\");\n",
            expires.as_millis() / 1_000
        ));
    }
    for constraint in &attenuation.constraints {
        source.push_str(&format!(
            "constraint(\"{}\");\n",
            escape(&constraint_text(constraint))
        ));
    }
    Ok(source)
}

struct ParsedToken {
    claims: CapabilityClaims,
    scope_groups: Vec<BTreeSet<String>>,
}

fn token_claims_with_holders(
    authorizer: &mut Authorizer,
    proven_holders: &BTreeSet<[u8; 32]>,
) -> Result<ParsedToken, PolicyError> {
    let issuer = one_authority_string(authorizer, "issuer($x)")?;
    let audience = one_authority_string(authorizer, "audience($x)")?;
    let holder = one_authority_bytes(authorizer, "holder($x)")?;
    let holder: [u8; 32] = holder.try_into().map_err(|_| PolicyError::InvalidToken)?;
    let issued = one_authority_date(authorizer, "issued_at($x)")?;
    let authority_expiry = one_authority_date(authorizer, "expires($x)")?;

    let mut right_groups = vec![parse_rights(query_authority_strings(
        authorizer,
        "right($x)",
    )?)?];
    let mut scope_groups = Vec::new();
    let authority_scopes = query_authority_strings(authorizer, "scope($x)")?
        .into_iter()
        .collect::<BTreeSet<_>>();
    if !authority_scopes.is_empty() {
        scope_groups.push(authority_scopes);
    }
    let mut constraints =
        parse_constraints(query_authority_strings(authorizer, "constraint($x)")?)?;
    let mut expires = authority_expiry;
    for holder_key in proven_holders {
        let rights = parse_rights(query_scoped_strings(
            authorizer,
            "attenuation_right($x)",
            holder_key,
        )?)?;
        if !rights.is_empty() {
            right_groups.push(rights);
        }
        let scopes = query_scoped_strings(authorizer, "scope($x)", holder_key)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        if !scopes.is_empty() {
            scope_groups.push(scopes);
        }
        constraints.extend(parse_constraints(query_scoped_strings(
            authorizer,
            "constraint($x)",
            holder_key,
        )?)?);
        let expiry_values =
            query_scoped_strings(authorizer, "attenuation_expires($x)", holder_key)?;
        for candidate in expiry_values {
            let seconds = candidate
                .parse::<u64>()
                .map_err(|_| PolicyError::InvalidToken)?;
            expires = expires.min(Timestamp::from_millis(seconds.saturating_mul(1_000)));
        }
    }
    let rights = intersect_right_groups(&right_groups)?;
    let scopes = scope_groups.iter().flatten().cloned().collect();
    let bearer_class = query_authority_strings(authorizer, "bearer($x)")?
        .into_iter()
        .map(|value| match value.as_str() {
            "link" => Ok(BearerClass::Link),
            "gateway" => Ok(BearerClass::Gateway),
            _ => Err(PolicyError::InvalidToken),
        })
        .next()
        .transpose()?;
    let authority_generation =
        match query_authority_integers(authorizer, "authority_generation($x)")?.as_slice() {
            [] => first_generation(),
            [generation] if *generation > 1 => {
                Generation(u64::try_from(*generation).map_err(|_| PolicyError::InvalidToken)?)
            }
            _ => return Err(PolicyError::InvalidToken),
        };
    Ok(ParsedToken {
        claims: CapabilityClaims {
            issuer,
            audience,
            holder,
            rights,
            scopes,
            issued_at: issued,
            expires,
            constraints,
            bearer_class,
            authority_generation,
        },
        scope_groups,
    })
}

fn parse_rights(values: Vec<String>) -> Result<BTreeSet<Right>, PolicyError> {
    values
        .into_iter()
        .map(Right::new)
        .collect::<Result<BTreeSet<_>, _>>()
}

fn parse_constraints(values: Vec<String>) -> Result<BTreeSet<Constraint>, PolicyError> {
    values
        .into_iter()
        .map(|value| parse_constraint(&value))
        .collect::<Result<BTreeSet<_>, _>>()
}

// Grant containment is directional. A parameterized grant can satisfy a bare operation
// requirement, but it cannot delegate the whole namespace back to another holder.
fn contains_right(parent: &Right, child: &Right) -> bool {
    parent == child
        || parent
            .as_str()
            .strip_suffix(":*")
            .is_some_and(|prefix| child.as_str().starts_with(&format!("{prefix}:")))
        || (!parent.as_str().contains('*')
            && child.as_str().starts_with(&format!("{}:", parent.as_str())))
}

fn intersect_right_groups(groups: &[BTreeSet<Right>]) -> Result<BTreeSet<Right>, PolicyError> {
    let Some((first, rest)) = groups.split_first() else {
        return Err(PolicyError::InvalidToken);
    };
    if first.is_empty() {
        return Err(PolicyError::InvalidToken);
    }
    let mut effective = first.clone();
    for group in rest {
        let mut intersection = BTreeSet::new();
        for parent in &effective {
            for candidate in group {
                if contains_right(parent, candidate) {
                    intersection.insert(candidate.clone());
                } else if contains_right(candidate, parent) {
                    intersection.insert(parent.clone());
                }
            }
        }
        if intersection.is_empty() {
            return Err(PolicyError::PolicyDenied);
        }
        effective = intersection;
    }
    Ok(effective)
}

/// Whether a token of this class may carry `rights` at all (§13.5, §17.4). The issuer and every
/// checker apply it, because a remote issuer can skip ours.
fn within_bearer_ceiling(
    registry: &OperationRegistry,
    class: Option<BearerClass>,
    rights: &BTreeSet<Right>,
) -> bool {
    match class {
        None => true,
        Some(BearerClass::Link) => crate::links::link_grants_allowed(registry, rights),
        Some(BearerClass::Gateway) => crate::links::gateway_bearer_allowed(registry, rights),
    }
}

fn token_holders(
    authorizer: &mut Authorizer,
    block_count: usize,
) -> Result<BTreeSet<[u8; 32]>, PolicyError> {
    let holder_facts = query_authority_bytes(authorizer, "holder($x)")?;
    let mut proven = holder_facts
        .into_iter()
        .filter_map(|bytes| bytes.try_into().ok())
        .collect::<BTreeSet<[u8; 32]>>();
    if proven.is_empty() {
        return Err(PolicyError::InvalidToken);
    }

    // A delegate fact is meaningful only when it came from a block signed by a holder already
    // proven. Re-evaluate this fixed point with Biscuit's signer scopes; merely appearing as a
    // block key or as an external signer is not proof of possession of the current holder key.
    for _ in 0..=block_count {
        let delegates = query_trusted_bytes(authorizer, "delegate_to($x)", &proven)?;
        let before = proven.len();
        proven.extend(
            delegates
                .into_iter()
                .filter_map(|bytes| <Vec<u8> as TryInto<[u8; 32]>>::try_into(bytes).ok()),
        );
        if proven.len() > block_count.saturating_add(1) {
            return Err(PolicyError::InvalidToken);
        }
        if proven.len() == before {
            break;
        }
    }
    Ok(proven)
}

fn one_authority_string(
    authorizer: &mut Authorizer,
    predicate: &str,
) -> Result<String, PolicyError> {
    query_authority_strings(authorizer, predicate)?
        .into_iter()
        .next()
        .ok_or(PolicyError::InvalidToken)
}

fn one_authority_bytes(
    authorizer: &mut Authorizer,
    predicate: &str,
) -> Result<Vec<u8>, PolicyError> {
    query_authority_bytes(authorizer, predicate)?
        .into_iter()
        .next()
        .ok_or(PolicyError::InvalidToken)
}

fn one_authority_date(
    authorizer: &mut Authorizer,
    predicate: &str,
) -> Result<Timestamp, PolicyError> {
    query_authority_dates(authorizer, predicate)?
        .into_iter()
        .next()
        .ok_or(PolicyError::InvalidToken)
}

fn query_authority_strings(
    authorizer: &mut Authorizer,
    predicate: &str,
) -> Result<Vec<String>, PolicyError> {
    let rule: Rule = format!("x($x) <- {predicate} trusting authority")
        .parse()
        .map_err(|_| PolicyError::InvalidToken)?;
    authorizer
        .query_with_limits(rule, limits())
        .map(|facts: Vec<(String,)>| facts.into_iter().map(|(value,)| value).collect())
        .map_err(|_| PolicyError::InvalidToken)
}

fn query_authority_bytes(
    authorizer: &mut Authorizer,
    predicate: &str,
) -> Result<Vec<Vec<u8>>, PolicyError> {
    let rule: Rule = format!("x($x) <- {predicate} trusting authority")
        .parse()
        .map_err(|_| PolicyError::InvalidToken)?;
    authorizer
        .query_with_limits(rule, limits())
        .map(|facts: Vec<(Vec<u8>,)>| facts.into_iter().map(|(value,)| value).collect())
        .map_err(|_| PolicyError::InvalidToken)
}

fn query_authority_integers(
    authorizer: &mut Authorizer,
    predicate: &str,
) -> Result<Vec<i64>, PolicyError> {
    let rule: Rule = format!("x($x) <- {predicate} trusting authority")
        .parse()
        .map_err(|_| PolicyError::InvalidToken)?;
    authorizer
        .query_with_limits(rule, limits())
        .map(|facts: Vec<(i64,)>| facts.into_iter().map(|(value,)| value).collect())
        .map_err(|_| PolicyError::InvalidToken)
}

fn query_authority_dates(
    authorizer: &mut Authorizer,
    predicate: &str,
) -> Result<Vec<Timestamp>, PolicyError> {
    let rule: Rule = format!("x($x) <- {predicate} trusting authority")
        .parse()
        .map_err(|_| PolicyError::InvalidToken)?;
    authorizer
        .query_with_limits(rule, limits())
        .map(|facts: Vec<(std::time::SystemTime,)>| {
            facts
                .into_iter()
                .map(|(value,)| {
                    value
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|duration| {
                            Timestamp::from_millis(duration.as_secs().saturating_mul(1_000))
                        })
                        .map_err(|_| PolicyError::InvalidToken)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|_| PolicyError::InvalidToken)?
}

fn query_scoped_strings(
    authorizer: &mut Authorizer,
    predicate: &str,
    holder: &[u8; 32],
) -> Result<Vec<String>, PolicyError> {
    let rule = trusted_rule_for_holder(predicate, holder)?;
    authorizer
        .query_with_limits(rule, limits())
        .map(|facts: Vec<(String,)>| facts.into_iter().map(|(value,)| value).collect())
        .map_err(|_| PolicyError::InvalidToken)
}

fn query_trusted_bytes(
    authorizer: &mut Authorizer,
    predicate: &str,
    holders: &BTreeSet<[u8; 32]>,
) -> Result<Vec<Vec<u8>>, PolicyError> {
    let rule = trusted_rule(predicate, holders)?;
    authorizer
        .query_with_limits(rule, limits())
        .map(|facts: Vec<(Vec<u8>,)>| facts.into_iter().map(|(value,)| value).collect())
        .map_err(|_| PolicyError::InvalidToken)
}

fn trusted_rule(predicate: &str, holders: &BTreeSet<[u8; 32]>) -> Result<Rule, PolicyError> {
    let mut source = format!("x($x) <- {predicate} trusting authority");
    for index in 0..holders.len() {
        source.push_str(&format!(", {{k{index}}}"));
    }
    let mut rule: Rule = source.parse().map_err(|_| PolicyError::InvalidToken)?;
    for (index, holder) in holders.iter().enumerate() {
        let key = PublicKey::from_bytes(holder, Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        rule.set_scope(&format!("k{index}"), key)
            .map_err(|_| PolicyError::InvalidToken)?;
    }
    Ok(rule)
}

fn trusted_rule_for_holder(predicate: &str, holder: &[u8; 32]) -> Result<Rule, PolicyError> {
    let source = format!("x($x) <- {predicate} trusting {{holder}}");
    let mut rule: Rule = source.parse().map_err(|_| PolicyError::InvalidToken)?;
    let key =
        PublicKey::from_bytes(holder, Algorithm::Ed25519).map_err(|_| PolicyError::InvalidToken)?;
    rule.set_scope("holder", key)
        .map_err(|_| PolicyError::InvalidToken)?;
    Ok(rule)
}

fn constraint_text(constraint: &Constraint) -> String {
    match constraint {
        Constraint::Space(space) => format!("space:{space}"),
        Constraint::Thread(space, thread) => format!("thread:{space}:{thread}"),
        Constraint::Operation(operation) => format!("operation:{operation}"),
        Constraint::Target(target) => format!("target:{target}"),
        Constraint::WakeCeiling(level) => format!("wake:{level}"),
        Constraint::MinimumEnforcement(class) => format!("enforcement:{class}"),
        Constraint::MinimumControllerSeparation(class) => format!("controller:{class}"),
        Constraint::RateLimit { maximum, window } => {
            format!("rate:{maximum}:{}", window.as_millis())
        }
        Constraint::NoExternalEffects => "no-external-effects".to_owned(),
        Constraint::Named(name) => format!("named:{name}"),
        Constraint::WakeBudgetOver { maximum, window } => {
            format!("wake-over:{maximum}:{}", window.as_millis())
        }
        Constraint::WakeBudget(maximum) => format!("wake-budget:{maximum}"),
        Constraint::WakeTargets(targets) => format!(
            "wake-targets:{}",
            targets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn parse_constraint(value: &str) -> Result<Constraint, PolicyError> {
    if let Some(rate) = value.strip_prefix("rate:") {
        let (maximum, window) = rate.split_once(':').ok_or(PolicyError::InvalidToken)?;
        let maximum = maximum
            .parse::<u64>()
            .map_err(|_| PolicyError::InvalidToken)?;
        let window = window
            .parse::<u64>()
            .map_err(|_| PolicyError::InvalidToken)?;
        if maximum == 0 || window == 0 {
            return Err(PolicyError::InvalidToken);
        }
        return Ok(Constraint::RateLimit {
            maximum,
            window: rtk_types::DurationMs::from_millis(window),
        });
    }
    if let Some(value) = value.strip_prefix("operation:") {
        return Ok(Constraint::Operation(value.to_owned()));
    }
    if let Some(value) = value.strip_prefix("space:") {
        return value
            .parse()
            .map(Constraint::Space)
            .map_err(|_| PolicyError::InvalidToken);
    }
    if let Some(value) = value.strip_prefix("thread:") {
        let (space, thread) = value.split_once(':').ok_or(PolicyError::InvalidToken)?;
        return Ok(Constraint::Thread(
            space.parse().map_err(|_| PolicyError::InvalidToken)?,
            thread.parse().map_err(|_| PolicyError::InvalidToken)?,
        ));
    }
    if let Some(value) = value.strip_prefix("target:") {
        return value
            .parse()
            .map(Constraint::Target)
            .map_err(|_| PolicyError::InvalidToken);
    }
    if let Some(value) = value.strip_prefix("wake-over:") {
        let (maximum, window) = value.split_once(':').ok_or(PolicyError::InvalidToken)?;
        let maximum = maximum.parse().map_err(|_| PolicyError::InvalidToken)?;
        let millis = window.parse().map_err(|_| PolicyError::InvalidToken)?;
        if millis == 0 {
            return Err(PolicyError::InvalidToken);
        }
        return Ok(Constraint::WakeBudgetOver {
            maximum,
            window: rtk_types::DurationMs::from_millis(millis),
        });
    }
    if let Some(value) = value.strip_prefix("wake-budget:") {
        return value
            .parse()
            .map(Constraint::WakeBudget)
            .map_err(|_| PolicyError::InvalidToken);
    }
    if let Some(value) = value.strip_prefix("wake-targets:") {
        let mut targets = BTreeSet::new();
        if !value.is_empty() {
            for target in value.split(',') {
                if !targets.insert(target.parse().map_err(|_| PolicyError::InvalidToken)?) {
                    return Err(PolicyError::InvalidToken);
                }
            }
        }
        return Ok(Constraint::WakeTargets(targets));
    }
    if let Some(value) = value.strip_prefix("wake:") {
        return value
            .parse()
            .map(Constraint::WakeCeiling)
            .map_err(|_| PolicyError::InvalidToken);
    }
    if let Some(value) = value.strip_prefix("enforcement:") {
        return value
            .parse()
            .map(Constraint::MinimumEnforcement)
            .map_err(|_| PolicyError::InvalidToken);
    }
    if let Some(value) = value.strip_prefix("controller:") {
        return value
            .parse()
            .map(Constraint::MinimumControllerSeparation)
            .map_err(|_| PolicyError::InvalidToken);
    }
    if let Some(value) = value.strip_prefix("named:") {
        return Ok(Constraint::Named(value.to_owned()));
    }
    if value == "no-external-effects" {
        return Ok(Constraint::NoExternalEffects);
    }
    Err(PolicyError::InvalidToken)
}

fn bytes_literal(bytes: &[u8; 32]) -> String {
    let mut text = String::from("hex:");
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn next_key(rng: &mut dyn Rng) -> Result<PrivateKey, PolicyError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(seed.as_mut());
    PrivateKey::from_bytes(seed.as_ref(), Algorithm::Ed25519).map_err(|_| PolicyError::InvalidToken)
}

fn limits() -> AuthorizerLimits {
    AuthorizerLimits {
        max_facts: MAX_FACTS,
        max_iterations: MAX_ITERATIONS,
        max_time: MAX_TIME,
        max_steps: MAX_STEPS,
    }
}
