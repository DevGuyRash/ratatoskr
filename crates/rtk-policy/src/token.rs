//! The only Biscuit integration point in the crate.
//!
//! Biscuit is deliberately hidden behind the types in this module. Callers receive an opaque,
//! zeroizing token and a deterministic verification result; they never build Datalog or call
//! `Authorizer` directly. All time and randomness enter through function arguments.

use crate::authority::{Constraint, OperationRequest, Right};
use crate::error::PolicyError;
use biscuit_auth::builder::{Algorithm, Term};
use biscuit_auth::datalog::SymbolTable;
use biscuit_auth::{AuthorizerBuilder, AuthorizerLimits, Biscuit, KeyPair, PrivateKey, PublicKey};
use rtk_crypto::Rng;
use rtk_types::{Param, Timestamp, defaults};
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
}

/// An issuer key. The private seed is zeroized and never formatted or serialized.
pub struct CapabilityIssuer {
    seed: Zeroizing<[u8; 32]>,
}

impl CapabilityIssuer {
    /// Construct an issuer from a key-store seed.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            seed: Zeroizing::new(bytes),
        }
    }

    /// Derive the corresponding public verification key.
    pub fn root(&self) -> Result<CapabilityRoot, PolicyError> {
        let key = PrivateKey::from_bytes(self.seed.as_ref(), Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        let pair = KeyPair::from(&key);
        Ok(CapabilityRoot(
            pair.public()
                .to_bytes()
                .try_into()
                .map_err(|_| PolicyError::InvalidToken)?,
        ))
    }

    /// Mint a holder-bound token using the caller's injected RNG.
    pub fn mint(
        &self,
        now: Timestamp,
        claims: &CapabilityClaims,
        rng: &mut dyn Rng,
    ) -> Result<CapabilityToken, PolicyError> {
        validate_claims(now, claims)?;
        let private = PrivateKey::from_bytes(self.seed.as_ref(), Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        let root = KeyPair::from(&private);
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
        let builder = biscuit_auth::Biscuit::builder()
            .code_with_params(source, params, HashMap::new())
            .map_err(|_| PolicyError::InvalidToken)?;
        let mut rng_ref = rng;
        let biscuit = builder
            .build_with_rng(&root, SymbolTable::default(), &mut rng_ref)
            .map_err(|_| PolicyError::InvalidToken)?;
        let bytes = biscuit.to_vec().map_err(|_| PolicyError::InvalidToken)?;
        CapabilityToken::from_bytes(bytes)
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
        }
    }

    /// Whether any right needs the one-hour lifetime ceiling.
    pub fn sensitive(&self) -> bool {
        self.rights
            .iter()
            .any(Right::requires_sensitive_token_lifetime)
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

    /// Number of bytes, without exposing them.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the token is empty (always false for a constructed token).
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn parse(&self, root: CapabilityRoot) -> Result<Biscuit, PolicyError> {
        let public = PublicKey::from_bytes(root.as_bytes(), Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        Biscuit::from(self.bytes.as_slice(), public).map_err(|_| PolicyError::InvalidToken)
    }

    /// Return the token's revocation identifiers after signature verification.
    pub fn revocation_ids(&self, root: CapabilityRoot) -> Result<Vec<Vec<u8>>, PolicyError> {
        Ok(self.parse(root)?.revocation_identifiers())
    }

    /// Attenuate a token and bind the result to a newly generated holder key. The returned holder
    /// secret is zeroizing and must be handed to the delegate/session that will present it.
    pub fn attenuate(
        &self,
        root: CapabilityRoot,
        delegator_holder: [u8; 32],
        attenuation: &Attenuation,
        rng: &mut dyn Rng,
    ) -> Result<DelegatedCapability, PolicyError> {
        let biscuit = self.parse(root)?;
        let current = token_holders(&biscuit)?;
        if !current.contains(&delegator_holder) {
            return Err(PolicyError::HolderMismatch);
        }
        let claims = token_claims(&biscuit)?;
        validate_attenuation(&claims, attenuation)?;
        let mut rng_ref = rng;
        let keypair = KeyPair::new_with_rng(Algorithm::Ed25519, &mut rng_ref);
        let holder: [u8; 32] = keypair
            .public()
            .to_bytes()
            .try_into()
            .map_err(|_| PolicyError::InvalidToken)?;
        let source = attenuation_source(attenuation, holder, claims.expires)?;
        let block = biscuit_auth::BlockBuilder::new()
            .code(source)
            .map_err(|_| PolicyError::InvalidToken)?;
        let third_party = biscuit
            .third_party_request()
            .map_err(|_| PolicyError::InvalidToken)?
            .create_block(&keypair.private(), block)
            .map_err(|_| PolicyError::InvalidToken)?;
        let next_keypair = KeyPair::new_with_rng(Algorithm::Ed25519, &mut rng_ref);
        let child = biscuit
            .append_third_party_with_keypair(keypair.public(), third_party, next_keypair)
            .map_err(|_| PolicyError::InvalidToken)?;
        let bytes = child.to_vec().map_err(|_| PolicyError::InvalidToken)?;
        Ok(DelegatedCapability {
            token: CapabilityToken::from_bytes(bytes)?,
            holder: Zeroizing::new(holder),
        })
    }

    /// Attenuate using a caller-supplied delegate seed. This is useful when the session key was
    /// created by the endpoint rather than by the delegating process.
    pub fn attenuate_to(
        &self,
        root: CapabilityRoot,
        delegator_holder: [u8; 32],
        delegate_seed: [u8; 32],
        attenuation: &Attenuation,
    ) -> Result<Self, PolicyError> {
        let biscuit = self.parse(root)?;
        let current = token_holders(&biscuit)?;
        if !current.contains(&delegator_holder) {
            return Err(PolicyError::HolderMismatch);
        }
        let claims = token_claims(&biscuit)?;
        validate_attenuation(&claims, attenuation)?;
        let private = PrivateKey::from_bytes(&delegate_seed, Algorithm::Ed25519)
            .map_err(|_| PolicyError::InvalidToken)?;
        let keypair = KeyPair::from(&private);
        let holder: [u8; 32] = keypair
            .public()
            .to_bytes()
            .try_into()
            .map_err(|_| PolicyError::InvalidToken)?;
        let source = attenuation_source(attenuation, holder, claims.expires)?;
        let block = biscuit_auth::BlockBuilder::new()
            .code(source)
            .map_err(|_| PolicyError::InvalidToken)?;
        let third_party = biscuit
            .third_party_request()
            .map_err(|_| PolicyError::InvalidToken)?
            .create_block(&keypair.private(), block)
            .map_err(|_| PolicyError::InvalidToken)?;
        let next_keypair = KeyPair::from(&keypair.private());
        let child = biscuit
            .append_third_party_with_keypair(keypair.public(), third_party, next_keypair)
            .map_err(|_| PolicyError::InvalidToken)?;
        CapabilityToken::from_bytes(child.to_vec().map_err(|_| PolicyError::InvalidToken)?)
    }
}

impl Clone for CapabilityToken {
    fn clone(&self) -> Self {
        Self {
            bytes: Zeroizing::new(self.bytes.to_vec()),
        }
    }
}

impl PartialEq for CapabilityToken {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.as_slice() == other.bytes.as_slice()
    }
}

impl Eq for CapabilityToken {}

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

/// Result of generated-key attenuation.
pub struct DelegatedCapability {
    /// The attenuated token.
    pub token: CapabilityToken,
    holder: Zeroizing<[u8; 32]>,
}

impl DelegatedCapability {
    /// The holder's public session key. The endpoint keeps the corresponding private session
    /// material in its own session layer.
    pub fn holder_public(&self) -> Result<[u8; 32], PolicyError> {
        Ok(*self.holder)
    }

    /// Consume the result and return the token while keeping the holder secret private.
    pub fn into_token(self) -> CapabilityToken {
        self.token
    }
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
}

impl TokenVerification {
    /// Check all required rights and operation scope.
    pub fn allows_all(&self, required: &BTreeSet<Right>, operation: &OperationRequest) -> bool {
        required.is_subset(&self.rights) && self.scopes_operation(operation)
    }

    /// Check token scope against a request.
    pub fn scopes_operation(&self, operation: &OperationRequest) -> bool {
        let space_ok = operation.space.is_none_or(|space| {
            let text = format!("space:{space}");
            self.scopes.is_empty() || self.scopes.contains(&text)
        });
        let thread_ok = operation.thread.is_none_or(|thread| {
            let text = format!("thread:{thread}");
            self.scopes.is_empty() || self.scopes.contains(&text)
        });
        let op_ok = self
            .scopes
            .iter()
            .all(|scope| !scope.starts_with("op:") || *scope == format!("op:{}", operation.op));
        space_ok && thread_ok && op_ok
    }
}

/// Verify a token at one action boundary. Time facts are injected into the authorizer; no wall
/// clock is read by this function.
pub fn verify_capability(
    token: &CapabilityToken,
    root: CapabilityRoot,
    now: Timestamp,
    operation: &OperationRequest,
    audience: &str,
    holder: [u8; 32],
    revoked: &[Vec<u8>],
) -> Result<TokenVerification, PolicyError> {
    let biscuit = token.parse(root)?;
    let ids = biscuit.revocation_identifiers();
    if ids
        .iter()
        .any(|id| revoked.iter().any(|revoked_id| revoked_id == id))
    {
        return Err(PolicyError::TokenRevoked);
    }
    let claims = token_claims(&biscuit)?;
    if claims.audience != audience {
        return Err(PolicyError::PolicyDenied);
    }
    if claims.expires < now {
        return Err(PolicyError::PolicyDenied);
    }
    if claims.expires < claims.issued_at {
        return Err(PolicyError::InvalidToken);
    }
    enforce_lifetime(claims.issued_at, claims.expires, &claims.rights)?;

    let mut params = HashMap::new();
    params.insert("now".to_owned(), Term::Date(now.as_millis() / 1_000));
    params.insert("holder".to_owned(), Term::Bytes(holder.to_vec()));
    params.insert("audience".to_owned(), Term::Str(audience.to_owned()));
    params.insert("operation".to_owned(), Term::Str(operation.op.clone()));
    let mut authorizer = AuthorizerBuilder::new()
        .code_with_params(
            r#"
                time({now});
                request_holder({holder});
                request_audience({audience});
                operation({operation});
                allow if right($o), operation($o);
            "#,
            params,
            HashMap::new(),
        )
        .map_err(|_| PolicyError::InvalidToken)?
        .set_limits(biscuit_auth::AuthorizerLimits {
            max_facts: MAX_FACTS,
            max_iterations: MAX_ITERATIONS,
            max_time: MAX_TIME,
        })
        .build(&biscuit)
        .map_err(|_| PolicyError::InvalidToken)?;
    authorizer
        .authorize()
        .map_err(|_| PolicyError::PolicyDenied)?;

    let holders = token_holders(&biscuit)?;
    if !holders.contains(&holder) {
        return Err(PolicyError::HolderMismatch);
    }
    if !claims.rights.contains(&Right::from(operation.op.as_str()))
        && !claims
            .rights
            .contains(&Right::from(format!("op:{}", operation.op)))
    {
        return Err(PolicyError::PolicyDenied);
    }
    let verification = TokenVerification {
        rights: claims.rights,
        scopes: claims.scopes,
        constraints: claims.constraints,
        issuer: claims.issuer,
        audience: claims.audience,
        issued_at: claims.issued_at,
        expires: claims.expires,
    };
    if !verification.scopes_operation(operation) {
        return Err(PolicyError::PolicyDenied);
    }
    Ok(verification)
}

fn validate_claims(now: Timestamp, claims: &CapabilityClaims) -> Result<(), PolicyError> {
    if claims.issuer.trim().is_empty()
        || claims.audience.trim().is_empty()
        || claims.rights.is_empty()
        || claims.expires < claims.issued_at
        || claims.issued_at > now
    {
        return Err(PolicyError::InvalidToken);
    }
    enforce_lifetime(claims.issued_at, claims.expires, &claims.rights)
}

fn enforce_lifetime(
    issued_at: Timestamp,
    expires: Timestamp,
    rights: &BTreeSet<Right>,
) -> Result<(), PolicyError> {
    let lifetime = expires.saturating_since(issued_at);
    let max = if rights.iter().any(Right::requires_sensitive_token_lifetime) {
        defaults::CAPABILITY_TOKEN_LIFETIME
    } else {
        defaults::CAPABILITY_TOKEN_LIFETIME
            .checked_mul(24)
            .unwrap_or(defaults::CAPABILITY_TOKEN_LIFETIME)
    };
    if lifetime > max {
        let parameter = if rights.iter().any(Right::requires_sensitive_token_lifetime) {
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
    if let Some(rights) = &attenuation.rights {
        if !rights.is_subset(&claims.rights) {
            return Err(PolicyError::PolicyDenied);
        }
        enforce_lifetime(
            claims.issued_at,
            attenuation.expires.unwrap_or(claims.expires),
            rights,
        )?;
    }
    if attenuation
        .scopes
        .iter()
        .any(|scope| !claims.scopes.is_empty() && !claims.scopes.contains(scope))
    {
        return Err(PolicyError::PolicyDenied);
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
) -> Result<String, PolicyError> {
    let mut source = format!("delegate_to({});\n", bytes_literal(&holder));
    if let Some(rights) = &attenuation.rights {
        let set = rights
            .iter()
            .map(|right| format!("\"{}\"", escape(right.as_str())))
            .collect::<Vec<_>>()
            .join(", ");
        source.push_str(&format!(
            "check if operation($o), {{{set}}}.contains($o);\n"
        ));
    }
    if !attenuation.scopes.is_empty() {
        for scope in &attenuation.scopes {
            source.push_str(&format!("allowed_scope(\"{}\");\n", escape(scope)));
        }
        source.push_str("check if request_scope($s), allowed_scope($s);\n");
    }
    if let Some(expires) = attenuation.expires {
        if expires > parent_expiry {
            return Err(PolicyError::PolicyDenied);
        }
        source.push_str(&format!(
            "check if time($t), $t <= {};\n",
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

fn token_claims(biscuit: &Biscuit) -> Result<CapabilityClaims, PolicyError> {
    let mut authorizer = biscuit
        .authorizer()
        .map_err(|_| PolicyError::InvalidToken)?;
    let issuer: Vec<(String,)> = authorizer
        .query_with_limits("x($x) <- issuer($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let audience: Vec<(String,)> = authorizer
        .query_with_limits("x($x) <- audience($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let holders: Vec<(Vec<u8>,)> = authorizer
        .query_with_limits("x($x) <- holder($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let issued: Vec<(std::time::SystemTime,)> = authorizer
        .query_with_limits("x($x) <- issued_at($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let expires: Vec<(std::time::SystemTime,)> = authorizer
        .query_with_limits("x($x) <- expires($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let issuer = issuer
        .into_iter()
        .map(|v| v.0)
        .next()
        .ok_or(PolicyError::InvalidToken)?;
    let audience = audience
        .into_iter()
        .map(|v| v.0)
        .next()
        .ok_or(PolicyError::InvalidToken)?;
    let holder = holders
        .into_iter()
        .map(|v| v.0)
        .next()
        .ok_or(PolicyError::InvalidToken)?;
    let holder: [u8; 32] = holder.try_into().map_err(|_| PolicyError::InvalidToken)?;
    let issued = issued
        .into_iter()
        .map(|v| v.0)
        .next()
        .ok_or(PolicyError::InvalidToken)?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| PolicyError::InvalidToken)?
        .as_secs();
    let expires = expires
        .into_iter()
        .map(|v| v.0)
        .next()
        .ok_or(PolicyError::InvalidToken)?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| PolicyError::InvalidToken)?
        .as_secs();
    let rights_facts: Vec<(String,)> = authorizer
        .query_with_limits("x($x) <- right($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let rights = rights_facts
        .into_iter()
        .map(|v| Right::new(v.0))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let scope_facts: Vec<(String,)> = authorizer
        .query_with_limits("x($x) <- scope($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let scopes = scope_facts.into_iter().map(|v| v.0).collect();
    let constraint_facts: Vec<(String,)> = authorizer
        .query_with_limits("x($x) <- constraint($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    let constraints = constraint_facts
        .into_iter()
        .map(|v| parse_constraint(&v.0))
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(CapabilityClaims {
        issuer,
        audience,
        holder,
        rights,
        scopes,
        issued_at: Timestamp::from_millis(issued.saturating_mul(1_000)),
        expires: Timestamp::from_millis(expires.saturating_mul(1_000)),
        constraints,
    })
}

fn token_holders(biscuit: &Biscuit) -> Result<BTreeSet<[u8; 32]>, PolicyError> {
    let mut authorizer = biscuit
        .authorizer()
        .map_err(|_| PolicyError::InvalidToken)?;
    let mut result = BTreeSet::new();
    let holder_facts: Vec<(Vec<u8>,)> = authorizer
        .query_with_limits("x($x) <- holder($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    for (bytes,) in holder_facts {
        if let Ok(bytes) = bytes.try_into() {
            result.insert(bytes);
        }
    }
    let delegate_facts: Vec<(Vec<u8>,)> = authorizer
        .query_with_limits("x($x) <- delegate_to($x)", limits())
        .map_err(|_| PolicyError::InvalidToken)?;
    for (bytes,) in delegate_facts {
        if let Ok(bytes) = bytes.try_into() {
            result.insert(bytes);
        }
    }
    for index in 0..biscuit.block_count() {
        let keys = biscuit
            .block_public_keys(index)
            .map_err(|_| PolicyError::InvalidToken)?
            .into_inner();
        for key in keys {
            if let Ok(bytes) = key.to_bytes().try_into() {
                result.insert(bytes);
            }
        }
    }
    for key in biscuit.external_public_keys().into_iter().flatten() {
        if let Ok(bytes) = key.to_bytes().try_into() {
            result.insert(bytes);
        }
    }
    Ok(result)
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
        Constraint::NoExternalEffects => "no-external-effects".to_owned(),
        Constraint::Named(name) => format!("named:{name}"),
    }
}

fn parse_constraint(value: &str) -> Result<Constraint, PolicyError> {
    if let Some(value) = value.strip_prefix("operation:") {
        return Ok(Constraint::Operation(value.to_owned()));
    }
    if let Some(value) = value.strip_prefix("named:") {
        return Ok(Constraint::Named(value.to_owned()));
    }
    if value == "no-external-effects" {
        return Ok(Constraint::NoExternalEffects);
    }
    Ok(Constraint::Named(value.to_owned()))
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

fn limits() -> AuthorizerLimits {
    AuthorizerLimits {
        max_facts: MAX_FACTS,
        max_iterations: MAX_ITERATIONS,
        max_time: MAX_TIME,
    }
}
