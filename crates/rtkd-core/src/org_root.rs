//! An org's root key on the machine that holds it (PRD §4.1, §18.6): the offline half of making a
//! root, certifying the identity authority under it, and changing or giving up the root.
//!
//! Nothing here connects to anything. Each step reads text a person carried over, shows what it
//! is about to sign, signs once the shown code is typed back, and prints what to carry on:
//!
//! 1. [`create`] makes the root, or one signer's key, in an encrypted key directory of its own.
//! 2. [`certify`] signs the authority's first configuration and the anchor every broker and
//!    client pins, with the signers a later rotation needs.
//! 3. [`rotate`] makes the next root and signs the change with the old one; each signer adds a
//!    signature with [`cosign`] until the threshold is met. The statement then goes to any member's
//!    daemon (`rtk org-root apply`), which gives it to the broker and to the spaces it is in, and
//!    [`install`] gives the authority its configuration under the new root.
//! 4. [`renew`] certifies the authority for another year under the same root, which every member and
//!    broker goes on trusting; [`install`] gives it to the authority and its broker.
//! 5. [`compromise`] declares a stolen root. Everyone who learns of it holds the org's admissions
//!    `stale` until they pin another. [`replace`] makes that other root without a word from the
//!    stolen one, and [`repin`] pins it on each client, by a person who compared its fingerprint.
//!
//! Each key directory is written before anything is signed with its key, and every step can be
//! repeated: a step that stopped half-way changed nothing anyone else has seen.

use crate::{
    Error, Result,
    custody::key_store,
    endpoint::RemoteBrokerProvision,
    ops::domain,
    roles::{AuthorityPublicKeys, AuthorityRoleConfiguration},
    secret_confirmation::DeviceInput,
};
use rtk_authority::OrgConfiguration;
use rtk_crypto::{KeyClass, KeyStore, OsRng, SigningKey, VerifyingKey};
use rtk_identity::{
    IdentityAuthorityKeyCertificate, OrgNamespace, OrgRootRotation, OrgRootStatement, OrgSigners,
    RootCompromiseStatement, SignedOrgRootRotation,
};
use rtk_proto::Signed;
use rtk_sdk::local_broker::TrustAnchor;
use rtk_types::{DurationMs, OrgId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::Path;

pub(crate) const ROOT: &str = "org-root";
const SIGNER: &str = "org-signer";
pub(crate) const MAX_TEXT: usize = 2 * 1024 * 1024;
/// How long an online authority certificate lasts. [`renew`] extends it under the same root, and a
/// rotation or replacement of the root does as well.
pub(crate) const AUTHORITY_LIFETIME: DurationMs = DurationMs::from_days(365);

/// What `certify` is told about a new org. All of it is public.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewOrg {
    /// What `rtkd authority-key` printed.
    pub authority: AuthorityPublicKeys,
    /// The DNS namespace given to `rtkd authority-key`.
    pub namespace: String,
    /// Keys whose signed commands the authority obeys.
    pub operators: Vec<VerifyingKey>,
    /// Broker keys that may read the authority's private feed.
    #[serde(default)]
    pub feed_readers: Vec<VerifyingKey>,
    #[serde(default)]
    pub security_owners: Vec<PrincipalId>,
    /// The org's offline recovery controller.
    pub org_recovery_controller: VerifyingKey,
    /// How many operators a re-identification needs.
    pub reidentification_threshold: u8,
    /// The org's signers, whom a rotation of the root needs beside the root (§18.6).
    pub signers: Vec<VerifyingKey>,
    /// How many of them.
    pub signer_threshold: u8,
}

/// An org's public trust under one root: what its authority runs with and what everyone pins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgTrust {
    pub configuration: AuthorityRoleConfiguration,
    pub anchor: TrustAnchor,
}

/// What a client pins by hand after its org's root was replaced. All of it is public.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reissue {
    pub anchor: TrustAnchor,
    /// Where the authority key was replaced too, the members' credentials signed with the new one.
    /// Empty where the org kept its authority key.
    pub credentials: Vec<Signed<rtk_proto::PrincipalCredential>>,
    /// Rotations for members still on an earlier pin since the last replacement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotations: Vec<OrgRootStatement>,
    /// New signatures for decisions whose original broker receipts remain authoritative.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<rtk_sdk::CarriedDecision>,
    /// The expulsions the org signed before, signed with the new key as well (§4.7): the members
    /// have no other word on which they keep whoever was expelled out.
    pub expulsions: Vec<Signed<rtk_identity::Expulsion>>,
}

impl Reissue {
    /// Bind the entire inventory so a pin cannot silently lose a veto or removal.
    pub(crate) fn fingerprint(&self) -> Result<String> {
        let digest =
            rtk_proto::tagged_digest("ratatoskr.daemon.org-reissue", self).map_err(domain)?;
        Ok(grouped(&digest))
    }

    /// Refuse a text whose parts do not belong together.
    pub(crate) fn check(&self) -> Result<()> {
        let refused = |_| Error::refused(Outcome::SignatureInvalid, "replaced org root");
        let root = self.anchor.org_root().map_err(refused)?;
        let authority = self.authority()?;
        authority
            .verify(&root, authority.issued_at)
            .map_err(refused)?;
        let mut members = std::collections::BTreeSet::new();
        for credential in &self.credentials {
            let signed = credential.verify(&authority.key).map_err(domain)?;
            if signed.org != self.anchor.org
                || !members.insert(signed.principal_id)
                || (signed.home_nonce.is_some() && signed.require_home().is_err())
            {
                return Err(Error::refused(
                    Outcome::SignatureInvalid,
                    "replaced member identity",
                ));
            }
        }
        for expulsion in &self.expulsions {
            rtk_identity::Expulsion::verify(expulsion, authority, &root, authority.issued_at)
                .map_err(domain)?;
        }
        let mut positions = std::collections::BTreeSet::new();
        for decision in &self.decisions {
            let certificate = decision.verify(&authority.key).map_err(domain)?;
            root.vouched(certificate, decision.at.sequenced_at)
                .map_err(domain)?;
            if !positions.insert((decision.at.principal, decision.at.position)) {
                return Err(Error::malformed("repeated decision in root pin"));
            }
        }
        Ok(())
    }

    /// The certificate of the org's authority key.
    pub(crate) fn authority(&self) -> Result<&IdentityAuthorityKeyCertificate> {
        self.anchor
            .authorities
            .first()
            .ok_or_else(|| Error::malformed("the org's authority key"))
    }
}

/// The replacement a client pinned and has not taken on yet.
const PINNED: &str = "org-reissue.rce";

/// A rotation on its way from the old root through the signers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub statement: OrgRootStatement,
    /// The org's trust under the new root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<OrgTrust>,
}

pub(crate) fn text<T: Serialize>(value: &T) -> Result<String> {
    Ok(data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}

/// Read one line of text a step printed: the text itself, or the JSON object it was printed in.
pub(crate) async fn carried<T: DeserializeOwned + Serialize>(
    input: &mut DeviceInput,
    field: &str,
    what: &'static str,
) -> Result<T> {
    let line = input.text(MAX_TEXT, what).await?;
    let line = std::str::from_utf8(&line)
        .map_err(|_| Error::malformed(what))?
        .trim();
    let object = serde_json::from_str::<serde_json::Value>(line).ok();
    let encoded = match &object {
        Some(object) => object
            .get(field)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::malformed(what))?,
        None => line,
    };
    let bytes = data_encoding::BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| Error::malformed(what))?;
    rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed(what))
}

/// A key as a person compares it: groups of four digits.
pub fn fingerprint(key: &VerifyingKey) -> String {
    grouped(&key.to_bytes())
}

fn grouped(bytes: &[u8; 32]) -> String {
    let hex = data_encoding::HEXLOWER.encode(bytes);
    hex.as_bytes()
        .chunks(4)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn print(value: &serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}")?;
    output.flush()?;
    Ok(())
}

/// Show `rendered`, and go on once the person typed back the code under it.
pub(crate) async fn confirmed(input: &mut DeviceInput, rendered: String) -> Result<()> {
    input
        .confirmed_by_human(
            tokio::time::Instant::now() + std::time::Duration::from_secs(15 * 60),
            |code| print(&serde_json::json!({ "rendered": rendered, "code": code })),
        )
        .await
}

fn now() -> Timestamp {
    rtk_env::Clock::now(&rtk_env::SystemClock)
}

fn held(directory: &Path) -> Result<SigningKey> {
    if let Some(key) = crate::provider::offline(directory, ROOT, KeyClass::OrgRoot)? {
        return Ok(key);
    }
    let name = ROOT;
    key_store(directory)?
        .signing_key(name)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, name))
}

/// The key `name` in `directory`, made there first if the directory has none.
pub(crate) fn made(directory: &Path, name: &str, class: KeyClass) -> Result<SigningKey> {
    if class == KeyClass::OrgRoot
        && let Some(key) = crate::provider::offline(directory, name, class)?
    {
        return Ok(key);
    }
    let keys = key_store(directory)?;
    if let Some(key) = keys.signing_key(name).map_err(domain)? {
        return Ok(key);
    }
    let key = SigningKey::generate(&mut OsRng, class);
    keys.put_signing_key(name, &key).map_err(domain)?;
    Ok(key)
}

/// Make an org root, or one signer's key, in `directory`; print its public half.
pub fn create(directory: &Path, signer: bool) -> Result<()> {
    let (name, class) = if signer {
        (SIGNER, KeyClass::IdentityAuthority)
    } else {
        (ROOT, KeyClass::OrgRoot)
    };
    let key = made(directory, name, class)?.verifying_key();
    print(&serde_json::json!({
        // As JSON wants it for `certify`, and as `--signer` takes it.
        "key": key,
        "fingerprint": fingerprint(&key),
    }))
}

fn namespace(
    org: OrgId,
    domain_name: &str,
    generation: u64,
    root: &SigningKey,
) -> Result<Signed<OrgNamespace>> {
    Signed::sign(
        OrgNamespace {
            org,
            domain: domain_name.to_owned(),
            root_generation: generation,
        },
        root,
    )
    .map_err(domain)
}

/// Sign a new org's configuration and anchor with the root in `directory`.
pub async fn certify(directory: &Path) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let line = input.text(MAX_TEXT, "new org").await?;
    let new: NewOrg = serde_json::from_slice(&line).map_err(|_| Error::malformed("new org"))?;
    let root = held(directory)?;
    // One root is one org.
    let digest = rtk_crypto::sha256(&root.verifying_key().to_bytes());
    let org = OrgId::from_bytes(
        digest[..16]
            .try_into()
            .map_err(|_| Error::malformed("org id"))?,
    );
    let signers = OrgSigners::new(new.signers.clone(), new.signer_threshold).map_err(domain)?;
    confirmed(
        &mut input,
        format!(
            "Certify the org {org} for {}.\nRoot: {}\nOnline authority key: {}\nRotating the root will need the root and {} of these {} signers:\n{}",
            new.namespace,
            fingerprint(&root.verifying_key()),
            fingerprint(&new.authority.identity),
            signers.threshold,
            signers.keys.len(),
            signers.keys.iter().map(fingerprint).collect::<Vec<_>>().join("\n"),
        ),
    )
    .await?;
    let at = now();
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        new.authority.identity,
        at,
        at.saturating_add(AUTHORITY_LIFETIME),
        &root,
    )
    .map_err(domain)?;
    let trust = OrgTrust {
        anchor: TrustAnchor {
            org,
            root: root.verifying_key(),
            authorities: vec![authority.clone()],
            namespace: Some(namespace(org, &new.namespace, 0, &root)?),
            probationary: false,
            generation: 0,
            signers: Some(signers),
        },
        configuration: AuthorityRoleConfiguration {
            root: root.verifying_key(),
            organization: Signed::sign(
                OrgConfiguration {
                    version: 1,
                    org,
                    namespace: new.namespace,
                    operators: new.operators,
                    feed_readers: new.feed_readers,
                    security_owners: new.security_owners,
                    org_recovery_controller: new.org_recovery_controller,
                    reidentification_threshold: new.reidentification_threshold,
                    authority,
                    kt_vrf: new.authority.kt_vrf,
                    kt_log: new.authority.kt_log,
                },
                &root,
            )
            .map_err(domain)?,
            recertified: Vec::new(),
            postgres: None,
            restored: false,
            last_verified_journal_head: None,
            bounds: rtk_types::SecurityBounds::default(),
        },
    };
    print(&serde_json::json!({
        "org": org,
        "trust": text(&trust)?,
        "fingerprint": fingerprint(&trust.anchor.root),
        "renew_before": lapses(&trust),
    }))
}

/// When the authority's certificate lapses. The org stops then, unless it was certified again.
fn lapses(trust: &OrgTrust) -> String {
    trust
        .configuration
        .organization
        .statement
        .authority
        .expiry
        .rfc3339()
}

/// `current` under another root: the same org, authority and history. A key the org no longer uses
/// is certified for exactly as long as before; the one in use for a full term from now, because its
/// certificate may have lapsed or been renewed since `current` was printed.
fn reissued(current: &OrgTrust, root: &SigningKey, signers: OrgSigners) -> Result<OrgTrust> {
    let anchor = &current.anchor;
    let generation = anchor
        .generation
        .checked_add(1)
        .ok_or_else(|| Error::malformed("root generation"))?;
    let in_use = current.configuration.organization.statement.authority.key;
    let term = now().saturating_add(AUTHORITY_LIFETIME);
    let again = |certificate: &IdentityAuthorityKeyCertificate| {
        let expiry = if certificate.key == in_use {
            certificate.expiry.max(term)
        } else {
            certificate.expiry
        };
        IdentityAuthorityKeyCertificate::sign(
            certificate.org,
            certificate.key,
            certificate.issued_at,
            expiry,
            root,
        )
        .map_err(domain)
    };
    let mut configuration = current.configuration.clone();
    let mut organization = configuration.organization.statement.clone();
    if organization.org != anchor.org {
        return Err(Error::malformed("org trust"));
    }
    organization.authority = again(&organization.authority)?;
    organization.version = organization
        .version
        .checked_add(1)
        .ok_or_else(|| Error::malformed("org configuration version"))?;
    // Principals were enrolled under every key the org ever certified.
    let mut recertified = vec![organization.authority.clone()];
    for certificate in anchor
        .authorities
        .iter()
        .chain(&current.configuration.recertified)
    {
        if recertified.iter().all(|held| held.key != certificate.key) {
            recertified.push(again(certificate)?);
        }
    }
    let name = anchor
        .namespace
        .as_ref()
        .map(|ns| ns.statement.domain.clone())
        .unwrap_or_else(|| organization.namespace.clone());
    configuration.root = root.verifying_key();
    configuration.organization = Signed::sign(organization, root).map_err(domain)?;
    configuration.recertified = recertified.clone();
    Ok(OrgTrust {
        configuration,
        anchor: TrustAnchor {
            org: anchor.org,
            root: root.verifying_key(),
            authorities: recertified,
            namespace: Some(namespace(anchor.org, &name, generation, root)?),
            probationary: anchor.probationary,
            generation,
            signers: Some(signers),
        },
    })
}

/// `current` with its online authority key certified under the same root until `expiry`: the same
/// org, trust and history in every other respect. The certificate begins when it always did, so
/// whoever holds the earlier one recognizes this one as its renewal (§4.1).
fn extended(current: &OrgTrust, root: &SigningKey, expiry: Timestamp) -> Result<OrgTrust> {
    let mut next = current.clone();
    let mut organization = current.configuration.organization.statement.clone();
    let held = organization.authority.clone();
    if organization.org != current.anchor.org || held.org != current.anchor.org {
        return Err(Error::malformed("org trust"));
    }
    let authority = IdentityAuthorityKeyCertificate::sign(
        held.org,
        held.key,
        held.issued_at.min(now()),
        expiry,
        root,
    )
    .map_err(domain)?;
    if !authority.renews(&held) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the authority's certificate lasts as long already",
        ));
    }
    organization.authority = authority.clone();
    organization.version = organization
        .version
        .checked_add(1)
        .ok_or_else(|| Error::malformed("org configuration version"))?;
    next.configuration.organization = Signed::sign(organization, root).map_err(domain)?;
    for certificate in next
        .anchor
        .authorities
        .iter_mut()
        .chain(&mut next.configuration.recertified)
        .filter(|certificate| certificate.key == held.key)
    {
        *certificate = authority.clone();
    }
    Ok(next)
}

/// Certify the org's authority for another year with the root in `directory`, which stays the org's
/// root (§4.1). The org's present trust comes on the input. No signer is asked: nothing changes that
/// a member or broker pins.
pub async fn renew(directory: &Path) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let current: OrgTrust = carried(&mut input, "trust", "org trust").await?;
    let root = held(directory)?;
    if root.verifying_key() != current.anchor.root {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the root in this directory is not the org's present root",
        ));
    }
    let next = extended(&current, &root, now().saturating_add(AUTHORITY_LIFETIME))?;
    confirmed(
        &mut input,
        format!(
            "Certify the online authority key of org {} for another year. The root stays.\nRoot: {}\nOnline authority key: {}\nUntil now it lapses {}, and from then on {}.",
            next.anchor.org,
            fingerprint(&root.verifying_key()),
            fingerprint(&next.configuration.organization.statement.authority.key),
            lapses(&current),
            lapses(&next),
        ),
    )
    .await?;
    print(&serde_json::json!({
        "trust": text(&next)?,
        "pin": text(&pinned_by(&next))?,
        "fingerprint": pinned_by(&next).fingerprint()?,
        "renew_before": lapses(&next),
    }))
}

/// The signers named for the next rotation: the present ones unless others are given.
pub(crate) fn next_signers(
    current: &TrustAnchor,
    keys: Vec<VerifyingKey>,
    threshold: Option<u8>,
) -> Result<OrgSigners> {
    let present = current.signers.as_ref();
    let keys = match (keys.is_empty(), present) {
        (false, _) => keys,
        (true, Some(present)) => present.keys.clone(),
        (true, None) => return Err(Error::malformed("the next root's signers")),
    };
    let threshold = threshold
        .or(present.map(|present| present.threshold))
        .ok_or_else(|| Error::malformed("the next root's signer threshold"))?;
    let set = OrgSigners::new(keys, threshold).map_err(domain)?;
    match present {
        Some(previous) => set.after(previous).map_err(domain),
        None => Ok(set),
    }
}

/// Rotate the root in `directory` to one made in `next`: sign the change with the old root. The
/// org's present trust comes on the input.
pub async fn rotate(
    directory: &Path,
    next: &Path,
    signers: Vec<VerifyingKey>,
    threshold: Option<u8>,
) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let current: OrgTrust = carried(&mut input, "trust", "org trust").await?;
    current
        .configuration
        .organization
        .verify(&current.anchor.root)
        .map_err(domain)?;
    current.anchor.org_root().map_err(domain)?;
    let old = held(directory)?;
    if old.verifying_key() != current.anchor.root {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the root in this directory is not the org's present root",
        ));
    }
    let present = current.anchor.signers.clone().ok_or_else(|| {
        Error::refused(
            Outcome::PolicyDenied,
            "this root was pinned without signers: it changes only by pinning another (`rtkd org-root replace`)",
        )
    })?;
    let signers = next_signers(&current.anchor, signers, threshold)?;
    // Kept before anything names it: a rotation whose new root is lost would lock the org out.
    let new = made(next, ROOT, KeyClass::OrgRoot)?;
    let next = reissued(&current, &new, signers.clone())?;
    let rotation = OrgRootRotation {
        org: current.anchor.org,
        old_root: old.verifying_key(),
        new_root: new.verifying_key(),
        generation: next.anchor.generation,
        issued_at: now(),
        agreed_by: present,
        signers,
        authorities: next.anchor.authorities.clone(),
    };
    confirmed(&mut input, rendered(&rotation)).await?;
    let rotation = Rotation {
        statement: OrgRootStatement::Rotation {
            rotation: SignedOrgRootRotation::sign(rotation, &old, &new).map_err(domain)?,
        },
        next: Some(next),
    };
    progress(&rotation)
}

pub(crate) fn rendered(rotation: &OrgRootRotation) -> String {
    format!(
        "Replace the root of org {}.\nOld root: {}\nNew root: {}\nThe next change will need the new root and {} of these {} signers:\n{}\nThese online authority keys sign for the org under the new root:\n{}\nEvery member and broker of the org will trust the new root alone.",
        rotation.org,
        fingerprint(&rotation.old_root),
        fingerprint(&rotation.new_root),
        rotation.signers.threshold,
        rotation.signers.keys.len(),
        rotation
            .signers
            .keys
            .iter()
            .map(fingerprint)
            .collect::<Vec<_>>()
            .join("\n"),
        rotation
            .authorities
            .iter()
            .map(|authority| {
                format!(
                    "{} until {}",
                    fingerprint(&authority.key),
                    authority.expiry.rfc3339()
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Print a rotation with how many signatures it still needs and, once it needs none, the
/// statement to apply and the org's trust under the new root.
pub(crate) fn progress(rotation: &Rotation) -> Result<()> {
    let OrgRootStatement::Rotation {
        rotation: signed, ..
    } = &rotation.statement
    else {
        return Err(Error::malformed("root rotation"));
    };
    let present = &signed.rotation.agreed_by;
    let agreed = signed
        .signer_signatures
        .iter()
        .filter(|(key, _)| present.keys.contains(key))
        .count();
    let missing = usize::from(present.threshold).saturating_sub(agreed);
    print(&serde_json::json!({
        "rotation": text(rotation)?,
        "signatures_missing": missing,
    }))?;
    if missing == 0 {
        // Each line is one step's whole input: the daemon's, then the authority's and brokers'.
        print(&serde_json::json!({ "statement": text(&rotation.statement)? }))?;
        if let Some(next) = &rotation.next {
            print(&serde_json::json!({
                "trust": text(next)?,
                "pin": text(&pinned_by(next))?,
                "fingerprint": pinned_by(next).fingerprint()?,
                "renew_before": lapses(next),
            }))?;
        }
    }
    Ok(())
}

/// Add the signature of the signer in `directory` to a rotation. The authority's own online key
/// signs from its state's `authority` directory, if the org named it a signer.
pub async fn cosign(directory: &Path) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let mut rotation: Rotation = carried(&mut input, "rotation", "root rotation").await?;
    let keys = key_store(directory)?;
    let mut signer = None;
    for name in [SIGNER, crate::roles::AUTHORITY_IDENTITY_KEY] {
        if signer.is_none() {
            signer = keys.signing_key(name).map_err(domain)?;
        }
    }
    let signer = signer.ok_or_else(|| Error::refused(Outcome::NotFound, SIGNER))?;
    let OrgRootStatement::Rotation {
        rotation: signed, ..
    } = &mut rotation.statement
    else {
        return Err(Error::malformed("root rotation"));
    };
    if !signed
        .rotation
        .agreed_by
        .keys
        .contains(&signer.verifying_key())
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the key in this directory is not one of the org's present signers",
        ));
    }
    confirmed(&mut input, rendered(&signed.rotation)).await?;
    signed.add_signer(&signer).map_err(domain)?;
    progress(&rotation)
}

/// Declare the root in `directory` compromised since `since`.
pub async fn compromise(directory: &Path, since: Timestamp) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let (anchor, root) = present(&mut input, directory).await?;
    let statement = RootCompromiseStatement {
        org: anchor.org,
        root: root.verifying_key(),
        compromised_since: since,
    };
    declare(&mut input, statement, &root).await
}

/// Publish templates using the current offline root (§6.15).
#[cfg(any(unix, windows))]
pub async fn templates(directory: &Path, out: &Path) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let (anchor, root) = present(&mut input, directory).await?;
    crate::templates::sign(&mut input, &anchor, &root, out).await
}

/// Sign the list of the org's partners with the root in `directory` ([`crate::partners`]).
#[cfg(any(unix, windows))]
pub async fn partners(directory: &Path, files: &[std::path::PathBuf], out: &Path) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let (anchor, root) = present(&mut input, directory).await?;
    let own = anchor.namespace.as_ref();
    let own = own.map(|namespace| namespace.statement.domain.as_str());
    crate::partners::sign(&mut input, anchor.org, own, &root, files, out).await
}

/// The anchor of the org whose trust a person hands in, and its present root from `directory`.
async fn present(input: &mut DeviceInput, directory: &Path) -> Result<(TrustAnchor, SigningKey)> {
    let current: OrgTrust = carried(input, "trust", "org trust").await?;
    let root = held(directory)?;
    if root.verifying_key() != current.anchor.root {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the root in this directory is not the org's present root",
        ));
    }
    Ok((current.anchor, root))
}

/// Sign and print that `root` is compromised, once a person confirmed it.
pub(crate) async fn declare(
    input: &mut DeviceInput,
    statement: RootCompromiseStatement,
    root: &SigningKey,
) -> Result<()> {
    let since = statement.compromised_since;
    if since > now() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a root is compromised since a time that has passed",
        ));
    }
    confirmed(
        input,
        format!(
            "Declare the root of org {} compromised since {}.\nRoot: {}\nNobody new is admitted in the org's name until every broker and member has pinned another root by hand. This cannot be taken back.",
            statement.org,
            since.rfc3339(),
            fingerprint(&statement.root),
        ),
    )
    .await?;
    let statement = OrgRootStatement::Compromise(Signed::sign(statement, root).map_err(domain)?);
    print(&serde_json::json!({ "statement": text(&statement)? }))
}

/// Make a new root in `next` for an org whose root was stolen or lost. Nothing the old root signs
/// is part of it, so nobody follows it by themselves: each broker and client is pinned by hand.
pub async fn replace(next: &Path, signers: Vec<VerifyingKey>, threshold: Option<u8>) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let current: OrgTrust = carried(&mut input, "trust", "org trust").await?;
    let signers = next_signers(&current.anchor, signers, threshold)?;
    let new = made(next, ROOT, KeyClass::OrgRoot)?;
    let next = reissued(&current, &new, signers)?;
    confirmed(
        &mut input,
        format!(
            "Give org {} a new root without its old one.\nOld root: {}\nNew root: {}\nTell every operator and member the fingerprint this prints over a channel you trust; each pins it by hand.",
            current.anchor.org,
            fingerprint(&current.anchor.root),
            fingerprint(&new.verifying_key()),
        ),
    )
    .await?;
    print(&serde_json::json!({
        "trust": text(&next)?,
        "pin": text(&pinned_by(&next))?,
        "fingerprint": pinned_by(&next).fingerprint()?,
        "member_steps": crate::founded_root::MEMBER_STEPS,
        "renew_before": lapses(&next),
    }))
}

/// What a client pins of `trust`.
fn pinned_by(trust: &OrgTrust) -> Reissue {
    anchor_pin(&trust.anchor)
}

pub(crate) fn anchor_pin(anchor: &TrustAnchor) -> Reissue {
    Reissue {
        anchor: anchor.clone(),
        rotations: Vec::new(),
        decisions: Vec::new(),
        credentials: Vec::new(),
        expulsions: Vec::new(),
    }
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let directory = path.parent().ok_or_else(|| Error::malformed("file path"))?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// Give the authority in `state` its configuration under the org's root, and write the anchor a
/// broker pins to `anchor`. Databases and restore facts stay as this host has them. Each restarts
/// to use it.
pub async fn install(state: Option<&Path>, anchor: Option<&Path>) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let Some(state) = state else {
        // A broker alone needs only what every client pins.
        let pin: Reissue = carried(&mut input, "pin", "replaced org root").await?;
        pin.check()?;
        let anchor = anchor.ok_or_else(|| Error::malformed("anchor file"))?;
        write(anchor, &rtk_codec::to_vec(&pin.anchor).map_err(domain)?)?;
        return print(&serde_json::json!({
            "org": pin.anchor.org,
            "fingerprint": pin.fingerprint()?,
        }));
    };
    if anchor.is_none() && crate::founded_root::replaced_anchor(state)?.is_some() {
        return crate::founded_root::install(state, &mut input).await;
    }
    let trust: OrgTrust = carried(&mut input, "trust", "org trust").await?;
    // Nothing is written that the authority or a broker would refuse to start with.
    trust.anchor.org_root().map_err(domain)?;
    trust
        .configuration
        .organization
        .verify(&trust.anchor.root)
        .map_err(domain)?;
    {
        let mut configuration = trust.configuration.clone();
        if let Some(present) = crate::roles::authority_provisioning(state)? {
            let (held, new) = (&present.organization, &configuration.organization);
            if held.statement.org != trust.anchor.org
                || held.statement.version > new.statement.version
                || (held.statement.version == new.statement.version && held != new)
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the authority here runs another org, or a configuration this one does not follow",
                ));
            }
            configuration.postgres = present.postgres;
            configuration.restored = present.restored;
            configuration.last_verified_journal_head = present.last_verified_journal_head;
        }
        write(
            &state.join("authority/configuration.rce"),
            &rtk_codec::to_vec(&configuration).map_err(domain)?,
        )?;
    }
    if let Some(anchor) = anchor {
        write(anchor, &rtk_codec::to_vec(&trust.anchor).map_err(domain)?)?;
    }
    print(&serde_json::json!({
        "org": trust.anchor.org,
        "root": fingerprint(&trust.anchor.root),
    }))
}

/// Put `anchor` in the place of the one a client of the same org in `state` pins; `false` where it
/// pins no remote org, or another.
pub(crate) fn pin_remote(state: &Path, anchor: &TrustAnchor) -> Result<bool> {
    pinned_in(&state.join("remote-broker.rce"), anchor)
}

fn pinned_in(path: &Path, anchor: &TrustAnchor) -> Result<bool> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let mut provision: RemoteBrokerProvision = crate::endpoint::decode_remote_provision(&bytes)?;
    if provision.anchor.org != anchor.org {
        return Ok(false);
    }
    // Pinned before, perhaps from a text that had lost its credentials on the way.
    if provision.anchor == *anchor {
        return Ok(true);
    }
    provision.anchor = anchor.clone();
    write(path, &rtk_codec::to_vec(&provision).map_err(domain)?)?;
    Ok(true)
}

/// The replacement this client pinned and has not taken on, for the root it pins now.
pub(crate) fn pinned(state: &Path, root: VerifyingKey) -> Result<Option<Reissue>> {
    match std::fs::read(state.join(PINNED)) {
        Ok(bytes) => Ok(Some(
            rtk_codec::from_slice::<Reissue>(&bytes)
                .map_err(Error::unreadable("pinned org root"))?,
        )
        .filter(|held| held.anchor.root == root)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The client has taken on what it pinned.
pub(crate) fn taken_on(state: &Path) -> Result<()> {
    match std::fs::remove_file(state.join(PINNED)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// What a client pins the org's root in.
pub enum Pinned<'a> {
    /// The state of a stopped daemon.
    State(&'a Path),
    /// The file an administrator hands to `rtk install --system --broker`. An installed service
    /// takes its pin from there at every start, so changing its state alone would not last.
    Provision(&'a Path),
}

/// Pin the org's root by hand (§18.6 "re-pinning out of band"): the person typed the fingerprint
/// they were told over another channel, and it has to be the one brought here.
pub async fn repin(place: Pinned<'_>, told: &str) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let pin: Reissue = carried(&mut input, "pin", "replaced org root").await?;
    pin.check()?;
    let digits = |text: &str| -> String {
        text.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase()
    };
    if digits(told) != digits(&pin.fingerprint()?) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is not the root whose fingerprint you were told",
        ));
    }
    let pinned = match place {
        Pinned::Provision(file) => {
            if !pin.credentials.is_empty() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "this org replaced its members' credentials too, and an installed service takes none from its administrator's file: enroll the service again",
                ));
            }
            pinned_in(file, &pin.anchor)?
        }
        Pinned::State(state) => {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            if crate::service::administered(state)?.is_some() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "an installed service pins what its administrator set: copy its `broker-<service>.rce` from /etc/ratatoskr, run `rtkd org-root repin --provision <copy>`, then `rtk install --system --broker <service>=<copy>`",
                ));
            }
            // The key store admits one process: a daemon that still runs here keeps this from
            // opening it.
            let _stopped = crate::endpoint::open_keystore(state)?;
            // The credentials wait for the next start, which takes them on once the anchor is in
            // place.
            write(
                &state.join(PINNED),
                &rtk_codec::to_vec(&pin).map_err(domain)?,
            )?;
            pin_remote(state, &pin.anchor)?
        }
    };
    if !pinned {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this client pins no remote org, or another one",
        ));
    }
    print(&serde_json::json!({
        "org": pin.anchor.org,
        "root": fingerprint(&pin.anchor.root),
    }))
}

/// Sign an org admission list offline (§7.5).
pub async fn destinations(
    directory: &Path,
    generation: u64,
    ids: &[String],
    out: &Path,
) -> Result<()> {
    let (anchor, root) = present(&mut DeviceInput::stdin(), directory).await?;
    sign_destinations(anchor.org, &root, generation, ids, out).await
}

pub(crate) async fn sign_destinations(
    org: OrgId,
    root: &SigningKey,
    generation: u64,
    ids: &[String],
    out: &Path,
) -> Result<()> {
    if generation == 0 || ids.len() > 4096 {
        return Err(Error::malformed("destination list generation or size"));
    }
    let mut list = rtk_sdk::OrgDestinations {
        org,
        generation: rtk_types::Generation(generation),
        approved: Default::default(),
    };
    for id in ids {
        let encoded: rtk_api::dto::Rce<rtk_labels::inventory::DestinationId> =
            serde_json::from_value(serde_json::Value::String(id.clone()))
                .map_err(|_| Error::malformed("destination ID"))?;
        list.approved.insert(encoded.decode().map_err(domain)?);
    }
    confirmed(&mut DeviceInput::stdin(), format!("Organization {org}, generation {generation}. Require a declaration on admission and approve only these destination IDs: {ids:?}")).await?;
    let signed = Signed::sign(list, root).map_err(domain)?;
    write(out, &rtk_codec::to_vec(&signed).map_err(domain)?)?;
    print(&serde_json::json!({"organization": org, "generation": generation, "list": out}))
}

/// Sign what managed devices declare, offline (§7.5 "Locally enforced").
pub async fn declaration(
    directory: &Path,
    days: u64,
    declarations: &[String],
    out: &Path,
) -> Result<()> {
    let (anchor, root) = present(&mut DeviceInput::stdin(), directory).await?;
    sign_declarations(anchor.org, &root, days, declarations, out).await
}

/// The signature counts only for the device and space each declaration names, so whoever handed it
/// over cannot use it for another. The root sees no member's key: the person who confirms compares
/// the device with the one their organization manages.
pub(crate) async fn sign_declarations(
    org: OrgId,
    root: &SigningKey,
    days: u64,
    declarations: &[String],
    out: &Path,
) -> Result<()> {
    use rtk_labels::inventory::{EgressDeclaration, OrgEgressAttestation};
    if declarations.is_empty() || declarations.len() > 256 {
        return Err(Error::malformed("one to 256 declarations"));
    }
    let lifetime = rtk_types::DurationMs::from_days(days);
    let at = now();
    let mut shown = Vec::new();
    let mut signed = Vec::new();
    for text in declarations {
        let encoded: rtk_api::dto::Rce<Signed<EgressDeclaration>> =
            serde_json::from_value(serde_json::Value::String(text.trim().to_owned()))
                .map_err(|_| Error::malformed("declaration"))?;
        let declaration = encoded.decode().map_err(domain)?.statement;
        shown.push(described(&declaration));
        let attestation =
            OrgEgressAttestation::sign_for(org, &declaration, at, lifetime).map_err(domain)?;
        signed.push(
            rtk_api::dto::Rce::new(&Signed::sign(attestation, root).map_err(domain)?)
                .map_err(domain)?,
        );
    }
    confirmed(&mut DeviceInput::stdin(), format!(
        "Organization {org} signs for {days} days that it manages what these devices send out, and that this is all of it. The members of each space read it as locally enforced while the device runs its agents confined. Sign only for devices whose configuration your organization controls.\n{}",
        shown.join("\n")
    )).await?;
    write(
        out,
        &serde_json::to_vec(&signed).map_err(|_| Error::malformed("signatures"))?,
    )?;
    print(&serde_json::json!({
        "organization": org,
        "declarations": signed.len(),
        "expires": at.saturating_add(lifetime).rfc3339(),
        "signatures": out,
    }))
}

/// A declaration for the person who signs it. Its names come from the device, so they are quoted.
fn described(d: &rtk_labels::inventory::EgressDeclaration) -> String {
    let mut says: Vec<_> = d
        .destinations
        .iter()
        .map(|destination| destination.display_name())
        .collect();
    for (holds, what) in [
        (d.persists_plaintext_to_disk, "plaintext on its disk"),
        (d.user_backup, "a backup"),
        (
            d.backup_includes_custodian_keys,
            "a backup of the keys of its secrets",
        ),
    ] {
        if holds {
            says.push(what.into());
        }
    }
    let unnamed = d.unmediated_paths.iter().chain(&d.unknown_paths);
    says.extend(unnamed.map(|path| format!("without a name: {path:?}")));
    format!(
        "Device {} of member {}, space {}: {}",
        d.device,
        d.member,
        d.space,
        if says.is_empty() {
            "nothing".to_owned()
        } else {
            says.join(", ")
        }
    )
}

pub(crate) fn warning(
    org: rtk_types::OrgId,
    (since, generation, issued): (Timestamp, u64, Timestamp),
) -> String {
    format!(
        "The root compromise declaration for {org} begins at {} and covers the signed rotation to generation {generation} dated {}. Admissions stay stale. Compare the replacement fingerprint with the operator separately and run rtkd org-root repin.",
        since.rfc3339(),
        issued.rfc3339()
    )
}

pub(crate) fn covered(org: rtk_types::OrgId, dates: (Timestamp, u64, Timestamp)) -> Error {
    use rtk_env::log::{Step, note};
    note!(
        Warn,
        Step::Admission,
        "root compromise covers the proposed rotation, independent pin required",
        org,
        outcome = Outcome::PolicyDenied
    );
    Error::Explained {
        outcome: Outcome::PolicyDenied,
        reason: warning(org, dates),
    }
}
