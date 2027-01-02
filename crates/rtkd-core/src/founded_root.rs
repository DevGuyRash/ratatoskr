//! The root of an org a daemon founded (PRD §18.6, §4.1, §4.6), for when its keys were stolen.
//!
//! A founder starts with both keys. [`renew`] moves the root offline and changes the online key.
//! After theft of both, [`replace`] makes both anew, signs again the
//! credentials this daemon itself issued, and writes them as one text that every member pins by
//! hand ([`crate::org_root::repin`]). The old authority key is certified by nobody afterwards: what
//! the thief signed with it, or signs with it later, admits nobody.
//!
//! One file is the commit point. The next keys enter the key store under names of their own, the
//! file that names them replaces the one before, and the daemon's next start moves the keys to
//! their places ([`FoundedRoot::settle`]). A step that stops before the file changes nothing; one
//! that stops after it is finished by the next start.

use crate::{
    Error, Result,
    endpoint::{AUTHORITY_KEY, EndpointRuntime, ROOT_KEY},
    ops::domain,
    org_root::{self, Reissue},
    secret_confirmation::DeviceInput,
};
use rtk_crypto::{FileKeyStore, KeyClass, KeyStore, OsRng, SigningKey, VerifyingKey};
use rtk_env::log::{Step, note};
use rtk_identity::{IdentityAuthorityKeyCertificate, RootCompromiseStatement};
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::local_broker::TrustAnchor;
use rtk_types::{DurationMs, Outcome, PrincipalId, Timestamp};
use std::path::Path;

const FILE: &str = "org-root.rce";
const NEXT_ROOT: &str = "daemon-org-root.next";
const NEXT_AUTHORITY: &str = "daemon-identity-authority.next";
/// How long the new authority certificate lasts, and a credential that had lapsed.
const LIFETIME: DurationMs = DurationMs::from_days(30);

/// What a member does with what [`replace`] prints, in order.
pub const MEMBER_STEPS: &str = "Stop your daemon. Ask the operator for the fingerprint in person or by phone, never by the channel this text came through. Run `rtkd org-root repin --state-dir <your state> --fingerprint <fingerprint>` with this text on its input. Start your daemon.";

/// The org's trust after a replacement, on the founder's machine.
pub(crate) struct FoundedRoot(pub(crate) Reissue);

impl FoundedRoot {
    /// The replacement in force in `state`, its keys in their places; `None` for an org that still
    /// has the root it was founded with.
    pub(crate) fn settle(keys: &FileKeyStore, state: &Path) -> Result<Option<Self>> {
        let Some(held) = replacement(state)? else {
            return Ok(None);
        };
        let authority = held.authority()?.key;
        for (name, next, wanted) in [
            (ROOT_KEY, NEXT_ROOT, held.anchor.root),
            (AUTHORITY_KEY, NEXT_AUTHORITY, authority),
        ] {
            let present = keys.signing_key(name).map_err(domain)?;
            if present.is_none_or(|key| key.verifying_key() != wanted) {
                let made = keys
                    .signing_key(next)
                    .map_err(domain)?
                    .filter(|key| key.verifying_key() == wanted)
                    .ok_or_else(|| Error::denied("the replaced org root's keys are missing"))?;
                keys.put_signing_key(name, &made).map_err(domain)?;
            }
            keys.remove(next).map_err(domain)?;
        }
        // A founder attached to a broker of its own elsewhere pins the org there too.
        org_root::pin_remote(state, &held.anchor)?;
        Ok(Some(Self(held)))
    }
}

fn replacement(state: &Path) -> Result<Option<Reissue>> {
    if let Some(pin) = online(state)?.and_then(|online| online.pin) {
        return Ok(Some(pin));
    }
    let bytes = match std::fs::read(state.join(FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    rtk_codec::from_slice(&bytes)
        .map(Some)
        .map_err(Error::unreadable("replaced org root"))
}

pub(crate) fn rotations(state: &Path) -> Result<Vec<rtk_identity::OrgRootStatement>> {
    Ok(replacement(state)?
        .map(|held| held.rotations)
        .unwrap_or_default())
}

/// The org's anchor after a replacement, also before the daemon in `state` took it on.
pub(crate) fn replaced_anchor(state: &Path) -> Result<Option<TrustAnchor>> {
    if let Some(online) = online(state)? {
        return online.anchor(state).map(Some);
    }
    Ok(replacement(state)?.map(|held| held.anchor))
}

/// This daemon's root and its anchor. Only the daemon that founded the org holds them.
async fn founder(state: &Path) -> Result<(EndpointRuntime, SigningKey, TrustAnchor)> {
    if !state.join("endpoint-bootstrap.rce").try_exists()? {
        return Err(Error::refused(Outcome::NotFound, "a daemon's state here"));
    }
    // The key store admits one process: a daemon still running here keeps this from opening it.
    let runtime = EndpointRuntime::open(state).await?;
    if online(state)?.is_some() {
        return Err(Error::denied(
            "this action needs the founder's root, which is offline. For online key replacement use `rtkd org-root renew --state-dir STATE --key-dir KEYS`",
        ));
    }
    let mut anchor = runtime.broker_anchor().await?;
    if let Some(connection) = crate::connection::pinned(state)?
        && connection.broker.anchor.root == anchor.root
    {
        anchor.namespace = connection.broker.anchor.namespace;
    }
    let root = runtime
        .identity_keys()?
        .signing_key(ROOT_KEY)
        .map_err(domain)?
        .filter(|root| root.verifying_key() == anchor.root)
        .ok_or_else(|| {
            Error::refused(
                Outcome::PolicyDenied,
                "this daemon did not found its org: its operator holds the root",
            )
        })?;
    Ok((runtime, root, anchor))
}

/// Pin the first signer set locally. A client already provisioned without
/// signers has to compare the complete pin out of band before following rotations.
pub async fn certify(state: &Path, keys: Vec<VerifyingKey>, threshold: Option<u8>) -> Result<()> {
    let (runtime, mut anchor) = if let Some(held) = online(state)? {
        (EndpointRuntime::open(state).await?, held.anchor(state)?)
    } else {
        let (runtime, _, anchor) = founder(state).await?;
        (runtime, anchor)
    };
    let live = runtime
        .endpoint()
        .org_root(anchor.org)
        .await
        .map_err(domain)?;
    if anchor.signers.is_some() || live.key() != anchor.root || live.is_compromised() {
        return Err(Error::denied(
            "change pinned signers by rotating a healthy root",
        ));
    }
    let set = org_root::next_signers(&anchor, keys, threshold)?;
    let names = set
        .keys
        .iter()
        .map(org_root::fingerprint)
        .collect::<Vec<_>>()
        .join("\n");
    let shown = format!(
        "Root {} of organization {} will require {} of these signers for rotation:\n{}\nExisting members must verify this first pin out of band.",
        org_root::fingerprint(&anchor.root),
        anchor.org,
        set.threshold,
        names
    );
    anchor.signers = Some(set);
    anchor.org_root().map_err(domain)?;
    let mut pin = replacement(state)?.unwrap_or_else(|| org_root::anchor_pin(&anchor));
    pin.anchor = anchor;
    org_root::confirmed(&mut DeviceInput::stdin(), shown).await?;
    if let Some(mut online) = online(state)? {
        online.pin = Some(pin.clone());
        online.commit(state)?;
    } else {
        commit(state, &pin)?;
    }
    org_root::print(&serde_json::json!({
        "pin":org_root::text(&pin)?, "fingerprint":pin.fingerprint()?, "member_steps":MEMBER_STEPS
    }))
}

fn commit(state: &Path, pin: &Reissue) -> Result<()> {
    pin.check()?;
    let bytes = rtk_codec::to_vec(pin).map_err(domain)?;
    // Never publish a replacement that the next start or the repin command cannot read.
    let _: Reissue = rtk_codec::from_slice(&bytes).map_err(domain)?;
    if org_root::text(pin)?.len() + 1 > org_root::MAX_TEXT {
        return Err(Error::refused(
            Outcome::Overloaded,
            "the complete organization pin exceeds the input limit",
        ));
    }
    org_root::write(&state.join(FILE), &bytes)
}

// A proposed key must survive reopening the current installation to collect signatures.
const PROPOSED: &str = "daemon-org-root.proposed";

/// Propose a rotation under the signers pinned before it (§18.6).
pub async fn rotate(state: &Path, keys: Vec<VerifyingKey>, threshold: Option<u8>) -> Result<()> {
    let (runtime, old, anchor) = founder(state).await?;
    let current = runtime
        .endpoint()
        .org_root(anchor.org)
        .await
        .map_err(domain)?;
    if current.key() != anchor.root || current.is_compromised() {
        return Err(Error::denied("the current root cannot rotate"));
    }
    let agreed_by = current
        .signers()
        .cloned()
        .ok_or_else(|| Error::denied("first pin signers with org-root certify --state-dir"))?;
    let signers = org_root::next_signers(&anchor, keys, threshold)?;
    let new = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
    let now = runtime.endpoint().now();
    let certificate = runtime
        .endpoint()
        .identity()
        .await
        .map_err(domain)?
        .authority;
    let recertified = IdentityAuthorityKeyCertificate::sign(
        anchor.org,
        certificate.key,
        certificate.issued_at,
        certificate.expiry.max(now.saturating_add(LIFETIME)),
        &new,
    )
    .map_err(domain)?;
    let rotation = rtk_identity::OrgRootRotation {
        org: anchor.org,
        old_root: anchor.root,
        new_root: new.verifying_key(),
        generation: anchor
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::malformed("root generation"))?,
        issued_at: now,
        agreed_by,
        signers,
        authorities: vec![recertified],
    };
    let signed = rtk_identity::SignedOrgRootRotation::sign(rotation, &old, &new).map_err(domain)?;
    org_root::confirmed(
        &mut DeviceInput::stdin(),
        org_root::rendered(&signed.rotation),
    )
    .await?;
    runtime
        .identity_keys()?
        .put_signing_key(PROPOSED, &new)
        .map_err(domain)?;
    org_root::progress(&org_root::Rotation {
        statement: rtk_identity::OrgRootStatement::Rotation { rotation: signed },
        next: None,
    })
}

// The endpoint may already have followed the public step in a space.
// In either order, never install a successor covered by a compromise.
async fn successor(
    runtime: &EndpointRuntime,
    anchor: &TrustAnchor,
    statement: &rtk_identity::OrgRootStatement,
) -> Result<rtk_identity::OrgRoot> {
    let observed = runtime
        .endpoint()
        .org_root(anchor.org)
        .await
        .map_err(domain)?;
    let now = runtime.endpoint().now();
    if let Some(covered) = observed.covered_rotation(statement, now) {
        return Err(org_root::covered(anchor.org, covered));
    }
    let mut live = anchor.org_root().map_err(domain)?;
    if !live.apply(statement, now).map_err(domain)?
        || (observed.key() != anchor.root
            && (observed.key() != live.key() || observed.is_compromised()))
    {
        return Err(Error::denied("the rotation does not follow this root"));
    }
    Ok(live)
}

/// Install only a complete successor to the local pin, preserving key custody.
pub(crate) async fn install(state: &Path, input: &mut DeviceInput) -> Result<()> {
    let carried: org_root::Rotation =
        org_root::carried(input, "rotation", "signed root rotation").await?;
    if let Some(held) = online(state)? {
        return held.install(state, carried).await;
    }
    let (runtime, _, anchor) = founder(state).await?;
    let mut pin = replacement(state)?.ok_or_else(|| Error::denied("no signer pin"))?;
    if pin.rotations.last() != Some(&carried.statement) {
        let rtk_identity::OrgRootStatement::Rotation { rotation: signed } = &carried.statement
        else {
            return Err(Error::malformed("root rotation"));
        };
        let live = successor(&runtime, &anchor, &carried.statement).await?;
        if signed.rotation.authorities.len() != 1
            || signed.rotation.authorities[0].key != pin.authority()?.key
        {
            return Err(Error::denied("the rotation does not follow this root"));
        }
        let keys = runtime.identity_keys()?;
        let new = keys
            .signing_key(PROPOSED)
            .map_err(domain)?
            .filter(|key| key.verifying_key() == live.key())
            .ok_or_else(|| Error::denied("the proposed root is not held here"))?;
        let namespace = anchor
            .namespace
            .map(|name| sign_domain(anchor.org, live.generation(), &name.statement.domain, &new))
            .transpose()?;
        pin.anchor = TrustAnchor {
            root: live.key(),
            generation: live.generation(),
            signers: live.signers().cloned(),
            authorities: signed.rotation.authorities.clone(),
            namespace,
            ..anchor
        };
        pin.rotations.push(carried.statement);
        keys.put_signing_key(NEXT_ROOT, &new).map_err(domain)?;
        commit(state, &pin)?;
        keys.remove(PROPOSED).map_err(domain)?;
    }
    let broker = org_root::anchor_pin(&pin.anchor);
    org_root::print(&serde_json::json!({
        "org":pin.anchor.org, "root":org_root::fingerprint(&pin.anchor.root),
        "generation":pin.anchor.generation, "pin":org_root::text(&broker)?,
        "fingerprint":broker.fingerprint()?,
    }))
}

/// Declare the root of the org this stopped daemon founded compromised since `since`.
pub async fn compromise(state: &Path, since: Timestamp) -> Result<()> {
    let (_runtime, root, anchor) = founder(state).await?;
    let mut input = DeviceInput::stdin();
    org_root::print(&serde_json::json!({
        "steps": "1. This declares the root stolen. 2. Start the daemon and run `rtk org-root apply --args <statement>`: members who are connected learn of it within a minute, and nobody new is admitted in the org's name from then on. 3. Stop the daemon again and run `rtkd org-root replace --state-dir <state>`.",
    }))?;
    org_root::declare(
        &mut input,
        RootCompromiseStatement {
            org: anchor.org,
            root: root.verifying_key(),
            compromised_since: since,
        },
        &root,
    )
    .await
}

/// Publish templates with the root of this stopped daemon's org (§6.15).
pub async fn templates(state: &Path, out: &Path) -> Result<()> {
    let (_runtime, root, anchor) = founder(state).await?;
    crate::templates::sign(&mut DeviceInput::stdin(), &anchor, &root, out).await
}

/// Sign the list of partners of the org this stopped daemon founded ([`crate::partners`]).
pub async fn partners(state: &Path, files: &[std::path::PathBuf], out: &Path) -> Result<()> {
    let (_runtime, root, anchor) = founder(state).await?;
    let mut input = DeviceInput::stdin();
    // The daemon's own anchor names no domain; what it pins of its organization's server does.
    let pinned = crate::connection::pinned(state)?;
    let own = pinned.as_ref().and_then(|pinned| pinned.domain());
    crate::partners::sign(&mut input, anchor.org, own, &root, files, out).await
}

/// `name` as the handle domain of `org`, signed by its `root` of this `generation`.
pub(crate) fn sign_domain(
    org: rtk_types::OrgId,
    generation: u64,
    name: &str,
    root: &SigningKey,
) -> Result<Signed<rtk_identity::OrgNamespace>> {
    let signed = Signed::sign(
        rtk_identity::OrgNamespace {
            org,
            domain: name.to_owned(),
            root_generation: generation,
        },
        root,
    )
    .map_err(domain)?;
    rtk_identity::OrgRoot::new(org, root.verifying_key())
        .pinned(generation, None)
        .and_then(|mut pinned| pinned.pin_namespace(&signed))
        .map_err(|_| Error::malformed("organization domain"))?;
    Ok(signed)
}

pub(crate) fn kind(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::Human => "person",
        PrincipalKind::Agent => "agent",
        PrincipalKind::Service => "service",
        PrincipalKind::ExtensionHost => "extension host",
    }
}

/// Give the org this stopped daemon founded a new root and a new authority key, and sign again the
/// credentials the daemon issued, except those of `without` and of whoever was expelled. A person
/// reads the list first: a thief who reached the daemon may have had it issue one.
pub async fn replace(
    state: &Path,
    without: &[PrincipalId],
    choices: &[String],
    directory: Option<&Path>,
) -> Result<()> {
    let offline = online(state)?;
    let (runtime, present) = if let Some(held) = &offline {
        if directory.is_none() {
            return Err(Error::denied(
                "supply --new-key-dir for the offline replacement root",
            ));
        }
        (EndpointRuntime::open(state).await?, held.anchor(state)?)
    } else {
        let (runtime, _, present) = founder(state).await?;
        (runtime, present)
    };
    let endpoint = runtime.endpoint();
    let identity = endpoint.identity().await.map_err(domain)?;
    let own = identity.credential.statement.principal_id;
    if without.contains(&own) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the org's founder cannot be left out",
        ));
    }
    let records = endpoint
        .issued_credentials(identity.authority.key)
        .await
        .map_err(domain)?;
    if without.iter().any(|principal| {
        records
            .issued
            .iter()
            .chain(&records.expelled)
            .chain(&records.strangers)
            .all(|held| held.credential.principal_id != *principal)
    }) {
        return Err(Error::refused(
            Outcome::NotFound,
            "a principal to leave out is not one whose credential this org's key signed",
        ));
    }
    let now = endpoint.now();
    let root = if let Some(directory) = directory {
        outside(state, directory)?;
        let new = org_root::made(directory, org_root::ROOT, KeyClass::OrgRoot)?;
        if new.verifying_key() == present.root {
            return Err(Error::denied("the compromised root cannot replace itself"));
        }
        new
    } else {
        SigningKey::generate(&mut OsRng, KeyClass::OrgRoot)
    };
    let authority = SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority);
    let certificate = IdentityAuthorityKeyCertificate::sign(
        present.org,
        authority.verifying_key(),
        // What is signed again keeps the time it was first issued at.
        identity.authority.issued_at,
        now.saturating_add(LIFETIME),
        &root,
    )
    .map_err(domain)?;
    let (kept, left_out): (Vec<_>, Vec<_>) = records
        .issued
        .into_iter()
        .partition(|held| !without.contains(&held.credential.principal_id));
    let names = crate::api::agent_names(state);
    let line = |held: &rtk_sdk::IssuedCredential| {
        let principal = held.credential.principal_id;
        serde_json::json!({
            "principal": principal,
            // An agent of this machine by its local name, anybody else by their handle.
            "name": names.get(&principal).or(held.credential.handle.as_ref()),
            "kind": kind(held.credential.kind),
            "enrolled": held.enrolled_at.rfc3339(),
            "first_device": held.device,
        })
    };
    let listed = |held: &[rtk_sdk::IssuedCredential]| -> Vec<serde_json::Value> {
        held.iter()
            .map(|held| {
                let mut line = line(held);
                if held.altered {
                    line["warning"] =
                        "somebody else changed this credential; it is put back as issued".into();
                }
                line
            })
            .collect()
    };
    let members = listed(&kept);
    let expelled = listed(&records.expelled);
    let outside: Vec<_> = listed(&left_out)
        .into_iter()
        .chain(records.strangers.iter().map(|held| {
            let mut line = line(held);
            line["warning"] = "signed with the org's key, but not by this daemon. They are out in any case. Name them with `--without` and they leave every space too, for good".into();
            line
        }))
        .collect();
    // Whom the person named is somebody they do not want among the members, and the members' word
    // to remove them on is an expulsion (§4.7).
    let named: Vec<_> = left_out
        .iter()
        .chain(&records.strangers)
        .map(|held| held.credential.principal_id)
        .filter(|principal| without.contains(principal))
        .collect();
    let leaving = leave_for_good(
        named.len(),
        &named
            .iter()
            .filter_map(|principal| names.get(principal))
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    let expulsions = named.iter().map(|principal| rtk_identity::Expulsion {
        device: None,
        principal: *principal,
        org: present.org,
        at: now,
    });
    let credentials = kept
        .into_iter()
        .map(|held| {
            let mut credential = held.credential;
            if credential.expiry <= now {
                credential.expiry = now.saturating_add(LIFETIME);
            }
            Signed::sign(credential, &authority).map_err(domain)
        })
        .collect::<Result<Vec<_>>>()?;
    let generation = present
        .generation
        .checked_add(1)
        .ok_or_else(|| Error::malformed("root generation"))?;
    // The domain stays the org's, and only its root can say so.
    let named = match &present.namespace {
        Some(held) => Some(held.clone()),
        // Where the org has a server of its own, its connection names it.
        None => crate::connection::pinned(state)?
            .map(|held| held.broker.anchor)
            .filter(|held| held.org == present.org)
            .and_then(|held| held.namespace),
    };
    let namespace = named
        .map(|held| sign_domain(present.org, generation, &held.statement.domain, &root))
        .transpose()?;
    let old = endpoint.org_root(present.org).await.map_err(domain)?;
    let mut keep = Vec::new();
    for choice in choices {
        let malformed = || Error::malformed("expected --keep-decision PRINCIPAL:POSITION");
        let (who, position) = choice.rsplit_once(':').ok_or_else(malformed)?;
        let selected = (
            who.parse::<PrincipalId>().map_err(|_| malformed())?,
            position.parse::<u64>().map_err(|_| malformed())?,
        );
        if !records
            .decisions
            .iter()
            .any(|d| (d.at.principal, d.at.position) == selected && !d.retain_under(&old, &[]))
        {
            return Err(Error::refused(
                Outcome::NotFound,
                "no matching decision in the compromise window to keep",
            ));
        }
        keep.push(selected);
    }
    let decisions: Vec<_> = records
        .decisions
        .iter()
        .map(|decision| {
            let kind = match &decision.record {
                rtk_identity::IdentityRecord::AuthorityVeto { .. } => "authority-veto",
                rtk_identity::IdentityRecord::Recovery { announcement, .. }
                    if announcement.statement.kind
                        == rtk_identity::RecoveryEventKind::IdentityReissued =>
                {
                    "identity-reissued"
                }
                _ => "controller-set-reestablished",
            };
            let retain = decision.retain_under(&old,&keep);
            let effect = match (retain,kind) {
                (false,"identity-reissued") => "The old identity does not end through this reissue. Verify the person before issuing a new identity.",
                (false,_) => "These controllers will not take over. Resolve any outstanding contest by verifying the person and re-establishing their controllers.",
                (true,"authority-veto") => "The objection still prevents the disputed change.",
                (true,_) => "The original decision and objection window remain in force.",
            };
            serde_json::json!({"keep":retain,"effect":effect,"principal": decision.at.principal, "position":decision.at.position,
            "kind":kind, "sequenced_at":decision.at.sequenced_at.rfc3339(),
            "in_compromise_window":old.statement_is_suspect(decision.at.sequenced_at)})
        })
        .collect();
    let reissue = Reissue {
        decisions: records
            .decisions
            .into_iter()
            .filter(|decision| decision.retain_under(&old, &keep))
            .map(|decision| decision.reissue(&authority, &certificate).map_err(domain))
            .collect::<Result<_>>()?,
        anchor: TrustAnchor {
            org: present.org,
            root: root.verifying_key(),
            authorities: vec![certificate],
            namespace,
            probationary: present.probationary,
            generation,
            signers: present.signers,
        },
        credentials,
        rotations: Vec::new(),
        expulsions: records
            .expulsions
            .into_iter()
            .chain(expulsions)
            .map(|expulsion| Signed::sign(expulsion, &authority).map_err(domain))
            .collect::<Result<Vec<_>>>()?,
    };
    org_root::print(&serde_json::json!({
        "members": members,
        "decisions": decisions,
        "unverified_decisions": records.unverified,
        "device_removals": reissue.expulsions.iter().filter(|word|word.statement.device.is_some()).collect::<Vec<_>>(),
        "left_out": outside,
        "expelled": expelled,
        "check": "Read the list. Everyone under `members` stays in the org. If you do not know one of them, stop here and run this again with `--without <principal>`: a thief who used your daemon can have enrolled somebody. Everyone under `left_out` is out, and so is anybody else the key transparency log names. Whoever you named with `--without` also leaves every space for good and would need a new identity to come back. Everyone under `expelled` was expelled before and stays out. If you did not expel one of them, a thief did: that cannot be taken back, so enroll them again as somebody new.",
    }))?;
    let mut input = DeviceInput::stdin();
    org_root::confirmed(
        &mut input,
        format!(
            "Give org {} a new root and a new authority key.\nOld root: {}\nNew root: {}\n{} members stay, {} are left out, {} stay expelled.{leaving}\nRetain {} journal decisions at their original positions. Exclude {} unverifiable decisions listed above. Check them and the listed removals before confirming. Unredeemed tickets expire.\nNobody else follows this by themselves: each member and broker pins it by hand, and is cut off until then.",
            present.org,
            org_root::fingerprint(&present.root),
            org_root::fingerprint(&reissue.anchor.root),
            reissue.credentials.len(),
            outside.len(),
            expelled.len(),
            reissue.decisions.len(),
            records.unverified.len(),
        ),
    )
    .await?;
    let suspect = records.unverified.len()
        + decisions
            .iter()
            .filter(|value| value["in_compromise_window"] == true)
            .count();
    if suspect > 0 {
        org_root::confirmed(&mut input, format!("Review the {suspect} flagged decisions. Only rows marked keep will be signed again. Vetoes stay. To keep an excluded transfer, stop and run again with --keep-decision PRINCIPAL:POSITION for that row. Unverified decisions cannot be kept.")).await?;
    }
    let keys = runtime.identity_keys()?;
    let next = if directory.is_some() {
        let mut config = if let Some(held) = offline {
            held.configuration.statement
        } else {
            let old = keys
                .signing_key(ROOT_KEY)
                .map_err(domain)?
                .ok_or_else(|| Error::denied(NEED_ROOT))?;
            crate::identity_authority::configuration(&runtime, &old)
                .await?
                .statement
        };
        config.authority = reissue.authority()?.clone();
        config.version = config
            .version
            .checked_add(1)
            .ok_or_else(|| Error::malformed("authority version"))?;
        let next = Online {
            namespace: sign_domain(reissue.anchor.org, generation, &config.namespace, &root)?,
            configuration: Signed::sign(config, &root).map_err(domain)?,
            pin: Some(reissue.clone()),
        };
        next.anchor(state)?;
        keys.put_signing_key(STAGED, &authority).map_err(domain)?;
        Some(next)
    } else {
        for (name, key) in [(NEXT_ROOT, &root), (NEXT_AUTHORITY, &authority)] {
            keys.put_signing_key(name, key).map_err(domain)?;
        }
        None
    };
    rtk_env::failpoint!("org-root.replace.before_commit")
        .map_err(|_| Error::refused(Outcome::Failed, "stopped before the new root was named"))?;
    if let Some(next) = next {
        next.commit(state)?;
        next.settle(state, &keys)?;
        note!(
            Info,
            Step::Admission,
            "committed replacement inventory with an offline root",
            org = reissue.anchor.org
        );
    } else {
        commit(state, &reissue)?;
    }
    rtk_env::failpoint!("org-root.replace.after_commit").map_err(|_| {
        Error::refused(
            Outcome::Failed,
            "replacement committed, use --resume for the pin",
        )
    })?;
    result(&reissue)
}

/// Finish key installation and return the exact committed pin, even after a restart.
pub async fn resume(state: &Path) -> Result<()> {
    let runtime = EndpointRuntime::open(state).await?;
    crate::identity::require_founder(&runtime).await?;
    let pin = replacement(state)?
        .filter(|pin| !pin.credentials.is_empty())
        .ok_or_else(|| Error::refused(Outcome::NotFound, "no committed root replacement"))?;
    pin.check()?;
    result(&pin)
}

fn result(reissue: &Reissue) -> Result<()> {
    org_root::print(&serde_json::json!({
        "pin": org_root::text(reissue)?,
        "fingerprint": reissue.fingerprint()?,
        "member_steps": MEMBER_STEPS,
        "steps": "1. Start this daemon: it takes the new keys into use. 2. Give every member the `pin` text by any channel, and the fingerprint in person or by phone. 3. If your broker is not this daemon's own, its operator runs `rtkd org-root install --anchor <file>` with this text and restarts it. 4. The thief also has this device's own keys: run `rtk device rotate` and `rtk custodian rotate` here, and replace every credential for another service that this machine held.",
    }))
}

/// What the person who replaces the root confirms about the `count` principals they left out by name,
/// `own` being those that are agents of this machine.
fn leave_for_good(count: usize, own: &[&str]) -> String {
    if count == 0 {
        return String::new();
    }
    let own = match own {
        [] => "None of them is an agent of yours on this machine.".to_owned(),
        own => {
            let names: Vec<_> = own.iter().map(|name| format!("{name:?}")).collect();
            format!(
                "YOUR OWN agents on this machine among them ({}): {}.",
                own.len(),
                names.join(", ")
            )
        }
    };
    format!(
        "\nLeft out by name with --without: {count}. They leave every space for good. This cannot be taken back: to return, each needs a new identity. {own}"
    )
}

/// Take `reissue` on at `endpoint`: its own credential and those it knows of others.
pub(crate) async fn take_on(endpoint: &rtk_sdk::Endpoint, reissue: &Reissue) -> Result<()> {
    if !reissue.rotations.is_empty() {
        endpoint
            .remember_installed_rotations(reissue.anchor.org, reissue.rotations.clone())
            .await
            .map_err(domain)?;
    }
    if reissue.credentials.is_empty()
        && (reissue.rotations.is_empty()
            || endpoint.identity().await.map_err(domain)?.authority.key != reissue.authority()?.key)
    {
        return Ok(());
    }
    endpoint
        .take_on_reissued_with_decisions(
            reissue.authority()?.clone(),
            reissue.credentials.clone(),
            reissue.expulsions.clone(),
            reissue.decisions.clone(),
        )
        .await
        .map_err(domain)
}

/// Sign the founder's org admission list (§7.5).
pub async fn destinations(state: &Path, generation: u64, ids: &[String], out: &Path) -> Result<()> {
    let (_runtime, root, anchor) = founder(state).await?;
    org_root::sign_destinations(anchor.org, &root, generation, ids, out).await
}

/// Sign what the founder's managed devices declare (§7.5).
pub async fn declaration(
    state: &Path,
    days: u64,
    declarations: &[String],
    out: &Path,
) -> Result<()> {
    let (_runtime, root, anchor) = founder(state).await?;
    org_root::sign_declarations(anchor.org, &root, days, declarations, out).await
}

/// Once the founder takes the root offline this file is the commit point. It
/// contains only public, signed data. The root pin stays in the existing bootstrap.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Online {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Reissue>,
    pub namespace: Signed<rtk_identity::OrgNamespace>,
    pub configuration: Signed<rtk_authority::OrgConfiguration>,
}

const ONLINE: &str = "online-authority.rce";
const STAGED: &str = "daemon-identity-authority.staged";
pub(crate) const NEED_ROOT: &str = "the organization's offline root is needed. Stop the founder, connect its root storage and run `rtkd org-root renew --state-dir STATE --key-dir KEYS`";

pub(crate) fn online(state: &Path) -> Result<Option<Online>> {
    match std::fs::read(state.join(ONLINE)) {
        Ok(bytes) => rtk_codec::from_slice(&bytes)
            .map(Some)
            .map_err(Error::unreadable("online authority")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Only the public configuration and anchor travel to the offline signer.
pub async fn export(state: &Path) -> Result<()> {
    let runtime = EndpointRuntime::open(state).await?;
    let held = online(state)?
        .ok_or_else(|| Error::denied("first move this root offline with org-root renew"))?;
    let anchor = held.anchor(state)?;
    crate::identity::require_founder(&runtime).await?;
    let trust = org_root::OrgTrust {
        configuration: crate::roles::AuthorityRoleConfiguration {
            root: anchor.root,
            organization: held.configuration,
            recertified: anchor.authorities.clone(),
            postgres: None,
            restored: false,
            last_verified_journal_head: None,
            bounds: runtime.endpoint().security_bounds().await.map_err(domain)?,
        },
        anchor,
    };
    org_root::print(
        &serde_json::json!({"trust":org_root::text(&trust)?, "root":org_root::fingerprint(&trust.anchor.root)}),
    )
}

impl Online {
    fn commit(&self, state: &Path) -> Result<()> {
        org_root::write(
            &state.join(ONLINE),
            &rtk_codec::to_vec(self).map_err(domain)?,
        )
    }

    async fn install(mut self, state: &Path, carried: org_root::Rotation) -> Result<()> {
        let runtime = EndpointRuntime::open(state).await?;
        let anchor = self.anchor(state)?;
        let mut pin = self
            .pin
            .take()
            .unwrap_or_else(|| org_root::anchor_pin(&anchor));
        if pin.rotations.last() != Some(&carried.statement) {
            let next = carried.next.ok_or_else(|| {
                Error::malformed("offline rotation needs its public configuration")
            })?;
            let live = successor(&runtime, &anchor, &carried.statement).await?;
            let rtk_identity::OrgRootStatement::Rotation { rotation } = &carried.statement else {
                return Err(Error::malformed("root rotation"));
            };
            if next.anchor.org != anchor.org
                || next.anchor.root != live.key()
                || next.anchor.generation != live.generation()
                || next.anchor.signers.as_ref() != live.signers()
                || next.anchor.probationary != anchor.probationary
                || next.anchor.authorities != rotation.rotation.authorities
                || next.configuration.root != live.key()
            {
                return Err(Error::denied(
                    "rotation does not follow the installed founder pin",
                ));
            }
            let mut expected = self.configuration.statement.clone();
            let certificate = next
                .anchor
                .authorities
                .first()
                .filter(|cert| cert.key == expected.authority.key)
                .ok_or_else(|| Error::denied("rotation must retain the online issuer"))?;
            expected.authority = certificate.clone();
            expected.version = expected
                .version
                .checked_add(1)
                .ok_or_else(|| Error::malformed("authority version"))?;
            let namespace = next
                .anchor
                .namespace
                .as_ref()
                .ok_or_else(|| Error::malformed("missing signed domain"))?;
            let domain_name = anchor
                .namespace
                .as_ref()
                .map_or(expected.namespace.as_str(), |ns| {
                    ns.statement.domain.as_str()
                });
            if next
                .configuration
                .organization
                .verify(&live.key())
                .map_err(domain)?
                != &expected
                || namespace.statement.domain != domain_name
                || anchor.authorities.iter().any(|old| {
                    !next.anchor.authorities.iter().any(|new| {
                        new.key == old.key
                            && new.issued_at == old.issued_at
                            && new.expiry >= old.expiry
                    })
                })
            {
                return Err(Error::denied(
                    "rotation changed the organization or lost an issuer",
                ));
            }
            next.anchor.org_root().map_err(domain)?;
            self.namespace = namespace.clone();
            self.configuration = next.configuration.organization;
            pin.anchor = next.anchor;
            pin.rotations.push(carried.statement);
            pin.check()?;
            self.pin = Some(pin.clone());
            self.commit(state)?;
            note!(
                Info,
                Step::Admission,
                "installed offline root rotation after verifying both roots, signer threshold and operator configuration",
                org = anchor.org
            );
        }
        let broker = org_root::anchor_pin(&pin.anchor);
        org_root::print(
            &serde_json::json!({"org":pin.anchor.org, "root":org_root::fingerprint(&pin.anchor.root), "generation":pin.anchor.generation, "pin":org_root::text(&broker)?, "fingerprint":broker.fingerprint()?}),
        )
    }

    fn anchor(&self, state: &Path) -> Result<TrustAnchor> {
        let bootstrap: crate::endpoint::PublicBootstrap =
            rtk_codec::from_slice(&std::fs::read(state.join("endpoint-bootstrap.rce"))?)
                .map_err(Error::unreadable("founder's public pin"))?;
        let mut anchor = if let Some(pin) = &self.pin {
            pin.check()?;
            if bootstrap.anchor.org != pin.anchor.org
                || bootstrap.anchor.generation > pin.anchor.generation
            {
                return Err(Error::denied("offline pin is behind this organization"));
            }
            pin.anchor.clone()
        } else {
            bootstrap.anchor
        };
        let config = self.configuration.verify(&anchor.root).map_err(domain)?;
        self.namespace.verify(&anchor.root).map_err(domain)?;
        if config.org != anchor.org || config.authority.org != anchor.org {
            return Err(Error::denied(
                "online authority belongs to another organization",
            ));
        }
        if let Some(connection) = crate::connection::pinned(state)?
            && connection.broker.anchor.root == anchor.root
        {
            anchor.namespace = connection.broker.anchor.namespace;
        }
        // The broker still needs the retiring certificates to recognize members
        // reconnecting with credentials it hasn't renewed yet.
        anchor
            .authorities
            .retain(|old| old.key != config.authority.key);
        anchor.authorities.insert(0, config.authority.clone());
        anchor.authorities.truncate(32);
        let root = anchor.org_root().map_err(domain)?;
        config
            .authority
            .verify(&root, config.authority.issued_at)
            .map_err(domain)?;
        Ok(anchor)
    }

    /// Finish an interrupted switch before using the online key.
    pub(crate) fn settle(&self, state: &Path, keys: &FileKeyStore) -> Result<TrustAnchor> {
        let anchor = self.anchor(state)?;
        let wanted = self.configuration.statement.authority.key;
        if keys
            .signing_key(AUTHORITY_KEY)
            .map_err(domain)?
            .is_none_or(|key| key.verifying_key() != wanted)
        {
            let next = keys
                .signing_key(STAGED)
                .map_err(domain)?
                .filter(|key| key.verifying_key() == wanted)
                .ok_or_else(|| Error::denied("missing online authority key"))?;
            keys.put_signing_key(AUTHORITY_KEY, &next).map_err(domain)?;
        }
        keys.remove(STAGED).map_err(domain)?;
        if keys.signing_key(ROOT_KEY).map_err(domain)?.is_some() {
            keys.remove(ROOT_KEY).map_err(domain)?;
        }
        org_root::pin_remote(state, &anchor)?;
        Ok(anchor)
    }
}

fn outside(state: &Path, directory: &Path) -> Result<()> {
    rtk_ipc::ensure_secure_socket_dir(directory)?;
    if directory.canonicalize()?.starts_with(state.canonicalize()?) {
        return Err(Error::denied(
            "keep the offline root outside the daemon state directory",
        ));
    }
    Ok(())
}

/// On a stopped founder, take the root offline on first use and replace the
/// online signing key. Only this command opens the removable key directory.
pub async fn renew(state: &Path, directory: &Path) -> Result<()> {
    if !state.join("endpoint-bootstrap.rce").is_file() {
        return Err(Error::refused(Outcome::NotFound, "a founder's state here"));
    }
    let runtime = EndpointRuntime::open(state).await?;
    let anchor = runtime.broker_anchor().await?;
    let endpoint = runtime.endpoint();
    let live = endpoint.org_root(anchor.org).await.map_err(domain)?;
    if live.key() != anchor.root || live.is_compromised() {
        return Err(Error::denied("renewal needs the current healthy root"));
    }
    let keys = runtime.identity_keys()?;
    let local = keys.signing_key(ROOT_KEY).map_err(domain)?;
    let provider = crate::provider::offline(directory, org_root::ROOT, KeyClass::OrgRoot)?;
    if provider.is_none() && local.is_none() && !directory.join("keys.rce").is_file() {
        return Err(Error::refused(Outcome::TargetUnavailable, NEED_ROOT));
    }
    outside(state, directory)?;
    let stored = match provider {
        Some(key) => Some(key),
        None => crate::custody::key_store(directory)?
            .signing_key(org_root::ROOT)
            .map_err(domain)?,
    };
    let root = stored
        .as_ref()
        .or(local.as_ref())
        .filter(|key| key.verifying_key() == anchor.root)
        .ok_or_else(|| Error::denied(NEED_ROOT))?;
    let old = crate::identity::org_authority(&runtime).await?;
    let now = endpoint.now();
    let authority = SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority);
    let certificate = IdentityAuthorityKeyCertificate::sign(
        anchor.org,
        authority.verifying_key(),
        endpoint
            .identity()
            .await
            .map_err(domain)?
            .authority
            .issued_at
            .min(now),
        now.saturating_add(org_root::AUTHORITY_LIFETIME),
        root,
    )
    .map_err(domain)?;
    org_root::confirmed(&mut DeviceInput::stdin(), format!(
        "Keep root {} of organization {} on removable storage. Remove its copy from this daemon. Replace online key {} with {} until {}. Disconnect the storage before restarting.",
        org_root::fingerprint(&anchor.root), anchor.org, org_root::fingerprint(&old.verifying_key()),
        org_root::fingerprint(&certificate.key), certificate.expiry.rfc3339()
    )).await?;
    if stored.is_none() {
        crate::custody::key_store(directory)?
            .put_signing_key(org_root::ROOT, root)
            .map_err(domain)?;
    }
    let held = match online(state)? {
        Some(online) => online.configuration,
        None => crate::identity_authority::configuration(&runtime, root).await?,
    };
    held.verify(&anchor.root).map_err(domain)?;
    let mut public = org_root::anchor_pin(&anchor);
    public.rotations = rotations(state)?;
    let next = Online {
        pin: Some(public),
        namespace: sign_domain(anchor.org, anchor.generation, "local.invalid", root)?,
        configuration: Signed::sign(
            rtk_authority::OrgConfiguration {
                version: held
                    .statement
                    .version
                    .checked_add(1)
                    .ok_or_else(|| Error::malformed("authority version"))?,
                authority: certificate.clone(),
                ..held.statement
            },
            root,
        )
        .map_err(domain)?,
    };
    keys.put_signing_key(STAGED, &authority).map_err(domain)?;
    next.commit(state)?;
    let installed = next.settle(state, &keys)?;
    endpoint
        .renew_online(authority, certificate.clone())
        .await
        .map_err(domain)?;
    let identity = endpoint.identity().await.map_err(domain)?;
    runtime.save_public(
        "endpoint-bootstrap.rce",
        &rtk_codec::to_vec(&crate::endpoint::PublicBootstrap {
            identity,
            anchor: installed,
        })
        .map_err(domain)?,
    )?;
    org_root::print(&serde_json::json!({
        "root": org_root::fingerprint(&anchor.root),
        "authority": org_root::fingerprint(&certificate.key),
        "renew_before": certificate.expiry.rfc3339(),
    }))
}

#[cfg(test)]
mod tests {
    use super::leave_for_good;

    #[test]
    fn whoever_leaves_someone_out_reads_that_it_is_final_and_which_are_their_own() {
        assert_eq!(leave_for_good(0, &[]), "");
        let others = leave_for_good(2, &[]);
        assert!(others.contains("--without: 2."), "{others}");
        assert!(others.contains("cannot be taken back"), "{others}");
        assert!(others.contains("None of them"), "{others}");
        let own = leave_for_good(3, &["bob", "a\nb"]);
        assert!(own.contains(r#"among them (2): "bob", "a\nb"."#), "{own}");
    }
}
