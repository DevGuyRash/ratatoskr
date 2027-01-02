//! Concrete journaled authority for local enrollment (PRD §4.7, §13.8, §19). Remote
//! organizations require their own configured authority; a local key never controls that org.
use crate::{Error, Result, endpoint::EndpointRuntime, ops::domain};
use rtk_authority::{
    Authority, ControllerHandleRequest, HandleAction, OperatorCommand, OrgConfiguration,
    PrincipalRecord,
};
use rtk_crypto::{ComputePool, FileKeyStore, KeyStore, SigningKey};
use rtk_env::log::{Step, note};
use rtk_proto::{Signed, Statement};
use rtk_store::{JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{DurationMs, Generation, Outcome, PrincipalId};
use std::{num::NonZeroUsize, path::Path, sync::Arc};

/// The signed configuration of the local authority.
const CONFIGURATION: &str = "configuration.rce";

pub(crate) type LocalAuthority = Authority<SqlitePrimaryStore, SqliteJournalStore, FileKeyStore>;

pub(crate) async fn open(
    runtime: &EndpointRuntime,
    state_dir: &Path,
) -> Result<Arc<LocalAuthority>> {
    if state_dir.join("remote-broker.rce").try_exists()? {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "remote identity authority",
        ));
    }
    // One authority owns the stores, compute pool and writer lock for this runtime. The lock
    // also serializes first use so concurrent calls cannot race initialization. It is opened
    // again once the certificate it signs under was renewed (§4.1).
    let certificate = runtime
        .endpoint()
        .identity()
        .await
        .map_err(domain)?
        .authority;
    let mut open = runtime.identity_authority.lock().await;
    if let Some(authority) = open.as_ref()
        && authority.configuration().authority == certificate
    {
        return Ok(authority.clone());
    }
    *open = None;
    let opened = Arc::new(open_local(runtime, state_dir).await?);
    // A space that is unable to send must never prevent revocation or recovery.
    if let Err(error) = share_renames(runtime, &opened).await {
        note!(
            Warn,
            Step::Admission,
            "notices of a new local name wait for the next upkeep",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
    }
    *open = Some(opened.clone());
    Ok(opened)
}

/// Keep `config` beside the authority's stores.
fn save(directory: &Path, config: &Signed<OrgConfiguration>) -> Result<()> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&rtk_codec::to_vec(config).map_err(domain)?)?;
    file.as_file().sync_all()?;
    file.persist(directory.join(CONFIGURATION))
        .map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// Have this daemon's own org adopt its principal, where it is its own org: the command is signed
/// with a controller key, which is about to be destroyed here (§12.9).
pub(crate) async fn adopt(runtime: &EndpointRuntime) -> Result<()> {
    let state = runtime.state_directory().to_owned();
    if state.join("remote-broker.rce").try_exists()? {
        return Ok(());
    }
    // Only the founder holds the identity authority.
    let authority = runtime
        .identity_keys()?
        .signing_key(crate::endpoint::AUTHORITY_KEY)
        .map_err(domain)?;
    if authority.is_none() {
        return Ok(());
    }
    open(runtime, &state).await.map(|_| ())
}

const FORMER: &str = "former-authorities.rce";

/// The authority keys of the roots before this one, certified again for reading this authority's
/// own records and nothing else: no certificate here leaves the machine.
fn former_authorities(
    directory: &Path,
) -> Result<Vec<rtk_identity::IdentityAuthorityKeyCertificate>> {
    match std::fs::read(directory.join(FORMER)) {
        Ok(bytes) => rtk_codec::from_slice(&bytes).map_err(domain),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// `held`, or its next version where the root that signed it was replaced
/// ([`crate::founded_root`]).
fn under_root(
    held: Signed<OrgConfiguration>,
    directory: &Path,
    root: &SigningKey,
    authority: &rtk_identity::IdentityAuthorityKeyCertificate,
) -> Result<Signed<OrgConfiguration>> {
    if held.verify(&root.verifying_key()).is_ok() {
        return Ok(held);
    }
    let mut former = former_authorities(directory)?;
    if former
        .iter()
        .all(|old| old.key != held.statement.authority.key)
    {
        former.push(held.statement.authority.clone());
    }
    let former = former
        .into_iter()
        .map(|old| {
            rtk_identity::IdentityAuthorityKeyCertificate::sign(
                old.org,
                old.key,
                old.issued_at,
                old.expiry,
                root,
            )
            .map_err(domain)
        })
        .collect::<Result<Vec<_>>>()?;
    crate::org_root::write(
        &directory.join(FORMER),
        &rtk_codec::to_vec(&former).map_err(domain)?,
    )?;
    let next = Signed::sign(
        OrgConfiguration {
            version: held
                .statement
                .version
                .checked_add(1)
                .ok_or_else(|| Error::malformed("org configuration version"))?,
            authority: authority.clone(),
            ..held.statement
        },
        root,
    )
    .map_err(domain)?;
    crate::org_root::write(
        &directory.join("configuration.rce"),
        &rtk_codec::to_vec(&next).map_err(domain)?,
    )?;
    Ok(next)
}

/// Root-signed configuration. An offline founder prepares the next one before
/// disconnecting the root, including when the authority has never run here.
pub(crate) async fn configuration(
    runtime: &EndpointRuntime,
    root_key: &SigningKey,
) -> Result<Signed<OrgConfiguration>> {
    let directory = runtime.state_directory().join("identity-authority");
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let keys = runtime.identity_keys()?;
    let [_, recovery] = crate::second_device::CONTROLLER_KEYS;
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    let org = identity.credential.statement.org;
    let seeds = runtime
        .endpoint()
        .local_authority_seeds()
        .await
        .map_err(domain)?;
    let config: Signed<OrgConfiguration> = match std::fs::read(directory.join(CONFIGURATION)) {
        Ok(bytes) => {
            let held: Signed<OrgConfiguration> = rtk_codec::from_slice(&bytes).map_err(domain)?;
            under_root(held, &directory, root_key, &identity.authority)?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let config = Signed::sign(
                OrgConfiguration {
                    version: 1,
                    org,
                    namespace: "local.invalid".into(),
                    operators: vec![operator(runtime)?.verifying_key()],
                    feed_readers: vec![],
                    security_owners: vec![runtime.principal()],
                    org_recovery_controller: keys
                        .signing_key(recovery)
                        .map_err(domain)?
                        .ok_or_else(|| Error::denied("local recovery controller"))?
                        .verifying_key(),
                    reidentification_threshold: 1,
                    authority: identity.authority.clone(),
                    kt_vrf: rtk_kt::VrfKey::from_secret(&seeds.0).public_key(),
                    kt_log: rtk_kt::TransparencySigningKey::from_seed(
                        "rtk.local.invalid/kt/1",
                        rtk_kt::NoteRole::Log,
                        &seeds.1,
                    )
                    .map_err(domain)?
                    .public_key(),
                },
                root_key,
            )
            .map_err(domain)?;
            save(&directory, &config)?;
            config
        }
        Err(error) => return Err(error.into()),
    };
    // The root renewed the certificate of the key this authority signs with (§4.1).
    let named = &config.statement.authority;
    let config = if named != &identity.authority && named.key == identity.authority.key {
        let renewed = Signed::sign(
            OrgConfiguration {
                version: config.statement.version.saturating_add(1),
                authority: identity.authority.clone(),
                ..config.statement
            },
            root_key,
        )
        .map_err(domain)?;
        save(&directory, &renewed)?;
        renewed
    } else {
        config
    };
    Ok(config)
}

fn operator(runtime: &EndpointRuntime) -> Result<SigningKey> {
    let [working, _] = crate::second_device::CONTROLLER_KEYS;
    runtime
        .identity_keys()?
        .signing_key(working)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::SeparationRequired, "local authority controller"))
}

async fn open_local(runtime: &EndpointRuntime, state_dir: &Path) -> Result<LocalAuthority> {
    let directory = state_dir.join("identity-authority");
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let keys = runtime.identity_keys()?;
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    let org = identity.credential.statement.org;
    let anchor = runtime.broker_anchor().await?;
    let generation = anchor.generation;
    let mut root = rtk_identity::OrgRoot::new(org, anchor.root)
        .pinned(generation, None)
        .map_err(domain)?;
    let (namespace, config) = if let Some(online) = crate::founded_root::online(state_dir)? {
        (online.namespace, online.configuration)
    } else {
        let key = keys
            .signing_key(crate::endpoint::ROOT_KEY)
            .map_err(domain)?
            .ok_or_else(|| Error::denied("local authority root"))?;
        (
            crate::founded_root::sign_domain(org, generation, "local.invalid", &key)?,
            configuration(runtime, &key).await?,
        )
    };
    root.pin_namespace(&namespace).map_err(domain)?;
    let seeds = runtime
        .endpoint()
        .local_authority_seeds()
        .await
        .map_err(domain)?;
    let former = if crate::founded_root::online(state_dir)?.is_some() {
        anchor.authorities
    } else {
        former_authorities(&directory)?
    };
    for former in former {
        root.recertify(former).map_err(domain)?;
    }
    let primary = Arc::new(SqlitePrimaryStore::open(directory.join("primary.db")).map_err(domain)?);
    let journal = Arc::new(SqliteJournalStore::open(directory.join("journal.db")).map_err(domain)?);
    let lease = rtk_store::SequencerLease::new(
        // The root names the holder, so another root is another generation.
        Generation(generation.saturating_add(1)),
        rtk_proto::BrokerId::from_bytes(anchor.root.to_bytes()),
    );
    journal
        .advance_generation(rtk_store::Scope::Org(org), lease.generation, lease.holder)
        .await
        .map_err(domain)?;
    let pool = Arc::new(
        ComputePool::new(
            NonZeroUsize::new(2).ok_or_else(|| Error::malformed("authority workers"))?,
            NonZeroUsize::new(32).ok_or_else(|| Error::malformed("authority queue"))?,
        )
        .map_err(domain)?,
    );
    let authority = Authority::open(
        primary,
        journal,
        lease,
        config,
        root,
        keys,
        "daemon-identity-authority".into(),
        runtime.endpoint().clock(),
        pool,
        seeds,
        false,
        None,
    )
    .await
    .map_err(domain)?
    .held_to(runtime.endpoint().security_bounds().await.map_err(domain)?);
    let needs_adoption = match authority.principal(runtime.principal()).await {
        Ok(record) => {
            let held = &record.enrollment.credential.statement;
            let now = runtime.endpoint().now();
            if rtk_identity::replaces(held, &identity.credential.statement, now) {
                // The handle lives here alone, so the renewal is said again with it.
                let mut next = identity.credential.statement.clone();
                next.handle.clone_from(&held.handle);
                let signer = runtime
                    .identity_keys()?
                    .signing_key(crate::endpoint::AUTHORITY_KEY)
                    .map_err(domain)?
                    .ok_or_else(|| Error::denied("local identity authority"))?;
                let renewal = rtk_identity::CredentialRenewal {
                    credential: Signed::sign(next, &signer).map_err(domain)?,
                    authority: identity.authority.clone(),
                };
                // What it holds otherwise stays usable without the later credential.
                if let Err(error) = authority.record_renewal(renewal).await {
                    note!(
                        Warn,
                        Step::Admission,
                        "this org's authority did not take its principal's renewed credential",
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            }
            false
        }
        Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::NotAdmitted => true,
        Err(error) => return Err(domain(error)),
    };
    if needs_adoption {
        let facts = runtime
            .endpoint()
            .identity_facts(runtime.principal())
            .await
            .map_err(domain)?;
        let record = PrincipalRecord {
            authority_certificate: identity.authority,
            enrollment: rtk_authority::EnrollmentResult {
                credential: identity.credential,
                certificate: identity.certificate,
                admitted_by_label: None,
            },
            recovery_key: facts.recovery_key,
            recovery_binding: facts.recovery_binding,
            recoveries: Vec::new(),
            revoked: false,
            revoked_devices: Default::default(),
            reissued_from: None,
            high_risk_withheld_until: None,
            proofs: facts
                .chain
                .iter()
                .skip(1)
                .map(|entry| (entry.certificate.statement.device, entry.proof.clone()))
                .collect(),
            devices: facts
                .chain
                .into_iter()
                .map(|entry| entry.certificate)
                .collect(),
        };
        authority
            .adopt_with_codes(command(
                authority.configuration().org,
                &operator(runtime)?,
                (record, facts.recovery_changes),
                runtime.endpoint().now(),
            )?)
            .await
            .map_err(domain)?;
    }
    Ok(authority)
}

pub(crate) fn command<T: serde::Serialize>(
    org: rtk_types::OrgId,
    signer: &SigningKey,
    action: T,
    now: rtk_types::Timestamp,
) -> Result<Signed<OperatorCommand<T>>> {
    let mut nonce = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    Signed::sign(
        OperatorCommand {
            org,
            signer: signer.verifying_key(),
            nonce,
            issued_at: now,
            expiry: now.saturating_add(DurationMs::from_mins(5)),
            action,
        },
        signer,
    )
    .map_err(domain)
}

/// A rename and its optional forward are separate decisions. Read the set and the key
/// for each signature, so no private copy survives the wait for the authority.
async fn sign_handle(
    runtime: &EndpointRuntime,
    request: &impl Statement,
) -> Result<(rtk_crypto::VerifyingKey, rtk_crypto::Signature)> {
    let set = runtime.endpoint().controller_set().await.map_err(domain)?;
    let controller = runtime.controller_for(&set)?.ok_or_else(|| {
        Error::refused(
            Outcome::SeparationRequired,
            "this machine cannot sign the handle request with a current controller key",
        )
    })?;
    let signature = controller
        .sign(request.statement_class(), request)
        .map_err(domain)?;
    Ok((controller.verifying_key(), signature))
}

async fn share_renames(runtime: &EndpointRuntime, authority: &LocalAuthority) -> Result<()> {
    let id = rtk_kt::LookupIdentifier::Principal(runtime.principal());
    if let rtk_kt::LookupResult::Found(proof) = authority.kt_lookup(id).await.map_err(domain)? {
        runtime
            .endpoint()
            .share_local_renames(proof.entry)
            .await
            .map_err(domain)?;
    }
    Ok(())
}

pub(crate) async fn handle(
    runtime: &EndpointRuntime,
    state_dir: &Path,
    principal: PrincipalId,
    action: HandleAction,
    from: Option<String>,
    forward_until: Option<rtk_types::Timestamp>,
) -> Result<String> {
    if principal != runtime.principal() {
        return Err(Error::denied("handle principal"));
    }
    let requested = match &action {
        HandleAction::Issue { handle, .. } => handle,
        HandleAction::Rename { new_handle, .. } => new_handle,
        _ => return Err(Error::denied("handle action")),
    };
    if rtk_identity::normalize_handle(requested)
        .map_err(domain)?
        .org
        != "local.invalid"
    {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "organization identity authority",
        ));
    }
    let authority = open(runtime, state_dir).await?;
    if let Some(ref from) = from {
        match authority
            .resolve_handle(principal, from)
            .await
            .map_err(domain)?
        {
            rtk_authority::Resolution::Principal(owner) if owner == principal => {}
            rtk_authority::Resolution::Retired { .. } => {
                return Err(Error::refused(Outcome::HandleRetired, "old handle"));
            }
            _ => return Err(Error::refused(Outcome::TargetUnavailable, "old handle")),
        }
    }
    let mut nonce = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    let request = ControllerHandleRequest {
        principal,
        action,
        nonce,
        issued_at: runtime.endpoint().now(),
        expiry: runtime
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(5)),
    };
    let signature = sign_handle(runtime, &request).await?;
    let event = authority
        .request_handle(request, vec![signature])
        .await
        .map_err(domain)?;
    if let (Some(old_handle), Some(until)) = (from, forward_until) {
        let forward = rtk_authority::ForwardRequest {
            principal,
            old_handle,
            target: rtk_authority::Forward {
                principal,
                org: authority.configuration().namespace.clone(),
                until,
            },
            issued_at: runtime.endpoint().now(),
        };
        let signature = sign_handle(runtime, &forward).await?;
        authority
            .publish_forward(forward, vec![signature])
            .await
            .map_err(domain)?;
    }
    // The name is changed. What the spaces do not hear now, they hear with the next upkeep.
    if event.old.is_some()
        && let Err(error) = share_renames(runtime, &authority).await
    {
        note!(
            Warn,
            Step::Admission,
            "notices of a new local name wait for the next upkeep",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
    }
    event
        .new
        .ok_or_else(|| Error::refused(Outcome::HandleRetired, "handle"))
}

/// Finish the removals of own devices that were cut off, by a stop of this program or because the
/// broker could not be reached (§4.7).
pub(crate) async fn resume_removals(runtime: &EndpointRuntime) -> Result<()> {
    for device in runtime
        .endpoint()
        .unfinished_removals()
        .await
        .map_err(domain)?
    {
        let resumed = async {
            let client = runtime.sequencer().await?;
            let settled = runtime.endpoint().resume_settlement(&client, device).await;
            unless_refused(runtime, device, settled).await?;
            revoke(runtime, runtime.state_directory(), device).await
        };
        match resumed.await {
            Ok(_) => {
                note!(
                    Info,
                    Step::Admission,
                    "finished the removal of a device",
                    device
                )
            }
            Err(error) => {
                note!(
                    Warn,
                    Step::Admission,
                    "the removal of a device is not finished; tried again next round",
                    device,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
    }
    Ok(())
}

/// The result of a step before the broker took the removal of `device`. A refusal ends the removal, so
/// that it is not carried out later, when nobody asks for it any more.
async fn unless_refused<T>(
    runtime: &EndpointRuntime,
    device: rtk_types::DeviceId,
    step: rtk_sdk::Result<T>,
) -> Result<T> {
    if let Err(error) = &step
        && matches!(
            rtk_types::HasOutcome::outcome(error),
            Outcome::PolicyDenied | Outcome::SeparationRequired | Outcome::NotFound
        )
    {
        runtime
            .endpoint()
            .abandon_device_removal(device)
            .await
            .map_err(domain)?;
    }
    step.map_err(domain)
}

/// Remove `device` from this principal everywhere: its revocation at the broker, which ends its
/// sessions, the signed removal in the principal's journal, on which every member puts it out, and
/// its place in this device's own spaces. What is cut off in between goes on in
/// [`resume_removals`]. The answer names each space still awaiting removal.
pub(crate) async fn revoke(
    runtime: &EndpointRuntime,
    state_dir: &Path,
    device: rtk_types::DeviceId,
) -> Result<(
    rtk_api::dto::Committed,
    std::collections::BTreeSet<rtk_types::SpaceId>,
)> {
    // A command and the maintenance round may be at the same removal.
    let _one = runtime.removals.lock().await;
    let signed = runtime.endpoint().sign_device_removal(device).await;
    let removal = unless_refused(runtime, device, signed).await?;
    let client = runtime.sequencer().await?;
    let mut record = runtime
        .endpoint()
        .device_revocation_request(&removal)
        .map_err(domain)?;
    let published = runtime
        .endpoint()
        .publish_device_revocation(&client, &record)
        .await;
    let acknowledged = unless_refused(runtime, device, published).await?;
    rtk_env::failpoint!("device.removal.revoked").map_err(domain)?;
    let position = runtime
        .endpoint()
        .removal_position(device)
        .await
        .map_err(domain)?
        .unwrap_or(rtk_types::Seq(acknowledged.position));
    record.journal_position = Some(position);

    // The broker commits for local and remote installations alike. Mirror the result in
    // the private handle authority only for a device it actually certified or adopted.
    // A later admission belongs to the principal journal alone.
    if !state_dir.join("remote-broker.rce").try_exists()? {
        let authority = open(runtime, state_dir).await?;
        let held = authority
            .principal(runtime.principal())
            .await
            .map_err(domain)?;
        if !held.revoked_devices.contains(&device)
            && held
                .devices
                .iter()
                .any(|entry| entry.statement.device == device)
        {
            authority
                .remove_device(runtime.device(), removal.clone())
                .await
                .map_err(domain)?;
        }
    }
    let spaces = runtime
        .endpoint()
        .apply_device_removal(removal, record)
        .await
        .map_err(domain)?;
    // The removal goes to the principal's journal, where its other devices read it.
    runtime
        .endpoint()
        .submit_device_set_changes(&client)
        .await
        .map_err(domain)?;
    let leaving = spaces.into_iter().map(|space| (space, device));
    let taken = runtime.endpoint().take_out_revoked(&client, leaving).await;
    let committed = rtk_api::dto::Committed {
        generation: Generation(1),
        seq: taken.at.unwrap_or(position),
    };
    Ok((committed, taken.left))
}

/// The revocation stands even if a membership commit has yet to land (§4.7).
pub(crate) fn still_leaving(
    spaces: &std::collections::BTreeSet<rtk_types::SpaceId>,
) -> Option<String> {
    if spaces.is_empty() {
        return None;
    }
    let names = spaces
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "Revocation is recorded. The daemon will retry removal in {} spaces where a revoked device may still have access until the membership change is committed: {names}. Check `rtk space get` for each space.",
        spaces.len()
    ))
}
