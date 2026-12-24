//! Concrete journaled authority for local enrollment (PRD §4.7, §13.8, §19). Remote
//! organizations require their own configured authority; a local key never controls that org.
use crate::{Error, Result, endpoint::EndpointRuntime, ops::domain};
use rtk_authority::{
    Authority, ControllerHandleRequest, HandleAction, OperatorCommand, OrgConfiguration,
    PrincipalRecord,
};
use rtk_crypto::{ComputePool, FileKeyStore, KeyStore, SigningKey};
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
) -> Result<(Arc<LocalAuthority>, Option<Arc<SigningKey>>)> {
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
    if let Some((authority, controller)) = open.as_ref()
        && authority.configuration().authority == certificate
    {
        return Ok((authority.clone(), controller.clone()));
    }
    *open = None;
    let (authority, controller) = open_local(runtime, state_dir).await?;
    let opened = (Arc::new(authority), controller.map(Arc::new));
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

async fn open_local(
    runtime: &EndpointRuntime,
    state_dir: &Path,
) -> Result<(LocalAuthority, Option<SigningKey>)> {
    let directory = state_dir.join("identity-authority");
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let keys = runtime.identity_keys()?;
    let root_key = keys
        .signing_key(crate::endpoint::ROOT_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::denied("local authority root"))?;
    // Absent once the principal's controllers are on another device: the authority is configured
    // and has adopted the principal by then.
    let [working, recovery] = crate::second_device::CONTROLLER_KEYS;
    let controller = keys.signing_key(working).map_err(domain)?;
    let operator = || {
        controller
            .as_ref()
            .ok_or_else(|| Error::denied("local authority controller"))
    };
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    let org = identity.credential.statement.org;
    let generation = runtime.broker_anchor().await?.generation;
    let mut root = rtk_identity::OrgRoot::new(org, root_key.verifying_key())
        .pinned(generation, None)
        .map_err(domain)?;
    root.pin_namespace(
        &Signed::sign(
            rtk_identity::OrgNamespace {
                org,
                domain: "local.invalid".into(),
                root_generation: generation,
            },
            &root_key,
        )
        .map_err(domain)?,
    )
    .map_err(domain)?;
    let seeds = runtime
        .endpoint()
        .local_authority_seeds()
        .await
        .map_err(domain)?;
    let config: Signed<OrgConfiguration> = match std::fs::read(directory.join(CONFIGURATION)) {
        Ok(bytes) => {
            let held: Signed<OrgConfiguration> = rtk_codec::from_slice(&bytes).map_err(domain)?;
            under_root(held, &directory, &root_key, &identity.authority)?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let config = Signed::sign(
                OrgConfiguration {
                    version: 1,
                    org,
                    namespace: "local.invalid".into(),
                    operators: vec![operator()?.verifying_key()],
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
                &root_key,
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
            &root_key,
        )
        .map_err(domain)?;
        save(&directory, &renewed)?;
        renewed
    } else {
        config
    };
    for former in former_authorities(&directory)? {
        root.recertify(former).map_err(domain)?;
    }
    let primary = Arc::new(SqlitePrimaryStore::open(directory.join("primary.db")).map_err(domain)?);
    let journal = Arc::new(SqliteJournalStore::open(directory.join("journal.db")).map_err(domain)?);
    let lease = rtk_store::SequencerLease::new(
        // The root names the holder, so another root is another generation.
        Generation(generation.saturating_add(1)),
        rtk_proto::BrokerId::from_bytes(root_key.verifying_key().to_bytes()),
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
    .map_err(domain)?;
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
                    tracing::warn!(target: "rtk_service", %error, "this org's authority did not take its principal's renewed credential");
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
        // Each device a code admitted, with the rotation that spent the code.
        let recoveries = facts
            .chain
            .iter()
            .filter(|entry| {
                matches!(
                    entry.certificate.statement.admitted_by,
                    rtk_proto::Admitter::RecoverySigner(_)
                )
            })
            .zip(&facts.recovery_changes)
            .map(|(entry, change)| rtk_authority::Recovery {
                signer: entry.signer,
                certificate: entry.certificate.clone(),
                rotation: change.rotation.clone(),
                device_signature: change.device_signature,
                announcement: None,
                controllers: None,
            })
            .collect::<Vec<_>>();
        authority
            .adopt_principal(command(
                &authority,
                operator()?,
                PrincipalRecord {
                    authority_certificate: identity.authority,
                    enrollment: rtk_authority::EnrollmentResult {
                        credential: identity.credential,
                        certificate: identity.certificate,
                        admitted_by_label: None,
                    },
                    recovery_key: recoveries
                        .last()
                        .map(|recovery| recovery.rotation.statement.new_key)
                        .or(facts.recovery_key),
                    recovery_binding: facts.recovery_binding,
                    recoveries,
                    revoked: false,
                    revoked_devices: Default::default(),
                    reissued_from: None,
                    high_risk_withheld_until: None,
                    devices: facts
                        .chain
                        .into_iter()
                        .map(|entry| entry.certificate)
                        .collect(),
                },
                runtime.endpoint().now(),
            )?)
            .await
            .map_err(domain)?;
    }
    Ok((authority, controller))
}

fn command<T: serde::Serialize>(
    authority: &LocalAuthority,
    signer: &SigningKey,
    action: T,
    now: rtk_types::Timestamp,
) -> Result<Signed<OperatorCommand<T>>> {
    let mut nonce = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    Signed::sign(
        OperatorCommand {
            org: authority.configuration().org,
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
    let (authority, controller) = open(runtime, state_dir).await?;
    let controller = controller.ok_or_else(|| {
        Error::refused(
            Outcome::SeparationRequired,
            "this principal's controllers are on another device, and a handle needs their signature",
        )
    })?;
    let controllers = runtime
        .endpoint()
        .principal_controller_set(principal)
        .await
        .map_err(domain)?;
    if controllers.use_threshold() != 1
        || !controllers
            .keys()
            .contains(&rtk_proto::KeyMaterial::Ed25519(controller.verifying_key()))
    {
        return Err(Error::denied("available handle controller"));
    }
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
    let signature = controller
        .sign(request.statement_class(), &request)
        .map_err(domain)?;
    let event = authority
        .request_handle(request, vec![(controller.verifying_key(), signature)])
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
        let signature = controller
            .sign(forward.statement_class(), &forward)
            .map_err(domain)?;
        authority
            .publish_forward(forward, vec![(controller.verifying_key(), signature)])
            .await
            .map_err(domain)?;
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
                tracing::info!(target: "rtk_service", %device, "finished the removal of a device")
            }
            Err(error) => {
                tracing::warn!(target: "rtk_service", %device, outcome = %rtk_types::HasOutcome::outcome(&error), "the removal of a device is not finished");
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
/// [`resume_removals`]; what is refused does not.
pub(crate) async fn revoke(
    runtime: &EndpointRuntime,
    state_dir: &Path,
    device: rtk_types::DeviceId,
) -> Result<rtk_api::dto::Committed> {
    // A command and the maintenance round may be at the same removal.
    let _one = runtime.removals.lock().await;
    let signed = runtime.endpoint().sign_device_removal(device).await;
    let removal = unless_refused(runtime, device, signed).await?;
    // Where somebody else's broker holds the journal, that is the one place it is recorded.
    let authority = match state_dir.join("remote-broker.rce").try_exists()? {
        true => None,
        false => Some(open(runtime, state_dir).await?.0),
    };
    let known = match &authority {
        None => true,
        Some(authority) => authority
            .principal(runtime.principal())
            .await
            .map_err(domain)?
            .revoked_devices
            .contains(&device),
    };
    let event = match &authority {
        Some(authority) if !known => authority
            .remove_device(runtime.device(), removal.clone())
            .await
            .map_err(domain)?,
        _ => {
            let digest = rtk_proto::tagged_digest("ratatoskr.authority.device-removal", &removal)
                .map_err(domain)?;
            let mut id = [0; 16];
            id.copy_from_slice(&digest[..16]);
            rtk_proto::AuthorityEvent::Revocation {
                id: rtk_proto::RevocationId::from_bytes(id),
                target: rtk_proto::RevocationTarget::Device {
                    principal: runtime.principal(),
                    device,
                },
                // The broker takes a request of now, and the removal may be dated later.
                at: removal.statement.removed_at.min(runtime.endpoint().now()),
                compromised_since: None,
            }
        }
    };
    let rtk_proto::AuthorityEvent::Revocation {
        id,
        target,
        compromised_since,
        ..
    } = event
    else {
        return Err(Error::malformed("device authority event"));
    };
    let client = runtime.sequencer().await?;
    let mut record = rtk_identity::RevocationRecord {
        id,
        target,
        // When it is asked for, not when the removal was signed: the first attempt may have found
        // no broker, and one that arrives much later is refused as a replay.
        sequenced_at: runtime.endpoint().now(),
        compromised_since,
        journal_position: None,
    };
    let published = runtime
        .endpoint()
        .publish_device_revocation(&client, &record)
        .await;
    let acknowledged = unless_refused(runtime, device, published).await?;
    rtk_env::failpoint!("device.removal.revoked").map_err(domain)?;
    // Asked again, it is the same removal, however far the journal has come since.
    let applied = runtime.endpoint().removal_position(device).await;
    let position = match (applied.map_err(domain)?, &authority) {
        (Some(applied), _) => applied.0,
        (None, Some(authority)) => authority.journal_head().await.map_err(domain)?.position,
        (None, None) => acknowledged.position,
    };
    record.journal_position = Some(rtk_types::Seq(position));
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
    let mut seq = rtk_types::Seq(position);
    for space in spaces {
        let removed = async {
            let endpoint = runtime.endpoint();
            let outbox = endpoint.queue_native_removal(space, device).await?;
            endpoint.commit_native_change(&client, outbox).await
        };
        match removed.await {
            Ok(at) => seq = at,
            // The revocation stands. Another member knows of it by now and may have committed
            // first, and what is left is removed by the next round of maintenance (§4.7).
            Err(error) => {
                tracing::info!(target: "rtk_service", %space, %device, outcome = %rtk_types::HasOutcome::outcome(&error), "a revoked device was not removed now");
            }
        }
    }
    Ok(rtk_api::dto::Committed {
        generation: Generation(1),
        seq,
    })
}
