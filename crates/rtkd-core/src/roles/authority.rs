//! The supervised identity authority (PRD §4.2, §4.11, §17.5; spec 02 §3.2, §3.6, §3.9).
//!
//! The role serves `rtk-authority` for tickets, device codes, org and first-human enrollment, the
//! external-key status monitor and OPAQUE. Its root-pinned configuration is verified before any
//! store is created. At every start it acquires the next journal generation for its org scope, as
//! the broker's single-node coordinator does, so an earlier instance is fenced from writing. A
//! restored or unproven journal leaves it serving authenticated reads only.
use crate::{Error, Result, supervisor::RoleContext};
use protocol::{AuthorityFailure, MAX_FRAME, Reply, Secret, reply_frame, unframe};
use rtk_authority::{Authority, EnrollmentBearer, RequesterKey, STORAGE_KEY};
use rtk_crypto::{FileKeyStore, KeyClass, KeyStore, OsRng, SigningKey, VerifyingKey, X25519Secret};
use rtk_env::log::{Step, note};
use rtk_proto::{BrokerId, Signed};
use rtk_store::{
    JournalApplier, JournalHead, JournalStore, SequencerLease, SqliteJournalStore,
    SqlitePrimaryStore,
};
use rtk_types::{HasOutcome, OrgId, Outcome};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

pub mod bridge;
pub(crate) mod enrollment;
mod hsm;
mod monitor;
mod opaque;
mod protocol;
mod verifier;
pub use verifier::{VerifierProvisioning, VerifierRequest, VerifierResponse, verifier_declaration};

pub use monitor::{AuthorityMonitorNetwork, InternalSource};
pub(crate) use monitor::{FILE as MONITOR_NETWORK_FILE, network as monitor_network};
pub use opaque::{OpaqueLoginId, OpaqueOperation};
pub use protocol::{
    AuthorityFailure as AuthorityRefusal, AuthorityRequest, AuthorityResponse,
    Secret as AuthoritySecret, call_local_authority,
};

/// The authority's online signing key in its key store.
pub(crate) const IDENTITY_KEY: &str = "rtk-authority.identity";
const SEED_KEY: &str = "rtk-authority.kt-seed";

/// The root-pinned `state_dir/authority/configuration.rce`. The org root signs the
/// configuration offline; the role holds only its public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRoleConfiguration {
    pub root: VerifyingKey,
    pub organization: Signed<rtk_authority::OrgConfiguration>,
    /// Online keys of the org certified again under `root` after an earlier root was replaced
    /// (§18.6): principals enrolled under them stay enrolled.
    #[serde(default)]
    pub recertified: Vec<rtk_identity::IdentityAuthorityKeyCertificate>,
    /// PostgreSQL primary and journal. Absent, the role keeps local SQLite files whose journal
    /// never qualifies as independent, so a restore over it fails closed (§19).
    pub postgres: Option<AuthorityPostgres>,
    /// The primary was loaded from a backup. The role then serves only authenticated cursor
    /// reads unless the journal proves complete up to `last_verified_journal_head`.
    pub restored: bool,
    /// The last head an independent witness or mirror authenticated, never one a request names.
    pub last_verified_journal_head: Option<JournalHead>,
    /// The deployment's own security bounds (§3.9), durations in milliseconds. Of these the
    /// authority follows `controller-objection-window`, which it writes into credentials.
    #[serde(default)]
    pub bounds: rtk_types::SecurityBounds,
}

/// Public routing data. The key the authority shows PostgreSQL stays in its own file, never in
/// this one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityPostgres {
    pub primary: AuthorityDatabase,
    pub journal: AuthorityDatabase,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityDatabase {
    pub connection: String,
    /// PEM certificate authority the server's certificate must chain to.
    pub ca: PathBuf,
    /// The certificate this service shows that server in place of a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<rtk_broker::config::ClientCertificate>,
}

/// The public keys an operator certifies offline in the org's root-signed configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorityPublicKeys {
    pub identity: VerifyingKey,
    pub kt_vrf: rtk_kt::VrfPublicKey,
    pub kt_log: rtk_kt::TransparencyPublicKey,
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "authority role")
}

/// Derive the KT seeds from the dedicated stored secret, so no raw seed is ever exported.
type Seeds = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);
fn seeds(keys: &FileKeyStore, namespace: &str) -> Result<Seeds> {
    let key = keys
        .agreement_key(SEED_KEY)
        .map_err(domain)?
        .ok_or_else(|| {
            Error::refused(Outcome::TargetUnavailable, "authority keys unprovisioned")
        })?;
    let shared = key.diffie_hellman(&key.public_key()).map_err(domain)?;
    let mut vrf = Zeroizing::new([0; 32]);
    let mut log = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.role.authority.kt-vrf/1",
        shared.as_ref(),
        namespace.as_bytes(),
        vrf.as_mut(),
    )
    .map_err(domain)?;
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.role.authority.kt-log/1",
        shared.as_ref(),
        namespace.as_bytes(),
        log.as_mut(),
    )
    .map_err(domain)?;
    Ok((vrf, log))
}

/// Provision this service's encrypted key store and return only public material for the org to
/// certify. The identity-authority signing key never leaves the store.
pub async fn authority_public_keys(state: &Path, namespace: &str) -> Result<AuthorityPublicKeys> {
    #[cfg(windows)]
    rtk_ipc::ensure_secure_socket_dir(state)?;
    let directory = state.join("authority");
    let namespace = namespace.to_owned();
    crate::custody::pool()?
        .submit(move || {
            let keys = crate::custody::key_store(&directory)?;
            if keys.signing_key(IDENTITY_KEY).map_err(domain)?.is_none() {
                keys.put_signing_key(
                    IDENTITY_KEY,
                    &SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority),
                )
                .map_err(domain)?;
            }
            for name in [SEED_KEY, STORAGE_KEY] {
                if keys.agreement_key(name).map_err(domain)?.is_none() {
                    keys.put_agreement_key(name, &X25519Secret::generate(&mut OsRng))
                        .map_err(domain)?;
                }
            }
            let (vrf, log) = seeds(&keys, &namespace)?;
            let identity = keys
                .signing_key(IDENTITY_KEY)
                .map_err(domain)?
                .ok_or_else(|| Error::denied("authority identity key"))?
                .verifying_key();
            Ok(AuthorityPublicKeys {
                identity,
                kt_vrf: rtk_kt::VrfKey::from_secret(&vrf).public_key(),
                kt_log: rtk_kt::TransparencySigningKey::from_seed(
                    format!("rtk.{namespace}/kt/1"),
                    rtk_kt::NoteRole::Log,
                    &log,
                )
                .map_err(domain)?
                .public_key(),
            })
        })
        .map_err(domain)?
        .await
        .map_err(domain)?
}

/// The provisioned configuration, or `None` where this installation has no identity authority.
///
/// A directory or file that cannot be inspected is not an absent authority: it is an authority
/// that is provisioned and unavailable, which the caller must report and not skip.
fn read_configuration(directory: &Path) -> Result<Option<AuthorityRoleConfiguration>> {
    let unavailable = |_| Error::refused(Outcome::TargetUnavailable, "authority provisioning");
    let path = directory.join("configuration.rce");
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unavailable(error)),
    };
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err(Error::malformed("authority role configuration file"));
    }
    rtk_codec::from_slice_with_limits(
        &std::fs::read(path).map_err(unavailable)?,
        rtk_codec::Limits {
            max_size: 1024 * 1024,
            max_depth: 48,
            max_seq_len: 65_536,
        },
    )
    .map(Some)
    .map_err(domain)
}

/// What must hold before the authority may run at all: its configuration decodes and the pinned
/// org root signed it, and its encrypted keys exist. `None` is an installation without an
/// authority. Nothing is created or opened. The daemon checks this before supervising the role,
/// so a configuration that authorizes nothing, or that cannot be inspected, is reported by its own
/// typed refusal and never stops the endpoint; the role checks it again, because it alone
/// creates stores.
pub fn authority_provisioning(state: &Path) -> Result<Option<AuthorityRoleConfiguration>> {
    let directory = state.join("authority");
    let Some(configuration) = read_configuration(&directory)? else {
        return Ok(None);
    };
    configuration
        .organization
        .verify(&configuration.root)
        .map_err(domain)?;
    if !directory.join("keys.rce").is_file() {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "authority keys unprovisioned",
        ));
    }
    verifier::provisioned(&directory.join("verifier"))?;
    Ok(Some(configuration))
}

/// Move the org scope's fence to the next generation, held by this incarnation alone.
///
/// The holder is drawn fresh, because the stores treat an equal generation with an equal holder as
/// the same lease: a holder derived from the long-lived key would let two starts that read the
/// same head both be granted the same generation. With distinct holders the stores grant a
/// generation to one of them and refuse the other as fenced. The loser's start fails; the
/// supervisor restarts it, and it then reads the head the winner left and takes the next
/// generation, which fences the winner in turn. Either way exactly one incarnation can write.
async fn acquire_lease<J: JournalStore>(journal: &J, org: OrgId) -> Result<SequencerLease> {
    let scope = rtk_store::Scope::Org(org);
    let mut holder = [0; 32];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut holder);
    let holder = BrokerId::from_bytes(holder);
    let generation = journal
        .head(scope)
        .await
        .map_err(domain)?
        .generation
        .next()
        .ok_or_else(|| Error::refused(Outcome::Fenced, "authority journal generation"))?;
    journal
        .advance_generation(scope, generation, holder)
        .await
        .map_err(domain)?;
    Ok(SequencerLease::new(generation, holder))
}

#[cfg(feature = "postgres")]
async fn pg_pool(database: &AuthorityDatabase) -> Result<deadpool_postgres::Pool> {
    let config: tokio_postgres::Config = database
        .connection
        .parse()
        .map_err(|_| Error::malformed("authority PostgreSQL connection"))?;
    if config.get_password().is_some() {
        return Err(Error::denied(
            "authority PostgreSQL password in configuration",
        ));
    }
    rtk_broker::pg::open(
        std::path::Path::new(""),
        &database.connection,
        &database.ca,
        database.client.as_ref(),
        4,
    )
    .await
    .map_err(|error| Error::Explained {
        outcome: error.outcome(),
        reason: format!("authority PostgreSQL: {error}"),
    })
}

/// Run the configured service behind the supervisor's credential-authenticated channel.
pub async fn authority(context: RoleContext) -> Result<()> {
    let state = context
        .state_directory
        .clone()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "authority state directory"))?;
    let directory = state.join("authority");
    let pool = crate::custody::pool()?;
    // Nothing is created for a configuration the pinned root did not sign.
    let configuration = authority_provisioning(&state)?
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "authority unprovisioned"))?;
    let provisioned = provisioned(&directory, &configuration, &pool).await?;
    match configuration.postgres.clone() {
        None => {
            let setup = directory.clone();
            let (primary, journal) = pool
                .submit(move || -> Result<_> {
                    Ok((
                        SqlitePrimaryStore::open(setup.join("primary.db")).map_err(domain)?,
                        SqliteJournalStore::open(setup.join("journal.db")).map_err(domain)?,
                    ))
                })
                .map_err(domain)?
                .await
                .map_err(domain)??;
            serve(
                context,
                Arc::new(primary),
                Arc::new(journal),
                configuration,
                provisioned,
                pool,
            )
            .await
        }
        #[cfg(feature = "postgres")]
        Some(postgres) => {
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg_pool(&postgres.primary).await?)
                    .await
                    .map_err(domain)?;
            let journal = rtk_store_pg::PostgresJournalStore::from_pool(
                pg_pool(&postgres.journal).await?,
                &primary,
            )
            .await
            .map_err(domain)?;
            serve(
                context,
                Arc::new(primary),
                Arc::new(journal),
                configuration,
                provisioned,
                pool,
            )
            .await
        }
        #[cfg(not(feature = "postgres"))]
        Some(_) => Err(Error::absent("authority PostgreSQL provider")),
    }
}

/// The role's own secrets and operator network policy, read before any store exists.
struct Provisioned {
    separate_approval: bool,
    verifier: Option<Arc<FileKeyStore>>,
    keys: Arc<FileKeyStore>,
    seeds: Seeds,
    network: rtk_net::Network,
}
async fn provisioned(
    directory: &Path,
    configuration: &AuthorityRoleConfiguration,
    pool: &rtk_crypto::ComputePool,
) -> Result<Provisioned> {
    let namespace = configuration.organization.statement.namespace.clone();
    let directory = directory.to_owned();
    pool.submit(move || -> Result<_> {
        let keys = crate::custody::key_store(&directory)?;
        let seeds = seeds(&keys, &namespace)?;
        let store = directory.join("verifier");
        let verifier = if verifier::provisioned(&store)? {
            let keys = crate::custody::key_store(&store)?;
            if keys
                .signing_key(rtk_authority::VERIFIER_KEY)
                .map_err(domain)?
                .is_none()
            {
                return Err(Error::denied("missing verifier signing key"));
            }
            Some(keys)
        } else {
            None
        };
        let separate_approval = match rtk_crypto::private_fs::open(directory.join("approval-store"))
        {
            Ok(file) => {
                use std::io::Read;
                let mut setting = String::new();
                file.take(32).read_to_string(&mut setting)?;
                if setting != "separate-service\n" {
                    return Err(Error::malformed("approval-store"));
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        Ok(Provisioned {
            separate_approval,
            verifier,
            keys,
            seeds,
            network: monitor::network(&directory)?,
        })
    })
    .map_err(domain)?
    .await
    .map_err(domain)?
}

/// How long before its certificate lapses the authority starts to warn.
const RENEWAL_NOTICE: rtk_types::DurationMs = rtk_types::DurationMs::from_days(60);

async fn serve<P: JournalApplier + 'static, J: JournalStore + 'static>(
    mut context: RoleContext,
    primary: Arc<P>,
    journal: Arc<J>,
    configuration: AuthorityRoleConfiguration,
    Provisioned {
        separate_approval,
        verifier,
        keys,
        seeds,
        network,
    }: Provisioned,
    pool: Arc<rtk_crypto::ComputePool>,
) -> Result<()> {
    let org = configuration.organization.statement.org;
    let bounds = configuration
        .bounds
        .for_these(&[rtk_types::Param::ControllerObjectionWindow])
        .map_err(domain)?;
    let mut root = rtk_identity::OrgRoot::new(org, configuration.root);
    for certificate in configuration.recertified {
        root.recertify(certificate).map_err(domain)?;
    }
    let lease = acquire_lease(journal.as_ref(), org).await?;
    let path = context
        .state_directory
        .as_ref()
        .ok_or_else(|| Error::malformed("authority state directory"))?
        .join("daemon.toml");
    let rules = if path.try_exists()? {
        crate::config::DaemonConfig::load(path)?.agent_tickets()
    } else {
        Default::default()
    };
    let service = Authority::open(
        primary,
        journal,
        lease,
        configuration.organization,
        root,
        keys,
        IDENTITY_KEY.into(),
        Arc::new(rtk_env::SystemClock),
        pool,
        seeds,
        configuration.restored,
        configuration.last_verified_journal_head,
    )
    .await
    .map_err(domain)?
    .held_to(bounds)
    .with_agent_tickets(rules);
    let service = if separate_approval {
        note!(
            Warn,
            Step::Supervisor,
            "separate approval service uses software keys without HSM protection"
        );
        service.with_separate_approval_service()
    } else {
        service.with_approval_signer(hsm::Hsm(org))
    };
    let service = Arc::new(service.with_verifier_store(verifier));
    // One authenticated supervisor account is one requester for rate limits: naming another
    // account or reconnecting cannot multiply the allowance.
    let requester =
        RequesterKey::from_bytes(rtk_crypto::sha256(&context.supervisor_uid.to_le_bytes()));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(monitor::drive(
        service.clone(),
        Arc::new(network),
        context.cancellation.clone(),
    ));
    let lapses = service.configuration().authority.expiry;
    tasks.spawn(async move {
        // Nothing renews the certificate by itself, and the org stops with it (§4.1).
        loop {
            let left = lapses.saturating_since(rtk_env::Clock::now(&rtk_env::SystemClock));
            if left <= RENEWAL_NOTICE {
                note!(Warn, Step::Supervisor, "the authority's certificate lapses soon, and nobody of the org can connect after that: certify it again with the org's root and install the result", lapses, left);
            }
            tokio::time::sleep(std::time::Duration::from_secs(24 * 60 * 60)).await;
        }
    });
    let mut sessions = opaque::Sessions::default();
    let mut journals = enrollment::Journals::default();
    context.ready()?;
    let result = loop {
        let received = context.channel.recv_secret(MAX_FRAME);
        let request = tokio::select! {
            biased;
            () = context.cancellation.cancelled() => break Ok(()),
            // The poller ends only with the role; a lost poller must not go unnoticed.
            _ = tasks.join_next() => break Err(Error::refused(Outcome::Failed, "authority monitor task")),
            bytes = received => match bytes {
                Ok(bytes) => bytes,
                Err(error) => break Err(error.into()),
            },
        };
        let reply = tokio::select! {
            biased;
            () = context.cancellation.cancelled() => break Ok(()),
            reply = answer(&service, &mut sessions, &mut journals, requester, request) => reply,
        };
        let sent = match reply_frame(&reply.0, reply.1.as_deref().map(|secret| secret.as_slice())) {
            Ok(bytes) => context.channel.send(&bytes).await.map_err(Error::from),
            Err(error) => Err(error),
        };
        if let Err(error) = sent {
            break Err(error);
        }
    };
    context.cancellation.cancel();
    tasks.shutdown().await;
    result
}

/// Decode, execute and answer one request. A malformed or refused request becomes a typed
/// refusal on the wire; it never ends the role.
async fn answer<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    sessions: &mut opaque::Sessions,
    journals: &mut enrollment::Journals,
    requester: RequesterKey,
    request: Zeroizing<Vec<u8>>,
) -> (Reply, Option<Secret>) {
    if let Some(query) = request.strip_prefix(&[enrollment::STANDING]) {
        let reply = match enrollment::standing(service, query).await {
            Ok(_) => Reply::Completed(AuthorityResponse::Done),
            Err(error) => Reply::Refused(error),
        };
        return (reply, None);
    }
    if let Some(query) = request.strip_prefix(&[enrollment::LISTING]) {
        let reply = match enrollment::listing(service, query).await {
            Ok(listing) => Reply::Completed(listing),
            Err(error) => Reply::Refused(error),
        };
        return (reply, None);
    }
    if let Some(step) = request.strip_prefix(&[enrollment::JOURNAL]) {
        let reply = match enrollment::journal(service, journals, step).await {
            Ok(answer) => Reply::Completed(answer),
            Err(error) => Reply::Refused(error),
        };
        return (reply, None);
    }
    if let Some(remote) = request.strip_prefix(&[enrollment::BROKER]) {
        return match enrollment::answer(service, sessions, journals, remote).await {
            Ok((reply, secret)) => (Reply::Completed(reply), secret),
            Err(error) => (Reply::Refused(error), None),
        };
    }
    let decoded = match unframe::<AuthorityRequest>(&request) {
        Ok(decoded) => decoded,
        Err(error) => return (Reply::Refused(AuthorityFailure::from(error)), None),
    };
    match dispatch(service, sessions, requester, decoded.0, decoded.1).await {
        Ok((response, secret)) => (Reply::Completed(response), secret),
        Err(error) => (Reply::Refused(AuthorityFailure::from(error)), None),
    }
}

fn bearer(secret: Option<Secret>) -> rtk_authority::Result<EnrollmentBearer> {
    EnrollmentBearer::from_bytes(&secret.ok_or(rtk_authority::Error::Refused(Outcome::Malformed))?)
}

async fn dispatch<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    sessions: &mut opaque::Sessions,
    requester: RequesterKey,
    request: AuthorityRequest,
    secret: Option<Secret>,
) -> rtk_authority::Result<(AuthorityResponse, Option<Secret>)> {
    use AuthorityRequest as Request;
    use AuthorityResponse as Response;
    // Only these operations take or return a private payload; any other carrying one is malformed.
    if secret.is_some()
        && !matches!(
            request,
            Request::Enroll { .. }
                | Request::EnrollHuman { .. }
                | Request::ProveDeviceCode { .. }
                | Request::Opaque(_)
        )
    {
        return Err(rtk_authority::Error::Refused(Outcome::Malformed));
    }
    let new_bearer = || EnrollmentBearer::generate(&mut OsRng);
    let response = match request {
        Request::Contradiction(notice) => {
            let said = &notice.statement;
            let (principal, device, space) = (said.principal, said.device, said.space);
            let record = service.principal(principal).await?;
            if record.revoked
                || !record
                    .devices
                    .iter()
                    .any(|cert| cert.statement.device == device)
            {
                return Err(rtk_authority::Error::Refused(Outcome::NotAdmitted));
            }
            notice.verify(&service.active_device(device).await?)?;
            // The report is an alert, never authority to stop somebody else's space.
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Operator,
                "member stopped sending because authenticated evidence conflicts",
                principal,
                device,
                space,
                found_at = said.found_at
            );
            Response::Done
        }
        Request::Status => Response::Status {
            configuration: Box::new(service.signed_configuration()),
            head: service.journal_head().await?,
            fail_closed: service.is_fail_closed(),
            independent: matches!(
                service.journal_qualification(),
                rtk_store::Qualification::Independent { .. }
            ),
        },
        Request::ProvisionApprovalKey(command) => {
            Response::ApprovalKey(service.provision_approval_key(command, &mut OsRng).await?)
        }
        Request::OrgManagedControllers(principal) => {
            Response::Controllers(Box::new(service.org_managed_controllers(principal).await?))
        }
        Request::Members(command) => Response::Members(service.members(command).await?),
        Request::InviteHuman(command) => {
            if command.statement.action.mode != rtk_identity::EnrollmentMode::HumanFirstDevice {
                return Err(rtk_authority::Error::Refused(Outcome::PolicyDenied));
            }
            let key = service.storage_public().await?;
            let issued = service.issue_ticket(command, &mut OsRng).await?;
            return Ok((
                Response::HumanInvitation(Box::new(issued.ticket), key),
                Some(Zeroizing::new(issued.token.expose().to_vec())),
            ));
        }
        Request::IssueTicket(command) => {
            let bearer = new_bearer();
            let issued = service.issue_ticket(command, &mut bearer.rng()).await?;
            return Ok((
                Response::Ticket(Box::new(issued.ticket)),
                Some(Zeroizing::new(bearer.as_bytes().to_vec())),
            ));
        }
        Request::IssueParentTicket(request) => {
            let bearer = new_bearer();
            let issued = service
                .issue_parent_ticket(request, &mut bearer.rng())
                .await?;
            return Ok((
                Response::Ticket(Box::new(issued.ticket)),
                Some(Zeroizing::new(bearer.as_bytes().to_vec())),
            ));
        }
        Request::Enroll {
            ticket,
            proof,
            certificate,
        } => Response::Enrolled(Box::new(
            service
                .enroll(ticket, bearer(secret)?.token()?, proof, certificate)
                .await?,
        )),
        Request::EnrollHuman {
            proof,
            enrollment,
            confirmation,
        } => Response::Enrolled(Box::new(
            service
                .enroll_human(bearer(secret)?.token()?, proof, *enrollment, confirmation)
                .await?,
        )),
        Request::BeginDeviceCode(principal) => {
            let bearer = new_bearer();
            let code = service
                .begin_device_code(requester, principal, &mut bearer.rng())
                .await?;
            return Ok((
                Response::DeviceCode {
                    ticket: Box::new(code.ticket),
                    user_code: code.user_code,
                },
                Some(Zeroizing::new(bearer.as_bytes().to_vec())),
            ));
        }
        Request::ProveDeviceCode { ticket, proof } => {
            service
                .prove_device_code(ticket, bearer(secret)?.token()?, proof)
                .await?;
            Response::Done
        }
        Request::DeviceCodeProposal(selection) => {
            Response::Proposal(Box::new(service.device_code_proposal(selection).await?))
        }
        Request::ApproveDeviceCode {
            ticket,
            confirmation,
            certificate,
        } => Response::Enrolled(Box::new(
            service
                .approve_device_code(ticket, confirmation, certificate)
                .await?,
        )),
        Request::BindRecoverySigner(binding) => {
            service.bind_recovery_signer(binding).await?;
            Response::Done
        }
        Request::PollDeviceCode(poll) => {
            Response::DeviceCodeResult(service.poll_device_code(poll).await?.map(Box::new))
        }
        Request::Tickets(command) => Response::OpenTickets(service.operate_tickets(command).await?),
        Request::EndProbation(command) => {
            Response::ProbationEnded(Box::new(service.end_probation(command).await?))
        }
        Request::Revoke(command) => Response::Revoked(Box::new(service.revoke(command).await?)),
        Request::Feed(request) => Response::Feed(Box::new(service.authority_feed(request).await?)),
        Request::Lookup(identifier) => {
            Response::Lookup(Box::new(service.kt_lookup(identifier).await?))
        }
        Request::Checkpoint => Response::Checkpoint(service.kt_checkpoint().await?.map(Box::new)),
        Request::Consistency(head) => Response::Consistency(service.kt_consistency(head).await?),
        Request::MonitorBinding { command, evidence } => {
            service.register_monitor(command, *evidence).await?;
            Response::Done
        }
        Request::ExternalStatus { principal, key } => {
            Response::ExternalStatus(Box::new(service.external_status(principal, key).await?))
        }
        Request::SubmitExternalRevocation {
            principal,
            key,
            document,
        } => {
            #[cfg(feature = "openpgp")]
            service
                .submit_external_revocation(principal, key, document)
                .await?;
            #[cfg(not(feature = "openpgp"))]
            {
                let _ = (principal, key, document);
                return Err(rtk_authority::Error::Refused(Outcome::CapabilityAbsent));
            }
            #[cfg(feature = "openpgp")]
            Response::Done
        }
        Request::KeyBindings(principal) => {
            Response::KeyBindings(service.key_bindings(principal).await?)
        }
        Request::MonitoredKeys {
            authority,
            principal,
            key,
        } => {
            if *authority != service.configuration().authority || service.is_fail_closed() {
                return Err(rtk_authority::Error::Refused(Outcome::PolicyDenied));
            }
            let bindings = service.key_bindings(principal).await?;
            let status = if let Some(key) = key {
                match service.external_status(principal, key).await {
                    Ok(status) => Some(Box::new(status)),
                    Err(error)
                        if matches!(error.outcome(), Outcome::NotFound | Outcome::PolicyDenied) =>
                    {
                        None
                    }
                    Err(error) => return Err(error),
                }
            } else {
                None
            };
            Response::MonitoredKeys { bindings, status }
        }
        Request::ManageHandle(command) => Response::Handle(service.manage_handle(command).await?),
        Request::RequestHandle {
            request,
            signatures,
        } => Response::Handle(Some(service.request_handle(request, signatures).await?)),
        Request::PublishForward {
            request,
            signatures,
        } => {
            service.publish_forward(request, signatures).await?;
            Response::Done
        }
        Request::ResolveHandle(query) => Response::Resolution(service.lookup_handle(query).await?),
        Request::Reidentify(command) => {
            let bearer = new_bearer();
            let (issued, notice) = service.reidentify(*command, &mut bearer.rng()).await?;
            return Ok((
                Response::Reidentified {
                    ticket: Box::new(issued.ticket),
                    notice,
                },
                Some(Zeroizing::new(bearer.as_bytes().to_vec())),
            ));
        }
        Request::ReissueNotice(principal) => {
            Response::ReissueNotice(service.reissue_notice(principal).await?)
        }
        Request::VetoReissue(veto) => {
            service.veto_reissue(veto).await?;
            Response::Done
        }
        Request::VetoReissueByRecovery(veto) => {
            service.veto_reissue_by_recovery(veto).await?;
            Response::Done
        }
        Request::FinalizeReissue(principal) => {
            service.finalize_reissue(principal).await?;
            Response::Done
        }
        Request::ReviewManifest {
            command,
            confirmation,
            authorship,
        } => Response::ManifestReview(Box::new(
            service
                .review_manifest(*command, confirmation, *authorship)
                .await?,
        )),
        Request::ManifestReview(principal) => {
            Response::ManifestReview(Box::new(service.manifest_review(principal).await?))
        }
        Request::Cosign(request) => Response::Cosigned(Box::new(service.cosign(*request).await?)),
        Request::Verifier(request) => {
            Response::Verifier(Box::new(verifier::dispatch(service, *request).await?))
        }
        Request::Opaque(operation) => {
            return sessions.call(service, operation, secret, requester).await;
        }
    };
    Ok((response, None))
}

/// Read-only observations. A disconnected or differently provisioned optional role
/// cannot supply evidence for this endpoint.
pub(crate) async fn monitored_keys(
    peer: &crate::supervisor::RoleHandle,
    authority: rtk_identity::IdentityAuthorityKeyCertificate,
    principal: rtk_types::PrincipalId,
    key: Option<rtk_proto::ControllerKeyId>,
) -> Result<Option<AuthorityResponse>> {
    let frame = protocol::frame(
        &AuthorityRequest::MonitoredKeys {
            authority: Box::new(authority),
            principal,
            key,
        },
        None,
    )?;
    let reply = match peer.call_private(frame).await {
        Ok(bytes) => bytes,
        Err(error) if error.outcome() == Outcome::TargetUnavailable => return Ok(None),
        Err(error) => return Err(error),
    };
    match protocol::decode_reply(&reply) {
        Ok((response @ AuthorityResponse::MonitoredKeys { .. }, None)) => Ok(Some(response)),
        Ok(_) => Err(Error::malformed("monitored keys response")),
        Err(error)
            if matches!(
                error.outcome(),
                Outcome::PolicyDenied | Outcome::NotFound | Outcome::TargetUnavailable
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(Error::refused(error.outcome(), "monitored keys")),
    }
}
