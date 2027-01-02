//! Both ends of a system install's custodian (PRD §17.5 "Linux, system install" and "macOS, system
//! install" and "Windows, system install", §7.11, §25 F2).
//!
//! The custodian runs as a service of its own under a dedicated custody account, on Windows
//! under a virtual account of its own, and admits exactly one client, the endpoint, bridge or gateway it was
//! installed for, by what the system says of the caller (`SO_PEERCRED`, a pipe that only that
//! account can open) and a seed only the two of them are given. The class it states is SC-2; it is in force only
//! while both sides find the construction whole: the installation unchanged and root's alone,
//! the custodian's process under its own user with its keys private to that user, a release
//! signer's record that the harness proved this construction with this build, and the
//! statement's digest in the custodian key's KT entry. Each side checks again on every call, so
//! damage to an installation withdraws the class at the next use, and S2 is refused.
use super::{
    Answer, Calls, Command, CustodianClass, CustodianInfo, Opened, decode, domain, encode,
    open_role, recorded,
};
use crate::{
    Error, Result,
    platform::ServiceSeparation,
    service::{Installation, Service, credential, notify_ready},
    supervisor::token_from_entropy,
};
use rtk_env::log::{Step, note};
use rtk_ipc::{AuthenticatedStream, ClientToken, IpcListener, PeerAuthorization};
use rtk_types::Outcome;
#[cfg(unix)]
use std::io::Write;
use std::{
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use zeroize::Zeroizing;

/// The connections one custodian serves at once; its one client makes one per call.
const MAX_CONNECTIONS: usize = 64;
/// How long a connected client may take to state its call.
pub(super) const CALL_WAIT: Duration = Duration::from_secs(10);
/// How long a client waits for an answer, as the supervised custodian's client does.
pub(super) const ANSWER_WAIT: Duration = Duration::from_secs(60);
/// A call is preceded by the digest of the conformance statement its client has seen published,
/// or zeroes while it has none it accepts.
const DIGEST: usize = 32;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether this process is the custodian of `service` that the installation describes: under the
/// dedicated user, running the installed executable, with its keys where only that user can reach
/// them.
pub(crate) fn whole(installation: &Installation, service: Service) -> Result<()> {
    installation.verify()?;
    let root = service.custody_root();
    #[cfg(unix)]
    let private = {
        use std::os::unix::fs::MetadataExt;
        let root = std::fs::symlink_metadata(root)?;
        root.is_dir() && root.uid() == rtk_ipc::current_user_id() && root.mode() & 0o077 == 0
    };
    #[cfg(windows)]
    let private =
        crate::service::windows_acl::check_private(&root, &rtk_ipc::current_account()?).is_ok();
    if rtk_ipc::current_user_id() != installation.custodian_uid(service)? || !private {
        return Err(Error::absent(
            "the custodian's keys are not private to its own user",
        ));
    }
    #[cfg(target_os = "linux")]
    if installation.in_container() && crate::service::container::custody_volume().is_none() {
        return Err(Error::absent(
            "the custodian's keys are on no volume of their own",
        ));
    }
    Ok(())
}

/// [`whole`], asked of the process beside this one where this one sees no files.
async fn still_whole(installation: &Arc<Installation>, service: Service) -> Result<()> {
    #[cfg(target_os = "freebsd")]
    if let Some(outside) = crate::outside::held() {
        // It is the construction only while the kernel refuses this process every name.
        crate::process::in_capability_mode()?;
        return outside.whole().await;
    }
    let installation = installation.clone();
    tokio::task::spawn_blocking(move || whole(&installation, service))
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "installation check"))?
}

/// T-CELL as this installation has it (§7.11): its init beside `rtkd`, exactly the one the
/// conformance record says the construction was proved with, and the programs the administrator
/// put beside them.
fn cells(installation: &Installation, service: Service) -> rtk_custodian::CellBackend {
    #[cfg(all(target_os = "linux", feature = "cell-hypervisor"))]
    {
        let named = installation
            .conformance()
            .ok()
            .and_then(|record| record.conformance.cell_init);
        match named {
            Some(digest) => rtk_custodian::CellBackend::hypervisor_signed(
                &service.cell_init(),
                &crate::service::veiled_programs(),
                digest,
            ),
            None => rtk_custodian::CellBackend::Unconstructed(
                "no conformance record of this installation names an rtk-cell-init".into(),
            ),
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "cell-hypervisor")))]
    {
        let _ = (installation, service);
        rtk_custodian::CellBackend::Unavailable
    }
}

/// Run the custodian of `service` until `stop`, as its installed unit does.
pub async fn run_service(service: Service, stop: impl Future<Output = ()>) -> Result<()> {
    let installation = Arc::new(Installation::for_service(service)?);
    if rtk_ipc::current_user_id() != installation.custodian_uid(service)? {
        return Err(Error::denied(
            "an installed custodian runs only as its own user",
        ));
    }
    installation.verify_self()?;
    let client = installation.service_uid(service)?;
    let state = service.custodian_state();
    crate::service::adopt(service, "network", &state.join("custodian-network.rce"))?;
    // It has to be there before anything is opened that uses it.
    #[cfg(target_os = "freebsd")]
    let outside = crate::outside::start(service)?;
    let cancellation = CancellationToken::new();
    let Opened {
        custodian,
        info,
        restores,
    } = open_role(
        &state,
        Some(cells(&installation, service)),
        None,
        |build| {
            recorded(
                installation.conformance(),
                CustodianClass::Sc2,
                installation.construction(),
                build,
            )
        },
        cancellation.clone(),
    )
    .await?;
    custodian.stand_apart();
    if matches!(service, Service::Bridge(_)) {
        custodian.serve_bridge();
    }
    let pinned = crate::service::feed_broker(service)?;
    let administered = super::administration::Administered {
        service,
        kept: super::room::Kept::open(&state)?,
        feed_pinned: pinned.is_some(),
        updating: Mutex::new(()),
    };
    administered.pin_own_broker(&custodian)?;
    if let Some(broker) = pinned {
        crate::partners::pin_at_start(
            &custodian,
            &broker,
            move || crate::service::partner_list(service),
            cancellation.clone(),
        )
        .await?;
    }
    match crate::service::key_pins(service) {
        Ok(Some(pins)) => custodian.pin_keys(pins),
        Ok(None) => {}
        // It serves on, and lets nothing out to a key somebody names.
        Err(error) => {
            note!(
                Warn,
                Step::Custodian,
                "this custodian cannot check named keys and lets nothing out to them",
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
    }
    custodian.establish_conformance(false);
    let socket = service.custodian_socket();
    let (tokens, token) = token_from_entropy(credential("link")?)?;
    let listener =
        IpcListener::bind(&socket, PeerAuthorization::new(client, tokens.clone())).await?;
    let administrators = IpcListener::bind(
        super::administration::socket(service),
        PeerAuthorization::new(rtk_ipc::ADMINISTRATORS, tokens.clone()),
    )
    .await?;
    let calls = Arc::new(Calls {
        custodian: custodian.clone(),
        info: std::sync::RwLock::new(Arc::new(info)),
        codes: Default::default(),
        restores,
        runtime_directory: socket
            .parent()
            .ok_or_else(|| Error::malformed("custodian runtime directory"))?
            .to_owned(),
        gate_uid: client,
        creator_uid: installation.operator_uid(),
        tokens,
        token,
        installed: Some(administered),
        cancellation: cancellation.clone(),
        failed: None,
    });
    // As for its client: the check that reads the whole executable comes before the first call.
    let _ = installation.verify();
    // Everything it keeps open is open. From here on it can open nothing by name.
    #[cfg(target_os = "freebsd")]
    {
        crate::process::enter_capability_mode()?;
        let ended = cancellation.clone();
        tokio::spawn(async move {
            outside.ended().await;
            rtk_crypto::log::note!(
                Error,
                rtk_crypto::log::Step::Custodian,
                "the process beside this custodian ended",
                outcome = Outcome::TargetUnavailable
            );
            ended.cancel();
        });
    }
    notify_ready()?;
    let monitor = custodian.run_authority_monitor(cancellation.cancelled());
    tokio::pin!(stop, monitor);
    let connections = TaskTracker::new();
    loop {
        tokio::select! {
            () = &mut stop => break,
            () = cancellation.cancelled() => break,
            () = &mut monitor => break,
            accepted = administrators.accept(), if connections.len() < MAX_CONNECTIONS => {
                let connection = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        note!(Warn, Step::Ipc, "an administrator's connection was not accepted", outcome = rtk_types::HasOutcome::outcome(&error));
                        continue;
                    }
                };
                let (calls, installation) = (calls.clone(), installation.clone());
                connections.spawn(async move {
                    let Ok(stream) = connection.authenticate().await else { return };
                    if still_whole(&installation, service).await.is_ok()
                        && let Err(error) = super::administration::serve(stream, &calls).await {
                        note!(Warn, Step::Ipc, "a custody administration connection ended early", outcome = rtk_types::HasOutcome::outcome(&error));
                    }
                });
            }
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let connection = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        note!(Warn, Step::Ipc, "a connection to the custodian was not accepted", outcome = rtk_types::HasOutcome::outcome(&error));
                        continue;
                    }
                };
                let (calls, installation) = (calls.clone(), installation.clone());
                connections.spawn(async move {
                    // Another user, or one without the seed, ends here.
                    let Ok(stream) = connection.authenticate().await else {
                        return;
                    };
                    if let Err(error) = serve_call(stream, &calls, &installation, service).await {
                        note!(Warn, Step::Custodian, "a call to the custodian was not answered", outcome = rtk_types::HasOutcome::outcome(&error));
                    }
                });
            }
            // Accepting waits for room; a finished call makes some.
            () = tokio::time::sleep(Duration::from_millis(5)),
                if connections.len() >= MAX_CONNECTIONS => {}
        }
    }
    drop(listener);
    // An admitted call finishes; its durable effects are not abandoned.
    connections.close();
    let _ = tokio::time::timeout(Duration::from_secs(10), connections.wait()).await;
    calls.stop().await;
    Ok(())
}

async fn serve_call(
    mut stream: AuthenticatedStream,
    calls: &Calls,
    installation: &Arc<Installation>,
    service: Service,
) -> Result<()> {
    let (diagnostics, bytes) = tokio::time::timeout(CALL_WAIT, stream.recv_call())
        .await
        .map_err(|_| Error::refused(Outcome::TimedOut, "custodian call"))??;
    let Some((published, command)) = bytes.split_first_chunk::<DIGEST>() else {
        return Err(Error::malformed("custodian call"));
    };
    // Description is public evidence, not an instruction to change the class
    // of a use already in flight. The gateway verifies it before each request.
    if service == Service::Gateway && command == encode(&Command::Describe)?.as_slice() {
        stream
            .send(&encode(&diagnostics.scope(calls.answer(command)).await?)?)
            .await?;
        return Ok(());
    }
    // What is published of a key this custodian has rotated since earns nothing.
    let evidence = *published
        == calls
            .info()
            .conformance
            .statement
            .digest()
            .map_err(domain)?;
    // A client whose processes this custodian could see would see its processes as well (§17.5).
    #[cfg(target_os = "linux")]
    let evidence = evidence
        && (!installation.in_container()
            || crate::service::container::hidden(&stream.peer_credentials()));
    let mut established = evidence;
    if established {
        established = match still_whole(installation, service).await {
            Ok(()) => true,
            Err(error) => {
                note!(
                    Warn,
                    Step::Custodian,
                    "this custodian reports SC-3: its installation is not whole",
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                false
            }
        };
    }
    // A gateway maintenance call may arrive without publication evidence. It cannot change
    // the class of a concurrent use with its own. An installation found changed counts for all.
    if evidence || service != Service::Gateway {
        calls.custodian.establish_conformance(established);
    }
    // A simultaneous call with fresh evidence must never lend its class to
    // this request if our own check failed.
    if service == Service::Gateway
        && !established
        && matches!(decode::<Command>(command), Ok(Command::Gate(call)) if call.needs_class())
    {
        stream
            .send(&encode(&Answer::Refused(Outcome::UnsupportedForRecipient))?)
            .await?;
        return Ok(());
    }
    let answer = diagnostics.scope(calls.answer(command)).await?;
    stream.send(&encode(&answer)?).await?;
    Ok(())
}

/// Leave a creator's token beside its socket. The directory's name is unguessable and it cannot
/// be listed, and the socket admits only the operator's own user, so the file adds what a user
/// install's owner-only one does: it tells one client of that user from another. On Windows the
/// file names `creator` as its one reader.
#[cfg(windows)]
pub(super) async fn hand_off(
    _: &mut super::room::Room,
    socket: &Path,
    token: &ClientToken,
    creator: u32,
) -> Result<()> {
    crate::service::leave_token(
        &socket.with_extension("token"),
        token.authorization_header().as_str().as_bytes(),
        &rtk_ipc::account_sid(creator)?,
    )
}
#[cfg(unix)]
pub(super) async fn hand_off(
    room: &mut super::room::Room,
    socket: &Path,
    token: &ClientToken,
    _creator: u32,
) -> Result<()> {
    let name = socket.with_extension("token");
    let name = name
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::malformed("creator token"))?;
    let mut file = room.readable(name).await?;
    file.write_all(token.authorization_header().as_str().as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// The client's side of the installed custodian that serves `service`.
pub struct ServicePeer {
    pub(super) service: Service,
    installation: Arc<Installation>,
    /// The custodian's user, which every connection to it must find.
    custodian: u32,
    token: ClientToken,
    /// Whether this host is a container, where the §17.5 system row does not apply.
    container: bool,
    /// Whether root pinned what the custodian checks a named key with.
    checks_keys: bool,
    /// The digest of the conformance statement this client verified for the installed build.
    accepted: Mutex<Option<[u8; 32]>>,
    /// The digest the principal's KT entry was last seen to publish.
    published: Mutex<Option<[u8; 32]>>,
    /// The custodian key this client certified last, and whether that entry carried it.
    certified: Mutex<Option<(rtk_crypto::X25519Public, bool)>>,
}
impl ServicePeer {
    /// The custodian installed for `service`, which this process runs as.
    pub fn open(service: Service) -> Result<Self> {
        let installation = Installation::for_service(service)?;
        if rtk_ipc::current_user_id() != installation.service_uid(service)? {
            return Err(Error::denied(
                "an installed service runs only as its own user",
            ));
        }
        installation.verify_self()?;
        // Every later check reads only what changed; the first, which reads the whole
        // executable, is made before anyone waits for an answer.
        let _ = installation.verify();
        let (_, token) = token_from_entropy(credential("link")?)?;
        Ok(Self {
            service,
            custodian: installation.custodian_uid(service)?,
            installation: Arc::new(installation),
            token,
            container: crate::platform::container_detected(),
            checks_keys: crate::service::key_pins(service).is_ok_and(|pins| pins.is_some()),
            accepted: Mutex::new(None),
            published: Mutex::new(None),
            certified: Mutex::new(None),
        })
    }
    pub fn installation(&self) -> &Installation {
        &self.installation
    }
    pub(crate) fn checks_keys(&self) -> bool {
        self.checks_keys
    }
    pub(super) fn custodian_uid(&self) -> u32 {
        self.custodian
    }

    /// Connect to the custodian and find out whether what it runs in is the §17.5 construction.
    /// A connection to any process but the custodian's own user is refused outright.
    async fn connect(&self) -> Result<(AuthenticatedStream, Result<ServiceSeparation>)> {
        let stream = rtk_ipc::connect_with_server_uid(
            self.service.custodian_socket(),
            &self.token,
            self.custodian,
        )
        .await
        .map_err(|error| match error {
            rtk_ipc::IpcError::Io(_) => Error::refused(
                Outcome::TargetUnavailable,
                "the installed custodian is not running",
            ),
            error => error.into(),
        })?;
        let installation = self.installation.clone();
        let whole = tokio::task::spawn_blocking(move || installation.verify())
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "installation check"))?;
        let separation = if self.container != self.installation.in_container() {
            Err(Error::absent(if self.container {
                "this installation is in one container with its custodian; run the image that `rtkd install --container` makes"
            } else {
                "this installation is made for containers and does not run in one"
            }))
        } else {
            whole.and_then(|()| {
                if self.service == Service::Gateway {
                    self.installation.verify_gateway_account()?;
                }
                #[cfg(target_os = "linux")]
                if self.container {
                    return ServiceSeparation::observe_container(&stream, self.custodian);
                }
                #[cfg(unix)]
                let observed = ServiceSeparation::observe(
                    &stream,
                    &self.service.custody_root(),
                    &self.service.custody_account(),
                );
                #[cfg(windows)]
                let observed = ServiceSeparation::observe(&stream, &self.service.custody_root());
                observed.map_err(|_| {
                    Error::absent(
                        "the custodian does not run as its own user with its keys private to it",
                    )
                })
            })
        };
        Ok((stream, separation))
    }

    /// One command. A lost answer after the custodian took the call is `outcome-unknown`; the
    /// call is never sent twice.
    pub(super) async fn call(&self, command: &[u8]) -> Result<Vec<u8>> {
        self.call_with_digest(command, self.established()).await
    }

    async fn call_with_digest(
        &self,
        command: &[u8],
        published: Option<[u8; 32]>,
    ) -> Result<Vec<u8>> {
        rtk_env::log::observe(rtk_env::log::Step::Custodian, Some(ANSWER_WAIT), async {
            let (mut stream, separation) = self.connect().await?;
            let digest = match separation {
                Ok(_) => published,
                Err(_) => None,
            };
            let mut frame = Zeroizing::new(Vec::with_capacity(DIGEST + command.len()));
            frame.extend_from_slice(&digest.unwrap_or_default());
            frame.extend_from_slice(command);
            if frame.len() > rtk_ipc::MAX_FRAME_SIZE {
                return Err(Error::malformed("custodian call size"));
            }
            let exchange = async {
                stream.send_call(&frame).await?;
                stream.recv().await
            };
            match tokio::time::timeout(ANSWER_WAIT, exchange).await {
                Ok(Ok(answer)) => Ok(answer),
                Ok(Err(_)) => Err(Error::refused(
                    Outcome::OutcomeUnknown { reason: None },
                    "the custodian's answer was lost",
                )),
                Err(_) => Err(Error::refused(Outcome::TimedOut, "custodian call deadline")),
            }
        })
        .await
    }

    /// Tell the custodian the key of the broker that this service runs itself, if it does and no
    /// administrator pinned another. The broker's key lies in this account's own files, so this
    /// word is worth what a feed signed with it is. The custodian keeps the first key it was told.
    pub(super) async fn name_own_broker(&self) -> Result<bool> {
        let state = self.service.state();
        if crate::service::feed_broker(self.service)?.is_some()
            || crate::endpoint::load_remote_provision(&state)?.is_some()
        {
            return Ok(false);
        }
        let (key, _) = rtk_sdk::local_broker::existing_identity(&state.join("broker"))
            .map_err(super::domain)?;
        match decode(&self.call(&encode(&Command::OwnBroker(key))?).await?)? {
            Answer::Description(_) => Ok(true),
            Answer::Refused(outcome) => Err(Error::refused(
                outcome,
                "the custodian did not take the key of this service's own broker",
            )),
            _ => Err(Error::malformed("custodian broker reply")),
        }
    }

    /// The statement digest both verified and published, if they are one.
    fn established(&self) -> Option<[u8; 32]> {
        let accepted = *lock(&self.accepted);
        accepted.filter(|digest| *lock(&self.published) == Some(*digest))
    }

    async fn describe(&self) -> Result<CustodianInfo> {
        match decode(&self.call(&encode(&Command::Describe)?).await?)? {
            Answer::Description(info) => Ok(*info),
            _ => Err(Error::malformed("custodian description reply")),
        }
    }

    /// Whether the statement in `info` earns SC-2 here once published: signed by this custodian,
    /// for the installed build, naming this construction and no other, which a pinned release
    /// signer recorded as proved with that build.
    fn accept(&self, info: &CustodianInfo) -> Result<[u8; 32]> {
        self.installation.conformance()?;
        #[cfg(target_os = "linux")]
        if self.installation.in_container() {
            crate::service::container::sees_no_custody(info.volume.as_deref())?;
        }
        let statement = info
            .conformance
            .verify(&info.identity.statement_key)
            .map_err(|_| Error::absent("the custodian's conformance statement is not its own"))?;
        if statement.custodian_key != info.identity.custodian_key
            || statement.build_digest != self.installation.build()
            || statement.constructions != [self.installation.construction()]
            || statement.claimed != CustodianClass::Sc2
            || statement.earned_once_published != CustodianClass::Sc2
        {
            return Err(Error::absent(
                "the custodian's conformance statement does not describe this installation",
            ));
        }
        statement.digest().map_err(domain)
    }

    async fn inspect(&self) -> Result<(CustodianInfo, Option<[u8; 32]>)> {
        let info = self.describe().await?;
        let (_, separation) = self.connect().await?;
        let accepted = separation.and_then(|_| self.accept(&info)).ok();
        Ok((info, accepted))
    }

    /// Certify the custodian, at the class its construction earns now, for the next publication
    /// of the principal's KT entry (§4.1, §7.11).
    pub(crate) async fn certify(&self, endpoint: &rtk_sdk::Endpoint) -> Result<()> {
        let (info, accepted) = self.inspect().await?;
        *lock(&self.accepted) = accepted;
        *lock(&self.certified) = Some((info.identity.custodian_key, false));
        let class = if accepted.is_some() {
            CustodianClass::Sc2
        } else {
            CustodianClass::Sc3
        };
        endpoint
            .certify_custodian(
                info.identity.custodian_key,
                info.identity.statement_key,
                info.identity.earlier.clone(),
                class,
                info.conformance.statement.digest().map_err(domain)?,
            )
            .await
            .map_err(domain)?;
        // Only an installed custodian that earns SC-2 says where the agents are (§25 B3).
        endpoint
            .state_agents_apart(info.apart.filter(|_| accepted.is_some()))
            .await
            .map_err(domain)
    }

    /// Record whether the principal's current KT entry carries what [`Self::certify`] certified.
    pub(crate) fn publication(&self, published: bool) {
        if let Some((_, carried)) = &mut *lock(&self.certified) {
            *carried = published;
        }
        *lock(&self.published) = if published {
            *lock(&self.accepted)
        } else {
            None
        };
    }

    /// Whether the principal's KT entry was last seen to carry `key` as this custodian's.
    pub(crate) fn carries(&self, key: rtk_crypto::X25519Public) -> bool {
        *lock(&self.certified) == Some((key, true))
    }

    /// The classes this installation provides now, with the reason when SC-2 is not among them.
    /// `veiled_unavailable` is the custodian's most recent report.
    /// `beside`: for an agent of these containers that has none of its own ([`Self::in_containers`]).
    pub(crate) async fn classes(
        &self,
        veiled_unavailable: bool,
        beside: bool,
    ) -> Result<rtk_api::dto::ClassReport> {
        use crate::platform::{
            ClassContext, Custody, HostProbe, InstallType, Platform, class_report, classify,
        };
        let separation = if beside {
            Err(Error::absent(
                "this agent does not run in a container of its own that the service had started, so nothing shows that it shares no volume with the custodian (`rtk adapter status`)",
            ))
        } else {
            self.separation().await
        };
        let mut host = HostProbe::unsupported(Platform::current());
        host.container_detected = self.container;
        let mut report = class_report(
            &classify(
                &host,
                ClassContext {
                    install: InstallType::System,
                    custody: match &separation {
                        Ok(separation) => Custody::VerifiedService(separation),
                        Err(_) => Custody::Local,
                    },
                    ..Default::default()
                },
            ),
            veiled_unavailable,
        )?;
        if self.container && separation.is_ok() {
            // Said while the class is in force, because it is the one part of it nobody here can see.
            report.s2_guidance = Some(
                "SC-2 is in force between this service, the agents it starts in containers of their own, and the custodian. It does not see other containers: give the volume `custody` to none. `podman ps --all --filter volume=ratatoskr_custody` (or `docker`) lists every container that has it; only `custodian` and the ended `volumes` may be there.".into(),
            );
        }
        match separation {
            Err(error) => {
                report.s2_guidance = Some(format!(
                    "SC-2 is not in force, so do not count your keys as separated from the agents of your account: {error}"
                ));
            }
            // The class is earned, and this is what it does not cover here (§17.5).
            #[cfg(target_os = "macos")]
            Ok(_) => {
                report.s2_guidance = Some(crate::service::STILL_REACHES_THE_KEYS.to_owned());
            }
            #[cfg(not(target_os = "macos"))]
            Ok(_) => {}
        }
        let named = match self.describe().await.map(|info| info.feed_named_by) {
            Ok(Some(super::FeedNamedBy::Administrator)) => {
                "An administrator named the server whose revocations the custodian reads."
            }
            Ok(Some(super::FeedNamedBy::Service)) => {
                "The custodian reads the revocations of this service's own server, whose key the service itself named. They count only for that server's spaces."
            }
            Ok(None) => "Nobody named a server whose revocations the custodian reads yet.",
            Err(_) => "The custodian did not say who named the server whose revocations it reads.",
        };
        let guidance = report.s2_guidance.take().unwrap_or_default();
        report.s2_guidance = Some(format!("{guidance} {named}").trim_start().to_owned());
        #[cfg(not(target_os = "linux"))]
        if crate::sandbox::machine::Runtime::of_daemon().is_err() {
            // Nothing here starts the machine `rtk run` confines its program in.
            let contained = "secret.s2.contained"
                .parse()
                .map_err(|_| Error::malformed("unavailable capability"))?;
            if !report.unavailable.contains(&contained) {
                report.unavailable.push(contained);
            }
        }
        Ok(report)
    }

    /// Whether the services have containers of their own. An agent that the service did not have started
    /// in one too shares a volume with the custodian, or may: it gets SC-3 (§17.5, the container row).
    pub(crate) fn in_containers(&self) -> bool {
        self.container
    }

    /// The evidence for SC-2 as it stands now, or why there is none (`capability-absent`).
    pub async fn separation(&self) -> Result<ServiceSeparation> {
        let (_, separation) = self.connect().await?;
        let separation = separation?;
        if lock(&self.accepted).is_none() {
            // The reason, when the installed record or the statement is at fault.
            self.accept(&self.describe().await?)?;
        }
        if self.established().is_none() {
            return Err(Error::absent(
                "the custodian's conformance digest is not in this principal's key-transparency entry yet",
            ));
        }
        Ok(separation)
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
mod gateway;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub use gateway::gateway_service;
