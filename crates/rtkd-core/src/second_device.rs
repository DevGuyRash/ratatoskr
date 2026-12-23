//! A person's second device: linking it, moving a principal's controllers to keys made there, and
//! deciding there (PRD §4.3, §12.9, §20.1, §25 F1).
//!
//! Enrollment on one machine makes the controller keys where the agent runs (CC-3), which a
//! multi-party space refuses for its high-authority rights. The person separates them with a
//! device the agent cannot reach. Nothing connects the two: each step's result is text the
//! person carries over, and no private key is ever in it.
//!
//! 1. The daemon: [`invite`] shows an invitation with the public broker trust.
//! 2. The second device: [`join`] makes its device key and as many controller keys as the daemon
//!    holds, states where they are, and prepares the change of the controller set to them.
//! 3. The daemon: [`admit`], once the person typed the code the second device shows, links it,
//!    changes the set, and destroys its own controller keys.
//! 4. The second device: [`finish`] takes on its identity. From then on it confirms proposals
//!    ([`crate::secret_confirmation`]) and signs controller statements ([`sign_statement`]).
//!
//! The second device's directory is marked as one: no daemon serves an agent from it.

use crate::{
    Error, Result,
    endpoint::{EndpointRuntime, RemoteBrokerProvision},
    ops::domain,
    secret_confirmation::DeviceInput,
};
use rtk_crypto::{KeyStore, SigningKey};
use rtk_identity::{DeviceStanding, HostMark, LinkApproval, LinkInvitation, LinkOffer};
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, ControllerKeyId, ControllerSet,
    ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial, Signed,
    SignedControllerStatement,
};
use rtk_sdk::{ControllerWrite, IdentityOutcome, LinkProposal};
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::Path;

/// The daemon's working and recovery controller keys.
pub(crate) const CONTROLLER_KEYS: [&str; 2] =
    ["daemon-working-controller", "daemon-recovery-controller"];
/// Marks a state directory as a person's second device.
const MARKER: &str = "second-device";
/// The longest text one step carries.
const MAX_TEXT: usize = 512 * 1024;

/// What the daemon shows the second device. All of it is public.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invitation {
    link: LinkInvitation,
    broker: RemoteBrokerProvision,
    /// The set in force, and which of its keys the daemon holds and would replace.
    controllers: Option<(ControllerSet, Vec<ControllerKeyId>)>,
}

impl Invitation {
    /// Read the text the daemon showed.
    pub fn read(text: &str) -> Result<Self> {
        parse(text, "device invitation")
    }
}

/// What the second device answers. Every statement in it is signed.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Answer {
    link: LinkInvitation,
    offer: Signed<LinkOffer>,
    standing: Signed<DeviceStanding>,
    /// The change of the set, one key at a time: each is signed here with the keys the changes
    /// before it put in the set, and by the daemon with those it still holds.
    changes: Vec<SignedControllerStatement>,
}

/// What the daemon hands back once it admitted the device: the approval of its identity, and the
/// principal's identity journal, from which the device knows that its keys are the controllers.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Handover {
    approval: LinkApproval,
    journal: Vec<rtk_sdk::IdentityNotice>,
}

fn text<T: Serialize>(value: &T) -> Result<String> {
    Ok(data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}

fn parse<T: DeserializeOwned + Serialize>(text: &str, what: &'static str) -> Result<T> {
    let text: String = text.split_whitespace().collect();
    if text.len() > MAX_TEXT {
        return Err(Error::malformed(what));
    }
    let bytes = data_encoding::BASE64
        .decode(text.as_bytes())
        .map_err(|_| Error::malformed(what))?;
    rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed(what))
}

/// The marks of the machine this process runs on, for `principal` (§12.9).
pub fn host_mark(principal: PrincipalId) -> HostMark {
    let machine = rtk_crypto::MachineId::detect()
        .ok()
        .map(|machine| machine.binding());
    let boot = if cfg!(target_os = "linux") {
        std::fs::read("/proc/sys/kernel/random/boot_id").ok()
    } else {
        None
    };
    HostMark::new(
        principal,
        machine.as_ref().map(<[u8; 32]>::as_slice),
        boot.as_deref(),
    )
}

/// Refuse to serve an agent from a person's second device.
pub fn require_not_second_device(state: &Path) -> Result<()> {
    if state.join(MARKER).try_exists()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is a person's second device: it confirms decisions and serves no agent",
        ));
    }
    Ok(())
}

fn held(runtime: &EndpointRuntime) -> Result<Vec<SigningKey>> {
    let keys = runtime.identity_keys()?;
    let mut held = Vec::new();
    for name in CONTROLLER_KEYS {
        held.extend(keys.signing_key(name).map_err(domain)?);
    }
    Ok(held)
}

fn material(key: &SigningKey) -> KeyMaterial {
    KeyMaterial::Ed25519(key.verifying_key())
}

fn id(key: &SigningKey) -> Result<ControllerKeyId> {
    material(key).id().map_err(domain)
}

/// On the daemon: the invitation to carry to the second device.
pub(crate) async fn invite(runtime: &EndpointRuntime) -> Result<String> {
    let endpoint = runtime.endpoint();
    if endpoint.had_separate_device().await.map_err(domain)? {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            "this principal's own device confirms new ones: link another with `rtk enroll --args` and confirm it there (PRD §20.1)",
        ));
    }
    let controllers = match endpoint.controller_set().await {
        Ok(set) => {
            let replaced = held(runtime)?
                .iter()
                .filter(|key| set.keys().contains(&material(key)))
                .map(id)
                .collect::<Result<Vec<_>>>()?;
            Some((set, replaced))
        }
        Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::NotFound => None,
        Err(error) => return Err(domain(error)),
    };
    text(&Invitation {
        link: endpoint.link_invitation().await.map_err(domain)?,
        broker: runtime.broker_provision().await?,
        controllers,
    })
}

/// On the second device: make its keys and answer the daemon's invitation. Prints the answer to
/// carry back and the code the person types on the daemon's machine.
pub async fn join(state: &Path) -> Result<()> {
    let invitation = Invitation::read(&read().await?)?;
    if state.join("endpoint.db").try_exists()? && !state.join(MARKER).try_exists()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this directory belongs to a daemon; give the second device its own",
        ));
    }
    std::fs::create_dir_all(state)?;
    std::fs::write(state.join(MARKER), b"")?;
    std::fs::write(
        state.join("remote-broker.rce"),
        rtk_codec::to_vec(&invitation.broker).map_err(domain)?,
    )?;
    let runtime = EndpointRuntime::open(state).await?;
    let host = host_mark(invitation.link.principal);
    let (answer, code) = answer(&runtime, invitation, host).await?;
    print(&serde_json::json!({ "handover": answer, "code": code }))
}

/// This device's answer to `invitation`, a device on the machine `host` marks, and the code that
/// goes with it.
pub async fn answer(
    runtime: &EndpointRuntime,
    invitation: Invitation,
    host: HostMark,
) -> Result<(String, String)> {
    let endpoint = runtime.endpoint();
    let principal = invitation.link.principal;
    let (offer, code) = endpoint
        .link_offer(invitation.link.clone())
        .await
        .map_err(domain)?;
    let keys = held(runtime)?;
    let mut changes = Vec::new();
    let mut made = Vec::new();
    if let Some((set, replaced)) = &invitation.controllers {
        let mut version = set.version();
        for (old, new) in replaced.iter().zip(&keys) {
            let now = endpoint.now();
            changes.push(
                SignedControllerStatement::sign_ed25519(
                    ControllerStatement {
                        principal,
                        body: ControllerStatementBody::ControllerChange {
                            base_version: version,
                            change: ControllerSetChange::ReplaceKey {
                                old: *old,
                                new: material(new),
                            },
                            proposed_at: now,
                        },
                        signed_at: now,
                    },
                    &made,
                )
                .map_err(domain)?,
            );
            version += 1;
            made.push(new);
        }
    }
    let stated = made.into_iter().cloned().collect();
    let standing = endpoint
        .standing_for(principal, host, stated)
        .await
        .map_err(domain)?;
    let answer = text(&Answer {
        link: invitation.link,
        offer,
        standing,
        changes,
    })?;
    Ok((answer, code))
}

/// Whether this daemon is an installed service, whose first second device only root admits.
fn root_admits(runtime: &EndpointRuntime) -> bool {
    #[cfg(target_os = "linux")]
    let installed = runtime.installed_custodian().is_some();
    #[cfg(not(target_os = "linux"))]
    let installed = {
        let _ = runtime;
        false
    };
    installed
}

/// As root, admit the first device of the installed `service` (§17.5): the answer that device
/// printed comes on the input, and what to carry back is printed. This executable is root's own,
/// where `rtk` may lie in a directory the agents write to.
#[cfg(target_os = "linux")]
pub async fn admit_as_root(service: crate::service::Service, code: String) -> Result<()> {
    use rtk_api::{dto::EnrollLink, ops::Enroll};
    if !nix::unistd::geteuid().is_root() {
        return Err(Error::denied(
            "only root admits a system install's first device",
        ));
    }
    let answer = read().await?;
    let access = crate::service::Access::load(service)?;
    let mut client = rtk_api::LocalClient::new(access.socket, access.server_uid);
    client.set_token(rtk_ipc::BearerToken::from_authorization(
        access.authorization,
    )?);
    let request = rtk_api::dto::EnrollRequest {
        new_device: false,
        principal: None,
        display_name: String::new(),
        org: None,
        link: Some(EnrollLink::AdmitDevice { answer, code }),
    };
    let response = client
        .call::<Enroll>(&request, std::time::Duration::from_secs(120))
        .await
        .map_err(|_| Error::refused(Outcome::TargetUnavailable, "the installed service"))?;
    match response.reply {
        rtk_api::dto::Reply::Completed { result } => {
            print(&serde_json::json!({ "handover": result.handover, "note": result.note }))
        }
        rtk_api::dto::Reply::Reported {
            outcome, reason, ..
        } => {
            if let Some(reason) = reason {
                eprintln!("rtkd: {reason}");
            }
            Err(Error::refused(outcome, "second device admission"))
        }
    }
}

/// How the admission of a second device left the principal's controllers.
pub(crate) struct Admitted {
    /// The [`Handover`] to carry back.
    pub handover: String,
    /// What the person is told about it.
    pub note: String,
}

/// On the daemon: link the device that answered, change the controller set to the keys made on
/// it, and destroy the ones held here. `code` is what the person read on the second device.
/// Repeating it with the same answer goes on where it stopped.
pub(crate) async fn admit(runtime: &EndpointRuntime, answer: &str, code: &str) -> Result<Admitted> {
    let answer: Answer = parse(answer, "second device answer")?;
    let shown = rtk_identity::link_comparison(&answer.link, &answer.offer.statement);
    if shown != code.trim() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the code differs from the one this answer makes: compare both devices again",
        ));
    }
    let endpoint = runtime.endpoint();
    // Nothing but this machine's word says who holds the first device. On a system install the
    // operator's credential is their agents' too, so the word has to be root's (§17.5, §20.1): an
    // agent that linked its own would decide everything from then on.
    if root_admits(runtime)
        && !endpoint.had_separate_device().await.map_err(domain)?
        && !crate::api::by_administrator()
    {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            "the first device of a system install is admitted by root: `sudo /opt/ratatoskr/rtkd device admit --service NAME --code CODE`, with the answer on its input",
        ));
    }
    let client = runtime.sequencer().await?;
    // The keys held here are stated before they are replaced, so they never count as separated.
    crate::identity::state_custody(runtime, &client).await?;
    let approval = link(runtime, &answer).await?;
    endpoint
        .submit_device_set_changes(&client)
        .await
        .map_err(domain)?;
    endpoint
        .submit_identity_record(
            &client,
            rtk_identity::IdentityRecord::DeviceStanding(answer.standing.clone()),
        )
        .await
        .map_err(domain)?;
    let mut note = "The device is linked.".to_owned();
    if !answer.changes.is_empty() {
        note = change_controllers(runtime, &client, &answer.changes).await?;
    }
    // The class of every device is declared anew, at the next round if another device of the
    // principal is publishing now.
    if crate::identity::maintain(runtime).await.is_err()
        && let Err(error) = crate::identity::maintain(runtime).await
    {
        tracing::warn!(target: "rtk_service", %error, "the controllers' new class waits for the next maintenance round");
    }
    Ok(Admitted {
        handover: text(&Handover {
            approval,
            journal: endpoint.identity_notices().await.map_err(domain)?,
        })?,
        note,
    })
}

/// Link the device: the person compared the codes in this machine's shell, which counts for the
/// principal's first separate device only, and is labeled for what it is (§20.1).
async fn link(runtime: &EndpointRuntime, answer: &Answer) -> Result<LinkApproval> {
    let endpoint = runtime.endpoint();
    let proposal = match endpoint
        .propose_link(answer.link.clone(), answer.offer.clone())
        .await
        .map_err(domain)?
    {
        LinkProposal::Approved(approval) => return Ok(*approval),
        LinkProposal::Pending(proposal) => proposal,
    };
    let rendered = endpoint.proposal(proposal).await.map_err(domain)?;
    let key = runtime
        .identity_keys()?
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotAdmitted, "device key"))?;
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: CeremonyChannel::SharedShell,
            device: runtime.device(),
            confirmed_at: endpoint.now(),
        },
        &key,
    )
    .map_err(domain)?;
    let client = runtime.sequencer().await?;
    match endpoint
        .confirm_identity(&client, proposal, confirmation)
        .await
        .map_err(domain)?
    {
        IdentityOutcome::Linked(approval) => Ok(*approval),
        _ => Err(Error::malformed("device link outcome")),
    }
}

async fn change_controllers(
    runtime: &EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
    changes: &[SignedControllerStatement],
) -> Result<String> {
    let endpoint = runtime.endpoint();
    let holding = held(runtime)?;
    // This daemon's own org adopts its principal with a controller key, while one is still here.
    crate::identity_authority::adopt(runtime).await?;
    for change in changes {
        let ControllerStatementBody::ControllerChange {
            change: ControllerSetChange::ReplaceKey { new, .. },
            ..
        } = &change.statement.body
        else {
            return Err(Error::malformed("second device controller change"));
        };
        let set = endpoint.controller_set().await.map_err(domain)?;
        if set.keys().contains(new) {
            continue;
        }
        let signers: Vec<_> = holding
            .iter()
            .filter(|key| set.keys().contains(&material(key)))
            .collect();
        let own = SignedControllerStatement::sign_ed25519(change.statement.clone(), &signers)
            .map_err(domain)?;
        let mut statement = change.clone();
        statement.signatures.extend(own.signatures);
        match endpoint
            .submit_controller_statement(client, statement)
            .await
            .map_err(domain)?
        {
            ControllerWrite::Applied => {}
            ControllerWrite::Pending(pending) => {
                return Ok(format!(
                    "The device is linked. The change of the controller set waits out its objection window until {}; repeat this step then. Until then the controller keys on this machine stay in force.",
                    pending.window_ends.rfc3339()
                ));
            }
            ControllerWrite::Vetoed | ControllerWrite::Contested => {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the controller change was vetoed",
                ));
            }
        }
    }
    drop_replaced(runtime).await?;
    let mut note = "The device is linked, by a comparison made in this machine's shell. The controllers of this principal are keys made on it, and the ones on this machine are destroyed.".to_owned();
    if !root_admits(runtime) {
        note.push_str(" Your agents run under this same account, so one of them could have linked a device of its own before you did, and every class that rests on this device says it is this installation's own word. A system install (`rtkd install --system`) takes the first device from root alone.");
    }
    Ok(note)
}

/// Destroy the controller keys held here that are in the set no more.
async fn drop_replaced(runtime: &EndpointRuntime) -> Result<()> {
    let set = runtime.endpoint().controller_set().await.map_err(domain)?;
    let keys = runtime.identity_keys()?;
    for name in CONTROLLER_KEYS {
        if let Some(key) = keys.signing_key(name).map_err(domain)?
            && !set.keys().contains(&material(&key))
        {
            keys.remove(name).map_err(domain)?;
        }
    }
    Ok(())
}

/// On the second device: take on the identity the daemon's approval admits it to, and print which
/// of its keys are controllers in force.
pub async fn finish(state: &Path) -> Result<()> {
    let text = read().await?;
    let runtime = second_device(state).await?;
    take_on(&runtime, &text).await?;
    let set = runtime.endpoint().controller_set().await;
    print(&serde_json::json!({
        "principal": runtime.endpoint().identity().await.map_err(domain)?.certificate.statement.principal,
        "device": runtime.device(),
        "controllers": held(&runtime)?
            .iter()
            .filter(|key| set.as_ref().is_ok_and(|set| set.keys().contains(&material(key))))
            .map(|key| Ok(rtk_api::dto::ControllerKeyId::from(id(key)?)))
            .collect::<Result<Vec<_>>>()?,
    }))
}

/// Take on the identity and the journal in `handover`, the text [`admit`] gave.
pub async fn take_on(runtime: &EndpointRuntime, handover: &str) -> Result<()> {
    let handover: Handover = parse(handover, "device approval")?;
    let endpoint = runtime.endpoint();
    let identity = endpoint
        .install_link(handover.approval)
        .await
        .map_err(domain)?;
    runtime.save_bootstrap(identity)?;
    endpoint
        .take_identity_notices(handover.journal)
        .await
        .map_err(domain)
}

async fn second_device(state: &Path) -> Result<EndpointRuntime> {
    if !state.join(MARKER).try_exists()? {
        return Err(Error::refused(
            Outcome::NotAdmitted,
            "not a second device: run `rtkd device join` first",
        ));
    }
    EndpointRuntime::open(state).await
}

/// On the second device: sign a controller statement (§12.9) with the controller keys held here,
/// once the person confirmed exactly what it says. The body comes as JSON on the input; the
/// signed statement goes to the daemon's `consent` or `controller` operation.
pub async fn sign_statement(state: &Path) -> Result<()> {
    let runtime = second_device(state).await?;
    let mut input = DeviceInput::stdin();
    let line = input
        .text(MAX_TEXT, "controller statement on this device")
        .await?;
    let body: ControllerStatementBody =
        serde_json::from_slice(&line).map_err(|_| Error::malformed("controller statement"))?;
    // These name what they are about by an ID alone, and this device has nothing to show for it.
    let elsewhere = match &body {
        ControllerStatementBody::AskAnswer { .. } => {
            Some("answer a request on its own proposal, with `rtkd device confirm`")
        }
        ControllerStatementBody::Veto { .. } => {
            Some("any device of the principal vetoes a change: use `rtk controller object`")
        }
        ControllerStatementBody::Reveal { .. } => {
            Some("a reveal is made for a key this device generates: use `rtkd device reveal`")
        }
        _ => None,
    };
    if let Some(elsewhere) = elsewhere {
        return Err(Error::refused(Outcome::CapabilityAbsent, elsewhere));
    }
    let endpoint = runtime.endpoint();
    let statement = ControllerStatement {
        principal: runtime.principal(),
        body,
        signed_at: endpoint.now(),
    };
    let shown = rtk_policy::render_statement(&statement).map_err(domain)?;
    let digest = data_encoding::HEXLOWER.encode(
        &rtk_proto::tagged_digest("ratatoskr.daemon.controller-statement", &statement)
            .map_err(domain)?,
    );
    input
        .confirmed_by_human(
            tokio::time::Instant::now() + std::time::Duration::from_secs(15 * 60),
            |code| {
                print(&serde_json::json!({
                    "rendered": shown,
                    "digest": digest,
                    "code": code,
                    "device": runtime.device(),
                }))
            },
        )
        .await?;
    let keys = held(&runtime)?;
    let signed =
        SignedControllerStatement::sign_ed25519(statement, &keys.iter().collect::<Vec<_>>())
            .map_err(domain)?;
    print(&serde_json::json!({
        "statement": rtk_api::dto::Rce::new(&signed).map_err(domain)?,
    }))
}

async fn read() -> Result<String> {
    let bytes = DeviceInput::stdin()
        .text(MAX_TEXT, "text carried from the other device")
        .await?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::malformed("text carried from the other device"))
}

fn print(value: &serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}")?;
    output.flush()?;
    Ok(())
}
