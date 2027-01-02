//! A person's second device: linking it, moving a principal's controllers to keys made there, and
//! deciding there (PRD §4.3, §12.9, §20.1, §25 F1).
//!
//! Enrollment on one machine makes the controller keys where the agent runs (CC-3), which a
//! multi-party space refuses for its high-authority rights. The person separates them with a
//! device the agent cannot reach. Nothing connects the two: each step's result is text the
//! person carries over, and no private key is ever in it.
//!
//! The way between them is a clipboard, a file or a terminal, and an agent may change what passes
//! there. So nothing carried is believed for having arrived:
//!
//! - the invitation is signed by the daemon's device, and comes back inside the answer: the daemon
//!   goes on only with one it signed itself, whatever the second device was shown;
//! - the code the person reads on the second device and types on the daemon's machine is a digest of
//!   every byte of the answer, long enough that no other answer with the same code can be searched
//!   for, and the answer has a random number of the second device in it;
//! - the hand-over is signed by the daemon's device over everything in it and names the answer it
//!   belongs to. The second device takes it on only from the daemon that signed the invitation it
//!   answered, and says it is done only once its own keys are the controllers in force.
//!
//! 1. The daemon: [`invite`] shows an invitation with the public broker trust.
//! 2. The second device: [`join`] makes its device key and as many controller keys as the daemon
//!    holds, states where they are, and prepares the change of the controller set to them.
//! 3. The daemon: [`admit`], once the person typed the code the second device shows, links it,
//!    changes the set, and destroys its own controller keys.
//! 4. The second device: [`finish`] takes on its identity, and shows the recovery code it made in the
//!    place of the daemon's, which nobody wrote down (§4.6). From then on it confirms proposals
//!    ([`crate::secret_confirmation`]) and signs controller statements ([`sign_statement`]).
//!
//! The second device's directory is marked as one: no daemon serves an agent from it.

use crate::{
    Error, Result,
    endpoint::{EndpointRuntime, RemoteBrokerProvision},
    ops::domain,
    secret_confirmation::{DeviceInput, decision_deadline},
};
use rtk_crypto::{KeyClass, KeyStore, SigningKey, StatementClass};
use rtk_env::log::{Step, note};
use rtk_identity::{DeviceStanding, HostMark, LinkApproval, LinkInvitation, LinkOffer};
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, ControllerKeyId, ControllerSet,
    ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial, Signed,
    SignedControllerStatement, Statement,
};
use rtk_sdk::{ControllerWrite, IdentityOutcome, LinkProposal};
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::Path;

/// The daemon's working and recovery controller keys.
pub(crate) const CONTROLLER_KEYS: [&str; 2] =
    ["daemon-working-controller", "daemon-recovery-controller"];
/// Marks a state directory as a person's second device.
const MARKER: &str = "second-device";
/// The answer this second device gave, beside it.
const ANSWERED: &str = "second-device-answer.rce";
/// How long an admission waits for the server to record the first recovery code. It ends before the
/// command that asked for it gives up.
const CODE_PATIENCE: std::time::Duration = std::time::Duration::from_secs(15);
/// The longest text one step carries.
const MAX_TEXT: usize = crate::device_handover::PAGE;

/// What the daemon's device signs of an [`Invitation`].
const INVITATION: StatementClass = StatementClass::new(
    "ratatoskr.daemon.second-device.invitation",
    KeyClass::Device,
);
/// What the daemon's device signs of a [`Handover`].
const HANDOVER: StatementClass =
    StatementClass::new("ratatoskr.daemon.second-device.handover", KeyClass::Device);

/// What the daemon shows the second device. All of it is public.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    /// The person writes their recovery code down before the answer leaves the device. It then
    /// names what backups are sealed to, in the same step, also to the custodian of an installed
    /// service.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paper: bool,
    pub link: LinkInvitation,
    pub broker: RemoteBrokerProvision,
    /// The log the identity it gets is proved in.
    pub log: rtk_sdk::KtTrust,
    /// The set in force, and which of its keys the daemon holds and would replace.
    pub controllers: Option<(ControllerSet, Vec<ControllerKeyId>)>,
}
impl Statement for Invitation {
    fn statement_class(&self) -> StatementClass {
        INVITATION
    }
}

/// Read the invitation the daemon showed, as its device signed it.
pub fn invitation(text: &str) -> Result<Signed<Invitation>> {
    let invitation: Signed<Invitation> = parse(text, "device invitation")?;
    invitation
        .verify(&invitation.statement.link.approving_key)
        .map_err(|_| Error::refused(Outcome::SignatureInvalid, "device invitation"))?;
    Ok(invitation)
}

/// What the second device answers. The person's code covers all of it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Answer {
    /// The invitation as the second device was shown it.
    pub invitation: Signed<Invitation>,
    pub offer: Signed<LinkOffer>,
    pub standing: Signed<DeviceStanding>,
    /// The change of the set, one key at a time: each is signed here with the keys the changes
    /// before it put in the set, and by the daemon with those it still holds.
    pub changes: Vec<SignedControllerStatement>,
    /// The recovery code made here, which takes the place of the one the daemon made and nobody
    /// wrote down (§4.6).
    pub recovery: rtk_crypto::VerifyingKey,
    /// Only after the person wrote the code down, before the administrator compares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_key: Option<Signed<rtk_identity::BackupKeyBinding>>,
    /// Bound to the code compared in person, for private consent text.
    pub recipient: rtk_crypto::X25519Public,
}
const RECIPIENT: &str = "second-device-consent";
const OPENINGS: &[u8] = b"ratatoskr.daemon.second-device.consent";
impl Answer {
    /// Its digest, which the hand-over names and whose beginning is the code.
    fn digest(&self) -> Result<[u8; 32]> {
        rtk_proto::tagged_digest("ratatoskr.daemon.second-device.answer", self).map_err(domain)
    }
    /// The code the person carries by eye: 80 bits of the digest, in groups of four.
    pub fn code(&self) -> Result<String> {
        Ok(crate::ceremony::comparison(&self.digest()?))
    }
    /// Refuse an answer that is not, in each of its parts, one to an invitation of the device with
    /// `key`, from a device that serves no agent and holds every key it asks to make a controller.
    fn check(&self, key: &rtk_crypto::VerifyingKey) -> Result<()> {
        let denied = |what| Error::refused(Outcome::PolicyDenied, what);
        let invitation = self
            .invitation
            .verify(key)
            .map_err(|_| denied("this daemon did not make the invitation that was answered"))?;
        let principal = invitation.link.principal;
        let offer = self
            .offer
            .verify(&self.offer.statement.device_key)
            .map_err(|_| denied("second device offer"))?;
        if invitation.link.approving_key != *key
            || offer.invitation != invitation.link.digest().map_err(domain)?
        {
            return Err(denied("second device offer"));
        }
        let standing = DeviceStanding::verify(&self.standing, principal, &offer.device_key)
            .map_err(|_| denied("second device standing"))?;
        if standing.device != offer.device || standing.serves_agents {
            return Err(denied("second device standing"));
        }
        let (version, replaced) = match &invitation.controllers {
            Some((set, replaced)) => (set.version(), replaced.as_slice()),
            None => (0, [].as_slice()),
        };
        // Each names the key it takes the place of, or, beside security keys, none.
        let places: Vec<_> = match &invitation.controllers {
            Some((set, _)) if decided_by_touch(set) => vec![None],
            _ => replaced.iter().map(Some).collect(),
        };
        if self.changes.len() != places.len() {
            return Err(denied("second device controller changes"));
        }
        for ((change, place), version) in self.changes.iter().zip(places).zip(version..) {
            let ControllerStatementBody::ControllerChange {
                base_version,
                change: asked,
                ..
            } = &change.statement.body
            else {
                return Err(denied("second device controller changes"));
            };
            let (old, new) = match asked {
                ControllerSetChange::ReplaceKey { old, new } => (Some(old), new),
                ControllerSetChange::AddKey(new) => (None, new),
                _ => return Err(denied("second device controller changes")),
            };
            if change.statement.principal != principal
                || *base_version != version
                || old != place
                || !standing.holds(new)
            {
                return Err(denied(
                    "a new controller key is not one the second device holds",
                ));
            }
        }
        Ok(())
    }
    /// The keys it asks to make controllers.
    fn keys(&self) -> impl Iterator<Item = &KeyMaterial> {
        self.changes
            .iter()
            .filter_map(|change| match &change.statement.body {
                ControllerStatementBody::ControllerChange {
                    change:
                        ControllerSetChange::ReplaceKey { new, .. } | ControllerSetChange::AddKey(new),
                    ..
                } => Some(new),
                _ => None,
            })
    }
}

/// What the daemon hands back once it admitted the device: the approval of its identity, and the
/// principal's identity journal, from which the device knows that its keys are the controllers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Handover {
    /// The answer it belongs to.
    pub answer: [u8; 32],
    /// The code in this answer is now the one used for backups.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backs_up: bool,
    pub approval: LinkApproval,
    pub journal: Vec<rtk_broker::wire::IdentityLog>,
    /// What the sealed consent statements in it say (§12.9).
    pub openings: rtk_crypto::HpkeEnvelope,
    /// While the change of the set waits out its objection window: when that ends.
    pub pending: Option<rtk_types::Timestamp>,
    /// The first recovery code that counts and that nobody confirmed, for the person to decide about
    /// on the device this goes to (§4.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed: Option<rtk_kt::MonitorAlert>,
}
impl Statement for Handover {
    fn statement_class(&self) -> StatementClass {
        HANDOVER
    }
}

/// The text that carries `value`.
pub fn text<T: Serialize>(value: &T) -> Result<String> {
    Ok(data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}

/// Read a text another step carried.
pub fn parse<T: DeserializeOwned + Serialize>(text: &str, what: &'static str) -> Result<T> {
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
pub use rtk_custodian::host_mark;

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

pub(crate) fn held(runtime: &EndpointRuntime) -> Result<Vec<SigningKey>> {
    let keys = runtime.identity_keys()?;
    let mut held = Vec::new();
    for name in CONTROLLER_KEYS {
        held.extend(keys.signing_key(name).map_err(domain)?);
    }
    Ok(held)
}

/// A key may still be in the store after its replacement took effect in the journal.
pub(crate) fn held_in(runtime: &EndpointRuntime, set: &ControllerSet) -> Result<Vec<SigningKey>> {
    let mut keys = held(runtime)?;
    keys.retain(|key| set.keys().contains(&material(key)));
    Ok(keys)
}

pub(crate) fn material(key: &SigningKey) -> KeyMaterial {
    KeyMaterial::Ed25519(key.verifying_key())
}

pub(crate) fn id(key: &SigningKey) -> Result<ControllerKeyId> {
    material(key).id().map_err(domain)
}

/// Whether security keys alone decide for a principal with the controllers `set`. They let a second
/// device decide beside them: this machine has no key to hand over, and signs nothing for them.
fn decided_by_touch(set: &ControllerSet) -> bool {
    !set.keys().is_empty()
        && set
            .keys()
            .iter()
            .all(|key| matches!(key, KeyMaterial::Passkey { .. }))
}

/// On the daemon: the invitation to carry to the second device.
pub(crate) async fn invite(runtime: &EndpointRuntime) -> Result<String> {
    let endpoint = runtime.endpoint();
    let set = match endpoint.controller_set().await {
        Ok(set) => Some(set),
        Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::NotFound => None,
        Err(error) => return Err(domain(error)),
    };
    if !set.as_ref().is_some_and(decided_by_touch)
        && endpoint.had_separate_device().await.map_err(domain)?
    {
        if endpoint.touch_separation().await.map_err(domain)?
            != rtk_types::ControllerSeparation::Cc3
        {
            return Err(Error::Explained {
                outcome: Outcome::SeparationRequired,
                reason: "your security key and a device of yours decide for this principal. Link a further computer with `rtk computer add`, and confirm it with `rtk confirm PROPOSAL --security-key` in your own account, or on that device (PRD §20.1)".to_owned(),
            });
        }
        // On an installed service root decides beside that device; elsewhere nobody does.
        let theirs = if runtime.is_installed() {
            "Remove it as root with `sudo /opt/ratatoskr/rtkd device revoke --service NAME --device ID`"
        } else {
            "Neither removing it nor a new key for this computer is in your hands then. Object to every recovery that you did not begin"
        };
        return Err(Error::Explained {
            outcome: Outcome::SeparationRequired,
            reason: format!(
                "this principal has its own device. If that one did not get the result of its admission, repeat the admission with the same answer and code; if it is lost, `rtk enroll --recover-device` and the recovery code put another in its place; a further computer is linked with `rtk computer add` and confirmed there (PRD §20.1). If you never linked one, somebody else did, and it decides for this identity: `rtk device list` shows it while it is active, and `rtk daemon status` names it if it accepted a recovery code. {theirs}, and ask whoever runs your organization to issue this identity anew"
            ),
        });
    }
    let controllers = set
        .map(|set| {
            let replaced = held_in(runtime, &set)?
                .iter()
                .map(id)
                .collect::<Result<Vec<_>>>()?;
            Ok::<_, Error>((set, replaced))
        })
        .transpose()?;
    let invitation = Invitation {
        paper: runtime.is_installed() || endpoint.replaces_code_on_link().await.map_err(domain)?,
        link: endpoint.link_invitation().await.map_err(domain)?,
        broker: runtime.broker_provision().await?,
        log: endpoint.kt_trust().clone(),
        controllers,
    };
    text(&Signed::sign(invitation, &device_key(runtime)?).map_err(domain)?)
}

pub(crate) fn device_key(runtime: &EndpointRuntime) -> Result<SigningKey> {
    runtime
        .identity_keys()?
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotAdmitted, "device key"))
}

/// On the second device: make its keys and answer the daemon's invitation. Prints the answer to
/// carry back and the code the person types on the daemon's machine.
pub async fn join(state: &Path) -> Result<()> {
    if let Some(answered) = answered(state)? {
        eprintln!(
            "rtkd: this device answered an invitation before, and this is that answer again; to answer another one, use a new --state-dir"
        );
        let (answer, code) = again(&answered)?;
        return print(&serde_json::json!({ "handover": answer, "code": code }));
    }
    let mut input = DeviceInput::stdin();
    let invitation = invitation(&carried(&mut input, MAX_TEXT).await?)?;
    let runtime = begin(
        state,
        &invitation.statement.broker,
        &invitation.statement.log,
    )
    .await?;
    let host = host_mark(invitation.statement.link.principal);
    // The daemon seals backups to the key in the answer, and this may be its last contact with this
    // device. Never send one before the person has the paper.
    let paper = if invitation.statement.paper {
        let principal = invitation.statement.link.principal;
        let next = crate::recovery::fresh();
        crate::recovery::written_down(&mut input, principal, &next).await?;
        Some(rtk_identity::RecoveryCode::from_bytes(next.as_ref()).map_err(domain)?)
    } else {
        None
    };
    let (answer, code) = make_answer(&runtime, invitation, host, paper).await?;
    print(&serde_json::json!({ "handover": answer, "code": code }))
}

/// Open `state` as a person's own device, which no daemon ever serves an agent from.
pub(crate) async fn begin(
    state: &Path,
    broker: &RemoteBrokerProvision,
    log: &rtk_sdk::KtTrust,
) -> Result<EndpointRuntime> {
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
        rtk_codec::to_vec(broker).map_err(domain)?,
    )?;
    std::fs::write(
        state.join("kt-trust.rce"),
        rtk_codec::to_vec(log).map_err(domain)?,
    )?;
    EndpointRuntime::open(state).await
}

/// The answer the second device in `state` gave, if it gave one.
fn answered(state: &Path) -> Result<Option<Answer>> {
    match std::fs::read(state.join(ANSWERED)) {
        Ok(bytes) => rtk_codec::from_slice(&bytes)
            .map(Some)
            .map_err(Error::unreadable("second device answer")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The answer given before, whatever this device is asked now. It is never replaced: the daemon may
/// have made the keys in it the controllers already, and what comes back belongs to it alone. The
/// daemon takes it only as the answer to its own invitation, so nothing is won by asking twice.
fn again(answered: &Answer) -> Result<(String, String)> {
    Ok((text(answered)?, answered.code()?))
}

/// This device's answer to `invitation`, a device on the machine `host` marks, and the code that
/// goes with it.
pub async fn answer(
    runtime: &EndpointRuntime,
    invitation: Signed<Invitation>,
    host: HostMark,
) -> Result<(String, String)> {
    make_answer(runtime, invitation, host, None).await
}

async fn make_answer(
    runtime: &EndpointRuntime,
    invitation: Signed<Invitation>,
    host: HostMark,
    paper: Option<rtk_identity::RecoveryCode>,
) -> Result<(String, String)> {
    if let Some(answered) = answered(runtime.state_directory())? {
        return again(&answered);
    }
    let endpoint = runtime.endpoint();
    let shown = &invitation.statement;
    let principal = shown.link.principal;
    // The offer has fresh randomness of this device, so nobody can prepare for the code.
    let (offer, _) = endpoint
        .link_offer(shown.link.clone())
        .await
        .map_err(domain)?;
    let keys = held(runtime)?;
    let mut changes = Vec::new();
    let mut made = Vec::new();
    if let Some((set, replaced)) = &shown.controllers {
        let places: Vec<_> = if decided_by_touch(set) {
            vec![None]
        } else {
            replaced.iter().copied().map(Some).collect()
        };
        for ((old, new), version) in places.into_iter().zip(&keys).zip(set.version()..) {
            let now = endpoint.now();
            changes.push(
                SignedControllerStatement::sign_ed25519(
                    ControllerStatement {
                        principal,
                        body: ControllerStatementBody::ControllerChange {
                            base_version: version,
                            change: match old {
                                Some(old) => ControllerSetChange::ReplaceKey {
                                    old,
                                    new: material(new),
                                },
                                None => ControllerSetChange::AddKey(material(new)),
                            },
                            proposed_at: now,
                        },
                        signed_at: now,
                    },
                    &made,
                )
                .map_err(domain)?,
            );
            made.push(new);
        }
    }
    let stated = made.into_iter().cloned().collect();
    let standing = endpoint
        .standing_for(principal, host, stated)
        .await
        .map_err(domain)?;
    let (recovery, backup_key) = match paper {
        Some(code) => (
            code.verifying_key(),
            Some(code.bind_backup_key(principal).map_err(domain)?),
        ),
        None => (
            endpoint
                .make_recovery_code(principal)
                .await
                .map_err(domain)?,
            None,
        ),
    };
    let keys = runtime.identity_keys()?;
    let recipient = match keys.agreement_key(RECIPIENT).map_err(domain)? {
        Some(key) => key,
        None => {
            let key = rtk_crypto::X25519Secret::generate(&mut rand_core::OsRng);
            keys.put_agreement_key(RECIPIENT, &key).map_err(domain)?;
            key
        }
    };
    let answer = Answer {
        recipient: recipient.public_key(),
        invitation,
        offer,
        standing,
        changes,
        recovery,
        backup_key,
    };
    // The hand-over is checked against what was answered here, not against what comes with it.
    runtime.save_public(ANSWERED, &rtk_codec::to_vec(&answer).map_err(domain)?)?;
    Ok((text(&answer)?, answer.code()?))
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn require_root() -> Result<()> {
    // On Windows the service itself tells an administrator by the pipe they could open.
    #[cfg(unix)]
    if !nix::unistd::geteuid().is_root() {
        return Err(Error::denied(
            "only root decides this about a system install",
        ));
    }
    Ok(())
}

/// The local API of the installed `service`, for root alone.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn as_root(service: crate::service::Service) -> Result<rtk_api::LocalClient> {
    require_root()?;
    let access = crate::service::Access::load(service)?;
    let mut client = rtk_api::LocalClient::new(access.socket, access.server_uid);
    client.set_token(rtk_ipc::BearerToken::from_authorization(
        access.authorization,
    )?);
    Ok(client)
}

/// What the service completed, or its refusal with the reason on the error output.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
async fn asked_as_root<O: rtk_api::Operation>(
    service: crate::service::Service,
    request: &O::Request,
) -> Result<O::Result> {
    let response = as_root(service)?
        .call::<O>(request, std::time::Duration::from_secs(120))
        .await
        .map_err(|_| Error::refused(Outcome::TargetUnavailable, "the installed service"))?;
    match response.reply {
        rtk_api::dto::Reply::Completed { result } => Ok(result),
        rtk_api::dto::Reply::Reported {
            outcome,
            reason,
            result,
            ..
        } => {
            if let Some(reason) = reason {
                eprintln!("rtkd: {reason}");
            }
            // One with a result did what was asked, and says what is left to do.
            result.ok_or_else(|| Error::refused(outcome, "the installed service"))
        }
    }
}

fn compared_answer(answer: &str, code: &str) -> Result<Answer> {
    let answer: Answer = parse(answer, "second device answer")?;
    let plain = |code: &str| {
        code.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    if plain(&answer.code()?) != plain(code) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the code differs from the one this answer makes: something changed it on its way, or it is another device's",
        ));
    }
    Ok(answer)
}

fn checked_handover(answered: &Answer, handover: &str) -> Result<Handover> {
    let invited = &answered.invitation.statement;
    let compact: String = handover.split_whitespace().collect();
    let handover: Signed<Handover> = crate::device_handover::decode(&compact, "device approval")?;
    let handover = handover
        .verify(&invited.link.approving_key)
        .map_err(|_| {
            Error::refused(
                Outcome::SignatureInvalid,
                "the daemon this device answered did not sign this: something changed it on its way. Repeat the admission there with the same answer and code, and carry the result again",
            )
        })?
        .clone();
    if handover.answer != answered.digest()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this belongs to another answer than the one this device gave: repeat the admission with this device's answer and code, which `rtkd device join` prints again",
        ));
    }
    Ok(handover)
}

/// As root, admit a device of the installed `service`'s own principal (§17.5): the answer that
/// device printed comes on the input, and what to carry back is printed. This executable is root's
/// own, where `rtk` may lie in a directory the agents write to.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub async fn admit_as_root(service: crate::service::Service, code: String) -> Result<()> {
    // Nobody else is asked for the answer or told to wait.
    require_root()?;
    let answer = read().await?;
    // Check the person's code here as well. The endpoint cannot choose which
    // device or controller keys the administrator gives the custodian.
    let compared = compared_answer(&answer, &code)?;
    let link = &compared.invitation.statement.link;
    compared.check(&link.approving_key)?;
    let request = rtk_api::dto::EnrollRequest {
        new_device: false,
        principal: None,
        display_name: String::new(),
        org: None,
        link: Some(rtk_api::dto::EnrollLink::AdmitDevice { answer, code }),
    };
    eprintln!(
        "rtkd: the server has to record this identity's recovery code before another device is let in; this waits for it"
    );
    let mut result = asked_as_root::<rtk_api::ops::Enroll>(service, &request).await?;
    result
        .collect_handover(
            async |page| asked_as_root::<rtk_api::ops::Enroll>(service, &page).await,
            || Error::malformed("device handover"),
        )
        .await?;
    let admitted = checked_handover(
        &compared,
        result
            .handover
            .as_deref()
            .ok_or_else(|| Error::malformed("device admission"))?,
    )?;
    if admitted.backs_up
        && let Some(binding) = &compared.backup_key
    {
        crate::custody::pin_recovery(service, compared.recovery, binding.clone()).await?;
    }
    if admitted.pending.is_none()
        && !compared.changes.is_empty()
        && compared
            .standing
            .statement
            .host
            .same_machine(&host_mark(link.principal))
            == Some(false)
    {
        crate::service::set_import_device(
            service,
            Some(&rtk_custodian::ingest::ImportDevice {
                principal: link.principal,
                device: compared.offer.statement.device,
                key: compared.offer.statement.device_key,
                controllers: compared.keys().cloned().collect(),
                admitted_at: Some(rtk_env::Clock::now(&rtk_env::SystemClock)),
            }),
        )?;
    }
    print(&serde_json::json!({ "handover": result.handover, "note": result.note }))
}

/// As root, remove a device of the installed `service`'s own principal, also the one its person
/// decides on: when that is lost, nobody else could.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub async fn revoke_as_root(
    service: crate::service::Service,
    device: rtk_types::DeviceId,
) -> Result<()> {
    require_root()?;
    if crate::service::import_device(service)?.is_some_and(|pin| pin.device == device) {
        crate::service::set_import_device(service, None)?;
    }
    let request = rtk_api::dto::DeviceRequest { device };
    asked_as_root::<rtk_api::ops::DeviceRevoke>(service, &request).await?;
    print(&serde_json::json!({ "removed": device }))
}

/// As root, expel `member` from the organization that the installed `service` runs.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub async fn expel_as_root(
    service: crate::service::Service,
    member: rtk_types::PrincipalId,
    with_agents: bool,
) -> Result<()> {
    let request = rtk_api::dto::EnrollRequest {
        new_device: false,
        principal: None,
        display_name: String::new(),
        org: None,
        link: Some(rtk_api::dto::EnrollLink::Expel {
            principal: member,
            with_agents,
            stolen_since: None,
            keep_principal: false,
        }),
    };
    let result = asked_as_root::<rtk_api::ops::Enroll>(service, &request).await?;
    print(&serde_json::json!({ "expelled": member, "note": result.note }))
}

/// As root, object to the recovery of the installed `service`'s principal that is shown under
/// `proposal` (§4.6). An objection stops whoever recovered from deciding for good, so on a system
/// install it is root's or the person's own device's, and no agent's.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub async fn object_as_root(
    service: crate::service::Service,
    proposal: rtk_types::ProposalId,
) -> Result<()> {
    let request = rtk_api::dto::IdentityVetoRequest {
        proposal,
        recovery: None,
    };
    match asked_as_root::<rtk_api::ops::IdentityVeto>(service, &request).await {
        Ok(_) => {}
        // The journal holds it.
        Err(error) if error.outcome() == Outcome::DurablyQueued => {}
        Err(error) => return Err(error),
    }
    print(&serde_json::json!({ "objected": proposal }))
}

/// Only a device that is alone makes the first recovery code, and it counts only where the identity's
/// journal has it before every further device (§4.6). So this comes before one is let in; without it
/// the principal would have no code that everybody accepts, and could never get one. Where the
/// journal goes by a code that nobody confirmed, a further device changes nothing about that, and the
/// person needs one to decide about the code.
pub(crate) async fn code_before_device(runtime: &EndpointRuntime) -> Result<()> {
    let journaled = async {
        let pending = crate::recovery::prepare_handoff(runtime).await?.is_some();
        let client = runtime.sequencer().await?;
        let journaled = runtime.endpoint().journal_first_code(&client).await;
        journaled.map(|ready| ready && pending).map_err(domain)
    };
    let outcome = match tokio::time::timeout(CODE_PATIENCE, journaled).await {
        Ok(Ok(true)) => return crate::roles::enrollment::require_registration(runtime).await,
        Ok(Ok(false)) => return Ok(()),
        Ok(Err(error)) => {
            if let Some(clocks) = crate::identity::about_clocks(error.reason()) {
                return Err(Error::refused(error.outcome(), clocks));
            }
            error.outcome()
        }
        Err(_) => Outcome::TimedOut,
    };
    Err(Error::refused(
        outcome,
        "the server has not recorded the recovery code of this identity, and another device is let in only after that: whoever knows you already would never accept the code otherwise. Nothing was changed. See with `rtk daemon status` whether this device reaches its server, and repeat this command",
    ))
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
    let endpoint = runtime.endpoint();
    // Nothing but this machine's word says who holds a device. On a system install the operator's
    // credential is their agents' too, so the word has to be root's (§17.5, §20.1), also when an
    // admission that was cut off is finished: an agent that linked its own would decide everything
    // from then on.
    if runtime.is_installed() && !crate::api::by_administrator() {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            crate::service::administrator!(
                " admits the device of a system install: ",
                "device admit --service NAME --code CODE",
                ", with the answer on its input"
            ),
        ));
    }
    let answer = compared_answer(answer, code)?;
    // Everything is checked before anything is journaled.
    answer.check(&endpoint.device_key())?;
    // The new device puts its own code in the place of this one below.
    code_before_device(runtime).await?;
    let client = runtime.sequencer().await?;
    endpoint.sync_identity(&client).await.map_err(domain)?;
    crate::device_handover::check_room(
        runtime,
        runtime.principal(),
        answer.offer.statement.device,
        false,
    )
    .await?;
    let proposal = endpoint
        .propose_link(
            answer.invitation.statement.link.clone(),
            answer.offer.clone(),
        )
        .await
        .map_err(domain)?;
    // The keys held here are stated before they are replaced, so they never count as separated.
    crate::identity::state_custody(runtime, &client).await?;
    let approval = link(runtime, proposal).await?;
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
    let (mut note, mut pending) = ("The device is linked.".to_owned(), None);
    if !answer.changes.is_empty() {
        (note, pending) = change_controllers(runtime, &client, &answer.changes).await?;
        if pending.is_none() {
            let set = endpoint.controller_set().await.map_err(domain)?;
            let stayed = strangers(&set, &answer.keys().cloned().collect::<Vec<_>>())?;
            if !stayed.is_empty() {
                note.push_str(&format!(
                    " These controller keys were there before and stay in force: {}. Whoever holds one decides as you do. Remove each you do not know: sign the change on your device with `rtkd device sign` and hand it to `rtk controller change`.",
                    stayed.join(", ")
                ));
            }
        }
    }
    // The class of every device is declared anew, at the next round if another device of the
    // principal is publishing now.
    if crate::identity::maintain(runtime).await.is_err()
        && let Err(error) = crate::identity::maintain(runtime).await
    {
        note!(
            Warn,
            Step::Admission,
            "the controllers' new class waits for the next maintenance round",
            principal = runtime.principal(),
            outcome = error.outcome()
        );
    }
    let mut backs_up = false;
    if pending.is_none() {
        // Whoever can read this machine's key store could recover with the code made here, and make
        // keys of their own the controllers (§12.9).
        let replaced = endpoint
            .replace_unreleased_code(&client, answer.recovery, answer.backup_key.clone())
            .await
            .map_err(domain)?;
        if let Some(binding) = &answer.backup_key {
            if endpoint.backup_recipient().await.map_err(domain)?
                == rtk_sdk::BackupRecipient::Code(binding.statement.key)
            {
                backs_up = true;
                note.push_str(" The recovery code this machine made is destroyed. The code you wrote down during device join now opens new backups.");
            } else {
                note.push_str(" The code you wrote down during device join did not take effect. Keep the previous paper.");
            }
        } else if replaced {
            note.push_str(" The recovery code this machine made is destroyed. The new device shows you another in the next step: write it down.");
        }
    }
    let unconfirmed = endpoint.foreign_first_code().await.map_err(domain)?;
    if let Some(code) = &unconfirmed {
        note.push_str(&format!(
            " No recovery code was made for it. {}",
            crate::recovery::unconfirmed(code)
        ));
    }
    let handover = Handover {
        answer: answer.digest()?,
        backs_up,
        approval,
        journal: crate::device_handover::journal(runtime, runtime.principal()).await?,
        openings: rtk_crypto::hpke_seal(
            &answer.recipient,
            OPENINGS,
            &answer.digest()?,
            &rtk_codec::to_vec(&endpoint.consent_openings().await.map_err(domain)?)
                .map_err(domain)?,
        )
        .map_err(domain)?,
        pending,
        unconfirmed,
    };
    Ok(Admitted {
        handover: crate::device_handover::encode(
            &Signed::sign(handover, &device_key(runtime)?).map_err(domain)?,
        )?,
        note,
    })
}

/// Link the device: the person compared the codes in this machine's shell, which counts for the
/// principal's first separate device only, and is labeled for what it is (§20.1).
async fn link(runtime: &EndpointRuntime, proposed: LinkProposal) -> Result<LinkApproval> {
    let endpoint = runtime.endpoint();
    let proposal = match proposed {
        LinkProposal::Approved(approval) => return Ok(*approval),
        LinkProposal::Pending(proposal) => proposal,
    };
    // A security key that decides apart from the agents decides this too.
    if endpoint.touch_separation().await.map_err(domain)? != rtk_types::ControllerSeparation::Cc3 {
        return Err(Error::Explained {
            outcome: Outcome::CeremonyRequired,
            reason: format!(
                "your security key decides whether this device is linked: run `rtk --service endpoint confirm {proposal} --security-key` in your own account, and then repeat this admission with the same answer and code"
            ),
        });
    }
    let rendered = endpoint.proposal(proposal).await.map_err(domain)?;
    let key = device_key(runtime)?;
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

/// Where the change stands by which security keys let the new device decide beside them. Nobody here
/// can sign it: the person does, by touching one, and hands in the statement.
async fn by_touch(
    runtime: &EndpointRuntime,
    body: ControllerStatementBody,
) -> Result<(String, Option<rtk_types::Timestamp>)> {
    let endpoint = runtime.endpoint();
    if let Some(until) = endpoint
        .waits_for_objections(body.clone())
        .await
        .map_err(domain)?
    {
        return Ok((
            format!(
                "The device is linked. That it decides for you waits out its objection window until {}; repeat this step then. Until then only your security key decides.",
                until.rfc3339()
            ),
            Some(until),
        ));
    }
    let proposal = endpoint.ask_controllers(body).await.map_err(domain)?;
    Err(Error::Explained {
        outcome: Outcome::CeremonyRequired,
        reason: format!(
            "the device is linked and does not decide yet: your security key has to say so. Plug in a second one of yours as well if you have it: one key alone waits out an objection window. Run `rtk confirm {proposal} --security-key` in your own account (on a system install with `--service endpoint` after `rtk`), write what it prints to a file, hand that in with `rtk controller change --args @FILE`, and then repeat this admission with the same answer and code"
        ),
    })
}

async fn change_controllers(
    runtime: &EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
    changes: &[SignedControllerStatement],
) -> Result<(String, Option<rtk_types::Timestamp>)> {
    let endpoint = runtime.endpoint();
    // This daemon's own org adopts its principal with a controller key, while one is still here.
    crate::identity_authority::adopt(runtime).await?;
    for change in changes {
        let ControllerStatementBody::ControllerChange {
            change:
                asked @ (ControllerSetChange::ReplaceKey { new, .. } | ControllerSetChange::AddKey(new)),
            ..
        } = &change.statement.body
        else {
            return Err(Error::malformed("second device controller change"));
        };
        let set = endpoint.controller_set().await.map_err(domain)?;
        if set.keys().contains(new) {
            continue;
        }
        if matches!(asked, ControllerSetChange::AddKey(_)) {
            return by_touch(runtime, change.statement.body.clone()).await;
        }
        // Each change may replace one of our signers. Drop the temporary keys before
        // submission and select again from the set in force for the next change.
        let mut statement = change.clone();
        {
            let keys = held_in(runtime, &set)?;
            let own = SignedControllerStatement::sign_ed25519(
                change.statement.clone(),
                &keys.iter().collect::<Vec<_>>(),
            )
            .map_err(domain)?;
            statement.signatures.extend(own.signatures);
        }
        match endpoint
            .submit_controller_statement(client, statement)
            .await
            .map_err(domain)?
        {
            ControllerWrite::Applied => {}
            ControllerWrite::Pending(pending) => {
                return Ok((
                    format!(
                        "The device is linked. The change of the controller set waits out its objection window until {}; repeat this step then. Until then the controller keys on this machine stay in force.",
                        pending.window_ends.rfc3339()
                    ),
                    Some(pending.window_ends),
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
    if changes.iter().any(|change| {
        matches!(
            &change.statement.body,
            ControllerStatementBody::ControllerChange {
                change: ControllerSetChange::AddKey(_),
                ..
            }
        )
    }) {
        return Ok((
            "The device is linked and decides for you beside your security keys. This machine still decides nothing by itself.".to_owned(),
            None,
        ));
    }
    drop_replaced(runtime).await?;
    let mut note = "The device is linked, by a comparison made in this machine's shell. The controllers of this principal are keys made on it, and the ones on this machine are destroyed.".to_owned();
    if !runtime.is_installed() {
        note.push_str(" Your agents run under this same account, so one of them could have linked a device of its own before you did, and every class that rests on this device says it is this installation's own word. A system install (`rtkd install --system`) takes a device only from whoever administers the computer.");
    }
    Ok((note, None))
}

/// Destroy the controller keys held here that are in the set no more.
pub(crate) async fn drop_replaced(runtime: &EndpointRuntime) -> Result<()> {
    let set = runtime.endpoint().controller_set().await.map_err(domain)?;
    let keys = runtime.identity_keys()?;
    for name in CONTROLLER_KEYS {
        if keys
            .signing_key(name)
            .map_err(domain)?
            .is_some_and(|key| !set.keys().contains(&material(&key)))
        {
            keys.remove(name).map_err(domain)?;
        }
    }
    Ok(())
}

/// The keys of `set` that are none of `known`, as a person can compare them: an agent may have put
/// one of its own there before the controllers moved, and it stays.
fn strangers(set: &ControllerSet, known: &[KeyMaterial]) -> Result<Vec<String>> {
    set.keys()
        .iter()
        .filter(|key| !known.contains(key))
        .map(|key| rtk_policy::render_key(key).map_err(domain))
        .collect()
}

/// On the second device: take on the identity the daemon's approval admits it to, and print which
/// of its keys are controllers in force, and which others are.
pub async fn finish(state: &Path) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let text = carried(&mut input, crate::device_handover::MAX_TEXT).await?;
    let runtime = second_device(state).await?;
    let unconfirmed = take_on(&runtime, &text).await?;
    let endpoint = runtime.endpoint();
    let set = endpoint.controller_set().await;
    let own: Vec<_> = held(&runtime)?.iter().map(material).collect();
    let principal = endpoint
        .identity()
        .await
        .map_err(domain)?
        .certificate
        .statement
        .principal;
    let mut done = serde_json::json!({
        "other_controllers": set.as_ref().map_or(Ok(Vec::new()), |set| strangers(set, &own))?,
        "principal": principal,
        "device": runtime.device(),
        "controllers": held(&runtime)?
            .iter()
            .filter(|key| set.as_ref().is_ok_and(|set| set.keys().contains(&material(key))))
            .map(|key| Ok(rtk_api::dto::ControllerKeyId::from(id(key)?)))
            .collect::<Result<Vec<_>>>()?,
    });
    if let Some(code) = &unconfirmed {
        done["unconfirmed_code"] = crate::recovery::unconfirmed(code).into();
    }
    let Some(code) = endpoint.unsaved_recovery_code().await.map_err(domain)? else {
        return print(&done);
    };
    done["recovery"] = crate::recovery::sheet_of(principal, &code)?;
    done["rendered"] = "This is your recovery code. Write it down with the principal, and confirm once you have. It is shown again each time you repeat this step without confirming, and never after that.".into();
    // The code lapses with nothing, so neither does the time to write it down (§20.1 condition 4).
    let written = input
        .confirmed_by_human(None, |confirm| {
            done["code"] = confirm.into();
            print(&done)
        })
        .await;
    if written.is_err() {
        eprintln!(
            "rtkd: the recovery code is not confirmed and stays on this device. Repeat this step with the same text to write it down"
        );
        return Ok(());
    }
    endpoint.recovery_code_saved().await.map_err(domain)?;
    // Only now somebody has what opens a backup, so only now the daemon may learn what to seal to.
    print(&crate::recovery::named_backup_key(principal, &code)?)
}

/// Take on the identity and the journal in `handover`, the text [`admit`] gave for this device's own
/// answer. It is refused before anything changes unless the daemon that made the invitation
/// signed it, and unless this device's keys are the controllers in force. Gives back the first
/// recovery code that counts and that nobody confirmed, if there is one.
pub async fn take_on(
    runtime: &EndpointRuntime,
    handover: &str,
) -> Result<Option<rtk_kt::MonitorAlert>> {
    let answered = answered(runtime.state_directory())?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "this device answered no invitation"))?;
    let handover = checked_handover(&answered, handover)?;
    if let Some(until) = handover.pending {
        eprintln!(
            "rtkd: the change of the controllers waits until {}; repeat the admission then",
            until.rfc3339()
        );
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this device's keys are not the controllers yet",
        ));
    }
    let endpoint = runtime.endpoint();
    let recipient = runtime
        .identity_keys()?
        .agreement_key(RECIPIENT)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "second device consent key"))?;
    let bytes = rtk_crypto::hpke_open(&recipient, OPENINGS, &handover.answer, &handover.openings)
        .map_err(domain)?;
    let openings: Vec<rtk_proto::ConsentOpening> = rtk_codec::from_slice(&bytes).map_err(domain)?;
    // A run that was cut off after this step finds the identity installed, and goes on.
    let identity = match endpoint.identity().await {
        Ok(identity) if identity.certificate == handover.approval.certificate => identity,
        _ => crate::identity::install_link(endpoint, handover.approval).await?,
    };
    runtime.save_bootstrap(identity)?;
    endpoint
        .take_consent_openings(openings)
        .await
        .map_err(domain)?;
    endpoint
        .take_identity_handover(handover.journal)
        .await
        .map_err(domain)?;
    if answered.changes.is_empty() {
        return Ok(handover.unconfirmed);
    }
    let set = endpoint.controller_set().await.map_err(domain)?;
    if !answered.keys().all(|key| set.keys().contains(key)) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this device's keys are not the controllers of this principal",
        ));
    }
    Ok(handover.unconfirmed)
}

pub(crate) async fn second_device(state: &Path) -> Result<EndpointRuntime> {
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
/// signed statement goes to the daemon's `consent` or `controller` operation. One about the person's
/// consent is signed sealed: what it says goes along beside it, and only to the person's own devices.
pub async fn sign_statement(state: &Path) -> Result<()> {
    sign_with(state, None, None).await
}

/// Where a statement is made that names what it is about by an ID alone: a device that is handed only
/// the statement has nothing to show a person for it.
pub(crate) fn decided_elsewhere(body: &ControllerStatementBody) -> Option<&'static str> {
    match body {
        ControllerStatementBody::AskAnswer { .. }
        | ControllerStatementBody::DispatchAllow { .. } => Some(
            "answer a request on its own proposal: give `rtkd device sign` an object with `proposal` and `answer`",
        ),
        ControllerStatementBody::Approval { .. } => Some(
            "approve on the proposal that `rtk approval decide` names: give it to `rtkd device sign`",
        ),
        ControllerStatementBody::Veto { .. } => Some(crate::appeal::STATEMENT_OBJECTION),
        ControllerStatementBody::Reveal { .. } | ControllerStatementBody::RevealAllow { .. } => {
            Some("a reveal is made for a key this device generates: use `rtkd device reveal`")
        }
        _ => None,
    }
}

/// The decision in a proposal that was carried here, if it is one for this principal and still open.
fn own_decision(
    runtime: &EndpointRuntime,
    proposal: &rtk_proto::Proposal,
) -> Result<rtk_sdk::TypedDecision> {
    let typed = rtk_sdk::proposal_decision(proposal).map_err(domain)?;
    let own = rtk_sdk::make_proposal(
        runtime.principal(),
        &typed,
        proposal.created_at,
        proposal.expiry,
    )
    .map_err(domain)?;
    if own != *proposal || runtime.endpoint().now() >= proposal.expiry {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the principal or the lifetime of the decision",
        ));
    }
    Ok(typed)
}

/// A controller agent can co-sign any supported statement. An attester signs only
/// the opposite direction of a role binding, never as a controller.
pub async fn sign_with(state: &Path, signer: Option<&Path>, attest: Option<&Path>) -> Result<()> {
    let signer = signer
        .map(crate::external_signing::Agent::read)
        .transpose()?;
    let attest = attest
        .map(crate::external_signing::Agent::read)
        .transpose()?;
    let runtime = second_device(state).await?;
    let mut input = DeviceInput::stdin();
    let line = input
        .text(MAX_TEXT, "controller statement on this device")
        .await?;
    // A raw commitment says nothing a person can check. Derive it here from the typed proposal.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Answer {
        proposal: rtk_api::dto::Rce<rtk_proto::Proposal>,
        answer: rtk_proto::AskAnswer,
    }
    let (body, rendered, deadline) = if let Ok(Answer { proposal, answer }) =
        serde_json::from_slice(&line)
    {
        let proposal = proposal.decode().map_err(domain)?;
        let typed = own_decision(&runtime, &proposal)?;
        let rtk_sdk::TypedDecision::Incoming(inquiry) = &typed else {
            return Err(Error::malformed("incoming decision"));
        };
        (
            inquiry.answer(proposal.id, answer),
            // The signed proposal ID binds the inquiry but not its delivery deadline.
            Some(format!("Decision {answer:?}. {}", inquiry.render())),
            Some(decision_deadline(&runtime, &proposal)),
        )
    } else if let Ok(encoded) =
        serde_json::from_slice::<rtk_api::dto::Rce<rtk_proto::Proposal>>(&line)
    {
        let proposal = encoded.decode().map_err(domain)?;
        let deadline = Some(decision_deadline(&runtime, &proposal));
        match own_decision(&runtime, &proposal)? {
            rtk_sdk::TypedDecision::HumanApproval(decision) => {
                // The approval preview ends with the proposal ID and expiry. Both
                // must follow from what the controller's commitment covers.
                if decision.approval.approver_principal != runtime.principal()
                    || decision.approval.decision != rtk_proto::ApprovalDecision::Approve
                    || decision.approval.expiry != proposal.expiry
                {
                    return Err(Error::refused(
                        Outcome::PolicyDenied,
                        "approval principal or lifetime",
                    ));
                }
                (
                    decision
                        .approval
                        .controller_body(&decision.schema)
                        .map_err(domain)?,
                    Some(rtk_sdk::render_proposal(&proposal).map_err(domain)?.text),
                    deadline,
                )
            }
            // Shown below as the statement it becomes, which is what gets signed.
            rtk_sdk::TypedDecision::ControllerStatement(body) => (*body, None, deadline),
            _ => return Err(Error::malformed("decision of a controller")),
        }
    } else {
        // Nobody waits for this one: it has no end but its own.
        (
            serde_json::from_slice(&line).map_err(|_| Error::malformed("controller statement"))?,
            None,
            None,
        )
    };
    if rendered.is_none()
        && let Some(elsewhere) = decided_elsewhere(&body)
    {
        return Err(Error::refused(Outcome::CapabilityAbsent, elsewhere));
    }
    let endpoint = runtime.endpoint();
    let statement = ControllerStatement {
        principal: runtime.principal(),
        body: body.sealed(&mut rand_core::OsRng).map_err(domain)?,
        signed_at: endpoint.now(),
    };
    let shown = match rendered {
        Some(text) => text,
        None => rtk_policy::render_statement(&statement).map_err(domain)?,
    };
    let digest = data_encoding::HEXLOWER.encode(
        &rtk_proto::tagged_digest("ratatoskr.daemon.controller-statement", &statement)
            .map_err(domain)?,
    );
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Admission,
        "showing the controller decision from the statement or its checked opening before signing"
    );
    input
        .confirmed_by_human(deadline, |code| {
            print(&serde_json::json!({
                "rendered": shown,
                "local_context": "The digest is this device's local fingerprint of the typed statement, including any private opening. The controller signs the statement, using a commitment for private consent. The fingerprint, device ID and confirmation code are local information.",
                "digest": digest,
                "code": code,
                "device": runtime.device(),
            }))
        })
        .await?;
    // A recovery window can end while the person is reading the statement.
    let set = endpoint.controller_set().await.map_err(domain)?;
    let keys = held_in(&runtime, &set)?;
    if keys.is_empty() && signer.is_none() {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            "this device holds no current controller key for this principal. If you recovered this device, repeat `rtk enroll --admit-recovery` with the same handover and give the latest answer to `rtkd recovery finish` to see whether anyone objected and which keys count.",
        ));
    }
    let mut signed =
        SignedControllerStatement::sign_ed25519(statement, &keys.iter().collect::<Vec<_>>())
            .map_err(domain)?;
    if let Some(agent) = signer {
        if !set.keys().contains(&agent.key) {
            return Err(Error::denied("the selected signer is not a controller"));
        }
        let signature = agent.controller(&signed.statement).await?;
        signed
            .signatures
            .push((agent.key.id().map_err(domain)?, signature));
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "verified controller statement returned by the selected signing agent"
        );
    }
    let mut reply =
        serde_json::json!({"statement":rtk_api::dto::Rce::new(&signed).map_err(domain)?});
    if let Some(agent) = attest {
        let key = keys
            .first()
            .ok_or_else(|| Error::denied("the controller direction needs a local controller"))?;
        let evidence = agent.evidence(&signed.statement, key).await?;
        reply["evidence"] = serde_json::json!(rtk_api::dto::Rce::new(&evidence).map_err(domain)?);
    }
    print(&reply)
}

pub(crate) async fn read() -> Result<String> {
    carried(&mut DeviceInput::stdin(), MAX_TEXT).await
}

async fn carried(input: &mut DeviceInput, limit: usize) -> Result<String> {
    let bytes = input
        .text(limit, "text carried from the other device")
        .await?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::malformed("text carried from the other device"))
}

pub(crate) fn print(value: &serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}")?;
    output.flush()?;
    Ok(())
}
