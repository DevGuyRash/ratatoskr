mod entry;
pub use crate::computer::Computer;
use crate::{
    DaemonLease, DriverTask, Invocation, NativeOpen, SurfaceClient, SurfaceError,
    daemon_state_for_socket, expected_uid_from_environment, json_arguments,
    read_secret_value_with_capacity, render, reported, response_exit_code, socket_from_environment,
};
use bytes::Bytes;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use http::{HeaderValue, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rand_core::RngCore;
use rtk_api::{Operation, ops};
use rtk_api::{OperationId, dto::*};
use rtk_custodian::protocol::IngestAnswer;
use rtk_env::Clock;
use rtk_kt::{CheckpointNote, LookupIdentifier, LookupResponse};
use rtk_net::{Destination, HttpRequest, Limits, Network, NetworkPolicy, Protocol};
#[cfg(feature = "rehearse")]
use rtk_types::EvidenceStatus;
use rtk_types::{
    EnforcementClass, HasOutcome, MessageRef, Outcome, PrincipalId, RequestId, SecretHandleId,
    WakeLevel,
};
use rtkd_core::read_trust_bundle;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "rtk",
    version,
    about = "Ratatoskr local API client",
    after_help = "Exit codes: 0 success; 1 failed; 2 malformed; 3 policy denied; 4 unavailable; 5 conflict; 6 unknown; 7 ceremony; 8 pending; 9 not notified; 10 burned; 11 extension budget. The canonical table is rtk_api::outcomes::exit_code_table()."
)]
pub struct Cli {
    /// Emit the stable capability-identified response envelope.
    #[arg(long, global = true)]
    pub json: bool,
    /// Print the operation's full JSON argument schema and exit without contacting a daemon.
    #[arg(long, global = true)]
    pub schema: bool,
    /// Local API socket or Windows named-pipe marker.
    #[arg(long, global = true, env = "RTK_API_SOCKET")]
    pub socket: Option<PathBuf>,
    /// State directory used when a daemon is started by this invocation.
    #[arg(long, global = true, env = "RTK_STATE_DIR")]
    pub state_dir: Option<PathBuf>,
    /// Operate this service of the Linux system install (`endpoint` or `bridge-<platform>`) as
    /// its operator: socket, credential and identities come from the installation.
    #[arg(long, global = true, env = "RTK_SERVICE", conflicts_with_all = ["start_daemon", "api_token_stdin"])]
    pub service: Option<String>,
    /// Act as this agent of the installation; `rtk up --agent NAME` adds one.
    #[arg(
        long,
        global = true,
        env = "RTK_AGENT",
        value_name = "NAME",
        conflicts_with_all = ["api_token_stdin", "service"]
    )]
    pub agent: Option<String>,
    /// Read the local API bearer value from stdin instead of the environment.
    #[arg(long, global = true, conflicts_with = "start_daemon")]
    pub api_token_stdin: bool,
    /// Start an owned daemon when no API token is configured.
    #[arg(long, global = true)]
    pub start_daemon: bool,
    /// Timeout per local API exchange (watches bound setup and each idle read).
    /// Some commands allow longer. Paste allows at least 70 seconds per exchange and
    /// retries up to twice after a timeout.
    #[arg(long, global = true, default_value_t = 60)]
    pub timeout_seconds: u64,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
#[allow(
    clippy::large_enum_variant,
    reason = "a process parses one command from its command line"
)]
pub enum Command {
    /// Create your identity on this machine, or add an agent with `--agent NAME`. Repeating it is
    /// safe.
    Up(UpArgs),
    /// Join this machine to somebody else's server with the connection file its operator gave
    /// you. Compare the fingerprint with the operator over another channel first.
    Connect(ConnectArgs),
    /// Run the daemon as a service of your account, or `--system` for the whole machine.
    Install(InstallArgs),
    /// Send a message to a space.
    Send(SendArgs),
    /// Tell the sender that a message was received.
    Ack(JsonArgs),
    /// Take a request with space, request and lease in milliseconds. Omit generation on acquisition. Save it for renew, release and result.
    #[command(args_conflicts_with_subcommands = true)]
    Claim {
        #[command(flatten)]
        args: JsonArgs,
        #[command(subcommand)]
        command: Option<ClaimCommand>,
    },
    /// Read prose replies by thread and reply_to. A populated page returns immediately. For typed work use request get.
    #[command(args_conflicts_with_subcommands = true)]
    Inbox {
        #[command(flatten)]
        args: JsonArgs,
        #[command(subcommand)]
        command: Option<InboxCommand>,
    },
    /// Agent adapters: how wakes reach the local agents, and a harness's lifecycle hooks.
    Adapter {
        #[command(subcommand)]
        command: AdapterCommand,
    },
    #[command(args_conflicts_with_subcommands = true)]
    /// Join a listed space with --args or redeem a link. Keep the daemon running and follow space and request with request get.
    Join {
        #[command(flatten)]
        link: JoinLinkArgs,
        #[command(flatten)]
        args: JsonArgs,
        #[command(subcommand)]
        command: Option<JoinCommand>,
    },
    /// Ask somebody to stop at the next safe point, by a deadline.
    #[command(args_conflicts_with_subcommands = true)]
    Interrupt {
        #[command(flatten)]
        args: JsonArgs,
        #[command(subcommand)]
        command: Option<InterruptCommand>,
    },
    /// Use submit to ask a member for work, then get with space and request to read the result. Delegate create grants rights.
    Request {
        #[command(subcommand)]
        command: RequestCommand,
    },
    /// Create, list, follow and leave threads of a space.
    Thread {
        #[command(subcommand)]
        command: ThreadCommand,
    },
    /// Read, search, edit and share messages.
    Message {
        #[command(subcommand)]
        command: MessageCommand,
    },
    /// Read a file attached to a message.
    Attachment {
        #[command(subcommand)]
        command: AttachmentCommand,
    },
    /// Preview, ask for, follow and answer approval questions.
    Approval {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    /// Read a decision that waits for a person.
    Proposal {
        #[command(subcommand)]
        command: ProposalCommand,
    },
    /// Offers to follow a thread.
    Subscription {
        #[command(subcommand)]
        command: SubscriptionCommand,
    },
    /// What became of your mentions, and who may pull you into a thread with one.
    Mention {
        #[command(subcommand)]
        command: MentionCommand,
    },
    /// Wake somebody once enough members acknowledged a message or claimed a request.
    Quorum {
        #[command(subcommand)]
        command: QuorumCommand,
    },
    /// Open or rotate references to messages, threads and spaces.
    Locator {
        #[command(subcommand)]
        command: LocatorCommand,
    },
    /// Quiet hours, in which wakes are held back.
    Wake {
        #[command(subcommand)]
        command: WakeCommand,
    },
    /// Work on a request you claimed: begin it, and report how it ended.
    Handling {
        #[command(subcommand)]
        command: HandlingCommand,
    },
    /// Cancel work in progress and see what was cleaned up.
    Safety {
        #[command(subcommand)]
        command: SafetyCommand,
    },
    /// Rounds and workflows that several members take part in.
    Coordination {
        #[command(subcommand)]
        command: CoordinationCommand,
    },
    /// What work may cost, and what was spent.
    Budget {
        #[command(subcommand)]
        command: BudgetCommand,
    },
    /// Report how far work on a request is.
    Progress {
        #[command(subcommand)]
        command: ProgressCommand,
    },
    /// React to a message.
    Reaction {
        #[command(subcommand)]
        command: ReactionCommand,
    },
    /// Send a message again that could not be delivered.
    Outbox {
        #[command(subcommand)]
        command: OutboxCommand,
    },
    /// Report a defect to the space's owner role (§11.8).
    Defect {
        #[command(subcommand)]
        command: DefectCommand,
    },
    /// The files this machine's operator writes for its programs, as JSON.
    Operator {
        #[command(subcommand)]
        command: OperatorCommand,
    },
    /// WASM extensions of this endpoint (§16).
    Ext {
        #[command(subcommand)]
        command: ExtCommand,
    },
    /// Introduce two principals you know to each other.
    Introduction {
        #[command(subcommand)]
        command: IntroductionCommand,
    },
    /// Invitations waiting for this principal's controller, and introductions it sent.
    Airlock {
        #[command(subcommand)]
        command: AirlockCommand,
    },
    /// The archive of a space whose history policy is archive.
    Archive {
        #[command(subcommand)]
        command: ArchiveCommand,
    },
    /// The user's endpoint backup, sealed to a passphrase.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Issue, rename and look up handles.
    Handle {
        #[command(subcommand)]
        command: HandleCommand,
    },
    /// What this device noticed about others, and what others noticed about you.
    Reputation {
        #[command(subcommand)]
        command: ReputationCommand,
    },
    /// Read and change the daemon's configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// What left a space, and where it went.
    Disclosure {
        #[command(subcommand)]
        command: DisclosureCommand,
    },
    /// Confirm again how you verified somebody you invited.
    Admission {
        #[command(subcommand)]
        command: AdmissionCommand,
    },
    /// Declare where you send what you read, and confirm what others declare.
    Egress {
        #[command(subcommand)]
        command: EgressCommand,
    },
    /// Hand a subagent threads and rights of your own, isolated from you where that is possible.
    Delegate {
        #[command(subcommand)]
        command: crate::delegate::DelegateCommand,
    },
    /// Transfer large content to and from the daemon in parts.
    Blob {
        #[command(subcommand)]
        command: BlobCommand,
    },
    /// What was tested in this build, and what was not.
    Evidence(JsonArgs),
    /// Send a summary that names the messages it was made from.
    Summarize(JsonArgs),
    /// Ask for, grant or give up the right to speak in a space that rotates it.
    Floor(JsonArgs),
    /// Hold dependent dispatch. For answers use inbox or request get.
    WaitFor(JsonArgs),
    /// Return result.request, result.status and result.output with space and the generation from claim. Optional reply_to takes the whole message reference.
    Result(JsonArgs),
    /// Accept a result.
    Accept(JsonArgs),
    /// Check a proposal and report ceremony-required. Use approval propose or reject, then confirm.
    Approve(JsonArgs),
    /// Read a decision that waits for you, then confirm it with the code printed under it.
    Confirm(ConfirmArgs),
    /// Resolve an effect whose outcome is unknown. Without `--args`, list every such effect.
    Reconcile(JsonArgs),
    /// Explain why something was allowed, refused or held back.
    Explain(ExplainArgs),
    /// Answer one security question of PRD §20 from the endpoint's real state.
    Security(SecurityArgs),
    /// Try an action against the rules without doing it: who would receive it, what it would
    /// disclose and what forbids it.
    Preflight(PreflightArgs),
    /// Run scenarios of the test harness.
    Rehearse(RehearseArgs),
    /// What members of shared spaces see of declared availability.
    Availability {
        #[command(subcommand)]
        command: AvailabilityCommand,
    },
    /// The public directory, and one's own listings in it.
    Directory {
        #[command(subcommand)]
        command: DirectoryCommand,
    },
    /// Create, list, change and leave spaces.
    Space {
        #[command(subcommand)]
        command: SpaceCommand,
    },
    /// The kinds of space you can create.
    Template {
        #[command(subcommand)]
        command: TemplateCommand,
    },
    /// Open a conversation with one principal, by ID or handle.
    Dm(DmArgs),
    /// Invite a principal to a group space, by ID or handle, or with `--link` make a link somebody
    /// can join by.
    Invite(InviteArgs),
    /// Not available in this build.
    Pair(JsonArgs),
    /// Named roles in a space, and who holds them.
    Role {
        #[command(subcommand)]
        command: RoleCommand,
    },
    /// Give a member rights in a space, and take them back.
    Grant {
        #[command(subcommand)]
        command: GrantCommand,
    },
    /// What a member may do in a space, and why.
    Authority {
        #[command(subcommand)]
        command: AuthorityCommand,
    },
    /// Withdraw a broken mechanism, as its release signer decided.
    Capability {
        #[command(subcommand)]
        command: CapabilityCommand,
    },
    /// Who may reach you and with what: review it, block somebody, loosen or tighten it.
    Consent {
        #[command(subcommand)]
        command: ConsentCommand,
    },
    /// The keys that control a principal, and changes that wait for an objection.
    Controller {
        #[command(subcommand)]
        command: ControllerCommand,
    },
    /// Create, list and revoke links into spaces.
    Link {
        #[command(subcommand)]
        command: LinkCommand,
    },
    /// Native opening path; the URL fragment is parsed locally and never sent to the daemon.
    Open(OpenArgs),
    /// Share stdin as a one-off link (§13.10); prints the URL with its key in the fragment.
    Paste(PasteArgs),
    /// Make a reference to a message, thread or space. It grants no access.
    Locate(JsonArgs),
    /// Shared values of a space, with their history.
    State {
        #[command(subcommand)]
        command: StateCommand,
    },
    /// Hand over and use secrets without showing them.
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// Events that enter a space from other services, and leave it for them.
    Webhook {
        #[command(subcommand)]
        command: WebhookCommand,
    },
    /// Connect a space to another messenger.
    Bridge {
        #[command(subcommand)]
        command: BridgeCommand,
    },
    /// Your own names for principals.
    Contact {
        #[command(subcommand)]
        command: ContactCommand,
    },
    /// Where this device sends notifications.
    Notify {
        #[command(subcommand)]
        command: NotifyCommand,
    },
    /// The gateway that lets hosted assistants take part.
    Gateway {
        #[command(subcommand)]
        command: GatewayCommand,
    },
    /// Voice calls in a space.
    Call {
        #[command(subcommand)]
        command: CallCommand,
    },
    /// Carry messages by file or QR code where there is no network.
    Bundle {
        #[command(subcommand)]
        command: BundleCommand,
    },
    /// Notices pinned in a space until they expire.
    Notice {
        #[command(subcommand)]
        command: NoticeCommand,
    },
    /// Endpoint-local reminders: they fire on this device only (§6.10).
    Reminder {
        #[command(subcommand)]
        command: ReminderCommand,
    },
    /// Pause new work in a space, of members or of a role there, or stop work that runs, and lift it again.
    #[command(args_conflicts_with_subcommands = true)]
    Andon {
        #[command(flatten)]
        args: JsonArgs,
        #[command(subcommand)]
        command: Option<AndonCommand>,
    },
    /// Ask for a message to be deleted everywhere it can be.
    Burn(JsonArgs),
    /// Delete this endpoint's own copy of a message; other members keep theirs.
    BurnOwnCopy(JsonArgs),
    /// Sign what you have seen of a space so far, to compare with others.
    Checkpoint(JsonArgs),
    /// Join an organization, invite somebody, and keep or use a recovery code.
    Enroll(EnrollArgs),
    /// Link another computer to your identity with a comparison on a separate device.
    Computer {
        #[command(subcommand)]
        command: Computer,
    },
    /// Devices of a principal. Without a subcommand: what is gone if every device and the
    /// recovery code are lost.
    Device {
        #[command(subcommand)]
        command: Option<DeviceCommand>,
    },
    /// External keys bound to a principal.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// This endpoint's custodian key: read it, or rotate it.
    Custodian {
        #[command(subcommand)]
        command: CustodianCommand,
    },
    /// The org's pinned root: read it, or follow a change `rtkd org-root` signed.
    OrgRoot {
        #[command(subcommand)]
        command: OrgRootCommand,
    },
    /// Prepare a recovery on a separate channel.
    Recover(JsonArgs),
    #[command(about = OperationId::Report.spec().description, args_conflicts_with_subcommands = true)]
    Report {
        #[command(flatten)]
        args: JsonArgs,
        #[command(subcommand)]
        command: Option<ReportCommand>,
    },
    /// Check daemon health, including unavailable secret custody.
    Doctor(JsonArgs),
    /// Run, stop and inspect the daemon.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
    /// Run a program confined, with secrets it may use and not keep.
    Run(RunArgs),
    /// Print completions for your shell.
    Completion(CompletionArgs),
}

/// `rtk confirm`: what a person decides in this shell, or a confirmation another device signed.
#[derive(Args, Debug)]
pub struct ConfirmArgs {
    /// The decision, as `rtk airlock list` or a `ceremony-required` answer names it.
    #[arg(required_unless_present = "args")]
    pub proposal: Option<rtk_types::ProposalId>,
    /// The code printed under the decision. Without it the decision is only shown.
    #[arg(long, requires = "proposal")]
    pub code: Option<String>,
    /// Decline instead of confirming.
    #[arg(long)]
    pub decline: bool,
    /// Show the decision and answer it by touching your security key, which `rtk enroll
    /// --security-key` made your controller.
    #[arg(long, requires = "proposal", conflicts_with = "code")]
    pub security_key: bool,
    /// The security key's device, as `fido2-token -L` lists it, where more than one is plugged in.
    #[arg(long, value_name = "DEVICE", requires = "security_key")]
    pub key_device: Vec<String>,
    /// A file with the whole proposal, for a decision that waits elsewhere, such as at your
    /// organization. Give back the confirmation this prints to whoever asked.
    #[arg(long, value_name = "FILE", requires = "security_key")]
    pub proposal_file: Option<PathBuf>,
    #[arg(long = "args", conflicts_with = "proposal")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct JsonArgs {
    /// JSON object or @FILE. For example, request get takes {"space":"SPACE","request":"REQUEST"}. See --schema for the full shape.
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct PasteArgs {
    /// Burn after reading: the box is deleted after its first redemption.
    #[arg(long)]
    pub once: bool,
    /// Add a generated passphrase (an L2 link). It is printed once, apart from the URL.
    #[arg(long)]
    pub passphrase: bool,
    /// How long the paste lives, such as 30m, 12h or 1d.
    #[arg(long, default_value = "1d")]
    pub expire: String,
    /// The name recorded for the pasted content.
    #[arg(long, default_value = "paste")]
    pub name: String,
}

#[derive(Args, Debug)]
pub struct LinkCreateArgs {
    /// Add a generated passphrase (an L2 link). It is printed once, apart from the URL.
    #[arg(long)]
    pub passphrase: bool,
    /// For an agent the org manages: the file with the bearer secret of the ticket that `--args`
    /// names in `enroll.org_ticket`.
    #[arg(long, value_name = "FILE")]
    pub org_ticket_bearer_file: Option<PathBuf>,
    /// JSON object containing the operation's typed arguments; `@FILE` reads caller-owned data.
    #[arg(long = "args")]
    pub args: Option<String>,
}

/// A join link to redeem (§13.5). The URL goes to the daemon as a private transfer, and never into
/// a request body.
#[derive(Args, Debug)]
pub struct JoinLinkArgs {
    /// Agree to what a link of another organization's server tells both servers, without being asked.
    /// With --json such a link needs this. A link of your own server never does.
    #[arg(long)]
    pub accept_disclosure: bool,
    /// An L0 handle or a join ticket including its fragment. `@FILE` reads it.
    #[arg(conflicts_with = "args")]
    pub url: Option<String>,
    /// Read the passphrase of an L2 link from this file.
    #[arg(long, requires = "url")]
    pub passphrase_file: Option<PathBuf>,
}

/// The steps of keeping and using a recovery code (§4.6). The code itself is shown and typed only
/// in `rtkd recovery`, on a device that hosts no agent. `@FILE` reads a text from a file.
#[derive(Args, Debug)]
#[group(multiple = false, conflicts_with_all = ["approve_device_code", "device_code", "poll_device_code", "add_device", "admit_device", "new_device", "issue_ticket", "ticket", "args"])]
pub struct RecoveryArgs {
    /// Propose releasing this principal's recovery code to the client that shows this key
    /// (`rtkd recovery save` on your second device).
    #[arg(long, value_name = "KEY")]
    pub recovery_setup: Option<String>,
    /// Release the code, sealed, to the client that signed this confirmation.
    #[arg(long, value_name = "CONFIRMATION")]
    pub recovery_code: Option<String>,
    /// When your own device is lost: print the text for `rtkd recovery use --state-dir DIR` on the
    /// device that takes its place and will decide for you.
    #[arg(long)]
    pub recover_device: bool,
    /// Remove this device with your recovery code, also the one that decides for you or that objected
    /// to a recovery: print the text for `rtkd recovery settle`.
    #[arg(long, value_name = "DEVICE")]
    pub remove_with_code: Option<rtk_types::DeviceId>,
    /// Remove it with what `rtkd recovery settle` printed.
    #[arg(long, value_name = "PROOF")]
    pub settle: Option<String>,
    /// Replace your recovery code while you still have it and your devices: print the text for
    /// `rtkd recovery change`.
    #[arg(long)]
    pub change_code: bool,
    /// Put the new code in force with what `rtkd recovery change` printed.
    #[arg(long, value_name = "PROOF")]
    pub changed_code: Option<String>,
    /// On a new device, when every other is lost: print the text for `rtkd recovery use`.
    #[arg(long, value_name = "PRINCIPAL")]
    pub recover: Option<rtk_types::PrincipalId>,
    /// On the new device: take part with what `rtkd recovery use` printed, and print the
    /// admission for whoever enrolled the principal.
    #[arg(long, value_name = "PROOF")]
    pub recovery_proof: Option<String>,
    /// On the daemon's machine, for a device `--recover-device` was printed for, or where the
    /// principal was enrolled: admit the new device and print what to carry back to it.
    #[arg(long, value_name = "ADMISSION")]
    pub admit_recovery: Option<String>,
    /// On the new device: take on the identity this approval returns.
    #[arg(long, value_name = "APPROVAL")]
    pub recovered: Option<String>,
}

impl RecoveryArgs {
    fn step(&self) -> Result<Option<rtk_api::dto::EnrollLink>, SurfaceError> {
        use rtk_api::dto::{EnrollLink, Rce};
        fn carried<T: serde::Serialize + serde::de::DeserializeOwned>(
            text: &str,
        ) -> Result<Rce<T>, SurfaceError> {
            let text = match text.strip_prefix('@') {
                Some(path) => std::fs::read_to_string(path).map_err(|_| SurfaceError::Malformed)?,
                None => text.to_owned(),
            };
            serde_json::from_value(Value::String(text.trim().to_owned()))
                .map_err(|_| SurfaceError::Malformed)
        }
        Ok(Some(if let Some(key) = &self.recovery_setup {
            serde_json::from_value(serde_json::json!({
                "step": "recovery-setup",
                "recipient": key.trim(),
            }))
            .map_err(|_| SurfaceError::Malformed)?
        } else if let Some(confirmation) = &self.recovery_code {
            EnrollLink::RecoveryCode {
                confirmation: carried(confirmation)?,
            }
        } else if self.recover_device {
            EnrollLink::ReplaceDevice
        } else if let Some(device) = self.remove_with_code {
            EnrollLink::AskSettlement { device }
        } else if let Some(proof) = &self.settle {
            EnrollLink::Settle {
                proof: carried(proof)?,
            }
        } else if self.change_code {
            EnrollLink::AskCodeChange
        } else if let Some(proof) = &self.changed_code {
            EnrollLink::ChangeCode {
                rotation: carried(proof)?,
            }
        } else if let Some(principal) = self.recover {
            EnrollLink::RecoverDevice { principal }
        } else if let Some(proof) = &self.recovery_proof {
            let proof: rtk_identity::RecoveryProof = carried(proof)?
                .decode()
                .map_err(|_| SurfaceError::Malformed)?;
            EnrollLink::RecoverWithKey {
                certificate: Rce::new(&proof.certificate).map_err(|_| SurfaceError::Malformed)?,
                rotation: Rce::new(&proof.rotation).map_err(|_| SurfaceError::Malformed)?,
            }
        } else if let Some(admission) = &self.admit_recovery {
            EnrollLink::AdmitRecovery {
                admission: carried(admission)?,
            }
        } else if let Some(approval) = &self.recovered {
            EnrollLink::Install {
                approval: carried(approval)?,
            }
        } else {
            return Ok(None);
        }))
    }
}

#[derive(Args, Debug)]
pub struct EnrollArgs {
    #[command(flatten)]
    pub recovery: RecoveryArgs,
    /// Confirm the agent's public ticket on a separately enrolled human device.
    /// Supply the expected device and enrollment plan via --args @FILE.
    #[arg(long, value_name="TICKET", requires="args", conflicts_with_all=["device_code", "poll_device_code", "new_device", "issue_ticket", "ticket", "api_token_stdin", "start_daemon", "socket"])]
    pub approve_device_code: Option<String>,
    /// Show a short code for separate human approval at the provisioned org broker.
    #[arg(long, conflicts_with_all = ["poll_device_code", "new_device", "issue_ticket", "ticket", "args"])]
    pub device_code: bool,
    /// Check approval and install this device using the public ticket from --device-code.
    #[arg(long, value_name="TICKET", conflicts_with_all = ["new_device", "issue_ticket", "ticket", "args"])]
    pub poll_device_code: Option<String>,
    /// Print the text to carry to a second device (`rtkd device join` there), which will hold this
    /// principal's controller keys away from its agents (§12.9).
    #[arg(long, conflicts_with_all = ["device_code", "poll_device_code", "new_device", "issue_ticket", "ticket", "args"])]
    pub add_device: bool,
    /// Link the second device that answered with this text (`@FILE` reads it) and move the
    /// controllers to the keys it made. Needs the code it shows.
    #[arg(long, value_name = "ANSWER", requires = "code", conflicts_with_all = ["add_device", "device_code", "poll_device_code", "new_device", "issue_ticket", "ticket", "args"])]
    pub admit_device: Option<String>,
    /// With `--admit-device`: the code the second device shows.
    #[arg(long, requires = "admit_device")]
    pub code: Option<String>,
    /// With --approve-device-code, confirm through the running daemon. Otherwise
    /// make the security keys that are plugged in the controllers of this principal, in the place of
    /// the keys on this computer. Again: renew them, add a second one, or finish what had to wait.
    #[arg(long, conflicts_with_all = ["add_device", "admit_device", "device_code", "poll_device_code", "new_device", "issue_ticket", "ticket"])]
    pub security_key: bool,
    /// The security keys' devices, as `fido2-token -L` lists them, where others are plugged in too.
    #[arg(long, value_name = "DEVICE", requires = "security_key")]
    pub key_device: Vec<String>,
    /// The security key you lost, as `rtk controller get` names it: the new one takes its place.
    #[arg(
        long,
        value_name = "KEY",
        requires = "security_key",
        conflicts_with = "approve_device_code"
    )]
    pub lost_key: Option<String>,
    /// Enroll this workspace as a new device of an existing principal (§4.4); `--args` carries
    /// the step of the out-of-band device link.
    #[arg(long)]
    pub new_device: bool,
    /// Issue a single-use enrollment ticket for a new agent and print it to hand over out of
    /// band (§4.2); `--args` may give its `lifetime` in milliseconds.
    #[arg(long, conflicts_with_all = ["new_device", "ticket"])]
    pub issue_ticket: bool,
    /// With `--issue-ticket`: the ticket enrolls a human's first device.
    #[arg(long, requires = "issue_ticket")]
    pub human: bool,
    /// With `--issue-ticket`: the agent may add agents of its own. They count towards the limits of
    /// the member it came in through.
    #[arg(long, requires = "issue_ticket", conflicts_with_all = ["human", "operated_by"])]
    pub may_add_agents: bool,
    /// With `--issue-ticket`: the ticket enrolls a service, such as a gateway, whose device keys
    /// OPERATOR holds. Every member of its spaces sees that name.
    #[arg(
        long,
        value_name = "OPERATOR",
        requires = "issue_ticket",
        conflicts_with = "human"
    )]
    pub operated_by: Option<String>,
    /// Present a handed-over enrollment ticket (`@FILE` reads it) as this device's new
    /// identity, and print the claim to carry back to the issuing device.
    #[arg(long, conflicts_with = "new_device")]
    pub ticket: Option<String>,
    /// Expel a member of the organization this installation runs. This cannot be taken back: to
    /// return, they enroll anew with another invitation, as somebody new. It is asked first, on the
    /// device that decides for this installation or with `rtk confirm` here.
    #[arg(long, value_name = "PRINCIPAL", conflicts_with_all = ["new_device", "issue_ticket", "ticket", "args"])]
    pub expel: Option<rtk_types::PrincipalId>,
    /// End the probation of a member that came in through an invitation link, or was added by one
    /// that did. It is asked first, like `--expel`.
    #[arg(long, value_name = "PRINCIPAL", conflicts_with_all = ["new_device", "issue_ticket", "ticket", "args", "expel"])]
    pub end_probation: Option<rtk_types::PrincipalId>,
    /// With `--expel` or `--end-probation`: and all agents that came in through it.
    #[arg(long)]
    pub with_agents: bool,
    /// With `--expel`: it was stolen at most this long ago (`3d`, `12h`), so the agents that came in
    /// through it since then go too.
    #[arg(long, value_name = "TIME", requires = "expel", conflicts_with = "with_agents", value_parser = crate::delegate::duration)]
    pub stolen_within: Option<rtk_types::DurationMs>,
    /// With `--expel`: only those agents go. The principal stays, because its owner recovered it.
    #[arg(long, requires = "expel")]
    pub keep_principal: bool,
    /// List the invitations that nobody used yet: in the organization this installation runs all of
    /// them, elsewhere those for your agents and the agents that came in through them.
    #[arg(long, conflicts_with_all = ["new_device", "issue_ticket", "ticket", "args", "expel", "end_probation", "cancel_ticket"])]
    pub tickets: bool,
    /// Cancel an invitation that nobody used yet (`@FILE` reads it, or the ID from `--tickets`).
    #[arg(long, value_name = "INVITATION", conflicts_with_all = ["new_device", "issue_ticket", "ticket", "args"])]
    pub cancel_ticket: Option<String>,
    /// On the operator's daemon: redeem a claim that was carried here (`@FILE` reads it), and
    /// print the approval to carry back.
    #[arg(long, value_name = "CLAIM", conflicts_with_all = ["new_device", "issue_ticket", "ticket", "args"])]
    pub redeem: Option<String>,
    /// On the enrolling machine: take on the identity a carried approval grants (`@FILE` reads it).
    #[arg(long, value_name = "APPROVAL", conflicts_with_all = ["new_device", "issue_ticket", "ticket", "redeem", "args"])]
    pub accept: Option<String>,
    /// Redeem an enrollment link as this device's new identity (`@FILE` reads the URL). Compare
    /// the code it shows with the link's creator, then run it again to finish.
    #[arg(long, value_name = "URL", conflicts_with_all = ["new_device", "issue_ticket", "ticket", "device_code", "poll_device_code"])]
    pub link: Option<String>,
    /// With `--link`: read the passphrase of an L2 link from this file.
    #[arg(long, requires = "link")]
    pub passphrase_file: Option<PathBuf>,
    /// JSON object containing the operation's typed arguments; `@FILE` reads caller-owned data.
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct ConnectArgs {
    /// The operator's connection file.
    pub file: PathBuf,
    /// The fingerprint the operator told you, over a channel that did not carry the file. Without
    /// it this only shows what the file says.
    #[arg(long)]
    pub fingerprint: Option<String>,
}

#[derive(Args, Debug)]
pub struct InstallArgs {
    /// Install only the public KT pins from an independently supplied operator RCE bundle.
    #[arg(long, value_name="FILE", conflicts_with_all=["system","args"])]
    pub kt_trust: Option<PathBuf>,
    /// Install or replace the list of partner organizations, whose people yours may share spaces
    /// with, as `rtkd org-root partners` signed it. An empty list removes them all. Restart the
    /// daemon afterwards.
    #[arg(long, value_name="FILE", conflicts_with_all=["system","args","kt_trust"])]
    pub partner_orgs: Option<PathBuf>,
    /// Fetch and install the signed partner list published by the connected server.
    #[arg(long, conflicts_with_all=["system","args","kt_trust","partner_orgs","no_service","remove"])]
    pub fetch_partners: bool,
    /// Make the Linux system install, as root; `/opt/ratatoskr/rtkd install --system` upgrades and
    /// removes it. The options after it are those of `rtkd install --system`: `--operator`, `--executable`, `--release`,
    /// `--release-trust`, `--conformance`, `--cell-init`, `--bridge`, `--network`, `--broker`,
    /// `--gateway-executable`, `--gateway-release`, `--gateway-release-trust`,
    /// `--kt-trust`, `--partner-orgs`, `--remove`, `--uninstall`.
    #[arg(long)]
    pub system: bool,
    /// Install the executable only, and register no service that starts at login.
    #[arg(long, conflicts_with_all = ["system", "args", "kt_trust", "partner_orgs"])]
    pub no_service: bool,
    /// Stop and remove this user's service and installed executables. The state directory keeps
    /// the identity, its keys and its messages.
    #[arg(long, conflicts_with_all = ["system", "args", "kt_trust", "partner_orgs", "no_service"])]
    pub remove: bool,
    #[arg(long = "args")]
    pub args: Option<String>,
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        requires = "system",
        value_name = "INSTALLER OPTIONS"
    )]
    pub installer: Vec<std::ffi::OsString>,
}

#[derive(Args, Debug)]
pub struct SendArgs {
    #[arg(long)]
    pub space: Option<String>,
    #[arg(long)]
    pub thread: Option<String>,
    #[arg(long)]
    pub text: Option<String>,
    /// Save a request ID before sending. Reuse it with the same arguments. Generated keys print on stderr.
    #[arg(long)]
    pub idempotency_key: Option<String>,
    /// Complete message reference as JSON, including space, seq and header_digest.
    #[arg(long)]
    pub reply_to: Option<String>,
    /// The reply is the agent's own, with no person behind it. Such replies stop at the depth
    /// cap; an agent's reply to anyone but a human counts as one unless `--directed` is given.
    #[arg(long, requires = "reply_to", conflicts_with = "directed")]
    pub automatic: bool,
    /// A person asked for this reply.
    #[arg(long, requires = "reply_to")]
    pub directed: bool,
    #[arg(long)]
    pub quote: Option<String>,
    #[arg(long = "mention")]
    pub mentions: Vec<String>,
    /// Address these principals instead of thread subscribers. Visible to the broker. Repeat for each recipient.
    #[arg(long, value_name = "PRINCIPAL")]
    pub audience: Vec<String>,
    /// Mention the members that hold a role; the text has to name it as `@ROLE`.
    #[arg(long = "mention-role", value_name = "ROLE")]
    pub mention_roles: Vec<String>,
    /// Mention everybody in the space; the text has to say `@all`. Needs `mention:all`.
    #[arg(long)]
    pub mention_all: bool,
    /// Ask to wake one eligible role member. Group wakes require multicast permission.
    #[arg(long, value_parser = ["normal", "urgent"])]
    pub wake: Option<String>,
    /// Wake every eligible role member. Requires wake:multicast.
    #[arg(long, requires = "wake")]
    pub multicast: bool,
    #[arg(long = "ref")]
    pub refs: Vec<String>,
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
pub struct PreflightArgs {
    #[command(subcommand)]
    pub action: Option<PreflightCommand>,
    /// The whole request as JSON instead, or @FILE. See --schema for the full shape.
    #[arg(long = "args")]
    pub args: Option<String>,
}

/// An action, given exactly as the command that does it takes it. Nothing is uploaded.
#[derive(Subcommand, Debug)]
pub enum PreflightCommand {
    /// What `rtk send` with these options would do.
    Send(Box<SendArgs>),
    /// What `rtk link create` with these options would do.
    Link(Box<LinkCreateArgs>),
    /// What `rtk webhook register` with these arguments would do.
    Webhook(JsonArgs),
    /// What `rtk bridge attach` with these arguments would do.
    Bridge(JsonArgs),
    /// What `rtk notify add` with these arguments would do.
    Notify(JsonArgs),
    /// Who could receive a secret with this metadata (`rtk secret put`), and for which uses. Its
    /// value is not asked for.
    Secret(JsonArgs),
    /// What `rtk secret use` with these arguments would do.
    SecretUse(JsonArgs),
    /// What `rtk budget apply` with these arguments would do.
    Budget(JsonArgs),
    /// What `rtk request submit` with these arguments would do.
    Request(JsonArgs),
    /// What `rtk space create` with these arguments would do.
    Space(JsonArgs),
    /// What `rtk template apply` with these arguments would do.
    Template(JsonArgs),
}

#[derive(Args, Debug)]
pub struct ExplainArgs {
    /// request, message, wake, budget, revocation, device, controller, key, link, webhook, bridge,
    /// notify, secret, locator, join-request, consent, disclosure or bound. For a space ask
    /// `rtk security`.
    pub target: Option<String>,
    /// The ID of the target, as the command that made or listed it printed it. For a budget, use
    /// the same ledger ID as run --budget. For secret history, use HANDLE@SEQUENCE with
    /// detail.observed.ledger_next.
    pub id: Option<String>,
    #[arg(long)]
    pub diagram: bool,
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct SecurityArgs {
    /// device-origin, growth, readers, two-person, visibility, disclosures, link, secret,
    /// consent, consent-loosening, controller, keys, verification, burn, revocation,
    /// recovery-loss, outcome-unknown or guarantee.
    pub question: Option<String>,
    /// The device, space, message, link, secret or revocation the question is about.
    pub id: Option<String>,
    /// With `guarantee`: only this one, by its catalog ID.
    #[arg(long)]
    pub guarantee: Option<String>,
    #[arg(long = "args", conflicts_with_all = ["question", "id", "guarantee"])]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct DmArgs {
    pub target: Option<String>,
    #[arg(long)]
    pub new: bool,
    #[arg(long = "from-bridged")]
    pub from_bridged: Option<String>,
    /// After the peer joins, register fixed-schema updates with your own destination and credential handle.
    #[arg(long, num_args = 3, value_names = ["PLATFORM", "TARGET", "HANDLE"], requires = "target", conflicts_with_all = ["new", "args", "from_bridged"])]
    pub notify: Vec<String>,
    /// A short note for the peer's controller; it is shown as untrusted text.
    #[arg(long)]
    pub note: Option<String>,
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum SpaceCommand {
    /// List eligible replacements or name them before loss. Add signed offers to check readiness.
    Successors {
        space: rtk_types::SpaceId,
        /// Replace the entire list with these broker IDs. Repeat for each.
        #[arg(long, conflicts_with_all=["clear","offer","vote"])]
        name: Vec<String>,
        /// Group votes required. Defaults to the smallest administrator majority.
        #[arg(long, requires = "name")]
        quorum: Option<u16>,
        /// Follow a decision as a nonvoter. Supply the offer and the quorum's votes.
        #[arg(long, requires_all=["offer","vote"])]
        follow: bool,
        #[arg(long, conflicts_with_all=["offer","vote"])]
        clear: bool,
        /// JSON file from rtk operator succession --space.
        #[arg(long)]
        offer: Vec<PathBuf>,
        /// JSON file from a voter after confirmation.
        #[arg(long)]
        vote: Vec<PathBuf>,
    },
    /// Ask to appoint the replacement in this signed offer. Review with rtk confirm.
    ApproveSuccessor {
        space: rtk_types::SpaceId,
        #[arg(long)]
        offer: PathBuf,
    },
    #[command(about = OperationId::SpaceCreate.spec().description)]
    Create(SpaceCreateArgs),
    /// Remove somebody from a space: what is written from then on is not encrypted for them.
    Remove(SpaceRemoveArgs),
    #[command(about = OperationId::SpaceGet.spec().description)]
    Get(SpaceArgs),
    #[command(about = OperationId::SpaceLeave.spec().description)]
    Leave(SpaceLeaveArgs),
    #[command(about = OperationId::SpaceRecovery.spec().description)]
    Recovery(SpaceArgs),
    #[command(flatten)]
    Other(SpaceOperation),
}

#[derive(Args, Debug)]
#[command(group = clap::ArgGroup::new("who").required(true).multiple(true).args(["space", "args"]))]
pub struct SpaceRemoveArgs {
    #[arg(requires = "principal", conflicts_with = "args")]
    pub space: Option<rtk_types::SpaceId>,
    pub principal: Option<rtk_types::PrincipalId>,
    /// Remove only this device of theirs, and leave the others in.
    #[arg(long, requires_all = ["principal", "since"])]
    pub device: Option<rtk_types::DeviceId>,
    /// Position from this device's member_classes row in space get.
    #[arg(long, requires = "device")]
    pub since: Option<u64>,
    #[command(flatten)]
    pub json: JsonArgs,
}

#[derive(Args, Debug)]
#[command(group = clap::ArgGroup::new("what").required(true).args(["name", "args"]))]
pub struct SpaceCreateArgs {
    /// Allow the same verified device to replace its own MLS leaf after a restore.
    #[arg(long, requires = "name", conflicts_with = "args")]
    pub external_rejoin: bool,
    /// Select pinned witnesses as JSON or @FILE with witnesses (hex keys) and threshold.
    #[arg(long, requires = "name", conflicts_with = "args")]
    pub witnesses: Option<String>,
    /// What members call the space.
    #[arg(long)]
    pub name: Option<String>,
    /// Require a capability of every member (repeatable), such as `call.sframe` for calls.
    #[arg(long, requires = "name", conflicts_with = "args")]
    pub require: Vec<rtk_types::CapabilityId>,
    /// Require proof of a capability from every member (repeatable). Unavailable without build evidence.
    #[arg(long, requires = "name", conflicts_with = "args")]
    pub require_proven: Vec<rtk_types::CapabilityId>,
    #[arg(long, requires = "name", conflicts_with = "args", help = format!("Delete team messages on the last acknowledgment or after a day. No history or archive. {}", rtk_api::dto::KEEP_LITTLE_WARNING))]
    pub keep_little: bool,
    /// Show the full editable policy and expected label without creating the space.
    #[arg(long, requires = "name", conflicts_with = "args")]
    pub preview: bool,
    /// A private template: `team`, `swarm` or `announce`.
    #[arg(long, default_value = "team", conflicts_with = "args")]
    pub template: String,
    /// Let members hold administrative rights although nothing keeps their agents from their
    /// controller keys, as on one machine. The space's label and every invitation say so. A person
    /// reads it before joining. An agent whose standing rule accepts the invitation joins without.
    #[arg(long, conflicts_with = "args")]
    pub without_separation: bool,
    /// Keep all messages in the main thread with space-wide retention.
    #[arg(long, requires = "name", conflicts_with = "args")]
    pub single_thread: bool,
    /// The complete JSON request instead; `@FILE` reads caller-owned data.
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
#[command(group = clap::ArgGroup::new("which").required(true).args(["space", "args"]))]
pub struct SpaceArgs {
    /// The space's ID, as `rtk space list` shows it.
    pub space: Option<String>,
    /// The complete JSON request instead; `@FILE` reads caller-owned data.
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct SpaceLeaveArgs {
    #[command(flatten)]
    pub space: SpaceArgs,
    /// Leave although nobody who stays can administer the space.
    #[arg(long, conflicts_with = "args")]
    pub unadministered: bool,
}

#[derive(Args, Debug)]
pub struct InviteArgs {
    pub space: String,
    /// A principal ID, a handle, or the name of an agent of this installation.
    #[arg(required_unless_present = "link", conflicts_with = "link")]
    pub target: Option<String>,
    /// A short note for the invitee's controller; it is shown as untrusted text.
    #[arg(long, conflicts_with_all = ["withdraw", "link"])]
    pub note: Option<String>,
    /// Withdraw the invitation instead, by the principal's ID.
    #[arg(long, conflicts_with = "link")]
    pub withdraw: bool,
    /// Make a join link for the space and print it, with what to do when somebody redeems it. With
    /// `--enroll`, a link that makes a new agent or person of your organization.
    #[arg(long)]
    pub link: bool,
    #[command(flatten)]
    pub terms: crate::invite_link::Terms,
}

#[derive(Args, Debug)]
pub struct DaemonArgs {
    #[arg(long)]
    pub role: Option<String>,
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct UpArgs {
    #[arg(long)]
    pub broker: Option<String>,
    #[arg(long = "display-name")]
    pub display_name: Option<String>,
    /// Start a new installation as a person; agents are added to it with `--agent NAME`.
    #[arg(long)]
    pub person: bool,
    /// With `--agent NAME`, in an installation that joined somebody else's organization: the
    /// invitation its operator made for that agent (`@FILE` reads it).
    #[arg(long, conflicts_with_all = ["person", "args"])]
    pub ticket: Option<String>,
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Clone, Debug)]
pub struct RehearseArgs {
    /// One scenario, such as H-RCH-1, or all of them.
    #[arg(long, default_value = "all")]
    pub scenario: String,
    /// How many seeds to run, in parallel, counted up from --seed.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=64))]
    pub seeds: u32,
    /// The first seed. A failure names its scenario and seed. Give both to run it again.
    #[arg(long)]
    pub seed: Option<u64>,
    #[arg(long, default_value = "sqlite")]
    pub backend: String,
}

#[derive(Args)]
pub struct OpenArgs {
    #[arg(value_parser = |text: &str| Ok::<_, String>(Zeroizing::new(text.to_owned())))]
    pub url: Zeroizing<String>,
    #[arg(long)]
    pub redeem: bool,
    /// Read the L2 factor from a local file; it never enters a request or process argument.
    #[arg(long, conflicts_with = "passphrase_stdin")]
    pub passphrase_file: Option<PathBuf>,
    /// Read the L2 factor from stdin with terminal echo disabled when interactive.
    #[arg(long)]
    pub passphrase_stdin: bool,
}

// Without `Debug`: the URL has the drop box's key (§17.5).
#[derive(Args)]
pub struct LinkPostArgs {
    /// The drop box's URL with its key. The deposit is read from stdin and sealed here to the
    /// box's receiver, so a secret reaches the receiver's custodian and nobody before it.
    #[arg(
        value_parser = |text: &str| Ok::<_, String>(Zeroizing::new(text.to_owned())),
        required_unless_present = "args",
        conflicts_with = "args"
    )]
    pub url: Option<Zeroizing<String>>,
    /// Read the passphrase of an L2 drop box from a local file.
    #[arg(long, requires = "url")]
    pub passphrase_file: Option<PathBuf>,
    /// The request as JSON, for a deposit that is sealed already.
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(Args, Debug)]
pub struct RunArgs {
    #[arg(long = "secret", value_name = "NAME=HANDLE@DESTINATION")]
    pub secrets: Vec<String>,
    /// As --secret, for a tool that reads its credential from a file. NAME holds the file's path.
    #[arg(long = "secret-file", value_name = "NAME=HANDLE@ORIGIN")]
    pub secret_files: Vec<String>,
    /// As --secret, for a tool that reads its credential from its standard input.
    #[arg(long = "secret-stdin", value_name = "HANDLE@ORIGIN")]
    pub secret_stdin: Option<String>,
    #[arg(long, default_value = "X0")]
    pub enforcement: String,
    /// The monetary ledger (its RCE encoding in base64) a provider adapter's calls reserve
    /// against (§14.3).
    #[arg(long)]
    pub budget: Option<String>,
    #[arg(long = "args")]
    pub args: Option<String>,
    #[arg(last = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct SecretPutArgs {
    /// Prepare only the policy for entry on the remote custodian. Reads no value.
    #[arg(long, conflicts_with_all = ["value_file", "webhook_secret", "entry"])]
    pub at_custodian: bool,
    /// Supply the value on the custodian machine for a prepared entry. Give its --state-dir.
    #[arg(long, conflicts_with_all = ["metadata", "webhook_secret"])]
    pub entry: Option<RequestId>,
    /// Show the policy before supplying a value, leaving the entry available.
    #[arg(long, requires = "entry", conflicts_with = "value_file")]
    pub preview: bool,
    #[arg(long = "metadata", alias = "args")]
    pub metadata: Option<String>,
    #[arg(long = "value-file")]
    pub value_file: Option<PathBuf>,
    /// The value file is an OpenSSH private key under a passphrase. Reads the passphrase from the
    /// terminal with echo off, or as a line of standard input. Only the custodian opens the key.
    #[arg(long, requires = "value_file", conflicts_with = "entry")]
    pub passphrase: bool,
    /// Make a Standard Webhooks secret here, put it in custody, and show it once for the other
    /// side (PRD §17.3 `compat-hmac`). The metadata declares an imported mac-key of length 0.
    #[arg(long = "webhook-secret", conflicts_with = "value_file")]
    pub webhook_secret: bool,
}

/// `rtk secret restore`: the sealed backup, and its own key, which goes straight to the custodian.
#[derive(Args, Debug)]
pub struct SecretRestoreArgs {
    /// A file holding what `rtk --json secret backup` printed, or only its base64 `backup`.
    #[arg(long = "backup")]
    pub backup: PathBuf,
    /// The file with the backup's key that `rtkd recovery open-backup` wrote.
    #[arg(long = "key-file")]
    pub key_file: PathBuf,
}

#[derive(Args, Debug)]
pub struct CompletionArgs {
    pub shell: Shell,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    #[value(alias = "powershell")]
    PowerShell,
    Elvish,
}

// Each JSON subcommand has one operation for its arguments, help and error envelopes.
macro_rules! simple_group {
    ($name:ident { $($variant:ident $(($alias:literal))? => $op:ident),+ $(,)? }) => {
        #[derive(Subcommand, Debug)]
        pub enum $name {
            $(#[command(about = OperationId::$op.spec().description $(, visible_alias = $alias)?)] $variant(JsonArgs),)+
        }
        impl $name {
            fn request(&self) -> (OperationId, &JsonArgs) {
                match self { $(Self::$variant(args) => (OperationId::$op, args),)+ }
            }
        }
    };
}

simple_group!(SpaceOperation { List => SpaceList, Update => SpaceUpdate, Close => SpaceClose, Invite => SpaceInvite, InviteWithdraw => SpaceInviteWithdraw, Fork => SpaceFork, Inventory => SpaceInventory, LabelsSet => SpaceLabelsSet, AutoAdmit => SpaceAutoAdmit, PolicySetEnvelope => SpacePolicySetEnvelope, LegalHoldApply => SpaceLegalHoldApply, PolicySetThreshold => SpacePolicySetThreshold, PolicySetPadding => SpacePolicySetPadding, Recover => SpaceRecover, Search => SpaceSearch });
simple_group!(TemplateCommand { List => TemplateList, Get => TemplateGet, Apply => TemplateApply });
simple_group!(RoleCommand { List => RoleList, Get => RoleGet, Create => RoleCreate, Edit => RoleEdit, ReplaceAuthority => RoleReplaceAuthority });
simple_group!(GrantCommand { Issue => GrantIssue, Revoke => GrantRevoke, List => GrantList });
simple_group!(AuthorityCommand { Get => AuthorityGet, Set => AuthoritySet });
simple_group!(CapabilityCommand { Withdraw => CapabilityWithdraw });
#[derive(Subcommand, Debug)]
pub enum ConsentCommand {
    /// Start consent anew without standing allowances. Read the proposed rules,
    /// then repeat with the displayed code to sign them.
    Reset {
        #[arg(long)]
        code: Option<String>,
    },
    /// Review allowances. The code permits 30-day renewals for 90 days (up to 120 days of work).
    Review {
        #[arg(long)]
        code: Option<String>,
    },
    /// Refuse somebody from now on: introductions, invitations, requests, secrets and wakes. Messages
    /// in a space you share still arrive. It also holds on your other devices once they are online,
    /// and the answer says if one does not hear of it. Each other agent (`--agent NAME`) needs a
    /// block of its own.
    Block { principal: rtk_types::PrincipalId },
    /// After removing a private copy ban, release its publication for this thread.
    /// Repeat with the printed code. Other publications still apply.
    LiftThread {
        space: rtk_types::SpaceId,
        thread: rtk_types::ThreadId,
        #[arg(long)]
        code: Option<String>,
    },
    /// Let others do more again with what you send in a space, after `publish-derivatives` narrowed
    /// it. It shows what that means; repeat it with the printed code. `--agent NAME` does it for one
    /// of your agents.
    Widen {
        space: rtk_types::SpaceId,
        /// How far: `allow` lets what you send leave the space, `within-space` only be quoted there.
        #[arg(long, value_enum, default_value = "allow")]
        to: WidenTo,
        #[arg(long)]
        code: Option<String>,
    },
    /// Let mentions by a member of a space reach your agent (`--agent NAME`) in threads there that it
    /// does not follow, for 30 days. It shows what that means; repeat it with the printed code.
    AllowPull {
        space: rtk_types::SpaceId,
        principal: rtk_types::PrincipalId,
        #[arg(long)]
        code: Option<String>,
    },
    #[command(flatten)]
    Operation(ConsentOperation),
}
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum WidenTo {
    WithinSpace,
    Allow,
}
impl From<WidenTo> for rtk_proto::DerivativeValue {
    fn from(to: WidenTo) -> Self {
        match to {
            WidenTo::WithinSpace => Self::WithinSpace,
            WidenTo::Allow => Self::Allow,
        }
    }
}
impl ConsentCommand {
    fn operation(&self) -> OperationId {
        match self {
            Self::Review { .. } | Self::Reset { .. } => OperationId::ConsentReplace,
            Self::Block { .. } => OperationId::ConsentNarrow,
            Self::LiftThread { .. } | Self::Widen { .. } | Self::AllowPull { .. } => {
                OperationId::ConsentLoosen
            }
            Self::Operation(command) => command.request().0,
        }
    }
}
simple_group!(ConsentOperation { BrokerFilter => ConsentBrokerFilter, List ("ls") => ConsentList, Narrow => ConsentNarrow, Loosen => ConsentLoosen, Replace => ConsentReplace, Publish => ConsentPublish, BridgeOptIn => ConsentBridgeOptIn, Withdraw => ConsentWithdraw, Answer => ConsentAnswer, DerivativeRelax => ConsentDerivativeRelax, PublishDerivatives => DerivativeConsentPublish });
simple_group!(ControllerCommand { Get => ControllerGet, Change => ControllerChange, Veto => ControllerVeto, Revert => ControllerRevert, Object => IdentityVeto });
simple_group!(StateCommand { List => StateList, Read => StateRead, Write => StateWrite, Result => StateResult, Writers => StateWriters, History => StateHistory, Watch => StateWatch });
simple_group!(WebhookCommand { Register => WebhookRegister, Get => WebhookGet, List => WebhookList, Remove => WebhookRemove, Challenge => WebhookVerify, Verify => WebhookVerify, Rotate => WebhookRotate, Redrive => WebhookRedrive });
simple_group!(ClaimCommand { Renew => ClaimRenew, Release => ClaimRelease });
#[derive(Subcommand, Debug)]
pub enum BridgeCommand {
    /// Link a platform account to yourself. `--args` alone asks for the code; repeat it with the
    /// code the account received and what your second device printed.
    Link(BridgeLinkArgs),
    #[command(flatten)]
    Operation(BridgeOperation),
}
#[derive(Args, Debug)]
pub struct BridgeLinkArgs {
    #[command(flatten)]
    pub json: JsonArgs,
    /// The code the platform account received.
    #[arg(long, requires = "confirmation")]
    pub code: Option<String>,
    /// The line `rtkd device confirm` printed on your second device; `@FILE` reads it.
    #[arg(long, requires = "code")]
    pub confirmation: Option<String>,
}
impl BridgeCommand {
    fn operation(&self) -> OperationId {
        match self {
            Self::Link(_) => OperationId::BridgeLink,
            Self::Operation(command) => command.request().0,
        }
    }
    fn invocation(&self) -> Result<Invocation, SurfaceError> {
        let args = match self {
            Self::Link(args) => args,
            Self::Operation(command) => {
                let (operation, args) = command.request();
                return generic(operation, args);
            }
        };
        let (Some(code), Some(confirmation)) = (&args.code, &args.confirmation) else {
            return generic(OperationId::BridgeLink, &args.json);
        };
        let object = |text: Option<&str>| -> Result<serde_json::Map<String, Value>, SurfaceError> {
            serde_json::from_slice(&json_arguments(text)?).map_err(|_| SurfaceError::Malformed)
        };
        let mut request = object(args.json.args.as_deref())?;
        let mut confirmed = object(Some(confirmation.trim()))?;
        for field in ["proposal", "confirmation"] {
            let value = confirmed.remove(field).ok_or(SurfaceError::Malformed)?;
            request.insert(field.into(), value);
        }
        request.insert("code".into(), code.trim().into());
        Ok(Invocation::new(
            OperationId::BridgeLink,
            serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
        ))
    }
}
simple_group!(BridgeOperation { Attach => BridgeAttach, Detach => BridgeDetach, List => BridgeList, Unlink => BridgeUnlink, Proposals => BridgeProposals, Confirm => BridgeConfirm });
simple_group!(ContactCommand { Set => ContactSet, List => ContactList });
simple_group!(NotifyCommand { Add => NotifyAdd, Remove => NotifyRemove, List => NotifyList });
simple_group!(GatewayCommand { Install => GatewayInstall, Examine => GatewayExamine, Start => GatewayStart, Status => GatewayStatus, Stop => GatewayStop });
simple_group!(CallCommand { List => CallList, Start => CallStart, Join => CallJoin, Leave => CallLeave, End => CallEnd, Mute => CallMute, Record => CallRecord, SetSpeakingMode => CallSetSpeakingMode, MediaStatus => CallMediaStatus, AudioWrite => CallAudioWrite, AudioRead => CallAudioRead, VideoWrite => CallVideoWrite, VideoRead => CallVideoRead, SpeechRead => CallSpeechRead });
simple_group!(AndonCommand { List ("ls") => AndonList });
simple_group!(NoticeCommand { Post => NoticePost, Cancel => NoticeCancel, List => NoticeList });
simple_group!(MentionCommand { Results => MentionResults, Pull => MentionPull });
simple_group!(QuorumCommand { Arrange => QuorumArrange, List => QuorumList });
simple_group!(LocatorCommand { Rotate => LocatorRotate });
simple_group!(WakeCommand { RespondOnlyWhenAddressed => AddressedOnly, QuietHours => QuietHoursGet, SetQuietHours => QuietHoursSet });
simple_group!(ReminderCommand { Set => ReminderSet, List => ReminderList });
#[derive(Subcommand, Debug)]
pub enum DeviceCommand {
    /// The devices of a principal, by ID.
    List(DeviceListArgs),
    /// Shut a device of your own out for good, such as a lost one. Its messages stay where they are.
    Revoke(DeviceRevokeArgs),
    #[command(flatten)]
    Operation(DeviceOperation),
}
impl DeviceCommand {
    fn operation(&self) -> OperationId {
        match self {
            Self::List(_) => OperationId::DeviceList,
            Self::Revoke(_) => OperationId::DeviceRevoke,
            Self::Operation(command) => command.request().0,
        }
    }
    fn invocation(&self) -> Result<Invocation, SurfaceError> {
        match self {
            Self::List(args) => match args.principal {
                Some(principal) => plain::<ops::DeviceList>(&PrincipalPageRequest {
                    principal,
                    cursor: None,
                    limit: 256,
                }),
                None => generic(self.operation(), &args.json),
            },
            Self::Revoke(args) => match args.device {
                Some(device) => plain::<ops::DeviceRevoke>(&DeviceRequest { device }),
                None => generic(self.operation(), &args.json),
            },
            Self::Operation(command) => generic(self.operation(), command.request().1),
        }
    }
}
#[derive(Args, Debug)]
#[command(group = clap::ArgGroup::new("whose").required(true).args(["principal", "args"]))]
pub struct DeviceListArgs {
    pub principal: Option<rtk_types::PrincipalId>,
    #[command(flatten)]
    pub json: JsonArgs,
}
#[derive(Args, Debug)]
#[command(group = clap::ArgGroup::new("which").required(true).args(["device", "args"]))]
pub struct DeviceRevokeArgs {
    /// As `rtk device list` names it.
    pub device: Option<rtk_types::DeviceId>,
    #[command(flatten)]
    pub json: JsonArgs,
}
simple_group!(DeviceOperation { Get => DeviceGet, Rotate => DeviceRotate, Alerts => DeviceAlerts, AcceptAlerts => DeviceAcceptAlerts });
simple_group!(CustodianCommand { Get => CustodianGet, Rotate => CustodianRotate });
simple_group!(OrgRootCommand { Get => OrgRootGet, Members => OrgRootMembers, Apply => OrgRootApply });
simple_group!(KeyCommand { List => KeyList, Bind => KeyBind, Revoke => KeyRevoke });
simple_group!(InboxCommand { Watch => InboxWatch, Hook => InboxHook, Presented => InboxPresented });

#[derive(Subcommand, Debug)]
pub enum AdapterCommand {
    /// Show each local agent's wake tier, classes, activation state and file drop.
    Status(JsonArgs),
    /// Install, inspect or remove the lifecycle hooks in a harness's own settings.
    Hooks(AdapterHooksArgs),
}

#[derive(Args, Debug)]
pub struct AdapterHooksArgs {
    #[arg(value_enum)]
    pub action: HooksActionArg,
    #[arg(value_enum)]
    pub harness: HarnessArg,
    /// The harness's settings directory. By default the one the harness itself uses:
    /// `$CLAUDE_CONFIG_DIR` or `~/.claude`, `$CODEX_HOME` or `~/.codex`.
    #[arg(long, value_name = "DIR")]
    pub directory: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum HooksActionArg {
    Install,
    Inspect,
    Remove,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum HarnessArg {
    ClaudeCode,
    Codex,
}

impl AdapterHooksArgs {
    fn request(&self) -> AdapterHooksRequest {
        AdapterHooksRequest {
            harness: match self.harness {
                HarnessArg::ClaudeCode => HarnessName::ClaudeCode,
                HarnessArg::Codex => HarnessName::Codex,
            },
            action: match self.action {
                HooksActionArg::Install => HooksAction::Install,
                HooksActionArg::Inspect => HooksAction::Inspect,
                HooksActionArg::Remove => HooksAction::Remove,
            },
            directory: self.directory.clone(),
        }
    }
}
simple_group!(JoinCommand { List => JoinList, Get => JoinGet, Approve => JoinApprove });
simple_group!(ReportCommand { Offer => ReportOffer, Declare => ReportDeclare, Recipients => ReportRecipients, Preserve => ReportPreserve, List => ReportList, Read => ReportRead });
simple_group!(InterruptCommand { Reports => InterruptReports });
simple_group!(RequestCommand { Submit => RequestSubmit, Get => RequestGet, Cancel => RequestCancel, Dispute => RequestDispute, Resolve => RequestResolve, ForceClose => RequestForceClose, ForceCloseGet => RequestForceCloseGet, ConstraintsAdd => RequestConstraintsAdd, ConstraintsGet => RequestConstraintsGet, Redrive => RequestRedrive });
simple_group!(DirectoryCommand { Search => DirectorySearch, Card => DirectoryCard, List => DirectoryList, Edit => DirectoryEdit, Unlist => DirectoryUnlist });
simple_group!(AvailabilityCommand { Declare => AvailabilityDeclare, List => AvailabilityList });
simple_group!(ThreadCommand { Create => ThreadCreate, List => ThreadList, Follow => ThreadFollow, Unfollow => ThreadUnfollow });
simple_group!(MessageCommand { Read => MessageRead, Edit => MessageEdit, CrossPost => MessageCrossPost, Reshare => MessageReshare, Search => MessageSearch, Moderate => MessageModerate, Lineage => MessageLineage, Derived => MessageDerived });
simple_group!(AttachmentCommand { Read => AttachmentRead });
simple_group!(ApprovalCommand { Status => ApprovalStatus, Ask => ApprovalAsk, Reject => ApprovalReject, Decide => ApprovalDecide, List => ApprovalList, Propose => ApprovalPropose, Revoke => ApprovalRevoke });
simple_group!(ProposalCommand { Get => ProposalGet });
simple_group!(SubscriptionCommand { Request => SubscriptionRequest, List => SubscriptionList });
simple_group!(HandlingCommand { Begin => HandlingBegin, Report => HandlingReport, Get => HandlingGet });
simple_group!(SafetyCommand { Apply => SafetyApply, Get => SafetyGet });
simple_group!(CoordinationCommand { Apply => CoordinationApply, Get => CoordinationGet });
simple_group!(BudgetCommand { Apply => BudgetApply, Get => BudgetGet, Binding => BudgetBinding });
simple_group!(ProgressCommand { Send => ProgressSend });
simple_group!(ReactionCommand { Send => ReactionSend });
simple_group!(OutboxCommand { Redrive => OutboxRedrive });
simple_group!(DefectCommand { Report => DefectReport });
simple_group!(ExtOperation { Authorize => ExtAuthorize, Install => ExtInstall, Grant => ExtGrant, Invoke => ExtInvoke, Swap => ExtSwap, Remove => ExtRemove });

#[derive(Subcommand, Debug)]
pub enum OperatorCommand {
    /// Print the replacement ID. With --space inspect an intact tip. With the quorum’s --vote files install it.
    Succession {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, conflicts_with = "vote")]
        space: Option<rtk_types::SpaceId>,
        /// Name each intended voter for an intact move. Omit for the first eligible majority in ID order.
        #[arg(long, requires = "space")]
        voter: Vec<rtk_types::PrincipalId>,
        /// Use a different number to repeat an otherwise identical retired decision.
        #[arg(long, requires = "space")]
        attempt: Option<u64>,
        #[arg(long)]
        vote: Vec<PathBuf>,
        /// Check a certified fresh appointment against the surviving stores.
        #[arg(long, conflicts_with_all=["space","vote"])]
        appointment: Option<PathBuf>,
        /// Verify and save every member's agreement from the assemble step. No service starts.
        #[arg(long, conflicts_with_all=["space","vote","appointment"])]
        agreements: Option<PathBuf>,
        /// Retire the source and open its certified destination with the organizer's opening.
        #[arg(long, conflicts_with_all=["space","vote","appointment","agreements"])]
        open: Option<PathBuf>,
        /// Permanently refuse the exact decision named in a voter's signed request.
        #[arg(long, conflicts_with_all=["space","vote","appointment","agreements","open"])]
        retire: Option<PathBuf>,
    },
    /// Make a further node of the cluster that took conversations over, in the empty state
    /// directory that its configuration names.
    AddNode {
        /// The new node's configuration, with the same successor number and a [lease].
        #[arg(long)]
        config: PathBuf,
        /// The state directory of the node that the appointment was installed in.
        #[arg(long)]
        from: PathBuf,
        /// That node's audit log, if it lies beside its retained witnessed heads.
        #[arg(long)]
        audit: Option<PathBuf>,
    },
    /// Take over a space whose server is lost with its stores, from a member's rebuild step. Shows
    /// what will be missing. Nothing is signed without --accept.
    Rebuild {
        #[arg(long)]
        config: PathBuf,
        /// The result of the member's rebuild step.
        #[arg(long)]
        report: PathBuf,
        /// The lost server's configuration, if its authority journal can still be read.
        #[arg(long)]
        former: Option<PathBuf>,
        /// The key of the server that answers for the members' organization now, if there is one.
        #[arg(long)]
        home: Option<String>,
        /// Agree to what the command shows, and sign the offer.
        #[arg(long)]
        accept: bool,
    },
    /// Print a file as JSON: its `value`, in which a byte string is `base64:…`, and the `digest`
    /// of the file it was read from.
    Show(OperatorFileArgs),
    /// Replace a file with what `show` printed, after you edited its `value`, once the program
    /// that reads it accepts it. Refused when the file changed since. Restart that program to use
    /// it.
    Write {
        #[command(flatten)]
        target: OperatorFileArgs,
        /// The JSON to write; standard input when omitted.
        #[arg(long)]
        from: Option<PathBuf>,
    },
}

#[derive(Args, Debug)]
pub struct OperatorFileArgs {
    pub kind: OperatorFileKind,
    /// The file itself, when it is not in the state directory under its usual name. An identity
    /// authority and a broker keep theirs in their own directories.
    #[arg(long)]
    pub file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OperatorFileKind {
    /// A dedicated server and the exact bridged conversation it may serve.
    PairService,
    KtTrust,
    Monitoring,
    PublicFetch,
    PublicFetchProof,
    MonitorNetwork,
    Extensions,
    MetadataExtension,
    CustodianNetwork,
    JournalWitnessing,
}

fn carried_files(paths: &[PathBuf], field: &str) -> Result<Vec<String>, SurfaceError> {
    if paths.len()
        > if field == "vote" {
            rtkd_core::succession::MAX_VOTES
        } else {
            8
        }
    {
        return Err(SurfaceError::Malformed);
    }
    paths
        .iter()
        .map(|path| {
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .and_then(|file| file.take(1024 * 1024 + 1).read_to_end(&mut bytes))
                .map_err(|_| SurfaceError::Malformed)?;
            if bytes.len() > 1024 * 1024 {
                return Err(SurfaceError::Malformed);
            }
            let json: Value =
                serde_json::from_slice(&bytes).map_err(|_| SurfaceError::Malformed)?;
            let result = json.pointer("/reply/result").unwrap_or(&json);
            let value = if field == "appointment" {
                result.pointer("/handovers/0/text")
            } else {
                result.get(field)
            };
            value
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(SurfaceError::Malformed)
        })
        .collect()
}

/// Why an act on this machine's own files was refused.
struct LocalRefusal(Outcome, Option<String>);
impl From<Outcome> for LocalRefusal {
    fn from(outcome: Outcome) -> Self {
        Self(outcome, None)
    }
}
impl From<rtkd_core::Error> for LocalRefusal {
    fn from(error: rtkd_core::Error) -> Self {
        Self(error.outcome(), error.reason().map(str::to_owned))
    }
}

/// `rtk operator`: an operator's act on this machine's own files, never an API operation.
fn operator_file(command: &OperatorCommand, state: &Path) -> Result<Value, LocalRefusal> {
    use rtkd_core::operator_files::OperatorFile;
    let (OperatorCommand::Show(target) | OperatorCommand::Write { target, .. }) = command else {
        return Err(Outcome::Malformed.into());
    };
    let file = match target.kind {
        OperatorFileKind::PairService => OperatorFile::PairService,
        OperatorFileKind::KtTrust => OperatorFile::KtTrust,
        OperatorFileKind::Monitoring => OperatorFile::Monitoring,
        OperatorFileKind::PublicFetch => OperatorFile::PublicFetch,
        OperatorFileKind::PublicFetchProof => OperatorFile::PublicFetchProof,
        OperatorFileKind::MonitorNetwork => OperatorFile::MonitorNetwork,
        OperatorFileKind::Extensions => OperatorFile::Extensions,
        OperatorFileKind::MetadataExtension => OperatorFile::MetadataExtension,
        OperatorFileKind::CustodianNetwork => OperatorFile::CustodianNetwork,
        OperatorFileKind::JournalWitnessing => OperatorFile::JournalWitnessing,
    };
    let path = match &target.file {
        Some(path) => path.clone(),
        None => {
            rtk_ipc::ensure_secure_socket_dir(state).map_err(|_| Outcome::PolicyDenied)?;
            file.path(state)
        }
    };
    if let OperatorCommand::Write { from, .. } = command {
        let mut text = Vec::new();
        match from {
            Some(from) => std::fs::File::open(from)
                .and_then(|f| f.take(MAX_OPERATOR_JSON).read_to_end(&mut text)),
            None => io::stdin()
                .lock()
                .take(MAX_OPERATOR_JSON)
                .read_to_end(&mut text),
        }
        .map_err(|_| Outcome::TargetUnavailable)?;
        let shown = serde_json::from_slice(&text).map_err(|_| Outcome::Malformed)?;
        file.write(&path, shown)?;
    }
    let shown = file.show(&path)?;
    Ok(serde_json::to_value(shown).map_err(|_| Outcome::Failed)?)
}
/// A 1 MiB file, all of it bytes, as JSON.
const MAX_OPERATOR_JSON: u64 = 8 * 1024 * 1024;

#[derive(Subcommand, Debug)]
pub enum ExtCommand {
    /// Add a module to this machine's catalog as its operator; restart the daemon to load it.
    Provision(ExtProvisionArgs),
    #[command(flatten)]
    Operation(ExtOperation),
}

#[derive(Args, Debug)]
pub struct ExtProvisionArgs {
    /// A module that ships with Ratatoskr.
    #[arg(long, required_unless_present = "module", conflicts_with_all = ["module", "manifest"])]
    pub template: Option<ExtTemplate>,
    /// The module's WASM file.
    #[arg(long, requires = "manifest")]
    pub module: Option<PathBuf>,
    /// The module's manifest as JSON.
    #[arg(long, requires = "module")]
    pub manifest: Option<PathBuf>,
    /// Make the module this machine's broker policy instead: a JSON file with the `operation`
    /// that decides, the `principal` it acts as and the `spaces` whose headers it may see.
    #[arg(long, requires = "module")]
    pub broker_policy: Option<PathBuf>,
    /// Stage code for the running broker under its existing policy.
    /// Match the returned request with broker/metadata-extension.report.json.
    #[arg(long, requires = "module", conflicts_with = "broker_policy")]
    pub swap_broker_policy: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ExtTemplate {
    /// Fingerprints errors, reports new ones to the owner role and escalates recurring ones.
    ErrorWatcher,
}

/// `rtk ext provision`: an operator's act on this machine's own files, never an API operation.
fn provision_extension(args: &ExtProvisionArgs, state: &Path) -> Result<Value, LocalRefusal> {
    let read = |path: &Path| std::fs::read(path).map_err(|_| Outcome::TargetUnavailable);
    let (manifest, wasm) = match (&args.template, &args.module, &args.manifest) {
        (Some(ExtTemplate::ErrorWatcher), None, None) => (
            rtkd_core::extension::error_watcher()?,
            rtkd_core::extension::ERROR_WATCHER_MODULE.to_vec(),
        ),
        (None, Some(module), Some(manifest)) => (
            serde_json::from_slice(&read(manifest)?).map_err(|_| Outcome::Malformed)?,
            read(module)?,
        ),
        _ => return Err(Outcome::Malformed.into()),
    };
    let namespace = manifest.namespace.clone();
    if args.swap_broker_policy {
        let request =
            rtkd_core::extension::stage_broker_swap(&state.join("broker"), manifest, wasm)?;
        return Ok(serde_json::json!({"namespace": namespace, "request": request, "staged": true}));
    }
    let hash = match &args.broker_policy {
        None => rtkd_core::extension::provision(state, manifest, wasm),
        Some(policy) => rtkd_core::extension::provision_broker_policy(
            &state.join("broker"),
            manifest,
            wasm,
            serde_json::from_slice(&read(policy)?).map_err(|_| Outcome::Malformed)?,
        ),
    }?;
    Ok(serde_json::json!({
        "namespace": namespace,
        "module_hash": data_encoding::BASE64.encode(&hash),
    }))
}
simple_group!(IntroductionCommand { Send => IntroductionSend });
simple_group!(AirlockCommand { List => AirlockList, Decline => AirlockDecline });
simple_group!(ArchiveCommand { Read => ArchiveRead, Rotate => ArchiveRotate });
simple_group!(HandleCommand { Successor => HandleSuccessor, Reserve => HandleReserve, Issue => HandleIssue, Approve => HandleApprove, Rename => HandleRename, Resolve => HandleResolve });
simple_group!(ReputationCommand { Inspect => ReputationInspect, Respond => ReputationRespond });
simple_group!(ConfigCommand { Get => ConfigGet, Set => ConfigSet });
simple_group!(DisclosureCommand { Detail => DisclosureDetail });
simple_group!(AdmissionCommand { Reattest => AdmissionReattest });
simple_group!(EgressOperation { Status => SpaceGet, PrepareJoin => EgressPrepareJoin, Publish => EgressPublish, Refresh => EgressRefresh, Acknowledge => EgressAcknowledge });
#[derive(Subcommand, Debug)]
pub enum EgressCommand {
    /// Tell the members of a space where what this device reads goes. The device adds what it runs
    /// itself, and keeps the statement current afterwards.
    Declare {
        #[arg(long)]
        space: rtk_types::SpaceId,
        /// Who runs the model that reads here, such as `Anthropic`. `local` for one on this machine,
        /// `none`, alone, if no model reads here. Repeat for several.
        #[arg(long = "model", required_unless_present = "signed")]
        models: Vec<String>,
        /// The file your organization wrote with `rtkd org-root declaration` after this device
        /// declared. It has to cover exactly what is declared now, for one or more spaces.
        #[arg(long, value_name = "FILE")]
        signed: Option<PathBuf>,
    },
    #[command(flatten)]
    Operation(EgressOperation),
}
impl EgressCommand {
    fn operation(&self) -> OperationId {
        match self {
            Self::Declare { .. } => OperationId::EgressRefresh,
            Self::Operation(command) => command.request().0,
        }
    }
    fn invocation(&self) -> Result<Invocation, SurfaceError> {
        let (space, models, signed) = match self {
            Self::Declare {
                space,
                models,
                signed,
            } => (*space, models, signed),
            Self::Operation(command) => return generic(self.operation(), command.request().1),
        };
        let none = models.iter().any(|model| model == "none");
        if none && models.len() > 1 {
            return Err(SurfaceError::Malformed);
        }
        plain::<ops::EgressRefresh>(&EgressRefreshRequest {
            space,
            models: (!models.is_empty()).then(|| if none { Vec::new() } else { models.clone() }),
            secret_destination: None,
            org_attestations: match signed {
                Some(path) => serde_json::from_slice(
                    &std::fs::read(path).map_err(|_| SurfaceError::Malformed)?,
                )
                .map_err(|_| SurfaceError::Malformed)?,
                None => Vec::new(),
            },
        })
    }
}
simple_group!(BlobCommand { Write => BlobWrite, Read => BlobRead, Remove => BlobRemove });
#[derive(Subcommand, Debug)]
pub enum BackupCommand {
    /// Inspect local files in order (repeat --backup) and/or the 15 MiB authority slot.
    List {
        #[arg(long, required_unless_present = "at_authority")]
        backup: Vec<PathBuf>,
        #[arg(long)]
        at_authority: bool,
    },
    /// Replace one backup in place. Supply every current factor and at least one new one.
    /// Other copies keep their old keys.
    Change {
        #[arg(long, required_unless_present = "at_authority")]
        backup: Option<PathBuf>,
        #[arg(long, conflicts_with = "backup", requires = "passphrase_file")]
        at_authority: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        passkey: Option<PathBuf>,
        #[arg(
            long,
            requires = "passphrase_file",
            required_unless_present = "new_passkey"
        )]
        new_passphrase_file: Option<PathBuf>,
        /// Create a fresh credential after using the old one. Keep this file.
        #[arg(long, requires = "passkey")]
        new_passkey: Option<PathBuf>,
    },
    /// Remove the authority copy and its verifier. Other copies remain readable.
    Remove {
        #[arg(long, required = true)]
        at_authority: bool,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    /// Save the sealed authority copy here, to open it with your code when you have no passphrase:
    /// `rtkd recovery open-backup` writes the key file that `rtk backup restore` takes.
    Fetch {
        /// New private directory for the backup file.
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Back up contacts, consent and verification state, and history when asked to. Your recovery
    /// code opens it, or a backup code of its own. The answer says which.
    Create {
        /// The `recovery_key` that `rtkd recovery backup-key` or `rtkd recovery backup-code` printed.
        /// It is needed once for each code, and only where this device does not know yours. In a
        /// terminal this asks for it, or gives you a backup code.
        #[arg(long)]
        recovery_key: Option<String>,
        /// Take history from this space only; its ledger records the backup.
        #[arg(long)]
        space: Option<rtk_types::SpaceId>,
        /// Opt in to plaintext history: the newest 1024 messages of every space, or of --space.
        #[arg(long)]
        with_history: bool,
        /// A file holding a passphrase that opens the backup as well as your code.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Also replace the authority's backup (15 MiB via OPAQUE). The host can test guesses offline.
        #[arg(long, requires = "passphrase_file")]
        at_authority: bool,
        /// Add a FIDO2 passkey with PIN and hmac-secret. Carry this new credential file with the backup.
        #[arg(long)]
        passkey: Option<PathBuf>,
        /// How long the backup stays readable.
        #[arg(long, default_value = "365d")]
        expire: String,
        /// New private directory for the backup file.
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Restore a backup of this principal. Its spaces are rejoined, never restored.
    Restore {
        #[arg(long, required_unless_present = "at_authority")]
        backup: Option<PathBuf>,
        /// Fetch the backup from the organization's OPAQUE authority.
        #[arg(long, conflicts_with = "backup", requires = "passphrase_file")]
        at_authority: bool,
        /// The credential file created with --passkey. Plug in the same security key.
        #[arg(long, conflicts_with_all=["key_file","passphrase_file"])]
        passkey: Option<PathBuf>,
        /// The file with the backup's key that `rtkd recovery open-backup` wrote.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// A file holding the passphrase the backup was made with.
        #[arg(long, conflicts_with = "key_file")]
        passphrase_file: Option<PathBuf>,
    },
    /// Read the history restored from a backup.
    Read(JsonArgs),
}

fn backup_file(path: PathBuf) -> PathBuf {
    if path.is_dir() {
        path.join("000001.rtk")
    } else {
        path
    }
}

fn read_backup(path: &Path) -> Result<Zeroizing<Vec<u8>>, SurfaceError> {
    let meta = path
        .symlink_metadata()
        .map_err(|_| SurfaceError::TargetUnavailable)?;
    if !meta.is_file() {
        return Err(SurfaceError::Malformed);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let max = rtkd_core::recovery::MAX_BACKUP;
    std::fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
        .map_err(|_| SurfaceError::TargetUnavailable)?;
    if bytes.len() as u64 > max {
        return Err(SurfaceError::Malformed);
    }
    Ok(bytes)
}

async fn replace_backup(
    client: &SurfaceClient,
    path: &Path,
    original: &[u8],
    transfer: CompletedTransfer,
    timeout: Duration,
) -> Result<(), Outcome> {
    let failed = |_| Outcome::TargetUnavailable;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::NamedTempFile::new_in(parent).map_err(failed)?;
    let mut writer = tokio::fs::File::from_std(temp.reopen().map_err(failed)?);
    crate::transfer::download(client, transfer.upload, transfer.size, timeout, &mut writer).await?;
    writer.sync_all().await.map_err(failed)?;
    drop(writer);
    // Two changes may finish in either order. Check the bytes under an exclusive
    // lock on the old file immediately before publishing the replacement.
    let lock = std::fs::File::open(path).map_err(failed)?;
    lock.try_lock().map_err(|_| Outcome::CasConflict)?;
    if read_backup(path).map_err(|e| e.outcome())?.as_slice() != original {
        return Err(Outcome::CasConflict);
    }
    rtk_env::failpoint!("backup.before_replace").map_err(|_| Outcome::Failed)?;
    temp.persist(path).map_err(|_| Outcome::TargetUnavailable)?;
    #[cfg(unix)]
    std::fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Outcome::OutcomeUnknown { reason: None })?;
    Ok(())
}

fn backup_invocation(command: BackupCommand) -> Result<Invocation, SurfaceError> {
    // What opens a backup reaches the daemon as a private transfer, never as an argument.
    let stage = |source| crate::transfer::Upload {
        id: crate::transfer::transfer_id(),
        source,
    };
    let private = |path: &std::path::Path| {
        read_secret_value_with_capacity(Some(path), None)
            .map(|bytes| stage(crate::transfer::Source::Bytes(bytes)))
    };
    let authenticator = |path: &std::path::Path, create| {
        use rtk_types::HasOutcome;
        let key = rtkd_core::recovery_key::backup_passkey(path, create).map_err(|e| {
            SurfaceError::BackupPasskey(e.outcome(), e.context().unwrap_or_default().to_owned())
        })?;
        Ok::<_, SurfaceError>(stage(crate::transfer::Source::Bytes(
            zeroize::Zeroizing::new(key.expose_secret().to_vec()),
        )))
    };
    let encode = |operation, request: Value, uploads, output| {
        let mut invocation = Invocation::new(
            operation,
            serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
        );
        invocation.uploads = uploads;
        invocation.bundle_output = output;
        Ok(invocation)
    };
    match command {
        BackupCommand::List {
            backup,
            at_authority,
        } => {
            let uploads: Vec<_> = backup
                .into_iter()
                .map(|path| stage(crate::transfer::Source::File(backup_file(path))))
                .collect();
            let request = BackupManageRequest::List {
                files: uploads.iter().map(|u| u.id).collect(),
                at_authority,
            };
            encode(
                OperationId::BackupManage,
                serde_json::to_value(request).map_err(|_| SurfaceError::Malformed)?,
                uploads,
                None,
            )
        }
        BackupCommand::Remove {
            passphrase_file, ..
        } => {
            let upload = private(&passphrase_file)?;
            let request = BackupManageRequest::Remove {
                passphrase: upload.id,
            };
            encode(
                OperationId::BackupManage,
                serde_json::to_value(request).map_err(|_| SurfaceError::Malformed)?,
                vec![upload],
                None,
            )
        }
        BackupCommand::Change {
            backup,
            passphrase_file,
            passkey,
            new_passphrase_file,
            new_passkey,
            ..
        } => {
            let path = backup.map(backup_file);
            let file = path
                .as_deref()
                .map(read_backup)
                .transpose()?
                .map(|b| stage(crate::transfer::Source::Bytes(b)));
            let phrase = passphrase_file.as_deref().map(private).transpose()?;
            let next = new_passphrase_file.as_deref().map(private).transpose()?;
            let key = passkey
                .as_deref()
                .map(|p| authenticator(p, false))
                .transpose()?;
            if new_passkey.is_some() {
                use std::io::IsTerminal;
                eprintln!(
                    "Use the key for the new credential now. Keep both credential files until you verify the replacement."
                );
                if io::stdin().is_terminal() {
                    eprintln!("Plug in only the new key, then press Enter.");
                    let mut line = String::new();
                    if io::stdin()
                        .read_line(&mut line)
                        .map_err(|_| SurfaceError::TargetUnavailable)?
                        == 0
                    {
                        return Err(SurfaceError::TargetUnavailable);
                    }
                }
            }
            let new_key = new_passkey
                .as_deref()
                .map(|p| authenticator(p, true))
                .transpose()?;
            let request = BackupManageRequest::Change {
                backup: file.as_ref().map(|u| u.id),
                passphrase: phrase.as_ref().map(|u| u.id),
                prf: key.as_ref().map(|u| u.id),
                new_passphrase: next.as_ref().map(|u| u.id),
                new_prf: new_key.as_ref().map(|u| u.id),
            };
            let uploads = [file, phrase, key, next, new_key]
                .into_iter()
                .flatten()
                .collect();
            let mut invocation = encode(
                OperationId::BackupManage,
                serde_json::to_value(request).map_err(|_| SurfaceError::Malformed)?,
                uploads,
                None,
            )?;
            invocation.replace_backup = path;
            Ok(invocation)
        }
        BackupCommand::Fetch { output_dir } => encode(
            OperationId::BackupManage,
            serde_json::to_value(BackupManageRequest::Fetch {})
                .map_err(|_| SurfaceError::Malformed)?,
            Vec::new(),
            Some(output_dir),
        ),
        BackupCommand::Create {
            recovery_key,
            space,
            with_history,
            passphrase_file,
            passkey,
            at_authority,
            expire,
            output_dir,
        } => {
            let lifetime = crate::link::parse_expiry(&expire).ok_or(SurfaceError::Malformed)?;
            let passphrase = passphrase_file.as_deref().map(private).transpose()?;
            let recovery_key = recovery_key
                .map(|text| serde_json::from_value(Value::String(text.trim().to_owned())))
                .transpose()
                .map_err(|_| SurfaceError::Malformed)?;
            let prf = passkey
                .as_deref()
                .map(|p| authenticator(p, true))
                .transpose()?;
            let request = BackupCreateRequest {
                at_authority,
                space,
                history: if with_history {
                    BackupHistory::Recent
                } else {
                    BackupHistory::None
                },
                recovery_key,
                prf: prf.as_ref().map(|u| u.id),
                passphrase: passphrase.as_ref().map(|upload| upload.id),
                expires: rtk_env::SystemClock.now().saturating_add(lifetime),
            };
            encode(
                OperationId::BackupCreate,
                serde_json::to_value(request).map_err(|_| SurfaceError::Malformed)?,
                passphrase.into_iter().chain(prf).collect(),
                Some(output_dir),
            )
        }
        BackupCommand::Restore {
            backup,
            at_authority: _,
            key_file,
            passphrase_file,
            passkey,
        } => {
            // `create` writes into a new directory, so that directory names its file too.
            let backup = backup.map(|path| stage(crate::transfer::Source::File(backup_file(path))));
            let (key, upload) = match (key_file, passphrase_file) {
                (Some(path), None) => {
                    let upload = private(&path)?;
                    (BackupKey::Recovery { upload: upload.id }, upload)
                }
                (None, Some(path)) => {
                    let upload = private(&path)?;
                    (BackupKey::Passphrase { upload: upload.id }, upload)
                }
                (None, None) => {
                    let upload =
                        authenticator(passkey.as_deref().ok_or(SurfaceError::NoBackupKey)?, false)?;
                    (BackupKey::Passkey { upload: upload.id }, upload)
                }
                _ => return Err(SurfaceError::Malformed),
            };
            let request = BackupRestoreRequest {
                backup: backup.as_ref().map(|u| u.id),
                key,
            };
            encode(
                OperationId::BackupRestore,
                serde_json::to_value(request).map_err(|_| SurfaceError::Malformed)?,
                backup.into_iter().chain([upload]).collect(),
                None,
            )
        }
        BackupCommand::Read(args) => generic(OperationId::BackupRead, &args),
    }
}

#[derive(Subcommand, Debug)]
pub enum BundleCommand {
    /// Save signed bundles or printable QR codes and their parts in transport order.
    Export {
        #[arg(long, conflicts_with_all = ["space", "after", "include_outbox", "qr"])]
        args: Option<String>,
        #[arg(long, required_unless_present = "args")]
        space: Vec<rtk_types::SpaceId>,
        #[arg(long)]
        after: Option<u64>,
        #[arg(long)]
        include_outbox: bool,
        /// Print QR codes in the terminal, or save SVGs with --output-dir.
        #[arg(long)]
        qr: bool,
        /// New private directory for the numbered files. Without this option --json returns staged transfers.
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
    /// Import signed bundles, encoded QR parts or scanner text files in the order supplied.
    Import {
        #[arg(long, conflicts_with = "file")]
        args: Option<String>,
        #[arg(long, num_args=1.., required_unless_present = "args")]
        file: Vec<PathBuf>,
    },
}

fn bundle_invocation(command: BundleCommand) -> Result<Invocation, SurfaceError> {
    match command {
        BundleCommand::Export {
            args,
            space,
            after,
            include_outbox,
            qr,
            output_dir,
        } => {
            let arguments = match args {
                Some(raw) => json_arguments(Some(&raw))?,
                None => serde_json::to_vec(&BundleExportRequest {
                    spaces: space,
                    after: after.map(rtk_types::Seq),
                    include_outbox,
                    cursor: None,
                    qr,
                })
                .map_err(|_| SurfaceError::Malformed)?,
            };
            let mut invocation = Invocation::new(OperationId::BundleExport, arguments);
            invocation.bundle_output = output_dir;
            Ok(invocation)
        }
        BundleCommand::Import {
            args: Some(raw), ..
        } => Ok(Invocation::new(
            OperationId::BundleImport,
            json_arguments(Some(&raw))?,
        )),
        BundleCommand::Import { file, .. } => {
            if file.len() > rtk_proto::MAX_QR_PARTS {
                return Err(SurfaceError::BoundViolated(
                    rtk_types::Param::BundleMaxQrParts,
                ));
            }
            let uploads: Vec<_> = file
                .into_iter()
                .map(|path| crate::transfer::Upload {
                    id: crate::transfer::transfer_id(),
                    source: crate::transfer::Source::Bundle(path),
                })
                .collect();
            let args = BundleImportRequest {
                uploads: uploads.iter().map(|upload| upload.id).collect(),
            };
            let mut invocation = Invocation::new(
                OperationId::BundleImport,
                serde_json::to_vec(&args).map_err(|_| SurfaceError::Malformed)?,
            );
            invocation.uploads = uploads;
            Ok(invocation)
        }
    }
}
#[derive(Subcommand, Debug)]
pub enum DaemonCommand {
    /// Keep this installation's daemon running for all its agents until interrupted.
    Run,
    #[command(about = OperationId::DaemonStart.spec().description)]
    Start(DaemonArgs),
    #[command(about = OperationId::DaemonStop.spec().description)]
    Stop(DaemonArgs),
    #[command(about = OperationId::DaemonStatus.spec().description)]
    Status(JsonArgs),
}

#[derive(Subcommand)]
pub enum LinkCommand {
    #[command(about = OperationId::LinkCreate.spec().description)]
    Create(LinkCreateArgs),
    #[command(about = OperationId::LinkGet.spec().description)]
    Get(crate::invite_link::LinkArgs),
    #[command(about = OperationId::LinkList.spec().description)]
    List(JsonArgs),
    #[command(about = OperationId::LinkOpen.spec().description)]
    Open(OpenArgs),
    #[command(about = OperationId::LinkRedeem.spec().description)]
    Redeem(JsonArgs),
    #[command(about = OperationId::LinkPost.spec().description)]
    Post(LinkPostArgs),
    #[command(about = OperationId::LinkRevoke.spec().description)]
    Revoke(crate::invite_link::RevokeArgs),
}

#[derive(Subcommand, Debug)]
pub enum SecretCommand {
    #[command(about = OperationId::SecretPut.spec().description)]
    Put(SecretPutArgs),
    #[command(about = OperationId::SecretList.spec().description, visible_alias = "ls")]
    List(JsonArgs),
    #[command(about = OperationId::SecretGet.spec().description)]
    Get(JsonArgs),
    #[command(about = OperationId::SecretUse.spec().description)]
    Use(JsonArgs),
    #[command(about = OperationId::SecretRelay.spec().description)]
    Relay(JsonArgs),
    #[command(about = OperationId::SecretForward.spec().description)]
    Forward(JsonArgs),
    #[command(about = OperationId::SecretReserve.spec().description)]
    Reserve(JsonArgs),
    #[command(about = OperationId::SecretPolicy.spec().description)]
    Policy(JsonArgs),
    #[command(about = OperationId::SecretRetire.spec().description)]
    Retire(JsonArgs),
    #[command(about = OperationId::SecretRevoke.spec().description)]
    Revoke(JsonArgs),
    #[command(about = OperationId::SecretReveal.spec().description)]
    Reveal(JsonArgs),
    #[command(about = OperationId::SecretBackup.spec().description)]
    Backup(JsonArgs),
    #[command(about = OperationId::SecretRestore.spec().description)]
    Restore(SecretRestoreArgs),
}

fn space_invocation(operation: OperationId, args: &SpaceArgs) -> Result<Invocation, SurfaceError> {
    let arguments = match &args.space {
        Some(space) => {
            let space: rtk_types::SpaceId = parse_id(space)?;
            serde_json::json!({ "space": space })
                .to_string()
                .into_bytes()
        }
        None => json_arguments(args.args.as_deref())?,
    };
    Ok(Invocation::new(operation, arguments))
}

fn generic(operation: OperationId, args: &JsonArgs) -> Result<Invocation, SurfaceError> {
    // A list that needs nothing but how much of it to show is shown.
    if args.args.is_none()
        && operation.spec().request_schema()["required"] == serde_json::json!(["limit"])
    {
        return Ok(Invocation::new(operation, br#"{"limit":50}"#.to_vec()));
    }
    Ok(Invocation::new(
        operation,
        json_arguments(args.args.as_deref())?,
    ))
}

/// An operation whose request the arguments spell out.
fn plain<O: Operation>(request: &O::Request) -> Result<Invocation, SurfaceError> {
    let request = serde_json::to_vec(request).map_err(|_| SurfaceError::Malformed)?;
    Ok(Invocation::new(O::ID, request))
}

fn parse_value<T: DeserializeOwned>(value: &str) -> Result<T, SurfaceError> {
    serde_json::from_str(value).map_err(|_| SurfaceError::Malformed)
}

fn parse_id<T>(value: &str) -> Result<T, SurfaceError>
where
    T: std::str::FromStr,
{
    value.parse().map_err(|_| SurfaceError::Malformed)
}

fn parse_json_id<T: DeserializeOwned>(value: &str) -> Result<T, SurfaceError> {
    serde_json::from_str(&format!("\"{value}\"")).map_err(|_| SurfaceError::Malformed)
}

fn generated_request_id() -> RequestId {
    let mut bytes = [0_u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    RequestId::from_bytes(bytes)
}

/// A step of the caller's person about its consent, which the daemon takes in its own shell path.
fn consent_step(operation: OperationId, step: rtkd_core::consent::Step) -> Invocation {
    let mut invocation = Invocation::new(operation, Vec::new());
    let request = rtkd_core::consent::Request { agent: None, step };
    invocation.decision = Some(crate::session::Decision::Consent(request));
    invocation
}

/// `rtk enroll`: `--new-device` asks the daemon to enroll this workspace as a new device;
/// `--issue-ticket` and `--ticket` run the native-client half of enrollment by ticket.
fn enroll_invocation(args: &EnrollArgs) -> Result<Invocation, SurfaceError> {
    if args.with_agents && args.expel.is_none() && args.end_probation.is_none() {
        return Err(SurfaceError::Malformed);
    }
    let decided = match (&args.expel, &args.end_probation, &args.cancel_ticket) {
        (None, Some(principal), _) => Some(serde_json::json!({
            "step": "end-probation",
            "principal": principal,
            "with_agents": args.with_agents,
        })),
        (Some(principal), ..) => {
            let since = args.stolen_within.map(|within| {
                let now = rtk_env::Clock::now(&rtk_env::SystemClock);
                now.checked_sub(within).unwrap_or_default()
            });
            Some(serde_json::json!({
                "step": "expel",
                "principal": principal,
                "with_agents": args.with_agents,
                "stolen_since": since,
                "keep_principal": args.keep_principal,
            }))
        }
        (None, None, Some(id)) if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Some(serde_json::json!({ "step": "tickets", "withdraw": id }))
        }
        (None, None, None) if args.tickets => Some(serde_json::json!({ "step": "tickets" })),
        (None, None, Some(invitation)) => {
            let ticket = crate::ticket::public(invitation).map_err(|_| SurfaceError::Malformed)?;
            Some(serde_json::json!({ "step": "cancel-ticket", "ticket": ticket }))
        }
        (None, None, None) => None,
    };
    if let Some(link) = decided {
        let request = serde_json::json!({
            "new_device": false,
            "display_name": "",
            "link": link,
        });
        return Ok(Invocation::new(
            OperationId::Enroll,
            request.to_string().into_bytes(),
        ));
    }
    let carried = [
        (&args.redeem, "redeem-ticket", "claim"),
        (&args.accept, "install", "approval"),
    ];
    for (text, step, field) in carried {
        let Some(text) = text else { continue };
        let artifact = match text.strip_prefix('@') {
            Some(path) => std::fs::read_to_string(path).map_err(|_| SurfaceError::Malformed)?,
            None => text.clone(),
        };
        let artifact = if field == "approval" {
            crate::computer::unwrap_approval(&artifact)
        } else {
            artifact
        };
        let request = serde_json::json!({
            "new_device": false,
            "display_name": "",
            "link": { "step": step, field: artifact.trim() },
        });
        return Ok(Invocation::new(
            OperationId::Enroll,
            request.to_string().into_bytes(),
        ));
    }
    let bytes = json_arguments(args.args.as_deref())?;
    if let Some(url) = &args.link {
        // `--args` carries what a human's first device adds: the recipient of its recovery code,
        // and the ceremony's confirmation and authentication.
        let mut step: serde_json::Map<String, Value> =
            serde_json::from_slice(&bytes).map_err(|_| SurfaceError::Malformed)?;
        let (link, uploads) = redeemed_link(url, args.passphrase_file.as_deref(), false)?;
        step.insert("step".into(), "redeem-link".into());
        step.insert(
            "link".into(),
            serde_json::to_value(link).map_err(|_| SurfaceError::Malformed)?,
        );
        let request = serde_json::json!({
            "new_device": false, "principal": null, "display_name": "", "org": null, "link": step,
        });
        let mut invocation = Invocation::new(
            OperationId::Enroll,
            serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
        );
        invocation.uploads = uploads;
        return Ok(invocation);
    }
    if args.security_key {
        if let Some(ticket) = &args.approve_device_code {
            let selection = serde_json::from_slice(&bytes).map_err(|_| SurfaceError::Malformed)?;
            let mut invocation = Invocation::new(OperationId::Enroll, Vec::new());
            invocation.decision = Some(crate::session::Decision::DeviceCode {
                devices: args.key_device.clone(),
                ticket: ticket.clone(),
                selection,
            });
            return Ok(invocation);
        }
        if args.args.is_some() {
            return Err(SurfaceError::Malformed);
        }
        let lost = args
            .lost_key
            .as_deref()
            .map(|key| {
                data_encoding::HEXLOWER_PERMISSIVE
                    .decode(key.as_bytes())
                    .ok()
                    .and_then(|key| key.try_into().ok())
                    .map(rtk_proto::ControllerKeyId::from_bytes)
                    .ok_or(SurfaceError::Malformed)
            })
            .transpose()?;
        let mut invocation = Invocation::new(OperationId::Enroll, Vec::new());
        invocation.decision = Some(crate::session::Decision::Keys {
            devices: args.key_device.clone(),
            lost,
        });
        return Ok(invocation);
    }
    let bare =
        args.args.is_none() && !args.new_device && !args.issue_ticket && args.ticket.is_none();
    if bare || args.device_code || args.poll_device_code.is_some() {
        let recovery = args.recovery.step()?;
        let link = match (&args.poll_device_code, &args.admit_device) {
            _ if recovery.is_some() => recovery.ok_or(SurfaceError::Malformed)?,
            (Some(ticket), _) => EnrollLink::PollDeviceCode {
                ticket: ticket.clone(),
            },
            (None, Some(answer)) => EnrollLink::AdmitDevice {
                answer: match answer.strip_prefix('@') {
                    Some(path) => {
                        std::fs::read_to_string(path).map_err(|_| SurfaceError::Malformed)?
                    }
                    None => answer.clone(),
                },
                code: args.code.clone().ok_or(SurfaceError::Malformed)?,
            },
            (None, None) if args.add_device => EnrollLink::InviteDevice,
            (None, None) => EnrollLink::DeviceCode,
        };
        let request = EnrollRequest {
            new_device: false,
            principal: None,
            display_name: String::new(),
            org: None,
            link: Some(link),
        };
        return Ok(Invocation::new(
            OperationId::Enroll,
            serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
        ));
    }
    if !args.new_device && !args.issue_ticket && args.ticket.is_none() {
        return Ok(Invocation::new(OperationId::Enroll, bytes));
    }
    let mut value: Value = serde_json::from_slice(&bytes).map_err(|_| SurfaceError::Malformed)?;
    let object = value.as_object_mut().ok_or(SurfaceError::Malformed)?;
    let mut pending = None;
    if args.issue_ticket {
        let principal = match &args.operated_by {
            Some(operator) => TicketPrincipal::Service {
                operator: operator.clone(),
            },
            None if args.human => TicketPrincipal::Human,
            None => TicketPrincipal::Agent,
        };
        let (mut link, ticket) = crate::ticket::issue(&principal, object.remove("lifetime"));
        if args.may_add_agents {
            link["may_add_agents"] = Value::Bool(true);
        }
        object.insert("link".into(), link);
        pending = Some(ticket);
    } else if let Some(handoff) = &args.ticket {
        let (link, ticket) =
            crate::ticket::present(handoff).map_err(|_| SurfaceError::Malformed)?;
        object.insert("link".into(), link);
        pending = Some(ticket);
    }
    object.insert("new_device".into(), Value::Bool(args.new_device));
    object
        .entry("display_name")
        .or_insert_with(|| Value::String(String::new()));
    let mut invocation = Invocation::new(
        OperationId::Enroll,
        serde_json::to_vec(&value).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.ticket = pending;
    Ok(invocation)
}

fn install_invocation(args: &InstallArgs) -> Result<Invocation, SurfaceError> {
    let bytes = match args.args.as_deref() {
        Some(_raw) if args.system => return Err(SurfaceError::Malformed),
        Some(raw) => json_arguments(Some(raw))?,
        None => serde_json::to_vec(&InstallRequest {
            system: args.system,
        })
        .map_err(|_| SurfaceError::Malformed)?,
    };
    let mut invocation = Invocation::new(OperationId::Install, bytes);
    invocation.trust_bundle.clone_from(&args.kt_trust);
    Ok(invocation)
}

fn send_invocation(args: &SendArgs) -> Result<Invocation, SurfaceError> {
    if let Some(raw) = args.args.as_deref() {
        if args.space.is_some()
            || args.thread.is_some()
            || args.text.is_some()
            || args.idempotency_key.is_some()
            || args.reply_to.is_some()
            || args.automatic
            || args.directed
            || args.quote.is_some()
            || !args.mentions.is_empty()
            || !args.audience.is_empty()
            || !args.mention_roles.is_empty()
            || args.mention_all
            || args.wake.is_some()
            || args.multicast
            || !args.refs.is_empty()
        {
            return Err(SurfaceError::Malformed);
        }
        return Ok(Invocation::new(
            OperationId::MessageSend,
            json_arguments(Some(raw))?,
        ));
    }
    let space = parse_id(args.space.as_deref().ok_or(SurfaceError::Malformed)?)?;
    let text = args.text.clone().ok_or(SurfaceError::Malformed)?;
    let thread = args.thread.as_deref().map(parse_id).transpose()?;
    let reply_to = args
        .reply_to
        .as_deref()
        .map(parse_value::<MessageRef>)
        .transpose()?;
    let quote = args.quote.as_deref().map(parse_value).transpose()?;
    let mentions = args
        .mentions
        .iter()
        .map(|value| parse_value(value))
        .collect::<Result<Vec<rtk_proto::Mention>, _>>()?;
    let mut role_mentions = args
        .mention_roles
        .iter()
        .map(|role| role_mention(&text, role, &format!("@{role}")))
        .collect::<Result<Vec<_>, _>>()?;
    if args.mention_all {
        role_mentions.push(role_mention(&text, "@all", "@all")?);
    }
    if args.wake.is_some() && role_mentions.len() != 1 {
        return Err(SurfaceError::Malformed);
    }
    if args.multicast {
        role_mentions
            .first_mut()
            .ok_or(SurfaceError::Malformed)?
            .multicast = true;
    }
    let refs = args
        .refs
        .iter()
        .map(|value| match rtk_sdk::parse_locator(value) {
            Ok(locator) => Rce::new(&locator).map_err(|_| SurfaceError::Malformed),
            Err(_) => parse_value(value),
        })
        .collect::<Result<Vec<Rce<rtk_proto::Locator>>, _>>()?;
    let generated_idempotency_key = args.idempotency_key.is_none().then(generated_request_id);
    let idempotency_key = args
        .idempotency_key
        .as_deref()
        .map(parse_id)
        .transpose()?
        .or(generated_idempotency_key)
        .ok_or(SurfaceError::Malformed)?;
    let request = MessageSendRequest {
        space,
        thread,
        text,
        idempotency_key,
        reply_to,
        automatic: (args.automatic || args.directed).then_some(args.automatic),
        quote,
        mentions,
        role_mentions,
        audience: args
            .audience
            .iter()
            .map(|id| parse_id(id))
            .collect::<Result<_, _>>()?,
        refs,
        attachments: Vec::new(),
        wake: match args.wake.as_deref() {
            Some("normal") => WakeLevel::Normal,
            Some("urgent") => WakeLevel::Urgent,
            _ => WakeLevel::None,
        },
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    let mut invocation = Invocation::new(
        OperationId::MessageSend,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.generated_idempotency_key = generated_idempotency_key;
    Ok(invocation)
}

/// The mention of `role` where `text` names it, so that what is mentioned is what is read.
fn role_mention(text: &str, role: &str, named: &str) -> Result<RoleMention, SurfaceError> {
    let start = text.find(named).ok_or(SurfaceError::Malformed)?;
    let position = |at: usize| u32::try_from(at).map_err(|_| SurfaceError::Malformed);
    Ok(RoleMention {
        multicast: false,
        role: role.to_owned(),
        start: position(start)?,
        end: position(start + named.len())?,
    })
}

fn explain_target(kind: &str, id: &str) -> Result<ExplainTarget, SurfaceError> {
    match kind {
        "budget" => Ok(ExplainTarget::Budget(parse_json_id(id)?)),
        "request" => Ok(ExplainTarget::Request(parse_id(id)?)),
        "message" => Ok(ExplainTarget::Message(parse_value(id)?)),
        "wake" => Ok(ExplainTarget::Wake(parse_value(id)?)),
        "revocation" => Ok(ExplainTarget::Revocation(parse_json_id(id)?)),
        "device" => Ok(ExplainTarget::Device(parse_id(id)?)),
        "controller" => Ok(ExplainTarget::Controller(parse_id(id)?)),
        "key" => Ok(ExplainTarget::Key(parse_json_id(id)?)),
        "link" => Ok(ExplainTarget::Link(parse_id(id)?)),
        "webhook" => Ok(ExplainTarget::Webhook(parse_id(id)?)),
        "bridge" => Ok(ExplainTarget::Bridge(parse_id(id)?)),
        "notify" => Ok(ExplainTarget::Notify(parse_id(id)?)),
        "secret" => match id.split_once('@') {
            Some((handle, cursor)) => Ok(ExplainTarget::SecretLedger {
                handle: parse_id(handle)?,
                after: cursor.parse().map_err(|_| SurfaceError::Malformed)?,
            }),
            None => Ok(ExplainTarget::Secret(parse_id(id)?)),
        },
        "locator" => Ok(ExplainTarget::Locator(parse_value(id)?)),
        "join-request" => Ok(ExplainTarget::JoinRequest(parse_id(id)?)),
        "consent" => Ok(ExplainTarget::Consent(parse_id(id)?)),
        "disclosure" => Ok(ExplainTarget::Disclosure(parse_json_id(id)?)),
        "bound" => Ok(ExplainTarget::Bound(parse_id(id)?)),
        _ => Err(SurfaceError::Malformed),
    }
}

/// `rtk preflight ACTION`: the request that the action's own command makes, asked about instead of
/// done.
fn preflight_invocation(args: &PreflightArgs) -> Result<Invocation, SurfaceError> {
    use PreflightCommand as Action;
    let action = match &args.action {
        None if args.args.is_none() => return Err(SurfaceError::Malformed),
        None => {
            let args = args.args.clone();
            return generic(OperationId::Preflight, &JsonArgs { args });
        }
        Some(Action::Send(args)) => send_invocation(args)?,
        Some(Action::Link(args)) => link_create_invocation(args)?,
        Some(Action::Webhook(args)) => generic(OperationId::WebhookRegister, args)?,
        Some(Action::Bridge(args)) => generic(OperationId::BridgeAttach, args)?,
        Some(Action::Notify(args)) => generic(OperationId::NotifyAdd, args)?,
        Some(Action::Secret(args)) => generic(OperationId::SecretPut, args)?,
        Some(Action::SecretUse(args)) => generic(OperationId::SecretUse, args)?,
        Some(Action::Budget(args)) => generic(OperationId::BudgetApply, args)?,
        Some(Action::Request(args)) => generic(OperationId::RequestSubmit, args)?,
        Some(Action::Space(args)) => generic(OperationId::SpaceCreate, args)?,
        Some(Action::Template(args)) => generic(OperationId::TemplateApply, args)?,
    };
    let arguments: Value =
        serde_json::from_slice(&action.arguments).map_err(|_| SurfaceError::Malformed)?;
    let request = serde_json::json!({
        "action": { "operation": action.operation.as_str(), "arguments": arguments },
        "cached_only": false,
    });
    Ok(Invocation::new(
        OperationId::Preflight,
        request.to_string().into_bytes(),
    ))
}

fn explain_invocation(args: &ExplainArgs) -> Result<Invocation, SurfaceError> {
    if let Some(raw) = args.args.as_deref() {
        if args.target.is_some() || args.id.is_some() || args.diagram {
            return Err(SurfaceError::Malformed);
        }
        return Ok(Invocation::new(
            OperationId::Explain,
            json_arguments(Some(raw))?,
        ));
    }
    let target = explain_target(
        args.target.as_deref().ok_or(SurfaceError::Malformed)?,
        args.id.as_deref().ok_or(SurfaceError::Malformed)?,
    )?;
    let request = ExplainRequest {
        target,
        diagram: args.diagram,
    };
    Ok(Invocation::new(
        OperationId::Explain,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    ))
}

fn principal_target(target: &str) -> PrincipalTarget {
    match parse_id::<PrincipalId>(target) {
        Ok(principal) => PrincipalTarget::Id { principal },
        Err(_) => PrincipalTarget::Handle {
            handle: target.to_owned(),
        },
    }
}

fn space_create_invocation(args: &SpaceCreateArgs) -> Result<Invocation, SurfaceError> {
    use rtk_policy::{SpaceTemplate, TemplateDocument};
    let operation = OperationId::SpaceCreate;
    let Some(name) = args.name.clone() else {
        let raw = json_arguments(args.args.as_deref())?;
        return Ok(Invocation::new(operation, raw));
    };
    let template = match args.template.as_str() {
        "team" => SpaceTemplate::Team,
        "swarm" => SpaceTemplate::Swarm,
        "announce" => SpaceTemplate::Announce,
        _ => return Err(SurfaceError::Malformed),
    };
    let mut policy = TemplateDocument::builtin(template).policy;
    let (confidentiality, discoverability) = (policy.confidentiality, policy.discoverability);
    if args.without_separation {
        policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    }
    policy.single_thread = args.single_thread;
    let policy = (args.without_separation || args.single_thread).then_some(policy);
    let request = SpaceCreateRequest {
        external_rejoin: args.external_rejoin,
        name,
        template: template.id().parse().map_err(|_| SurfaceError::Malformed)?,
        confidentiality,
        discoverability,
        required_capabilities: args.require.clone(),
        required_proven: args.require_proven.clone(),
        keep_little: args.keep_little,
        default_burn: None,
        retention: None,
        policy,
        profile: Default::default(),
        history_policy: Default::default(),
        archive_custodians: Vec::new(),
        witnesses: args
            .witnesses
            .as_deref()
            .map(|source| {
                serde_json::from_slice(&json_arguments(Some(source))?)
                    .map_err(|_| SurfaceError::Malformed)
            })
            .transpose()?,
        kt_max_staleness: None,
        verified_within: None,
    };
    if args.preview {
        let preview = PreflightRequest {
            action: PreflightAction::Space(request),
            cached_only: true,
        };
        return Ok(Invocation::new(
            OperationId::Preflight,
            serde_json::to_vec(&preview).map_err(|_| SurfaceError::Malformed)?,
        ));
    }
    Ok(Invocation::new(
        operation,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    ))
}

fn invite_invocation(args: &InviteArgs) -> Result<Invocation, SurfaceError> {
    let space = parse_id(&args.space)?;
    if args.link {
        return crate::invite_link::invitation(space, &args.terms);
    }
    let target = args.target.as_deref().ok_or(SurfaceError::Malformed)?;
    let request = if args.withdraw {
        serde_json::to_vec(&MemberRequest {
            space,
            principal: parse_id(target)?,
        })
    } else {
        serde_json::to_vec(&InviteRequest {
            space,
            target: principal_target(target),
            note: args.note.clone(),
        })
    };
    Ok(Invocation::new(
        invite_operation(args),
        request.map_err(|_| SurfaceError::Malformed)?,
    ))
}
fn invite_operation(args: &InviteArgs) -> OperationId {
    if args.link {
        OperationId::LinkCreate
    } else if args.withdraw {
        OperationId::SpaceInviteWithdraw
    } else {
        OperationId::SpaceInvite
    }
}

fn security_question(question: &SecurityQuestion) -> Result<Invocation, SurfaceError> {
    Ok(Invocation::new(
        OperationId::SecurityAnswer,
        serde_json::to_vec(question).map_err(|_| SurfaceError::Malformed)?,
    ))
}

fn security_invocation(args: &SecurityArgs) -> Result<Invocation, SurfaceError> {
    if args.args.is_some() {
        return Ok(Invocation::new(
            OperationId::SecurityAnswer,
            json_arguments(args.args.as_deref())?,
        ));
    }
    let id = || args.id.as_deref().ok_or(SurfaceError::Malformed);
    let question = args.question.as_deref().ok_or(SurfaceError::Malformed)?;
    if args.guarantee.is_some() && question != "guarantee" {
        return Err(SurfaceError::Malformed);
    }
    let question = match question {
        "device-origin" => SecurityQuestion::DeviceOrigin {
            device: parse_id(id()?)?,
        },
        "growth" => SecurityQuestion::Growth {
            space: parse_id(id()?)?,
        },
        "readers" => SecurityQuestion::Readers {
            space: parse_id(id()?)?,
        },
        "two-person" => SecurityQuestion::TwoPerson {
            space: parse_id(id()?)?,
        },
        "visibility" => SecurityQuestion::Visibility {
            space: args.id.as_deref().map(parse_id).transpose()?,
        },
        "disclosures" => SecurityQuestion::Disclosures {
            message: parse_value(id()?)?,
        },
        "link" => SecurityQuestion::Link {
            link: parse_id(id()?)?,
        },
        "secret" => SecurityQuestion::Secret {
            handle: parse_id(id()?)?,
        },
        "verification" => SecurityQuestion::Verification {
            space: parse_id(id()?)?,
        },
        "burn" => SecurityQuestion::Burn {
            message: parse_value(id()?)?,
        },
        "revocation" => SecurityQuestion::Revocation {
            revocation: parse_json_id(id()?)?,
        },
        "guarantee" => SecurityQuestion::Guarantee {
            space: parse_id(id()?)?,
            guarantee: args.guarantee.clone(),
        },
        "outcome-unknown" => SecurityQuestion::OutcomeUnknown {
            space: args.id.as_deref().map(parse_id).transpose()?,
        },
        _ if args.id.is_some() => return Err(SurfaceError::Malformed),
        "consent" => SecurityQuestion::Consent {},
        "consent-loosening" => SecurityQuestion::ConsentLoosening {},
        "controller" => SecurityQuestion::Controller {},
        "keys" => SecurityQuestion::Keys {},
        "recovery-loss" => SecurityQuestion::RecoveryLoss {},
        _ => return Err(SurfaceError::Malformed),
    };
    security_question(&question)
}

fn dm_invocation(args: &DmArgs) -> Result<Invocation, SurfaceError> {
    if let Some(raw) = args.args.as_deref() {
        if args.target.is_some() || args.new || args.from_bridged.is_some() || args.note.is_some() {
            return Err(SurfaceError::Malformed);
        }
        return Ok(Invocation::new(OperationId::Dm, json_arguments(Some(raw))?));
    }
    let request = match (args.target.as_deref(), args.from_bridged.as_deref()) {
        (None, Some(source)) if !args.new && args.note.is_none() => DmRequest::FromBridged {
            from_bridged: parse_id(source)?,
        },
        (Some(target), None) => DmRequest::Direct {
            new: args.new,
            note: args.note.clone(),
            target: principal_target(target),
        },
        _ => return Err(SurfaceError::Malformed),
    };
    let mut invocation = Invocation::new(
        OperationId::Dm,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.direct_notify = match args.notify.as_slice() {
        [] => None,
        [platform, target, credential] if !target.is_empty() && target.len() <= 256 => Some((
            parse_json_id(platform)?,
            target.clone(),
            parse_id(credential)?,
        )),
        _ => return Err(SurfaceError::Malformed),
    };
    Ok(invocation)
}

fn daemon_invocation(
    operation: OperationId,
    args: &DaemonArgs,
) -> Result<Invocation, SurfaceError> {
    if let Some(raw) = args.args.as_deref() {
        if args.role.is_some() {
            return Err(SurfaceError::Malformed);
        }
        return Ok(Invocation::new(operation, json_arguments(Some(raw))?));
    }
    let role = args.role.as_deref().ok_or(SurfaceError::Malformed)?;
    let role = parse_value::<DaemonRole>(&format!("\"{role}\""))?;
    Ok(Invocation::new(
        operation,
        serde_json::to_vec(&DaemonRequest { role }).map_err(|_| SurfaceError::Malformed)?,
    ))
}

fn parse_secret_mounts(args: &RunArgs) -> Result<Vec<SecretMount>, SurfaceError> {
    let stdin = args.secret_stdin.as_ref();
    // The input has no name; the field that names a variable needs one that is valid.
    let stdin = stdin.map(|mount| format!("CREDENTIAL={mount}"));
    let placed = |placement| move |value| (placement, value);
    args.secrets
        .iter()
        .map(placed(SecretPlacement::Environment))
        .chain(args.secret_files.iter().map(placed(SecretPlacement::File)))
        .chain(stdin.iter().map(placed(SecretPlacement::Stdin)))
        .map(|(placement, value)| {
            let (name, rest) = value.split_once('=').ok_or(SurfaceError::Malformed)?;
            if name.is_empty() || rest.is_empty() {
                return Err(SurfaceError::Malformed);
            }
            let (handle, destination) = rest.split_once('@').ok_or(SurfaceError::Malformed)?;
            if destination.is_empty() {
                return Err(SurfaceError::Malformed);
            }
            let handle = handle
                .parse::<SecretHandleId>()
                .map_err(|_| SurfaceError::Malformed)?;
            Ok(SecretMount {
                environment_name: name.to_owned(),
                placement,
                handle,
                destination: destination.to_owned(),
            })
        })
        .collect()
}

fn run_invocation(args: &RunArgs) -> Result<Invocation, SurfaceError> {
    if let Some(raw) = &args.args {
        if !args.command.is_empty()
            || !args.secrets.is_empty()
            || !args.secret_files.is_empty()
            || args.secret_stdin.is_some()
        {
            return Err(SurfaceError::Malformed);
        }
        return generic(
            OperationId::Run,
            &JsonArgs {
                args: Some(raw.clone()),
            },
        );
    }
    if args.command.is_empty() {
        return Err(SurfaceError::Malformed);
    }
    let enforcement = args
        .enforcement
        .parse::<EnforcementClass>()
        .map_err(|_| SurfaceError::Malformed)?;
    // The ledger is spelled as the API spells it: its RCE encoding in base64.
    let budget = args
        .budget
        .as_ref()
        .map(|ledger| serde_json::from_value(Value::String(ledger.clone())))
        .transpose()
        .map_err(|_| SurfaceError::Malformed)?;
    let request = RunRequest {
        command: args.command.clone(),
        secrets: parse_secret_mounts(args)?,
        enforcement,
        budget,
    };
    Ok(Invocation::new(
        OperationId::Run,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    ))
}

/// The most pasted content: a snapshot box has to fit one broker frame (§13.10).
const PASTE_LIMIT: usize = 700 * 1024;

/// `rtk link create [--passphrase] --args …`: a passphrase is generated here, handed to the
/// daemon as a private transfer, and printed once after the link exists.
/// The secret of an organization's ticket, which travels as a private transfer.
pub(crate) fn org_ticket_bearer(
    path: &Path,
) -> Result<(rtk_api::dto::TransferId, crate::transfer::Upload), SurfaceError> {
    let id = crate::transfer::transfer_id();
    let bearer = read_secret_value_with_capacity(Some(path), Some(32))?;
    let source = crate::transfer::Source::Bytes(Zeroizing::new(bearer.to_vec()));
    Ok((id, crate::transfer::Upload { id, source }))
}

fn link_create_invocation(args: &LinkCreateArgs) -> Result<Invocation, SurfaceError> {
    let mut object: serde_json::Map<String, Value> =
        serde_json::from_slice(&json_arguments(args.args.as_deref())?)
            .map_err(|_| SurfaceError::Malformed)?;
    let mut uploads = Vec::new();
    let mut passphrase = None;
    if args.passphrase {
        if object.contains_key("passphrase_transfer") {
            return Err(SurfaceError::Malformed);
        }
        let generated = crate::link::generate_passphrase()?;
        let id = crate::transfer::transfer_id();
        uploads.push(crate::transfer::Upload {
            id,
            source: crate::transfer::Source::Bytes(Zeroizing::new(
                generated.expose_secret().as_bytes().to_vec(),
            )),
        });
        object.insert(
            "passphrase_transfer".into(),
            serde_json::to_value(id).map_err(|_| SurfaceError::Malformed)?,
        );
        passphrase = Some(generated);
    }
    if let Some(path) = &args.org_ticket_bearer_file {
        let ticket = object
            .get_mut("enroll")
            .and_then(|enroll| enroll.get_mut("org_ticket"))
            .and_then(Value::as_object_mut)
            .ok_or(SurfaceError::Malformed)?;
        let (id, upload) = org_ticket_bearer(path)?;
        uploads.push(upload);
        ticket.insert(
            "bearer_transfer".into(),
            serde_json::to_value(id).map_err(|_| SurfaceError::Malformed)?,
        );
    }
    let mut invocation = Invocation::new(
        OperationId::LinkCreate,
        serde_json::to_vec(&object).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.uploads = uploads;
    invocation.passphrase = passphrase;
    Ok(invocation)
}

/// A link to redeem: its URL and passphrase travel as private transfers.
fn redeemed_link(
    url: &str,
    passphrase_file: Option<&Path>,
    allow_handle: bool,
) -> Result<(JoinLinkInput, Vec<crate::transfer::Upload>), SurfaceError> {
    let url = match url.strip_prefix('@') {
        Some(path) => {
            Zeroizing::new(std::fs::read_to_string(path).map_err(|_| SurfaceError::Malformed)?)
        }
        None => Zeroizing::new(url.to_owned()),
    };
    let public = if allow_handle && !url.contains('#') && passphrase_file.is_none() {
        rtk_links::urls::PublicLinkUrl::parse(url.trim())
    } else {
        let parsed =
            rtk_links::urls::OpenUrl::parse(url.trim()).map_err(|_| SurfaceError::Malformed)?;
        rtk_links::urls::PublicLinkUrl::parse(parsed.destination().url())
    }
    .map_err(|_| SurfaceError::Malformed)?;
    let mut uploads = Vec::new();
    let mut upload = |bytes: Zeroizing<Vec<u8>>| {
        let id = crate::transfer::transfer_id();
        uploads.push(crate::transfer::Upload {
            id,
            source: crate::transfer::Source::Bytes(bytes),
        });
        id
    };
    let credential_transfer = upload(Zeroizing::new(url.trim().as_bytes().to_vec()));
    let passphrase_transfer = match passphrase_file {
        None => None,
        Some(path) => {
            let mut bytes = read_secret_value_with_capacity(Some(path), Some(4096))?;
            while bytes
                .last()
                .is_some_and(|byte| matches!(byte, b'\r' | b'\n'))
            {
                bytes.pop();
            }
            Some(upload(Zeroizing::new(bytes.to_vec())))
        }
    };
    let link = JoinLinkInput {
        link: public.id(),
        credential_transfer,
        passphrase_transfer,
    };
    Ok((link, uploads))
}

/// Say in `invocation`, a `join`, that the caller agreed to the notice about a partner's link.
fn accept_disclosure(invocation: &mut Invocation) -> bool {
    let Ok(mut join) = serde_json::from_slice::<JoinRequest>(&invocation.arguments) else {
        return false;
    };
    join.accept_disclosure = true;
    serde_json::to_vec(&join)
        .map(|arguments| invocation.arguments = arguments)
        .is_ok()
}

fn confirm_join() -> bool {
    use std::io::BufRead;
    eprintln!("Send the join request? Type yes to continue.");
    let mut answer = String::new();
    io::stdin().lock().take(16).read_line(&mut answer).is_ok()
        && answer.trim().eq_ignore_ascii_case("yes")
}

/// `rtk join <URL>` (§13.5).
fn join_link_invocation(
    url: &str,
    passphrase_file: Option<&Path>,
) -> Result<Invocation, SurfaceError> {
    let (link, uploads) = redeemed_link(url, passphrase_file, true)?;
    let request = JoinRequest {
        space: None,
        link: Some(link),
        note: String::new(),
        accept_disclosure: false,
        introduction: None,
    };
    let mut invocation = Invocation::new(
        OperationId::Join,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.uploads = uploads;
    Ok(invocation)
}

const PASTE_UNFINISHED: &str = "The content may remain encrypted on the server until it expires. This command gave nobody a link. Running rtk paste again creates a new paste.";

/// Only this invocation can repeat the same intent, including its expiry,
/// upload IDs and any generated passphrase (§13.10).
async fn send_paste(
    client: &mut SurfaceClient,
    invocation: &Invocation,
    timeout: Duration,
    shared: Option<&(PathBuf, Option<crate::session::Agent<'_>>)>,
) -> Result<Vec<u8>, SurfaceError> {
    for attempt in 0..3 {
        if attempt != 0 {
            for upload in &invocation.uploads {
                crate::transfer::discard(client, upload.id, timeout).await;
            }
            eprintln!("Waiting for the server to finish this paste…");
            tokio::time::sleep(Duration::from_secs(2)).await;
            // A restarted shared daemon gives this caller a new transfer namespace.
            // Never change an explicitly configured client into an owner session.
            if let Some((state, agent)) = shared {
                let reconnect = async {
                    loop {
                        match crate::session::connect(state, *agent, None).await {
                            Ok((next, _)) => return Ok(next),
                            Err(SurfaceError::NoDaemon) => {
                                tokio::time::sleep(Duration::from_millis(200)).await
                            }
                            Err(error) => return Err(error),
                        }
                    }
                };
                *client = tokio::time::timeout(Duration::from_secs(15), reconnect)
                    .await
                    .map_err(|_| SurfaceError::TimedOut)??;
            }
            for upload in &invocation.uploads {
                if let Err(outcome) = crate::transfer::upload(client, upload, timeout).await {
                    return serde_json::to_vec(&reported(
                        OperationId::Paste,
                        outcome,
                        Some(PASTE_UNFINISHED),
                    ))
                    .map_err(|_| SurfaceError::Malformed);
                }
            }
        }
        let response = client
            .call(OperationId::Paste.spec(), &invocation.arguments, timeout)
            .await;
        match &response {
            Err(SurfaceError::TimedOut) => {}
            Ok(body) => {
                let mut value: Value =
                    serde_json::from_slice(body).map_err(|_| SurfaceError::OutcomeUnknown)?;
                if value["reply"]["outcome"] == Outcome::TimedOut.to_string() {
                    continue;
                }
                if attempt != 0 && value["reply"]["status"] == "reported" {
                    let reason = value["reply"]["reason"].as_str().unwrap_or_default();
                    value["reply"]["reason"] = format!("{reason} {PASTE_UNFINISHED}").into();
                    return serde_json::to_vec(&value).map_err(|_| SurfaceError::Malformed);
                }
                return response;
            }
            _ => return response,
        }
    }
    Err(SurfaceError::TimedOut)
}

/// `rtk paste [--once] [--passphrase] [--expire 1d] < file` (§13.10).
fn paste_invocation(args: &PasteArgs) -> Result<Invocation, SurfaceError> {
    use std::io::Read;
    let lifetime = crate::link::parse_expiry(&args.expire).ok_or(SurfaceError::Malformed)?;
    let mut content = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(PASTE_LIMIT as u64 + 1)
        .read_to_end(&mut content)
        .map_err(|_| SurfaceError::Malformed)?;
    if content.is_empty() {
        return Err(SurfaceError::Malformed);
    }
    if content.len() > PASTE_LIMIT {
        return Err(SurfaceError::BoundViolated(rtk_types::Param::BundleMaxSize));
    }
    let media_type = if std::str::from_utf8(&content).is_ok() {
        "text/plain"
    } else {
        "application/octet-stream"
    };
    let body_id = crate::transfer::transfer_id();
    let mut uploads = vec![crate::transfer::Upload {
        id: body_id,
        source: crate::transfer::Source::Bytes(content),
    }];
    let mut passphrase = None;
    let mut passphrase_transfer = None;
    if args.passphrase {
        let generated = crate::link::generate_passphrase()?;
        let id = crate::transfer::transfer_id();
        uploads.push(crate::transfer::Upload {
            id,
            source: crate::transfer::Source::Bytes(Zeroizing::new(
                generated.expose_secret().as_bytes().to_vec(),
            )),
        });
        passphrase_transfer = Some(id);
        passphrase = Some(generated);
    }
    let request = PasteRequest {
        passphrase_transfer,
        content: AttachmentInput {
            expires_after: None,
            expires_at: None,
            name: args.name.clone(),
            media_type: media_type.to_owned(),
            source: AttachmentSource::Staged { upload: body_id },
        },
        once: args.once,
        expiry: rtk_env::SystemClock.now().saturating_add(lifetime),
        passphrase_proposal: None,
    };
    let mut invocation = Invocation::new(
        OperationId::Paste,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.uploads = uploads;
    invocation.passphrase = passphrase;
    Ok(invocation)
}

/// The most content of one deposit: its ciphertext has to fit one broker frame.
const MAX_DEPOSIT: usize = 690 * 1024;

/// `rtk link post URL < content` (§13.5).
fn link_post_invocation(args: &LinkPostArgs) -> Result<Invocation, SurfaceError> {
    let Some(url) = &args.url else {
        return Ok(Invocation::new(
            OperationId::LinkPost,
            json_arguments(args.args.as_deref())?,
        ));
    };
    rtk_links::urls::OpenUrl::parse(url).map_err(|_| SurfaceError::Malformed)?;
    let passphrase = args
        .passphrase_file
        .as_deref()
        .map(|file| -> Result<_, SurfaceError> {
            let mut bytes = read_secret_value_with_capacity(Some(file), Some(4096))?;
            let end = bytes.trim_ascii_end().len();
            bytes.truncate(end);
            Ok(bytes)
        })
        .transpose()?;
    // Sized once, so that no smaller copy of a secret stays behind.
    let mut content = Zeroizing::new(Vec::with_capacity(MAX_DEPOSIT + 1));
    io::Read::read_to_end(
        &mut io::Read::take(io::stdin(), MAX_DEPOSIT as u64 + 1),
        &mut content,
    )
    .map_err(|_| SurfaceError::Malformed)?;
    if content.is_empty() || content.len() > MAX_DEPOSIT {
        return Err(SurfaceError::Malformed);
    }
    let mut invocation = Invocation::new(OperationId::LinkPost, b"{}".to_vec());
    invocation.deposit = Some(crate::Deposit {
        url: url.clone(),
        passphrase,
        content,
    });
    Ok(invocation)
}

/// Open the box, seal the deposit to its receiver and hand the daemon the ciphertext, with the
/// box's URL and passphrase as private transfers.
async fn seal_deposit(
    invocation: &mut Invocation,
    deposit: crate::Deposit,
    state_dir: Option<&Path>,
) -> Result<(), NativeRefusal> {
    let malformed = |what: &str| (Outcome::Malformed, what.to_owned());
    let passphrase = deposit
        .passphrase
        .as_ref()
        .map(|bytes| std::str::from_utf8(bytes).map(|text| text.to_owned()))
        .transpose()
        .map_err(|_| malformed("link passphrase"))?
        .map(rtk_crypto::Passphrase::new);
    let (opened, resolved) = native_open(
        NativeOpen {
            url: rtk_links::urls::OpenUrl::parse(&deposit.url)
                .map_err(|error| (error.outcome(), "link URL".to_owned()))?,
            redeem: false,
            passphrase,
        },
        state_dir,
    )
    .await?;
    let descriptor = rtk_links::dropbox::OpenedDropBox::from_verified(opened).map_err(|_| {
        (
            Outcome::TargetMismatch,
            "the link is no drop box".to_owned(),
        )
    })?;
    let ciphertext = descriptor
        .seal(&deposit.content)
        .map_err(|error| (error.outcome(), "deposit".to_owned()))?;
    let mut stage = |bytes: Zeroizing<Vec<u8>>| {
        let id = crate::transfer::transfer_id();
        invocation.uploads.push(crate::transfer::Upload {
            id,
            source: crate::transfer::Source::Bytes(bytes),
        });
        id
    };
    let mut key = [0; 16];
    rand_core::OsRng.fill_bytes(&mut key);
    let request = LinkPostRequest {
        credential_transfer: Some(stage(Zeroizing::new(resolved.as_bytes().to_vec()))),
        passphrase_transfer: deposit.passphrase.map(stage),
        link: descriptor.provenance.statement.link,
        ciphertext,
        idempotency_key: RequestId::from_bytes(key),
    };
    invocation.arguments = serde_json::to_vec(&request).map_err(|_| malformed("deposit"))?;
    Ok(())
}

fn open_invocation(args: &OpenArgs, operation: OperationId) -> Result<Invocation, SurfaceError> {
    let parsed = match rtk_links::urls::OpenUrl::parse(&args.url) {
        Ok(parsed) => parsed,
        Err(_) if !args.redeem && args.passphrase_file.is_none() && !args.passphrase_stdin => {
            let destination = Destination::parse(&args.url).map_err(|_| SurfaceError::Malformed)?;
            let parsed = url::Url::parse(destination.url()).map_err(|_| SurfaceError::Malformed)?;
            if destination.protocol() != Protocol::Https
                || parsed.query().is_some()
                || !(rtk_links::urls::PublicLinkUrl::parse(&args.url).is_ok()
                    || parsed.path() == "/r")
            {
                return Err(SurfaceError::Malformed);
            }
            let mut invocation = Invocation::new(operation, b"{}".to_vec());
            invocation.native_public_open = Some(destination);
            return Ok(invocation);
        }
        Err(_) => return Err(SurfaceError::Malformed),
    };
    let mut invocation = Invocation::new(operation, b"{}".to_vec());
    let passphrase = if args.passphrase_file.is_some() || args.passphrase_stdin {
        let mut bytes =
            read_secret_value_with_capacity(args.passphrase_file.as_deref(), Some(4096))?;
        while bytes
            .last()
            .is_some_and(|byte| matches!(byte, b'\r' | b'\n'))
        {
            bytes.pop();
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| SurfaceError::Malformed)?;
        Some(rtk_crypto::Passphrase::new(text.to_owned()))
    } else {
        None
    };
    invocation.native_open = Some(NativeOpen {
        url: parsed,
        redeem: args.redeem,
        passphrase,
    });
    Ok(invocation)
}

fn load_native_kt_trust(state_dir: Option<&Path>) -> Result<rtk_sdk::KtTrust, Outcome> {
    let path = std::env::var_os("RTK_KT_TRUST")
        .map(PathBuf::from)
        .or_else(|| state_dir.map(|dir| dir.join("kt-trust.rce")))
        .unwrap_or_else(|| crate::default_state_dir().join("kt-trust.rce"));
    read_trust_bundle(&path)
}

/// The user install's service in `state` (PRD §17.5): registered and started once the daemon has
/// put the verified executable in place, or removed with it.
async fn install_service(state: &Path, remove: bool) -> Value {
    let done = async {
        let service = rtkd_core::user_service::UserService::new(state)?;
        if remove {
            service.remove().await
        } else {
            service.register()?;
            service.start().await
        }
    };
    match done.await {
        Ok(()) => installed_response(),
        Err(error) => refused_install(&error),
    }
}

/// Fetch and check the released programs of a user install, and say on standard error what was
/// checked (PRD §7.8, §20.1).
async fn install_programs(state: &Path) -> rtkd_core::Result<()> {
    let verified = rtkd_core::user_service::install(state).await?;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    for (program, release) in &verified {
        eprintln!("{program}: {}", release.describe(now));
    }
    if verified.is_empty() {
        eprintln!(
            "The programs are in place and still are the releases that were checked when they came. `rtkd release-update` brings newer ones."
        );
    }
    Ok(())
}

fn installed_response() -> Value {
    ops::Install::response(Reply::Completed { result: Empty {} })
        .ok()
        .and_then(|response| serde_json::to_value(response).ok())
        .unwrap_or_else(|| {
            reported(
                OperationId::Install,
                Outcome::Failed,
                Some("installation response"),
            )
        })
}

fn refused_install(error: &rtkd_core::Error) -> Value {
    // The error's own text begins with its outcome.
    let text = error.to_string();
    let outcome = error.outcome();
    let reason = text
        .strip_prefix(&format!("{outcome}: "))
        .unwrap_or(&text)
        .to_owned();
    reported(OperationId::Install, outcome, Some(&reason))
}

/// How this account operates a service of the system install (§17.5).
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
use rtkd_core::service::Access;
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
struct Access {
    socket: PathBuf,
    server_uid: u32,
    custodian_uid: u32,
    authorization: Zeroizing<String>,
}
fn installed_service(name: &str) -> rtkd_core::Result<Access> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    {
        Access::load(rtkd_core::service::Service::parse(name)?)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        let _ = name;
        Err(rtkd_core::Error::refused(
            Outcome::CapabilityAbsent,
            "system service installation on this platform",
        ))
    }
}

/// The first `rtk install --system` is the native installer in `rtkd`, run here by the same user
/// with the same options: root installs, anyone else is refused before anything changes.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
async fn install_system(options: &[std::ffi::OsString]) -> Value {
    // This file and the `rtkd` beside it are where the operator's agents may write. Once root has
    // an executable of its own, root runs that one.
    if let Some(own) = rtkd_core::service::own_installer() {
        let own = own.display();
        let reason = if cfg!(windows) {
            format!(
                "already installed: upgrade or remove it in an elevated command prompt with `\"{own}\" install --system …`, which only administrators can change"
            )
        } else {
            format!(
                "already installed: upgrade or remove it with `sudo {own} install --system …`, which only root can change"
            )
        };
        return reported(OperationId::Install, Outcome::PolicyDenied, Some(&reason));
    }
    let run = tokio::process::Command::new(crate::daemon_binary())
        .envs(rtk_env::log::child_env())
        .args(["install", "--system"])
        .args(options)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .await;
    let Ok(output) = run else {
        return reported(
            OperationId::Install,
            Outcome::TargetUnavailable,
            Some("rtkd is not beside this command"),
        );
    };
    let diagnostics = String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        // What this installation does not keep apart, and why.
        eprint!("{diagnostics}");
        return ops::Install::response(Reply::Completed { result: Empty {} })
            .ok()
            .and_then(|response| serde_json::to_value(response).ok())
            .unwrap_or_else(|| {
                reported(
                    OperationId::Install,
                    Outcome::Failed,
                    Some("installation response"),
                )
            });
    }
    // The installer ends with `outcome: reason`; anything a system tool said comes before it.
    let last = diagnostics.trim_end().lines().last().unwrap_or_default();
    match last.split_once(": ") {
        Some((outcome, reason)) if outcome.parse::<Outcome>().is_ok() => {
            if let Some((before, _)) = diagnostics.trim_end().rsplit_once('\n') {
                eprintln!("{before}");
            }
            reported(
                OperationId::Install,
                outcome.parse().unwrap_or(Outcome::Failed),
                Some(reason),
            )
        }
        _ => {
            eprint!("{diagnostics}");
            reported(OperationId::Install, Outcome::Failed, Some("installer"))
        }
    }
}

fn install_native_kt_trust(state: &Path, source: &Path) -> Result<(), Outcome> {
    let pins = read_trust_bundle(source).map_err(|error| match error {
        Outcome::PolicyInputStale => Outcome::TargetUnavailable,
        other => other,
    })?;
    // Only a connection file, whose reader is told so, pins a log without independent witnesses.
    pins.witnesses
        .validate_pins()
        .map_err(|_| Outcome::PolicyDenied)?;
    let bytes = rtk_codec::to_vec(&pins).map_err(|_| Outcome::Malformed)?;
    rtk_ipc::ensure_secure_socket_dir(state).map_err(|_| Outcome::Failed)?;
    let path = state.join("kt-trust.rce");
    let mut pending = tempfile::NamedTempFile::new_in(state).map_err(|_| Outcome::Failed)?;
    pending.write_all(&bytes).map_err(|_| Outcome::Failed)?;
    pending.as_file().sync_all().map_err(|_| Outcome::Failed)?;
    match pending.persist_noclobber(&path) {
        Ok(_) => {}
        Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
            if !std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_file() && m.len() == bytes.len() as u64)
                || std::fs::read(path).map_err(|_| Outcome::Failed)? != bytes
            {
                return Err(Outcome::PolicyDenied);
            }
        }
        Err(_) => return Err(Outcome::Failed),
    }
    #[cfg(unix)]
    std::fs::File::open(state)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Outcome::OutcomeUnknown { reason: None })?;
    Ok(())
}

fn native_network(url: &rtk_links::urls::OpenUrl, state: &Path) -> Result<Network, Outcome> {
    let pinned =
        Destination::parse(url.fragment.origin().as_str()).map_err(|error| error.outcome())?;
    native_public_network(url.destination().clone(), pinned, state)
}
fn native_public_network(
    destination: Destination,
    pinned: Destination,
    state: &Path,
) -> Result<Network, Outcome> {
    let mut policy = NetworkPolicy::default();
    policy.allowed_origins.insert(pinned.origin().clone());
    policy.allowed_origins.insert(destination.origin().clone());
    policy
        .allowed_ports
        .insert((Protocol::Https, pinned.port()));
    policy
        .allowed_ports
        .insert((Protocol::Https, destination.port()));
    let roots = match std::fs::read(state.join("remote-broker.rce")) {
        Ok(bytes) if bytes.len() <= 128 * 1024 => {
            let provision: rtkd_core::endpoint::RemoteBrokerProvision =
                rtk_codec::from_slice(&bytes).map_err(|_| Outcome::Malformed)?;
            let https = provision.endpoint.replacen("wss://", "https://", 1);
            let provisioned = Destination::parse(&https).map_err(|error| error.outcome())?;
            if provisioned.origin() != pinned.origin() {
                return Err(Outcome::PolicyDenied);
            }
            if !provision.addresses.is_empty() {
                policy
                    .internal_destinations
                    .push(rtk_net::InternalDestination {
                        origin: pinned.origin().clone(),
                        addresses: provision.addresses.into_iter().collect(),
                    });
            }
            if provision.ca.is_empty() {
                rtk_net::tls::TrustRoots::Public
            } else {
                rtk_net::tls::TrustRoots::Private(vec![provision.ca.into()])
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => rtk_net::tls::TrustRoots::Public,
        Ok(_) | Err(_) => return Err(Outcome::Malformed),
    };
    let dns = rtk_net::SystemDns::new().map_err(|error| error.outcome())?;
    let tls = rtk_net::tls::ClientTls::new(roots, None, None, Arc::new(rtk_env::SystemClock))
        .map_err(|error| error.outcome())?;
    Ok(Network::new(policy, Arc::new(dns), tls))
}

async fn native_kt_lookup(
    fetcher: &rtk_sdk::public_fetch::PublicFetcher,
    origin: &rtk_net::Origin,
    creator: PrincipalId,
) -> Result<LookupResponse, (Outcome, String)> {
    let destination = Destination::parse(&format!("{}/v1/kt/lookup", origin.as_str()))
        .map_err(|error| (error.outcome(), "KT lookup destination".to_owned()))?;
    let body = rtk_codec::to_vec(&LookupIdentifier::Principal(creator)).map_err(|_| {
        (
            Outcome::OutcomeUnknown { reason: None },
            "KT lookup encoding".to_owned(),
        )
    })?;
    let response = fetcher
        .send(
            HttpRequest::new(http::Method::POST, destination, Zeroizing::new(body)),
            Limits::default(),
            |notice| {
                eprintln!("{}", notice.text());
                Ok(notice.displayed())
            },
        )
        .await
        .map_err(|error| (error.outcome(), "KT lookup".to_owned()))?
        .response;
    if response.status != http::StatusCode::OK {
        return Err((
            if response.status == http::StatusCode::NOT_FOUND {
                Outcome::NotFound
            } else {
                Outcome::TargetUnavailable
            },
            "KT lookup response".to_owned(),
        ));
    }
    rtk_codec::from_slice(&response.body).map_err(|_| {
        (
            Outcome::OutcomeUnknown { reason: None },
            "KT lookup proof".to_owned(),
        )
    })
}

async fn native_kt_checkpoint(
    fetcher: &rtk_sdk::public_fetch::PublicFetcher,
    origin: &rtk_net::Origin,
) -> Result<CheckpointNote, (Outcome, String)> {
    let destination = Destination::parse(&format!("{}/v1/kt/checkpoint", origin.as_str()))
        .map_err(|error| (error.outcome(), "KT checkpoint destination".to_owned()))?;
    let response = fetcher
        .send(
            HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new())),
            Limits::default(),
            |notice| {
                eprintln!("{}", notice.text());
                Ok(notice.displayed())
            },
        )
        .await
        .map_err(|error| (error.outcome(), "KT checkpoint".to_owned()))?
        .response;
    if response.status != http::StatusCode::OK {
        return Err((
            Outcome::PolicyInputStale,
            "KT checkpoint unavailable".to_owned(),
        ));
    }
    CheckpointNote::try_from(response.body.to_vec()).map_err(|_| {
        (
            Outcome::OutcomeUnknown { reason: None },
            "KT checkpoint proof".to_owned(),
        )
    })
}

/// Why a link was not opened, and after how long trying again may help.
struct NativeRefusal {
    outcome: Outcome,
    reason: String,
    retry_after: Option<rtk_types::DurationMs>,
}
impl NativeRefusal {
    fn emit(self, operation: OperationId, json_mode: bool) -> i32 {
        let mut value = reported(operation, self.outcome, Some(&self.reason));
        value["reply"]["retry_after"] = serde_json::json!(self.retry_after);
        emit_line(render(&value, json_mode));
        response_exit_code(&value)
    }
}
impl From<(Outcome, String)> for NativeRefusal {
    fn from((outcome, reason): (Outcome, String)) -> Self {
        Self {
            outcome,
            reason,
            retry_after: None,
        }
    }
}

async fn native_open(
    native: NativeOpen,
    state_dir: Option<&Path>,
) -> Result<(rtk_links::linkbox::OpenedBox, Zeroizing<String>), NativeRefusal> {
    let state = state_dir
        .map(Path::to_owned)
        .unwrap_or_else(crate::default_state_dir);
    let trust = load_native_kt_trust(Some(&state))
        .map_err(|outcome| (outcome, "KT trust anchors".to_owned()))?;
    let network = native_network(&native.url, &state)
        .map_err(|outcome| (outcome, "native link network".to_owned()))?;
    let fetcher = rtk_sdk::public_fetch::PublicFetcher::new(
        network.clone(),
        state.clone(),
        Arc::new(rtk_env::SystemClock),
    )
    .map_err(|error| (error.outcome(), "native fetch configuration".to_owned()))?;
    let mut url = native.url;
    if url.verify_final_origin().is_err() {
        eprintln!("{}", rtk_net::fetch::DIRECT_FETCH_DISCLOSURE);
    }
    let fetch = &fetcher;
    let ciphertext = rtk_links::client::fetch_box_with(
        &network,
        &mut url,
        native.redeem,
        |request, limits| async move {
            fetch
                .send(request, limits, |notice| {
                    eprintln!("{}", notice.text());
                    Ok(notice.displayed())
                })
                .await
                .map(|result| result.response)
                .map_err(|error| rtk_links::Error::new(error.outcome(), "anonymous link fetch"))
        },
    )
    .await
    .map_err(|error| NativeRefusal {
        outcome: error.outcome(),
        reason: error
            .explanation()
            .unwrap_or_else(|| "link box fetch".to_owned()),
        retry_after: error.retry_after(),
    })?;
    let link = rtk_links::urls::PublicLinkUrl::parse(url.destination().url())
        .map_err(|error| (error.outcome(), "link public URL".to_owned()))?
        .id();
    // Pass on the already resolved target. A short alias may allow only one visit.
    let resolved = url
        .fragment
        .share(url.destination().url())
        .map_err(|error| (error.outcome(), "pinned link URL".to_owned()))?;
    let fragment = url.fragment;
    let origin = fragment.origin().clone();
    let compute =
        rtk_crypto::ComputePool::new(std::num::NonZeroUsize::MIN, std::num::NonZeroUsize::MIN)
            .map_err(|error| (error.outcome(), "native link compute pool".to_owned()))?;
    let passphrase = native.passphrase;
    let unverified = compute
        .submit(move || rtk_links::linkbox::decrypt(&ciphertext, &fragment, passphrase.as_ref()))
        .map_err(|error| (error.outcome(), "link box decrypt".to_owned()))?
        .await
        .map_err(|error| (error.outcome(), "link box decrypt".to_owned()))?
        .map_err(|error| (error.outcome(), "link box decrypt".to_owned()))?;
    let (creator, _) = unverified.creator_hint();
    let lookup = native_kt_lookup(&fetcher, &origin, creator).await?;
    let checkpoint = native_kt_checkpoint(&fetcher, &origin).await?;
    if checkpoint.head().origin != trust.origin {
        return Err((Outcome::PolicyInputStale, "KT origin mismatch".to_owned()).into());
    }
    let now = rtk_env::SystemClock.now();
    let opened = compute
        .submit(move || {
            let freshness = rtk_kt::evaluate_freshness(
                &checkpoint,
                None,
                &[],
                &trust.witnesses,
                now,
                rtk_types::defaults::KT_MAX_STALENESS,
                &trust.origin,
                &trust.log_key,
            )?;
            unverified.verify_online(&freshness, &lookup, trust.vrf, link, now)
        })
        .map_err(|error| (error.outcome(), "link provenance".to_owned()))?
        .await
        .map_err(|error| (error.outcome(), "link provenance".to_owned()))?
        .map_err(|error| (error.outcome(), "link provenance".to_owned()))?;
    Ok((opened, resolved))
}

fn emit_native_open(
    operation: OperationId,
    opened: rtk_links::linkbox::OpenedBox,
    json_mode: bool,
) -> i32 {
    let snapshot = (opened.provenance.statement.view_kind
        == Some(rtk_links::linkbox::ViewKind::Snapshot))
    .then(|| rtk_links::snapshot::Snapshot::decode(&opened.content).ok())
    .flatten();
    if json_mode {
        let value = serde_json::json!({
            "operation": operation,
            "schema": "cli.json.native-link-box/1",
            "capability": match opened.provenance.statement.level {
                rtk_types::LinkLevel::L2 => "link.l2",
                _ => "link.l1",
            },
            "reply": {
                "status": "completed",
                "outcome": null,
                "result": {
                    "content": opened.content.as_slice(),
                    "skipped": snapshot.as_ref().map(|value| value.skipped.len()),
                    "provenance": opened.provenance,
                },
                "proposal_id": null,
                "retry_after": null,
                "reason": null,
            }
        });
        emit_line(render(&value, true));
    } else {
        let mut stdout = io::stdout().lock();
        let rendered = snapshot.as_ref().map(render_snapshot);
        let content = rendered.as_deref().unwrap_or(&opened.content);
        if let Err(error) = stdout.write_all(content).and_then(|()| stdout.flush()) {
            eprintln!("Cannot write opened content: {error}");
            return rtk_api::outcomes::exit_code(&Outcome::Failed) as i32;
        }
    }
    0
}

/// A snapshot for a person: each message's author and the delegate that wrote it, time and text, and its attachments by name.
/// Control characters in message content are replaced so a snapshot cannot drive the terminal.
fn render_snapshot(snapshot: &rtk_links::snapshot::Snapshot) -> Vec<u8> {
    fn plain(text: &str) -> String {
        text.chars()
            .map(|ch| {
                if ch.is_control() && ch != '\n' && ch != '\t' {
                    '\u{fffd}'
                } else {
                    ch
                }
            })
            .collect()
    }
    let mut out = String::new();
    for message in &snapshot.messages {
        out.push_str(&message.author.to_string());
        if let Some(delegate) = &message.on_behalf_of {
            out.push_str(&format!(" (link creator names delegate {delegate})"));
        } else {
            out.push_str(" (delegate attribution unknown)");
        }
        out.push_str(&format!(" at {:?}\n", message.at));
        match &message.payload {
            rtk_proto::Payload::Text(text) => {
                out.push_str(&plain(&text.text));
                out.push('\n');
            }
            _ => out.push_str("[not a text message]\n"),
        }
        for attachment in &message.attachments {
            out.push_str(&format!(
                "[attachment {} ({}, {} bytes)]\n",
                plain(&attachment.name),
                plain(&attachment.media_type),
                attachment.size
            ));
        }
        out.push('\n');
    }
    if !snapshot.skipped.is_empty() {
        out.push_str(&format!(
            "{} message(s) not included: their authors do not allow a snapshot\n",
            snapshot.skipped.len()
        ));
    }
    out.into_bytes()
}

/// `secret put --webhook-secret`: the value is made in this process, streamed to the custodian like
/// any import, and shown when the custodian has it. Nothing can show it again.
fn webhook_secret_invocation(mut request: SecretPutRequest) -> Result<Invocation, SurfaceError> {
    if request.metadata.kind != rtk_types::SecretKind::MacKey
        || request.metadata.origin != rtk_proto::IngestOrigin::Import
        || request.metadata.value_len != 0
        || request.generate.is_some()
        || request.exchange.is_some()
        || request.mint.is_some()
    {
        return Err(SurfaceError::Malformed);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, key.as_mut());
    // Assembled here so that no secret-shaped text is in the source.
    let mut text = Zeroizing::new(["whs", "ec_"].concat());
    text.push_str(&Zeroizing::new(data_encoding::BASE64.encode(key.as_ref())));
    request.metadata.value_len = text.len() as u64;
    request.metadata.declared_entropy_bits = Some(256);
    request.source = SecretInputSource::Terminal;
    let mut invocation = Invocation::new(
        OperationId::SecretPut,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.secret_value = Some(Zeroizing::new(text.as_bytes().to_vec()));
    invocation.shown_once = Some(text);
    Ok(invocation)
}

fn secret_put_invocation(args: &SecretPutArgs) -> Result<Invocation, SurfaceError> {
    let metadata = json_arguments(args.metadata.as_deref())?;
    let raw: Value = serde_json::from_slice(&metadata).map_err(|_| SurfaceError::Malformed)?;
    use std::io::IsTerminal;
    let mut request: SecretPutRequest = if raw.get("metadata").is_some() {
        serde_json::from_value(raw).map_err(|_| SurfaceError::Malformed)?
    } else {
        serde_json::from_value(serde_json::json!({ "metadata": raw }))
            .map_err(|_| SurfaceError::Malformed)?
    };
    if args.at_custodian || request.source == SecretInputSource::Custodian {
        if args.webhook_secret || args.value_file.is_some() {
            return Err(SurfaceError::Malformed);
        }
        request.source = SecretInputSource::Custodian;
        return Ok(Invocation::new(
            OperationId::SecretPut,
            serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
        ));
    }
    if args.webhook_secret {
        return webhook_secret_invocation(request);
    }
    // A generated value is created inside the custodian (§7.11 "generate"), and a cloud provider's
    // token arrives there: nothing is read.
    if request.generate.is_some() || request.mint.is_some() {
        if request.metadata.value_len != 0 || args.value_file.is_some() {
            return Err(SurfaceError::Malformed);
        }
        return Ok(Invocation::new(
            OperationId::SecretPut,
            serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
        ));
    }
    request.source = if args.value_file.is_some() {
        SecretInputSource::File
    } else if io::stdin().is_terminal() {
        SecretInputSource::Terminal
    } else {
        SecretInputSource::Stdin
    };
    let expected_len =
        usize::try_from(request.metadata.value_len).map_err(|_| SurfaceError::Malformed)?;
    let mut value =
        read_secret_value_with_capacity(args.value_file.as_deref(), Some(expected_len))?;
    if args.passphrase {
        if request.metadata.value_len != value.len() as u64 {
            return Err(SurfaceError::Malformed);
        }
        if io::stdin().is_terminal() {
            eprintln!("Enter the passphrase of the key with echo off.");
        }
        let passphrase = crate::read_stdin_line(1024)?;
        // Sized once, so that no copy stays behind in memory that was given back.
        let mut wrapped =
            zeroize::Zeroizing::new(Vec::with_capacity(passphrase.len() + 1 + value.len()));
        wrapped.extend_from_slice(&passphrase);
        wrapped.push(b'\n');
        wrapped.extend_from_slice(&value);
        value = wrapped;
        request.metadata.value_len = value.len() as u64;
    }
    if request.metadata.value_len != value.len() as u64 {
        return Err(SurfaceError::Malformed);
    }
    let mut invocation = Invocation::new(
        OperationId::SecretPut,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.secret_value = Some(value);
    Ok(invocation)
}

/// `secret.restore` carries only the sealed backup; the backup's own key is read here and
/// streamed to the custodian's handoff, never sent to the daemon.
fn secret_restore_invocation(args: &SecretRestoreArgs) -> Result<Invocation, SurfaceError> {
    let backup = std::fs::read_to_string(&args.backup).map_err(|_| SurfaceError::Malformed)?;
    // The whole answer of `rtk secret backup --json` holds it too.
    let reply = serde_json::from_str::<Value>(&backup).ok();
    let sealed = reply
        .as_ref()
        .and_then(|reply| reply.pointer("/reply/result/backup")?.as_str())
        .unwrap_or(backup.trim());
    let request = serde_json::json!({ "backup": sealed });
    let seed = read_secret_value_with_capacity(Some(args.key_file.as_path()), Some(32))?;
    if seed.len() != 32 {
        return Err(SurfaceError::Malformed);
    }
    let mut invocation = Invocation::new(
        OperationId::SecretRestore,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.secret_value = Some(seed);
    Ok(invocation)
}

/// Convert the complete command grammar to one typed operation request.
pub fn invocation(command: Command) -> Result<Option<Invocation>, (OperationId, SurfaceError)> {
    let operation = match &command {
        Command::Completion(_)
        | Command::Rehearse(_)
        | Command::Connect(_)
        | Command::Operator { .. }
        | Command::Ext {
            command: ExtCommand::Provision(_),
        } => return Ok(None),
        _ => operation_hint(&command),
    };
    let result = match command {
        Command::Up(args) => {
            let bytes = args.args.map_or_else(
                || {
                    serde_json::to_vec(&UpRequest {
                        broker: args.broker,
                        display_name: args.display_name,
                    })
                    .map_err(|_| SurfaceError::Malformed)
                },
                |raw| json_arguments(Some(&raw)),
            );
            bytes.map(|bytes| Some(Invocation::new(OperationId::Up, bytes)))
        }
        Command::Install(args) => install_invocation(&args).map(Some),
        Command::Send(args) => send_invocation(&args).map(Some),
        Command::Ack(args) => generic(OperationId::Ack, &args).map(Some),
        Command::Claim { args, command } => {
            generic(operation, command.as_ref().map_or(&args, |c| c.request().1)).map(Some)
        }
        Command::Inbox { args, command } => {
            let args = command.as_ref().map_or(&args, |c| c.request().1);
            if args.args.is_some() {
                generic(operation, args).map(Some)
            } else {
                serde_json::to_vec(&InboxRequest {
                    page: PageRequest::default(),
                    wait: rtk_types::DurationMs::ZERO,
                    mentioned: false,
                    replied_to: false,
                })
                .map(|bytes| Some(Invocation::new(operation, bytes)))
                .map_err(|_| SurfaceError::Malformed)
            }
        }
        Command::Adapter { command } => match command {
            AdapterCommand::Status(args) => generic(OperationId::AdapterStatus, &args).map(Some),
            AdapterCommand::Hooks(args) => serde_json::to_vec(&args.request())
                .map(|bytes| Some(Invocation::new(OperationId::AdapterHooks, bytes)))
                .map_err(|_| SurfaceError::Malformed),
        },
        Command::Join {
            link:
                JoinLinkArgs {
                    url: Some(url),
                    passphrase_file,
                    ..
                },
            ..
        } => join_link_invocation(&url, passphrase_file.as_deref()).map(Some),
        Command::Join { args, command, .. } => {
            generic(operation, command.as_ref().map_or(&args, |c| c.request().1)).map(Some)
        }
        Command::Interrupt { args, command } => {
            generic(operation, command.as_ref().map_or(&args, |c| c.request().1)).map(Some)
        }
        Command::Request { command } => generic(operation, command.request().1).map(Some),
        Command::Thread { command } => generic(operation, command.request().1).map(Some),
        Command::Message { command } => generic(operation, command.request().1).map(Some),
        Command::Attachment { command } => generic(operation, command.request().1).map(Some),
        Command::Approval { command } => generic(operation, command.request().1).map(Some),
        Command::Proposal { command } => generic(operation, command.request().1).map(Some),
        Command::Subscription { command } => generic(operation, command.request().1).map(Some),
        Command::Mention { command } => generic(operation, command.request().1).map(Some),
        Command::Quorum { command } => generic(operation, command.request().1).map(Some),
        Command::Locator { command } => generic(operation, command.request().1).map(Some),
        Command::Wake { command } => generic(operation, command.request().1).map(Some),
        Command::Handling { command } => generic(operation, command.request().1).map(Some),
        Command::Safety { command } => generic(operation, command.request().1).map(Some),
        Command::Coordination { command } => generic(operation, command.request().1).map(Some),
        Command::Budget { command } => generic(operation, command.request().1).map(Some),
        Command::Progress { command } => generic(operation, command.request().1).map(Some),
        Command::Reaction { command } => generic(operation, command.request().1).map(Some),
        Command::Outbox { command } => generic(operation, command.request().1).map(Some),
        Command::Defect { command } => generic(operation, command.request().1).map(Some),
        Command::Ext {
            command: ExtCommand::Operation(command),
        } => generic(operation, command.request().1).map(Some),
        Command::Introduction { command } => generic(operation, command.request().1).map(Some),
        Command::Airlock { command } => generic(operation, command.request().1).map(Some),
        Command::Archive { command } => generic(operation, command.request().1).map(Some),
        Command::Backup { command } => backup_invocation(command).map(Some),
        Command::Handle { command } => generic(operation, command.request().1).map(Some),
        Command::Reputation { command } => generic(operation, command.request().1).map(Some),
        Command::Config { command } => generic(operation, command.request().1).map(Some),
        Command::Disclosure { command } => generic(operation, command.request().1).map(Some),
        Command::Admission { command } => generic(operation, command.request().1).map(Some),
        Command::Egress { command } => command.invocation().map(Some),
        Command::Delegate { command } => command.invocation().map(Some),
        Command::Blob { command } => generic(operation, command.request().1).map(Some),
        Command::Evidence(args) => generic(operation, &args).map(Some),
        Command::Summarize(args) => generic(operation, &args).map(Some),
        Command::Floor(args) => generic(operation, &args).map(Some),
        Command::WaitFor(args) => generic(operation, &args).map(Some),
        Command::Result(args) => generic(OperationId::Result, &args).map(Some),
        Command::Accept(args) => generic(OperationId::Accept, &args).map(Some),
        Command::Approve(args) => generic(OperationId::Approve, &args).map(Some),
        Command::Confirm(args) => match args.proposal {
            Some(proposal) => {
                let mut invocation = Invocation::new(OperationId::Confirm, Vec::new());
                invocation.decision = Some(if args.security_key {
                    crate::session::Decision::Touch {
                        proposal,
                        given: args
                            .proposal_file
                            .map(|path| {
                                let bytes = std::fs::read(path).ok()?;
                                rtkd_core::secret_confirmation::printed_proposal(&bytes)
                                    .ok()
                                    .map(Box::new)
                            })
                            .map(|read| read.ok_or((OperationId::Confirm, SurfaceError::Malformed)))
                            .transpose()?,
                        devices: args.key_device,
                        decline: args.decline,
                    }
                } else if args.decline && args.code.is_none() {
                    return Err((OperationId::Confirm, SurfaceError::Malformed));
                } else {
                    crate::session::Decision::Proposal {
                        proposal,
                        answer: rtkd_core::ceremony::ShellDecision {
                            code: args.code,
                            decline: args.decline,
                            key: None,
                            given: None,
                        },
                    }
                });
                Ok(Some(invocation))
            }
            None => generic(OperationId::Confirm, &JsonArgs { args: args.args }).map(Some),
        },
        Command::Reconcile(args) if args.args.is_none() => {
            security_question(&SecurityQuestion::OutcomeUnknown { space: None }).map(Some)
        }
        Command::Reconcile(args) => generic(OperationId::Reconcile, &args).map(Some),
        Command::Explain(args) => explain_invocation(&args).map(Some),
        Command::Security(args) => security_invocation(&args).map(Some),
        Command::Preflight(args) => preflight_invocation(&args).map(Some),
        Command::Availability { command } => generic(operation, command.request().1).map(Some),
        Command::Directory { command } => generic(operation, command.request().1).map(Some),
        Command::Space { command } => match command {
            SpaceCommand::Successors {
                space,
                name,
                quorum,
                follow,
                clear,
                offer,
                vote,
            } => {
                let offers = carried_files(&offer, "offer").map_err(|e| (operation, e))?;
                let votes = carried_files(&vote, "vote").map_err(|e| (operation, e))?;
                plain::<ops::SpaceSuccession>(&SuccessionRequest {
                    space,
                    name: (clear || !name.is_empty()).then_some(name),
                    quorum,
                    follow,
                    offers,
                    votes,
                    approve: false,
                })
            }
            SpaceCommand::ApproveSuccessor { space, offer } => {
                let offers = carried_files(&[offer], "offer").map_err(|e| (operation, e))?;
                plain::<ops::SpaceSuccession>(&SuccessionRequest {
                    space,
                    name: None,
                    quorum: None,
                    follow: false,
                    offers,
                    votes: Vec::new(),
                    approve: true,
                })
            }
            SpaceCommand::Create(args) => space_create_invocation(&args),
            SpaceCommand::Get(args) | SpaceCommand::Recovery(args) => {
                space_invocation(operation, &args)
            }
            SpaceCommand::Leave(args) => match &args.space.space {
                Some(space) => plain::<ops::SpaceLeave>(&SpaceLeaveRequest {
                    space: parse_id(space).map_err(|error| (operation, error))?,
                    leave_unadministered: args.unadministered,
                }),
                None => space_invocation(operation, &args.space),
            },
            SpaceCommand::Remove(args) => match (args.space, args.principal) {
                (Some(space), Some(principal)) => plain::<ops::SpaceRemove>(&RemoveRequest {
                    space,
                    principal,
                    device: args.device,
                    since: args.since,
                }),
                _ => generic(operation, &args.json),
            },
            SpaceCommand::Other(command) => generic(operation, command.request().1),
        }
        .map(Some),
        Command::Template { command } => generic(operation, command.request().1).map(Some),
        Command::Dm(args) => dm_invocation(&args).map(Some),
        Command::Invite(args) => invite_invocation(&args).map(Some),
        Command::Pair(args) => generic(OperationId::Pair, &args).map(Some),
        Command::Role { command } => generic(operation, command.request().1).map(Some),
        Command::Grant { command } => generic(operation, command.request().1).map(Some),
        Command::Authority { command } => generic(operation, command.request().1).map(Some),
        Command::Capability { command } => generic(operation, command.request().1).map(Some),
        Command::Consent { command } => match command {
            ConsentCommand::Reset { code } => Ok(Some(consent_step(
                operation,
                rtkd_core::consent::Step::Reset { code },
            ))),
            ConsentCommand::Review { code } => Ok(Some(consent_step(
                operation,
                rtkd_core::consent::Step::Review { code },
            ))),
            ConsentCommand::Block { principal } => Ok(Some(consent_step(
                operation,
                rtkd_core::consent::Step::Block { principal },
            ))),
            ConsentCommand::LiftThread {
                space,
                thread,
                code,
            } => Ok(Some(consent_step(
                operation,
                rtkd_core::consent::Step::LiftThread {
                    space,
                    thread,
                    code,
                },
            ))),
            ConsentCommand::Widen { space, to, code } => Ok(Some(consent_step(
                operation,
                rtkd_core::consent::Step::Widen {
                    space,
                    value: to.into(),
                    code,
                },
            ))),
            ConsentCommand::AllowPull {
                space,
                principal,
                code,
            } => Ok(Some(consent_step(
                operation,
                rtkd_core::consent::Step::AllowPull {
                    space,
                    sender: principal,
                    code,
                },
            ))),
            ConsentCommand::Operation(command) => generic(operation, command.request().1).map(Some),
        },
        Command::Controller { command } => generic(operation, command.request().1).map(Some),
        Command::Link { command } => match command {
            LinkCommand::Create(a) => link_create_invocation(&a),
            LinkCommand::Get(a) => match a.link {
                Some(link) => Ok(Invocation::new(
                    OperationId::LinkGet,
                    serde_json::json!({ "link": link }).to_string().into_bytes(),
                )),
                None => generic(OperationId::LinkGet, &JsonArgs { args: a.args }),
            },
            LinkCommand::List(a) => generic(OperationId::LinkList, &a),
            LinkCommand::Open(a) => open_invocation(
                &a,
                if a.redeem {
                    OperationId::LinkRedeem
                } else {
                    OperationId::LinkOpen
                },
            ),
            LinkCommand::Redeem(a) => generic(OperationId::LinkRedeem, &a),
            LinkCommand::Post(a) => link_post_invocation(&a),
            LinkCommand::Revoke(a) => match a.link {
                Some(link) => Ok(Invocation::new(
                    OperationId::LinkRevoke,
                    serde_json::json!({ "link": link, "remove_guests": a.remove_guests })
                        .to_string()
                        .into_bytes(),
                )),
                None => generic(OperationId::LinkRevoke, &JsonArgs { args: a.args }),
            },
        }
        .map(Some),
        Command::Open(args) => {
            if let Ok(locator) = rtk_sdk::parse_locator(&args.url) {
                if args.redeem || args.passphrase_file.is_some() || args.passphrase_stdin {
                    Err(SurfaceError::Malformed)
                } else {
                    let request = LocatorResolveRequest {
                        locator: Rce::new(&locator)
                            .map_err(|_| (OperationId::LocatorResolve, SurfaceError::Malformed))?,
                    };
                    serde_json::to_vec(&request)
                        .map(|bytes| Invocation::new(OperationId::LocatorResolve, bytes))
                        .map_err(|_| SurfaceError::Malformed)
                }
            } else {
                open_invocation(&args, operation)
            }
        }
        .map(Some),
        Command::Paste(args) => paste_invocation(&args).map(Some),
        Command::Locate(args) => generic(OperationId::Locate, &args).map(Some),
        Command::State { command } => generic(operation, command.request().1).map(Some),
        Command::Secret { command } => match command {
            SecretCommand::Put(a) => secret_put_invocation(&a),
            SecretCommand::List(a) => generic(OperationId::SecretList, &a),
            SecretCommand::Get(a) => generic(OperationId::SecretGet, &a),
            SecretCommand::Use(a) => generic(OperationId::SecretUse, &a),
            SecretCommand::Relay(a) => generic(OperationId::SecretRelay, &a),
            SecretCommand::Forward(a) => generic(OperationId::SecretForward, &a),
            SecretCommand::Reserve(a) => generic(OperationId::SecretReserve, &a),
            SecretCommand::Policy(a) => generic(OperationId::SecretPolicy, &a),
            SecretCommand::Retire(a) => generic(OperationId::SecretRetire, &a),
            SecretCommand::Revoke(a) => generic(OperationId::SecretRevoke, &a),
            SecretCommand::Reveal(a) => generic(OperationId::SecretReveal, &a),
            SecretCommand::Backup(a) => generic(OperationId::SecretBackup, &a),
            SecretCommand::Restore(a) => secret_restore_invocation(&a),
        }
        .map(Some),
        Command::Webhook { command } => generic(operation, command.request().1).map(Some),
        Command::Bridge { command } => command.invocation().map(Some),
        Command::Contact { command } => generic(operation, command.request().1).map(Some),
        Command::Notify { command } => generic(operation, command.request().1).map(|invocation| {
            if operation == OperationId::NotifyAdd
                && let Ok(rtk_api::Request::NotifyAdd(input)) =
                    operation.spec().decode_request(&invocation.arguments)
                && (input.mentions || input.replies)
            {
                eprintln!(
                    "The platform will learn about the events you selected. {}",
                    rtk_links::notify::DERIVED_EVENTS_NOTICE
                );
            }
            Some(invocation)
        }),
        Command::Gateway { command } => generic(operation, command.request().1).map(Some),
        Command::Call { command } => generic(operation, command.request().1).map(Some),
        Command::Bundle { command } => bundle_invocation(command).map(Some),
        Command::Notice { command } => generic(operation, command.request().1).map(Some),
        Command::Reminder { command } => generic(operation, command.request().1).map(Some),
        Command::Andon { args, command } => generic(
            operation,
            command
                .as_ref()
                .map_or(&args, |command| command.request().1),
        )
        .map(Some),
        Command::Burn(args) => generic(OperationId::Burn, &args).map(Some),
        Command::BurnOwnCopy(args) => generic(OperationId::BurnOwnCopy, &args).map(Some),
        Command::Checkpoint(args) => generic(OperationId::Checkpoint, &args).map(Some),
        Command::Computer { command } => crate::computer::begin(command).map(Some),
        Command::Enroll(args) => enroll_invocation(&args).map(Some),
        Command::Device { command: None } => {
            security_question(&SecurityQuestion::RecoveryLoss {}).map(Some)
        }
        Command::Device {
            command: Some(command),
        } => command.invocation().map(Some),
        Command::Key { command } => generic(operation, command.request().1).map(Some),
        Command::OrgRoot { command } => generic(operation, command.request().1).map(Some),
        Command::Custodian { command } => generic(operation, command.request().1).map(Some),
        Command::Recover(args) => generic(OperationId::Recover, &args).map(Some),
        Command::Report { args, command } => {
            generic(operation, command.as_ref().map_or(&args, |c| c.request().1)).map(Some)
        }
        Command::Doctor(args) => generic(OperationId::DaemonStatus, &args).map(Some),
        Command::Daemon { command } => match command {
            DaemonCommand::Run => return Ok(None),
            DaemonCommand::Start(a) => daemon_invocation(OperationId::DaemonStart, &a),
            DaemonCommand::Stop(a) => daemon_invocation(OperationId::DaemonStop, &a),
            DaemonCommand::Status(a) => generic(OperationId::DaemonStatus, &a),
        }
        .map(Some),
        Command::Run(args) => run_invocation(&args).map(Some),
        Command::Rehearse(_)
        | Command::Completion(_)
        | Command::Connect(_)
        | Command::Operator { .. }
        | Command::Ext {
            command: ExtCommand::Provision(_),
        } => unreachable!(),
    };
    result.map_err(|error| (operation, error))
}

fn operation_hint(command: &Command) -> OperationId {
    match command {
        Command::Up(_) => OperationId::Up,
        Command::Connect(_) | Command::Install(_) => OperationId::Install,
        Command::Send(_) => OperationId::MessageSend,
        Command::Ack(_) => OperationId::Ack,
        Command::Claim { command, .. } => command
            .as_ref()
            .map_or(OperationId::Claim, |c| c.request().0),
        Command::Inbox { command, .. } => command
            .as_ref()
            .map_or(OperationId::Inbox, |c| c.request().0),
        Command::Adapter { command } => match command {
            AdapterCommand::Status(_) => OperationId::AdapterStatus,
            AdapterCommand::Hooks(_) => OperationId::AdapterHooks,
        },
        Command::Join { command, .. } => command
            .as_ref()
            .map_or(OperationId::Join, |c| c.request().0),
        Command::Interrupt { command, .. } => command
            .as_ref()
            .map_or(OperationId::Interrupt, |c| c.request().0),
        Command::Request { command } => command.request().0,
        Command::Thread { command } => command.request().0,
        Command::Message { command } => command.request().0,
        Command::Attachment { command } => command.request().0,
        Command::Approval { command } => command.request().0,
        Command::Proposal { command } => command.request().0,
        Command::Subscription { command } => command.request().0,
        Command::Mention { command } => command.request().0,
        Command::Quorum { command } => command.request().0,
        Command::Locator { command } => command.request().0,
        Command::Wake { command } => command.request().0,
        Command::Handling { command } => command.request().0,
        Command::Safety { command } => command.request().0,
        Command::Coordination { command } => command.request().0,
        Command::Budget { command } => command.request().0,
        Command::Progress { command } => command.request().0,
        Command::Reaction { command } => command.request().0,
        Command::Outbox { command } => command.request().0,
        Command::Defect { command } => command.request().0,
        // A local act with no operation of its own, as below.
        Command::Operator { .. } => OperationId::Install,
        Command::Ext { command } => match command {
            // A local act with no operation of its own; its errors are reported as an install's.
            ExtCommand::Provision(_) => OperationId::ExtInstall,
            ExtCommand::Operation(command) => command.request().0,
        },
        Command::Introduction { command } => command.request().0,
        Command::Airlock { command } => command.request().0,
        Command::Archive { command } => command.request().0,
        Command::Backup { command } => match command {
            BackupCommand::Create { .. } => OperationId::BackupCreate,
            BackupCommand::Restore { .. } => OperationId::BackupRestore,
            BackupCommand::Read(_) => OperationId::BackupRead,
            BackupCommand::List { .. }
            | BackupCommand::Change { .. }
            | BackupCommand::Fetch { .. }
            | BackupCommand::Remove { .. } => OperationId::BackupManage,
        },
        Command::Handle { command } => command.request().0,
        Command::Reputation { command } => command.request().0,
        Command::Config { command } => command.request().0,
        Command::Disclosure { command } => command.request().0,
        Command::Admission { command } => command.request().0,
        Command::Egress { command } => command.operation(),
        Command::Delegate { command } => command.operation(),
        Command::Blob { command } => command.request().0,
        Command::Evidence(_) => OperationId::Evidence,
        Command::Summarize(_) => OperationId::Summarize,
        Command::Floor(_) => OperationId::Floor,
        Command::WaitFor(_) => OperationId::WaitFor,
        Command::Result(_) => OperationId::Result,
        Command::Accept(_) => OperationId::Accept,
        Command::Approve(_) => OperationId::Approve,
        Command::Confirm(_) => OperationId::Confirm,
        Command::Reconcile(_) => OperationId::Reconcile,
        Command::Security(_) => OperationId::SecurityAnswer,
        Command::Explain(_) => OperationId::Explain,
        Command::Preflight(_) => OperationId::Preflight,
        Command::Rehearse(_) => OperationId::Rehearse,
        Command::Availability { command } => command.request().0,
        Command::Directory { command } => command.request().0,
        Command::Space { command } => match command {
            SpaceCommand::Successors { .. } | SpaceCommand::ApproveSuccessor { .. } => {
                OperationId::SpaceSuccession
            }
            SpaceCommand::Create(args) if args.preview => OperationId::Preflight,
            SpaceCommand::Create(_) => OperationId::SpaceCreate,
            SpaceCommand::Remove(_) => OperationId::SpaceRemove,
            SpaceCommand::Get(_) => OperationId::SpaceGet,
            SpaceCommand::Leave(_) => OperationId::SpaceLeave,
            SpaceCommand::Recovery(_) => OperationId::SpaceRecovery,
            SpaceCommand::Other(command) => command.request().0,
        },
        Command::Template { command } => command.request().0,
        Command::Dm(_) => OperationId::Dm,
        Command::Invite(args) => invite_operation(args),
        Command::Pair(_) => OperationId::Pair,
        Command::Role { command } => command.request().0,
        Command::Grant { command } => command.request().0,
        Command::Authority { command } => command.request().0,
        Command::Capability { command } => command.request().0,
        Command::Consent { command } => command.operation(),
        Command::Controller { command } => command.request().0,
        Command::Link { command } => match command {
            LinkCommand::Create(_) => OperationId::LinkCreate,
            LinkCommand::Get(_) => OperationId::LinkGet,
            LinkCommand::List(_) => OperationId::LinkList,
            LinkCommand::Open(args) => {
                if args.redeem {
                    OperationId::LinkRedeem
                } else {
                    OperationId::LinkOpen
                }
            }
            LinkCommand::Redeem(_) => OperationId::LinkRedeem,
            LinkCommand::Post(_) => OperationId::LinkPost,
            LinkCommand::Revoke(_) => OperationId::LinkRevoke,
        },
        Command::Open(args) => {
            if rtk_sdk::parse_locator(&args.url).is_ok() {
                OperationId::LocatorResolve
            } else if args.redeem {
                OperationId::LinkRedeem
            } else {
                OperationId::LinkOpen
            }
        }
        Command::Paste(_) => OperationId::Paste,
        Command::Locate(_) => OperationId::Locate,
        Command::State { command } => command.request().0,
        Command::Secret { command } => match command {
            SecretCommand::Put(_) => OperationId::SecretPut,
            SecretCommand::List(_) => OperationId::SecretList,
            SecretCommand::Get(_) => OperationId::SecretGet,
            SecretCommand::Use(_) => OperationId::SecretUse,
            SecretCommand::Relay(_) => OperationId::SecretRelay,
            SecretCommand::Forward(_) => OperationId::SecretForward,
            SecretCommand::Reserve(_) => OperationId::SecretReserve,
            SecretCommand::Policy(_) => OperationId::SecretPolicy,
            SecretCommand::Retire(_) => OperationId::SecretRetire,
            SecretCommand::Revoke(_) => OperationId::SecretRevoke,
            SecretCommand::Reveal(_) => OperationId::SecretReveal,
            SecretCommand::Backup(_) => OperationId::SecretBackup,
            SecretCommand::Restore(_) => OperationId::SecretRestore,
        },
        Command::Webhook { command } => command.request().0,
        Command::Bridge { command } => command.operation(),
        Command::Contact { command } => command.request().0,
        Command::Notify { command } => command.request().0,
        Command::Gateway { command } => command.request().0,
        Command::Call { command } => command.request().0,
        Command::Bundle { command } => match command {
            BundleCommand::Export { .. } => OperationId::BundleExport,
            BundleCommand::Import { .. } => OperationId::BundleImport,
        },
        Command::Notice { command } => command.request().0,
        Command::Reminder { command } => command.request().0,
        Command::Andon { command, .. } => command
            .as_ref()
            .map_or(OperationId::Andon, |command| command.request().0),
        Command::Burn(_) => OperationId::Burn,
        Command::BurnOwnCopy(_) => OperationId::BurnOwnCopy,
        Command::Checkpoint(_) => OperationId::Checkpoint,
        Command::Enroll(_) | Command::Computer { .. } => OperationId::Enroll,
        Command::Device { command } => command
            .as_ref()
            .map_or(OperationId::SecurityAnswer, DeviceCommand::operation),
        Command::Key { command } => command.request().0,
        Command::OrgRoot { command } => command.request().0,
        Command::Custodian { command } => command.request().0,
        Command::Recover(_) => OperationId::Recover,
        Command::Report { command, .. } => command
            .as_ref()
            .map_or(OperationId::Report, |c| c.request().0),
        Command::Doctor(_) => OperationId::DaemonStatus,
        Command::Daemon { command } => match command {
            DaemonCommand::Run | DaemonCommand::Start(_) => OperationId::DaemonStart,
            DaemonCommand::Stop(_) => OperationId::DaemonStop,
            DaemonCommand::Status(_) => OperationId::DaemonStatus,
        },
        Command::Run(_) => OperationId::Run,
        Command::Completion(_) => unreachable!("completion is handled before operation lookup"),
    }
}

/// Rehearse §23.3 class decisions. NG-21 still needs native service and confinement receipts.
#[cfg(feature = "rehearse")]
fn rehearse_platform_classes(report: &mut rtk_harness::ScenarioResult) {
    use rtk_types::{ControllerSeparation, CustodianClass};
    use rtkd_core::platform::{
        AgentPlacement, ClassContext, ControllerLocation, Custody, HostProbe, InstallType,
        Platform, classify,
    };
    for os in [Platform::Linux, Platform::MacOs, Platform::Windows] {
        for (declared, detected) in [
            (InstallType::User, false),
            (InstallType::System, false),
            (InstallType::Container, false),
            (InstallType::System, true),
        ] {
            let mut host = HostProbe::unsupported(os);
            host.container_detected = detected;
            let install = if detected {
                InstallType::Container
            } else {
                declared
            };
            for remote in [false, true] {
                for mediated in [false, true] {
                    for separate in [false, true] {
                        let startup = classify(
                            &host,
                            ClassContext {
                                install: declared,
                                agent: if mediated {
                                    AgentPlacement::Mediated
                                } else {
                                    AgentPlacement::Unmediated
                                },
                                custody: if remote {
                                    Custody::RemoteUseApi
                                } else {
                                    Custody::Local
                                },
                                controller: if separate {
                                    ControllerLocation::SeparateDeviceOrService
                                } else {
                                    ControllerLocation::Reachable
                                },
                                ..Default::default()
                            },
                        );
                        let sc = if remote {
                            CustodianClass::Sc1
                        } else {
                            CustodianClass::Sc3
                        };
                        let x = if mediated {
                            EnforcementClass::X1
                        } else {
                            EnforcementClass::X0
                        };
                        let cc = if separate {
                            ControllerSeparation::Cc1
                        } else {
                            ControllerSeparation::Cc3
                        };
                        // §12.6 sets the S2 floor by custody and enforcement only.
                        let s2 = startup.require_s2();
                        let floor = if remote && mediated {
                            s2.is_ok()
                        } else {
                            s2.is_err_and(|e| e.outcome() == Outcome::UnsupportedForRecipient)
                        };
                        let absent = startup
                            .require_x2()
                            .is_err_and(|e| e.outcome() == Outcome::CapabilityAbsent);
                        report.record_check(
                            format!("{os:?} {declared:?} detected={detected} {sc:?} {x:?} {cc:?}"),
                            startup.tier_one
                                && startup.install == install
                                && startup.sc.class == sc
                                && startup.x.class == x
                                && startup.cc.class == cc
                                && absent
                                && floor,
                        );
                    }
                }
            }
        }
    }
}

#[cfg(feature = "rehearse")]
fn rehearsal_failure(report: &rtk_harness::ScenarioResult, seed: u64) -> String {
    let reason = if report.missing.is_empty() {
        "no rehearsed checks".into()
    } else {
        report.missing.join(", ")
    };
    format!("{} seed {}: {}", report.id, seed, reason)
}

#[cfg(feature = "rehearse")]
fn rehearse(args: &RehearseArgs, json_mode: bool) -> i32 {
    if args.backend != "sqlite" {
        let value = reported(
            OperationId::Rehearse,
            Outcome::CapabilityAbsent,
            Some("postgres rehearsal requires rtk-e2e"),
        );
        emit_line(render(&value, json_mode));
        return response_exit_code(&value);
    }
    let first = args.seed.unwrap_or(0);
    let seeds: Vec<_> = (0..u64::from(args.seeds))
        .map(|offset| first.wrapping_add(offset))
        .collect();
    let only = (args.scenario != "all").then_some(args.scenario.as_str());
    let runs = match rtk_harness::run_catalogue(&seeds, only) {
        Ok(runs) => runs,
        Err(error) => {
            let outcome = error.outcome();
            let reason = if outcome == Outcome::NotFound {
                "scenario"
            } else {
                "harness"
            };
            let value = reported(OperationId::Rehearse, outcome, Some(reason));
            emit_line(render(&value, json_mode));
            return response_exit_code(&value);
        }
    };
    let mut scenarios = Vec::new();
    let mut failures = Vec::new();
    let mut evidence = None;
    for rtk_harness::SeedRun { seed, results } in runs {
        let reports = match results {
            Ok(reports) => reports,
            Err(error) => {
                // Nothing of a run that stopped counts as passed.
                failures.push(format!("{} seed {seed} stopped: {error}", args.scenario));
                evidence = Some(EvidenceStatus::ImplementedUnproven);
                scenarios.extend(
                    rtk_harness::scenario_registry()
                        .iter()
                        .filter(|id| only.is_none_or(|only| only == **id))
                        .map(|id| rtk_api::dto::ScenarioResult {
                            scenario: (*id).to_owned(),
                            seed,
                            passed: false,
                            trace: None,
                            outcome: Some(Outcome::Failed),
                        }),
                );
                continue;
            }
        };
        for mut report in reports {
            if report.id == "H-RCH-4" {
                rehearse_platform_classes(&mut report);
            }
            if report.id == "H-SEC-10" {
                let accepts_metadata =
                    Cli::try_parse_from(["rtk", "secret", "put", "--metadata", "{}"]).is_ok();
                let denied = [
                    ["rtk", "secret", "put", "public-marker"],
                    ["rtk", "secret", "put", "--value=public-marker"],
                ]
                .into_iter()
                .all(|args| Cli::try_parse_from(args).is_err());
                report.record_check(
                    "CLI accepts metadata and rejects positional and named secret values".into(),
                    accepts_metadata && denied,
                );
            }
            evidence = Some(match evidence {
                None => report.evidence,
                Some(previous) => combine_evidence(previous, report.evidence),
            });
            let passed = report.coverage == rtk_harness::Coverage::Rehearsed
                && report.evidence == EvidenceStatus::Rehearsed
                && report.checks.iter().all(|(_, ok)| *ok)
                && !report.checks.is_empty();
            if !passed {
                failures.push(rehearsal_failure(&report, seed));
            }
            scenarios.push(rtk_api::dto::ScenarioResult {
                scenario: report.id,
                seed,
                passed,
                trace: None,
                outcome: (!passed).then_some(Outcome::Failed),
            });
        }
    }
    let passed = scenarios.iter().all(|scenario| scenario.passed);
    let result = RehearseResult {
        passed,
        scenarios,
        evidence: evidence.unwrap_or(EvidenceStatus::Unimplemented),
    };
    let response = if passed {
        ops::Rehearse::response(Reply::Completed { result })
    } else {
        ops::Rehearse::response(Reply::Reported {
            outcome: Outcome::Failed,
            result: Some(result),
            proposal_id: None,
            retry_after: None,
            reason: Some(format!(
                "rehearsal did not fully pass: {}",
                failures.join(" | ")
            )),
        })
    }
    .ok()
    .and_then(|response| serde_json::to_value(response).ok());
    match response {
        Some(value) => {
            emit_line(render(&value, json_mode));
            // Keep stdout a single schema-checked response for JSON consumers.
            let scope = "This result covers only the selected catalogue checks. The catalogue samples five SQLite fault schedules per seed. It omits the full takeover and restore matrix, PostgreSQL, live federation, native platform launches, R0/R1/R2 journeys through shipped services and confirmation through a pseudo-terminal. Separate runtime trace tests sample sequencing, claims, ledger reservations, burn, wake, private consent, claim authorization, cost bounds, register resolution, retries and activation recovery. H-LNK-7 checks bridge expiry. Coverage excludes controller objection windows, secret use policy, secret spend registers, reconciliation and remaining authorization, adapter and bridge transitions. See rtk-e2e for separate process tests.";
            if json_mode {
                eprintln!("{scope}");
            } else {
                emit_line(scope);
            }
            response_exit_code(&value)
        }
        None => {
            let value = reported(
                OperationId::Rehearse,
                Outcome::OutcomeUnknown { reason: None },
                Some("response"),
            );
            emit_line(render(&value, json_mode));
            response_exit_code(&value)
        }
    }
}

#[cfg(feature = "rehearse")]
fn combine_evidence(left: EvidenceStatus, right: EvidenceStatus) -> EvidenceStatus {
    if matches!(left, EvidenceStatus::Unimplemented)
        || matches!(right, EvidenceStatus::Unimplemented)
    {
        EvidenceStatus::Unimplemented
    } else if matches!(left, EvidenceStatus::Rehearsed)
        && matches!(right, EvidenceStatus::Rehearsed)
    {
        EvidenceStatus::Rehearsed
    } else {
        EvidenceStatus::ImplementedUnproven
    }
}

#[cfg(not(feature = "rehearse"))]
fn rehearse(_args: &RehearseArgs, json_mode: bool) -> i32 {
    let value = reported(
        OperationId::Rehearse,
        Outcome::CapabilityAbsent,
        Some("rehearse feature is disabled"),
    );
    emit_line(render(&value, json_mode));
    response_exit_code(&value)
}

fn completion(shell: Shell) -> String {
    let command = Cli::command();
    let mut words = BTreeSet::new();
    collect_completion_words(&command, &mut words);
    let words = words.into_iter().collect::<Vec<_>>().join(" ");
    match shell {
        Shell::Bash => format!(
            "_rtk_complete() {{ local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"; COMPREPLY=( $(compgen -W \"{words}\" -- \"$cur\") ); }}\ncomplete -F _rtk_complete rtk\n"
        ),
        Shell::Zsh => format!("#compdef rtk\n_arguments '1:command:({words})'\n"),
        Shell::Fish => format!("complete -c rtk -f -a '{words}'\n"),
        Shell::PowerShell => format!(
            "Register-ArgumentCompleter -Native -CommandName rtk -ScriptBlock {{ param($wordToComplete) '{words}'.Split(' ') | Where-Object {{ $_ -like \"$wordToComplete*\" }} }}\n"
        ),
        Shell::Elvish => format!("set edit:completion:arg-completers[rtk] = {{ put {words} }}\n"),
    }
}

fn collect_completion_words(command: &clap::Command, words: &mut BTreeSet<String>) {
    for argument in command.get_arguments() {
        if let Some(long) = argument.get_long() {
            words.insert(format!("--{long}"));
        }
        if let Some(short) = argument.get_short() {
            words.insert(format!("-{short}"));
        }
    }
    for subcommand in command.get_subcommands() {
        words.insert(subcommand.get_name().to_owned());
        collect_completion_words(subcommand, words);
    }
}

/// Tell whoever runs a command that something the installation is certified by was not renewed in
/// time (PRD §4.7: a failed renewal raises an alert), that its clock is wrong, or that its server
/// stands on another root of the organization (§18.6). It goes to the error stream, so what a script
/// reads stays as it was, and a daemon that does not answer at once delays nothing.
async fn warn_expiring(client: &SurfaceClient) {
    let spec = rtk_api::ops::DaemonStatus::spec();
    let Ok(body) = client.call(spec, b"{}", Duration::from_secs(2)).await else {
        return;
    };
    let Ok(rtk_api::dto::Response::<rtk_api::dto::DaemonStatus> {
        reply: rtk_api::dto::Reply::Completed { result },
        ..
    }) = serde_json::from_slice(&body)
    else {
        return;
    };
    if let Some(clock) = result.clock {
        let minutes = clock.by.as_millis().div_ceil(60_000);
        let side = if clock.ahead { "ahead of" } else { "behind" };
        eprintln!(
            "The clock of this machine is {minutes} minutes {side} the broker's. Set it right: until then nobody can be added to a space from here, and other changes may be refused."
        );
    }
    for other in result.org_roots {
        let (behind, ahead) = if other.server_behind {
            (other.server.as_str(), "this device")
        } else {
            ("This device", other.server.as_str())
        };
        eprintln!(
            "{behind} still trusts an earlier root of organization {} than {ahead}: {}.",
            other.org, other.remedy
        );
    }
    for waiting in result.unpublished {
        eprintln!(
            "The space {} ({}) is not published ({}), so what you write there stays on this device: {}.",
            waiting.name, waiting.space, waiting.outcome, waiting.remedy
        );
    }
    for stopped in result.stopped {
        let space = match stopped.name {
            Some(name) => format!("{name} ({})", stopped.space),
            None => stopped.space.to_string(),
        };
        eprintln!(
            "The space {space} stopped for {}, because evidence in it conflicts ({}): {}.",
            stopped.principal, stopped.evidence, stopped.remedy
        );
    }
    if let Some(why) = result.chip_unused {
        eprintln!("{why}");
    }
    if let Some(restricted) = result.server_restricted {
        eprintln!("{restricted}");
    }
    if result
        .device_checkpoint
        .is_some_and(|checkpoint| checkpoint.regressed)
    {
        eprintln!(
            "The server's record of this device is older than what this device or another member saw. No work with outside effects starts until you decide: read `rtk space recovery` for your spaces, and ask whoever runs the server whether it was restored."
        );
    }
    for warning in result.identity_alerts {
        eprintln!(
            "The key log says of {} what no device here did: {}. {} Its name is {}.",
            warning.principal, warning.description, warning.remedy, warning.alert
        );
    }
    if let Some(refused) = result.custodian_partners_refused {
        eprintln!(
            "The custodian did not confirm the partner list ({}). {}",
            refused.outcome, refused.remedy
        );
    }
    if let Some(refused) = result.partners_refused {
        eprintln!(
            "The installed list of partner organizations does not count ({}), so nobody of another organization is trusted: {}.",
            refused.outcome, refused.remedy
        );
    }
    for partner in result
        .partners
        .iter()
        .filter(|partner| partner.contradicted)
    {
        eprintln!(
            "Partner {} ({}) signed conflicting key histories. Affected spaces have stopped. Keep working in your other spaces and contact your administrator to compare the signed checkpoints with the partner before trusting it again.",
            partner.domain.as_deref().unwrap_or("no domain"),
            partner.org
        );
    }
    for code in result.foreign_codes {
        eprintln!(
            "The identity journal of {} names a {}. The command that accepts it, only if it is yours: `rtk device accept-alerts --args '{{\"alerts\": [\"{}\"]}}'`, and confirm there what that proposes.",
            code.principal, code.description, code.alert
        );
    }
    let now = rtk_env::SystemClock.now();
    for item in result.expiring {
        let day = rtk_types::DurationMs::from_days(1).as_millis();
        let when = if item.lapsed {
            "has expired".to_owned()
        } else {
            let left = item.expires.saturating_since(now).as_millis();
            format!("expires within {} days", left.div_ceil(day))
        };
        let what = match item.what {
            rtk_api::dto::ExpiringThing::Credential => "credential",
            rtk_api::dto::ExpiringThing::ConsentReview => "reviewed consent",
            rtk_api::dto::ExpiringThing::RecoveryObjection => "time to object to a recovery",
            rtk_api::dto::ExpiringThing::StatementObjection => {
                "time to object to a decision in the name"
            }
        };
        eprintln!("The {what} of {} {when}: {}.", item.principal, item.remedy);
    }
}

fn emit_line(value: impl AsRef<str>) {
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", value.as_ref());
}

const SEE_SCHEMA: &str =
    "Run this command with --schema instead of --args to see types and variants.";

fn malformed_arguments(operation: OperationId, bytes: &[u8]) -> String {
    // What is wrong with the action to try says more than that the request around it is.
    if operation == OperationId::Preflight
        && let Ok(request) = serde_json::from_slice::<Value>(bytes)
        && let Some(action) = request["action"]["operation"]
            .as_str()
            .and_then(|name| rtk_api::operation(name).ok())
    {
        let arguments = request["action"]["arguments"].to_string();
        if action.invalid_argument_path(arguments.as_bytes()).is_some() {
            let help = action.argument_help(arguments.as_bytes());
            return format!("{help} {SEE_SCHEMA}");
        }
    }
    format!("{} {SEE_SCHEMA}", operation.spec().argument_help(bytes))
}

/// What `--args` of an operation takes, for somebody whose arguments were refused here already.
fn expected_arguments(operation: OperationId) -> String {
    if operation == OperationId::SpaceSuccession {
        return "Give the conversation ID. For --offer ask the operator for a file from rtk operator succession --space. For --vote ask each person for their JSON from rtk space successors.".into();
    }
    format!("{} {SEE_SCHEMA}", operation.spec().expected_arguments())
}

async fn await_with_daemon_shutdown<T>(
    stop: &mut Option<crate::Stop>,
    lease: &mut Option<DaemonLease>,
    future: impl std::future::Future<Output = T>,
) -> Result<T, ()> {
    let Some(stop) = stop else {
        return Ok(future.await);
    };
    tokio::select! {
        result = future => Ok(result),
        () = stop.asked() => {
            if let Some(lease) = lease.take() {
                lease.shutdown().await;
            }
            Err(())
        }
    }
}

/// The commands that `args` name, from the first to the last, by their own names.
fn command_path(grammar: &clap::Command, args: &[std::ffi::OsString]) -> Vec<String> {
    let mut words = args.iter().skip(1).filter_map(|arg| arg.to_str());
    let mut current = grammar;
    let mut path = Vec::new();
    while let Some(word) = words.next() {
        if let Some(option) = word.strip_prefix("--") {
            let takes_value = grammar
                .get_arguments()
                .any(|arg| arg.get_long() == Some(option) && arg.get_action().takes_values());
            if takes_value {
                let _ = words.next();
            }
            continue;
        }
        if let Some(subcommand) = current.find_subcommand(word) {
            path.push(subcommand.get_name().to_owned());
            current = subcommand;
            if !current.has_subcommands() {
                break;
            }
        }
    }
    path
}

/// The operation that a command which does not parse was meant to be, if it is one.
fn meant_operation(args: &[std::ffi::OsString]) -> Option<OperationId> {
    let path = command_path(&Cli::command(), args);
    let path: Vec<_> = path.iter().map(String::as_str).collect();
    // Parse the command path without invalid arguments so aliases use the same catalogue entry.
    if let Ok(cli) = Cli::try_parse_from(std::iter::once("rtk").chain(path.iter().copied()))
        && !matches!(
            cli.command,
            Command::Completion(_) | Command::Open(_) | Command::Link { .. }
        )
    {
        return (!is_local(&cli.command)).then(|| operation_hint(&cli.command));
    }
    let operation = match path.as_slice() {
        ["send"] => "message.send".to_owned(),
        ["open"] | ["link", "open"] if args.iter().any(|arg| arg == "--redeem") => {
            "link.redeem".to_owned()
        }
        ["open"] => "link.open".to_owned(),
        ["backup", "list" | "change" | "remove"] => "backup.manage".to_owned(),
        _ => path.join("."),
    };
    rtk_api::operation(&operation).ok().map(|spec| spec.id)
}

/// Commands that act on this machine without a request to the daemon. Their errors can borrow an
/// operation's name, but its arguments would describe something else.
fn is_local(command: &Command) -> bool {
    matches!(
        command,
        Command::Completion(_)
            | Command::Connect(_)
            | Command::Operator { .. }
            | Command::Ext {
                command: ExtCommand::Provision(_)
            }
            | Command::Daemon {
                command: DaemonCommand::Run
            }
    )
}

/// How the command that `args` name is typed: its usage, and what goes into each of its places.
/// None for one that takes nothing but `--args`.
fn typed_form(args: &[std::ffi::OsString]) -> Option<String> {
    let mut grammar = Cli::command();
    grammar.build();
    let path = command_path(&grammar, args);
    let mut command = &mut grammar;
    for word in &path {
        command = command.find_subcommand_mut(word)?;
    }
    let choices: Vec<_> = command
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .map(|sub| sub.get_name().to_owned())
        .collect();
    let own: Vec<_> = command
        .get_arguments()
        .filter(|arg| !arg.is_global_set() && !matches!(arg.get_id().as_str(), "help" | "version"))
        .map(|arg| arg.get_id().as_str())
        .collect();
    if own == ["args"] {
        return None;
    }
    let usage = command.render_usage().to_string();
    let mut said = vec![format!(
        "{}.",
        usage.split_whitespace().collect::<Vec<_>>().join(" ")
    )];
    if !choices.is_empty() {
        said.push(format!("Commands: {}.", choices.join(", ")));
    }
    for place in command.get_positionals() {
        if let Some(help) = place.get_help() {
            let name = place.get_id().as_str().to_uppercase();
            let help = help.to_string();
            let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
            said.push(format!("{name}: {}.", help.trim_end_matches('.')));
        }
    }
    said.push("--help lists every option.".into());
    Some(said.join(" "))
}

/// What to type instead of a command that nothing could be made of: how it is typed, and what its
/// `--args` take where they are one request.
fn instead(operation: Option<OperationId>, args: &[std::ffi::OsString]) -> String {
    [typed_form(args), operation.map(expected_arguments)]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The parser's own words about what is wrong, on one line and without the usage it adds.
fn parser_says(error: &clap::Error) -> String {
    if error.kind() == clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        return "The command is not complete.".into();
    }
    let text = error.to_string();
    let end = ["\n\nUsage:", "\n\nFor more information"]
        .iter()
        .filter_map(|end| text.find(end))
        .min()
        .unwrap_or(text.len());
    let text = text[..end].trim_start_matches("error: ");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("{}.", text.trim_end_matches('.'))
}

/// Hand `secret` to the custodian that the daemon's completed answer to `secret.put` or
/// `secret.restore` names, and answer with what the custodian did. The value goes to the ingest
/// API alone (PRD §17.5); any other answer is returned as it is.
pub async fn ingest_secret(
    operation: OperationId,
    mut value: Value,
    secret: Zeroizing<Vec<u8>>,
    installed_custodian: Option<u32>,
) -> Value {
    let route = match operation {
        OperationId::SecretRestore => "restores",
        OperationId::SecretPut => "imports",
        _ => return value,
    };
    if value["reply"]["status"] != "completed" {
        return value;
    }
    let Ok(plan) = serde_json::from_value::<SecretIngestPlan>(value["reply"]["result"].clone())
    else {
        return value;
    };
    let answer = match stream_secret_plan(secret, &plan, route, installed_custodian).await {
        Ok(answer) => answer,
        Err(error) => return reported(operation, error.outcome(), Some("custodian ingestion")),
    };
    if let Err(error) = apply_ingest_answer(operation, &mut value, answer) {
        return reported(operation, error.outcome(), Some("custodian ingestion"));
    }
    if value["reply"]["outcome"] == serde_json::json!(Outcome::ImportedPendingActivation) {
        match serde_json::to_value(&plan) {
            Ok(result) => {
                value["reply"]["proposal_id"] = serde_json::json!(plan.proposal);
                value["reply"]["result"] = result;
            }
            Err(_) => {
                return reported(
                    operation,
                    Outcome::Failed,
                    Some("custodian handoff encoding"),
                );
            }
        }
    }
    value
}

async fn stream_secret_plan(
    value: Zeroizing<Vec<u8>>,
    plan: &SecretIngestPlan,
    route: &str,
    installed_custodian: Option<u32>,
) -> Result<IngestAnswer, SurfaceError> {
    // Explicit operator provisioning remains authoritative. Otherwise the authenticated
    // daemon's direct-custodian plan uses its one-shot, owner-only token handoff.
    if std::env::var_os("RTK_CUSTODIAN_SOCKET").is_some()
        || std::env::var_os("RTK_CUSTODIAN_TOKEN").is_some()
        || std::env::var_os("RTK_CUSTODIAN_UID").is_some()
    {
        let token = std::env::var("RTK_CUSTODIAN_TOKEN")
            .map(Zeroizing::new)
            .map_err(|_| SurfaceError::TargetUnavailable)?;
        let trusted_socket = std::env::var_os("RTK_CUSTODIAN_SOCKET")
            .map(PathBuf::from)
            .ok_or(SurfaceError::TargetUnavailable)?;
        let custodian_uid = std::env::var_os("RTK_CUSTODIAN_UID")
            .and_then(|value| value.to_str().and_then(|text| text.parse::<u32>().ok()))
            .ok_or(SurfaceError::TargetUnavailable)?;
        return stream_secret_plan_to(value, plan, route, &token, &trusted_socket, custodian_uid)
            .await;
    }
    use std::io::Read;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let trusted_socket = PathBuf::from(&plan.custodian_socket);
    let token_path = trusted_socket.with_extension("token");
    #[cfg(windows)]
    let file = match installed_custodian {
        Some(custodian) => rtkd_core::service::open_token(&token_path, custodian).ok(),
        None => rtk_crypto::private_fs::open(&token_path).ok(),
    }
    .ok_or(SurfaceError::Authentication)?;
    #[cfg(unix)]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&token_path)
        .map_err(|_| SurfaceError::Authentication)?;
    let metadata = file.metadata().map_err(|_| SurfaceError::Authentication)?;
    // An installed custodian leaves the token in a directory of its own, which this account can
    // neither list nor write; its socket admits this account alone.
    #[cfg(unix)]
    let handed = match installed_custodian {
        Some(custodian) => metadata.uid() == custodian && metadata.mode() & 0o022 == 0,
        None => {
            metadata.uid() == nix::unistd::geteuid().as_raw() && metadata.mode() & 0o777 == 0o600
        }
    };
    #[cfg(unix)]
    if !handed {
        return Err(SurfaceError::Authentication);
    }
    if !metadata.is_file() || metadata.len() > 4096 {
        return Err(SurfaceError::Authentication);
    }
    let mut token = Zeroizing::new(String::new());
    file.take(4096)
        .read_to_string(&mut token)
        .map_err(|_| SurfaceError::Authentication)?;
    if installed_custodian.is_none() {
        std::fs::remove_file(&token_path).map_err(|_| SurfaceError::Authentication)?;
    }
    stream_secret_plan_to(
        value,
        plan,
        route,
        &token,
        &trusted_socket,
        installed_custodian.unwrap_or_else(expected_uid_from_environment),
    )
    .await
}

async fn stream_secret_plan_to(
    value: Zeroizing<Vec<u8>>,
    plan: &SecretIngestPlan,
    route: &str,
    token: &Zeroizing<String>,
    trusted_socket: &Path,
    custodian_uid: u32,
) -> Result<IngestAnswer, SurfaceError> {
    tokio::time::timeout(Duration::from_secs(60), async move {
        if Path::new(&plan.custodian_socket) != trusted_socket {
            return Err(SurfaceError::Authentication);
        }
        let socket = rtk_ipc::connect_stream(trusted_socket)
            .await
            .map_err(|_| SurfaceError::TargetUnavailable)?;
        let peer = rtk_ipc::peer_credentials(&socket).map_err(|_| SurfaceError::Authentication)?;
        if peer.uid != custodian_uid {
            return Err(SurfaceError::Authentication);
        }
        let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .map_err(|_| SurfaceError::OutcomeUnknown)?;
        let driver_task = DriverTask(Some(tokio::spawn(async move {
            let _ = driver.await;
        })));
        let auth = HeaderValue::from_str(token).map_err(|_| SurfaceError::Authentication)?;
        let request = http::Request::builder()
            .method("PUT")
            .uri(format!("/v1/{route}/{}", plan.request))
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::AUTHORIZATION, auth)
            .body(Full::new(Bytes::from_owner(value)))
            .map_err(|_| SurfaceError::Malformed)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| SurfaceError::OutcomeUnknown)?;
        let status = response.status();
        let mut body = Vec::new();
        let mut incoming = response.into_body();
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|_| SurfaceError::OutcomeUnknown)?;
            if let Ok(data) = frame.into_data() {
                if data.len() > rtk_api::dto::MAX_JSON_BYTES.saturating_sub(body.len()) {
                    return Err(SurfaceError::OutcomeUnknown);
                }
                body.extend_from_slice(&data);
            }
        }
        drop(driver_task);
        if status != http::StatusCode::OK {
            return Err(match status.as_u16() {
                400 | 413 => SurfaceError::Malformed,
                401 | 403 => SurfaceError::Authentication,
                _ => SurfaceError::OutcomeUnknown,
            });
        }
        let answer: IngestAnswer =
            serde_json::from_slice(&body).map_err(|_| SurfaceError::OutcomeUnknown)?;
        Ok(answer)
    })
    .await
    .map_err(|_| SurfaceError::TimedOut)?
}

fn apply_ingest_answer(
    operation: OperationId,
    value: &mut Value,
    answer: IngestAnswer,
) -> Result<(), SurfaceError> {
    match answer {
        IngestAnswer::Refused(outcome) => {
            let message = match outcome {
                Outcome::BoundViolated {
                    parameter: rtk_types::Param::QL,
                } => {
                    "The value is too weak for the requested q_l or its existing ceiling is lower. Choose a stronger value or lower q_l."
                }
                _ => "custodian ingestion",
            };
            *value = reported(operation, outcome, Some(message));
        }
        IngestAnswer::Restored { custodian } => {
            let result = value
                .get_mut("reply")
                .and_then(Value::as_object_mut)
                .and_then(|reply| reply.get_mut("result"))
                .and_then(Value::as_object_mut)
                .ok_or(SurfaceError::OutcomeUnknown)?;
            result.insert(
                "restored_custodian".to_owned(),
                serde_json::json!(
                    custodian
                        .to_bytes()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                ),
            );
        }
        IngestAnswer::PendingActivation { exposure } => {
            *value = reported(
                OperationId::SecretPut,
                Outcome::ImportedPendingActivation,
                Some(&format!(
                    "custodian ingestion pending activation: {}",
                    exposure.join("; ")
                )),
            );
        }
        IngestAnswer::Sealed {
            payload, exposure, ..
        } => {
            let result = value
                .get_mut("reply")
                .and_then(Value::as_object_mut)
                .and_then(|reply| reply.get_mut("result"))
                .and_then(Value::as_object_mut)
                .ok_or(SurfaceError::OutcomeUnknown)?;
            let handle =
                serde_json::to_value(payload.handle).map_err(|_| SurfaceError::OutcomeUnknown)?;
            result.insert("handle".to_owned(), handle);
            result.insert("exposure".to_owned(), serde_json::json!(exposure));
        }
    }
    Ok(())
}

fn auth_from_stdin() -> Result<Zeroizing<String>, SurfaceError> {
    let mut value = crate::read_stdin_line(crate::MAX_STDIN_TOKEN_BYTES)
        .map_err(|_| SurfaceError::Authentication)?;
    while value
        .last()
        .is_some_and(|byte| matches!(*byte, b'\r' | b'\n'))
    {
        value.pop();
    }
    let text = std::str::from_utf8(&value).map_err(|_| SurfaceError::Authentication)?;
    if text.is_empty() {
        Err(SurfaceError::Authentication)
    } else {
        let mut token = Zeroizing::new(String::with_capacity(crate::MAX_STDIN_TOKEN_BYTES));
        token.push_str(text);
        Ok(token)
    }
}

/// §4.4: the workspace identity is checked before anything else runs. Only enrolling the
/// workspace as a new device proceeds on a machine it is not bound to, and the workspace acts
/// only through the daemon of the device it refers to.
fn workspace_refusal(
    socket: &Path,
    state_dir: Option<&Path>,
    agent: Option<&str>,
    explicit_socket: bool,
) -> Option<(Outcome, &'static str)> {
    let cwd = std::env::current_dir().ok()?;
    let path = crate::workspace::find(&cwd)?;
    let device = match crate::workspace::load(&path) {
        Ok(device) => device,
        Err(outcome) => return Some((outcome, crate::workspace::NEW_DEVICE_HINT)),
    };
    let daemon = daemon_state_for_socket(socket, state_dir, explicit_socket)
        .ok()
        .and_then(|state| match agent {
            Some(agent) => rtkd_core::api::agent_directory(&state, agent),
            None => Some(state),
        })
        .and_then(|state| crate::workspace::daemon_device(&state));
    (daemon != Some(device)).then_some((Outcome::PolicyDenied, crate::workspace::OTHER_DEVICE_HINT))
}

async fn run_hook(cli: &Cli) -> Result<(), (Outcome, String)> {
    let device = std::env::current_dir()
        .ok()
        .and_then(|cwd| crate::workspace::find(&cwd))
        .map(|path| crate::workspace::load(&path))
        .transpose()
        .map_err(|outcome| (outcome, crate::workspace::NEW_DEVICE_HINT.to_owned()))?;
    let Some(client) = hook_client(cli, device).await? else {
        return Ok(());
    };
    crate::adapter::hook(&client, device)
        .await
        .map_err(|(outcome, reason)| (outcome, reason.to_owned()))
}

/// The same installed hook runs in every session. An installation locates a daemon,
/// but only a name, a token or a workspace binding selects an agent.
async fn hook_client(
    cli: &Cli,
    device: Option<rtk_types::DeviceId>,
) -> Result<Option<SurfaceClient>, (Outcome, String)> {
    let token = std::env::var_os("RTK_API_TOKEN").is_some();
    if cli.agent.is_none() && !token && device.is_none() {
        return Ok(None);
    }
    if let Some(service) = cli.service.as_deref()
        && !token
    {
        let access =
            installed_service(service).map_err(|error| (error.outcome(), error.to_string()))?;
        return Ok(Some(SurfaceClient::new(
            &access.socket,
            access.server_uid,
            access.authorization.as_str().to_owned(),
        )));
    }
    let socket = cli
        .socket
        .clone()
        .unwrap_or_else(|| socket_from_environment(cli.state_dir.as_deref()));
    let refused = |error: SurfaceError| (error.outcome(), error.to_string());
    if let Some(client) = SurfaceClient::from_environment(&socket).map_err(refused)? {
        if cli.agent.is_some() {
            return Err(refused(SurfaceError::TwoAgents));
        }
        return Ok(Some(client));
    }
    let state = daemon_state_for_socket(&socket, cli.state_dir.as_deref(), cli.socket.is_some())
        .map_err(refused)?;
    let name = match (&cli.agent, device) {
        (Some(name), _) => Some(name.clone()),
        (None, Some(device)) if crate::workspace::daemon_device(&state) == Some(device) => None,
        (None, Some(device)) => Some(
            rtkd_core::api::agent_name_for_device(&state, device).ok_or_else(|| {
                (
                    Outcome::PolicyDenied,
                    crate::workspace::OTHER_DEVICE_HINT.to_owned(),
                )
            })?,
        ),
        (None, None) => return Ok(None),
    };
    let agent = name.as_deref().map(|name| crate::session::Agent {
        name,
        create: false,
        ticket: None,
    });
    crate::session::connect(&state, agent, None)
        .await
        .map(|(client, _)| Some(client))
        .map_err(refused)
}

/// Execute one `rtk` process invocation and return the documented exit code.
pub async fn run<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
    let json_requested = args.iter().any(|arg| arg == "--json");
    let schema_requested = args.iter().any(|arg| arg == "--schema");
    let cli = match Cli::try_parse_from(args.iter()) {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let code = error.exit_code();
                let _ = error.print();
                if error.kind() == clap::error::ErrorKind::DisplayVersion {
                    emit_line(rtk_env::evidence_reference());
                }
                return code;
            }
            let meant = meant_operation(&args);
            // Whoever asks what a command takes does not have to know it first.
            if let Some(operation) = meant
                && schema_requested
                && error.kind() == clap::error::ErrorKind::MissingRequiredArgument
            {
                emit_line(operation.spec().request_schema().to_string());
                return 0;
            }
            if json_requested {
                let why = format!("{} {}", parser_says(&error), instead(meant, &args));
                let value = reported(
                    meant.unwrap_or(OperationId::Up),
                    Outcome::Malformed,
                    Some(why.trim_end()),
                );
                emit_line(render(&value, true));
                return response_exit_code(&value);
            }
            let code = error.exit_code();
            let _ = error.print();
            return code;
        }
    };
    if cli.schema {
        if is_local(&cli.command) {
            eprintln!("This command has no API argument schema. Use --help for its options.");
            return 2;
        }
        emit_line(
            operation_hint(&cli.command)
                .spec()
                .request_schema()
                .to_string(),
        );
        return 0;
    }
    if let Command::Completion(args) = cli.command {
        let mut stdout = io::stdout().lock();
        let _ = write!(stdout, "{}", completion(args.shell));
        return 0;
    }
    if let Command::Secret {
        command: SecretCommand::Put(args),
    } = &cli.command
        && let Some(id) = args.entry
    {
        let value = entry::run(&cli, args, id).await;
        emit_line(render(&value, cli.json));
        return if value.get("reply").is_some() {
            response_exit_code(&value)
        } else {
            0
        };
    }
    let local = match &cli.command {
        Command::Ext {
            command: ExtCommand::Provision(args),
        } => {
            let state = cli.state_dir.clone();
            let state = state.unwrap_or_else(crate::default_state_dir);
            Some((provision_extension(args, &state), "extension provisioning"))
        }
        Command::Operator {
            command:
                OperatorCommand::Succession {
                    config,
                    retire: Some(file),
                    ..
                },
        } => {
            let result = match carried_files(std::slice::from_ref(file), "appointment") {
                Ok(files) => rtkd_core::succession::retire(config, &files[0])
                    .await
                    .map_err(LocalRefusal::from),
                Err(_) => Err(LocalRefusal(
                    Outcome::Malformed,
                    Some("Give the JSON result of retire-vote.".into()),
                )),
            };
            Some((result, "succession"))
        }
        Command::Operator {
            command:
                OperatorCommand::AddNode {
                    config,
                    from,
                    audit,
                },
        } => {
            let result = rtkd_core::succession::add_node(config, from, audit.as_deref())
                .await
                .map_err(LocalRefusal::from);
            Some((result, "succession"))
        }
        Command::Operator {
            command:
                OperatorCommand::Rebuild {
                    config,
                    report: file,
                    former,
                    home,
                    accept,
                },
        } => {
            let result = match carried_files(std::slice::from_ref(file), "appointment") {
                Ok(files) => rtkd_core::succession::rebuild(
                    config,
                    &files[0],
                    former.as_deref(),
                    home.as_deref(),
                    *accept,
                )
                .await
                .map_err(LocalRefusal::from),
                Err(_) => Err(LocalRefusal(
                    Outcome::Malformed,
                    Some("Give the JSON result of the rebuild step of rtk space recover.".into()),
                )),
            };
            Some((result, "succession"))
        }
        Command::Operator {
            command:
                OperatorCommand::Succession {
                    config,
                    open: Some(file),
                    ..
                },
        } => {
            let result = match carried_files(std::slice::from_ref(file), "appointment") {
                Ok(files) => rtkd_core::succession::open(config, &files[0])
                    .await
                    .map_err(LocalRefusal::from),
                Err(_) => Err(LocalRefusal(
                    Outcome::Malformed,
                    Some("Give the JSON result of the opening step of rtk space recover.".into()),
                )),
            };
            Some((result, "succession"))
        }
        Command::Operator {
            command:
                OperatorCommand::Succession {
                    config,
                    agreements: Some(file),
                    ..
                },
        } => {
            let result = match carried_files(std::slice::from_ref(file), "appointment") {
                Ok(files) => rtkd_core::succession::appointment(config, &files[0], true)
                    .await
                    .map_err(LocalRefusal::from),
                Err(_) => Err(LocalRefusal(
                    Outcome::Malformed,
                    Some("Give the JSON result of the assemble step of rtk space recover.".into()),
                )),
            };
            Some((result, "succession"))
        }
        Command::Operator {
            command:
                OperatorCommand::Succession {
                    config,
                    appointment: Some(file),
                    ..
                },
        } => {
            let result = match carried_files(std::slice::from_ref(file), "appointment") {
                Ok(files) => rtkd_core::succession::appointment(config, &files[0], false)
                    .await
                    .map_err(LocalRefusal::from),
                Err(_) => Err(LocalRefusal(
                    Outcome::Malformed,
                    Some("Give the JSON result of the certify step of rtk space recover.".into()),
                )),
            };
            Some((result, "succession"))
        }
        Command::Operator {
            command:
                OperatorCommand::Succession {
                    config,
                    space,
                    vote,
                    voter,
                    attempt,
                    appointment: None,
                    agreements: None,
                    open: None,
                    retire: None,
                },
        } => {
            let result = match carried_files(vote, "vote") {
                Ok(votes) => rtkd_core::succession::operator(config, *space, &votes, voter, attempt.unwrap_or_default())
                    .await
                    .map_err(LocalRefusal::from),
                Err(_) => Err(LocalRefusal(
                    Outcome::Malformed,
                    Some(
                        "Ask each person for their JSON file from rtk space successors after confirming.".into(),
                    ),
                )),
            };
            Some((result, "succession"))
        }
        Command::Operator { command } => {
            let state = cli.state_dir.clone();
            let state = state.unwrap_or_else(crate::default_state_dir);
            Some((operator_file(command, &state), "operator file"))
        }
        _ => None,
    };
    if let Some((result, reason)) = local {
        return match result {
            Ok(value) => {
                emit_line(format!("{value:#}"));
                0
            }
            Err(LocalRefusal(outcome, why)) => {
                let reason = Some(why.as_deref().unwrap_or(reason));
                let value = reported(operation_hint(&cli.command), outcome, reason);
                emit_line(render(&value, cli.json));
                response_exit_code(&value)
            }
        };
    }
    // A lifecycle hook gives its event on standard input and takes the harness's own answer
    // format; with `--args` it is an operation like any other.
    if let Command::Inbox {
        command: Some(InboxCommand::Hook(JsonArgs { args: None })),
        ..
    } = &cli.command
    {
        // Status 2 would tell the harness to block the user's prompt.
        return match run_hook(&cli).await {
            Ok(()) => 0,
            Err((outcome, reason)) => {
                eprintln!("rtk inbox hook: {outcome}: {reason}");
                1
            }
        };
    }
    if let Command::Adapter {
        command: AdapterCommand::Hooks(args),
    } = &cli.command
    {
        let value = crate::adapter::hooks(&args.request());
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    if let Command::Rehearse(args) = &cli.command {
        let args = args.clone();
        let json_mode = cli.json;
        return match tokio::task::spawn_blocking(move || rehearse(&args, json_mode)).await {
            Ok(code) => code,
            Err(_) => {
                let value = reported(
                    OperationId::Rehearse,
                    Outcome::OutcomeUnknown { reason: None },
                    Some("harness task"),
                );
                emit_line(render(&value, json_mode));
                response_exit_code(&value)
            }
        };
    }
    if cli.api_token_stdin
        && matches!(
            &cli.command,
            Command::Secret {
                command: SecretCommand::Put(SecretPutArgs {
                    value_file: None,
                    passphrase: false,
                    at_custodian: false,
                    webhook_secret: false,
                    ..
                })
            }
        )
    {
        let value = reported(
            OperationId::SecretPut,
            Outcome::Malformed,
            Some("secret value and API token cannot share stdin"),
        );
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if let Command::Install(args) = &cli.command
        && args.system
        && args.args.is_none()
    {
        let value = install_system(&args.installer).await;
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    if let Command::Daemon {
        command: DaemonCommand::Run,
    } = &cli.command
    {
        return run_daemon(&cli).await;
    }
    if let Command::Connect(args) = &cli.command {
        let state = cli
            .state_dir
            .clone()
            .unwrap_or_else(crate::default_state_dir);
        let (text, code) = crate::connect::run(args, &state, cli.json);
        emit_line(text);
        return code;
    }
    let person = matches!(&cli.command, Command::Up(args) if args.person);
    if person && cli.agent.is_some() {
        let value = reported(
            OperationId::Up,
            Outcome::Malformed,
            Some("--person starts an installation; --agent adds an agent to one"),
        );
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    let invitation = match &cli.command {
        Command::Up(args) => args
            .ticket
            .as_deref()
            .map(|text| match text.strip_prefix('@') {
                Some(path) => std::fs::read_to_string(path).map(Zeroizing::new),
                None => Ok(Zeroizing::new(text.to_owned())),
            }),
        _ => None,
    };
    let invitation = match invitation {
        Some(Ok(_)) if cli.agent.is_none() => {
            let value = reported(
                OperationId::Up,
                Outcome::Malformed,
                Some(
                    "--ticket adds an agent, so name it with --agent NAME; enroll this machine itself with `rtk enroll --ticket`",
                ),
            );
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
        Some(Err(_)) => {
            let value = reported(OperationId::Up, Outcome::Malformed, Some("invitation file"));
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
        other => other.and_then(Result::ok),
    };
    let mut registers_service = false;
    if let Command::Install(args) = &cli.command {
        if args.remove {
            let state = cli.state_dir.unwrap_or_else(crate::default_state_dir);
            let value = install_service(&state, true).await;
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
        // The daemon takes it on at its next start, so none has to run now.
        if args.fetch_partners || args.partner_orgs.is_some() {
            let state = cli.state_dir.unwrap_or_else(crate::default_state_dir);
            let installed = match &args.partner_orgs {
                Some(list) => rtkd_core::partners::install(&state, list),
                None => rtkd_core::partners::fetch(&state).await,
            };
            let value = match installed {
                Ok(()) => {
                    eprintln!(
                        "The list is in place. A daemon that runs here takes it on when it is restarted."
                    );
                    installed_response()
                }
                Err(error) => refused_install(&error),
            };
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
        let own =
            cli.service.is_none() && !args.system && args.args.is_none() && args.kt_trust.is_none();
        // The check needs no daemon. One that a socket names installs for itself.
        if own && cli.socket.is_none() {
            let state = cli.state_dir.unwrap_or_else(crate::default_state_dir);
            let value = match install_programs(&state).await {
                Ok(()) if args.no_service => installed_response(),
                Ok(()) => install_service(&state, false).await,
                Err(error) => refused_install(&error),
            };
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
        registers_service = own && !args.no_service;
    }
    let computer = match &cli.command {
        Command::Computer { command } => Some(*command),
        _ => None,
    };
    if computer.is_some() && (cli.json || cli.api_token_stdin || cli.agent.is_some()) {
        let value = reported(
            OperationId::Enroll,
            Outcome::Malformed,
            Some(
                "This guided command uses the installation and reads handoffs from stdin. For automation use the invite, offer, approve and install steps of enroll.",
            ),
        );
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    let joining = matches!(computer, Some(Computer::Join));
    if joining {
        let state = cli
            .state_dir
            .clone()
            .unwrap_or_else(crate::default_state_dir);
        if crate::workspace::daemon_device(&state).is_some() {
            let value = reported(
                OperationId::Enroll,
                Outcome::PolicyDenied,
                Some("This computer already has an identity. Run `rtk up` here to continue."),
            );
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
        let connected = std::fs::read_to_string(state.join("daemon.toml"))
            .ok()
            .and_then(|text| rtkd_core::config::DaemonConfig::from_toml(&text).ok())
            .is_some_and(|config| config.broker_endpoint().is_some());
        if !connected || cli.socket.is_some() || cli.service.is_some() {
            let value = reported(
                OperationId::Enroll,
                Outcome::NotAdmitted,
                Some(
                    "Use a fresh state directory on the new computer and run `rtk connect` for the same server first. Run this command there without a service or socket.",
                ),
            );
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
    }
    let approval = match &cli.command {
        Command::Enroll(args) if !args.security_key => args.approve_device_code.clone(),
        _ => None,
    };
    let agreed = matches!(&cli.command, Command::Join { link, .. } if link.accept_disclosure);
    let mut invocation = match invocation(cli.command) {
        Ok(Some(invocation)) => invocation,
        Ok(None) => return 0,
        Err((operation, error)) => {
            let why = match error {
                SurfaceError::Malformed => instead(Some(operation), &args),
                _ => error.to_string(),
            };
            let value = reported(operation, error.outcome(), Some(&why));
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
    };
    let operation = invocation.operation;
    if agreed && !accept_disclosure(&mut invocation) {
        let value = reported(operation, Outcome::Malformed, Some("join arguments"));
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    let installed = match cli.service.as_deref().map(installed_service).transpose() {
        Ok(installed) => installed,
        Err(error) => {
            let value = reported(operation, error.outcome(), Some(&error.to_string()));
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
    };
    let socket = match (&installed, &cli.socket) {
        (Some(installed), _) => installed.socket.clone(),
        (None, Some(socket)) => socket.clone(),
        (None, None) => socket_from_environment(cli.state_dir.as_deref()),
    };
    let server_uid = installed
        .as_ref()
        .map_or_else(expected_uid_from_environment, |installed| {
            installed.server_uid
        });
    let explicit_socket = cli.socket.is_some() || std::env::var_os("RTK_API_SOCKET").is_some();
    let new_device = operation == OperationId::Enroll
        && serde_json::from_slice::<Value>(&invocation.arguments)
            .is_ok_and(|value| value["new_device"] == true);
    if !new_device
        && let Some((outcome, reason)) = workspace_refusal(
            &socket,
            cli.state_dir.as_deref(),
            cli.agent.as_deref(),
            explicit_socket,
        )
    {
        let value = reported(operation, outcome, Some(reason));
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    if let Some(ticket) = approval {
        let state = cli.state_dir.unwrap_or_else(crate::default_state_dir);
        let value = rtkd_core::roles::approve_device_code(&state, &ticket, &invocation.arguments)
            .await
            .unwrap_or_else(|e| reported(operation, e.outcome(), Some("separate-device approval")));
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    if let Some(source) = invocation.trust_bundle {
        let state = cli.state_dir.unwrap_or_else(crate::default_state_dir);
        let value = match install_native_kt_trust(&state, &source) {
            Ok(()) => ops::Install::response(Reply::Completed { result: Empty {} })
                .ok()
                .and_then(|response| serde_json::to_value(response).ok())
                .unwrap_or_else(|| {
                    reported(
                        operation,
                        Outcome::Failed,
                        Some("trust installation response"),
                    )
                }),
            Err(outcome) => reported(operation, outcome, Some("KT trust installation")),
        };
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    if let Some(key) = invocation.generated_idempotency_key {
        eprintln!("idempotency-key={key}");
    }
    if let Some(destination) = invocation.native_public_open.take() {
        let state = cli
            .state_dir
            .clone()
            .unwrap_or_else(crate::default_state_dir);
        let result = async {
            let network = native_public_network(destination.clone(), destination.clone(), &state)
                .map_err(|o| (o, "public page network".to_owned()))?;
            let fetcher = rtk_sdk::public_fetch::PublicFetcher::new(
                network,
                state,
                Arc::new(rtk_env::SystemClock),
            )
            .map_err(|e| (e.outcome(), "public fetch".to_owned()))?;
            let result = fetcher
                .send(
                    HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new())),
                    Limits::default(),
                    |notice| {
                        eprintln!("{}", notice.text());
                        Ok(notice.displayed())
                    },
                )
                .await
                .map_err(|e| (e.outcome(), "public page fetch".to_owned()))?;
            if !result.response.status.is_success() {
                return Err((Outcome::NotFound, "public page unavailable".to_owned()));
            }
            let page = String::from_utf8(result.response.body.to_vec())
                .map_err(|_| (Outcome::Malformed, "public page encoding".to_owned()))?;
            Ok((page, result.protection))
        }
        .await;
        return match result {
            Ok((page, protection)) => {
                if cli.json {
                    emit_line(serde_json::json!({"operation":operation, "schema":"cli.json.public-page/1", "reply":{"status":"completed","result":{"page":page,"fetch_protection":protection.as_str()}}}).to_string());
                } else {
                    emit_line(
                        page.chars()
                            .map(|ch| {
                                if ch.is_control() && ch != '\n' && ch != '\t' {
                                    '\u{fffd}'
                                } else {
                                    ch
                                }
                            })
                            .collect::<String>(),
                    );
                }
                0
            }
            Err((outcome, reason)) => {
                let value = reported(operation, outcome, Some(&reason));
                emit_line(render(&value, cli.json));
                response_exit_code(&value)
            }
        };
    }
    // What this client opens itself it checks against the log its installation trusts, which a
    // socket names as well as `--state-dir` does.
    let trusting = cli
        .state_dir
        .clone()
        .or_else(|| daemon_state_for_socket(&socket, None, explicit_socket).ok());
    if let Some(deposit) = invocation.deposit.take()
        && let Err(refusal) = seal_deposit(&mut invocation, deposit, trusting.as_deref()).await
    {
        return refusal.emit(operation, cli.json);
    }
    if let Some(native) = invocation.native_open.take() {
        return match native_open(native, trusting.as_deref()).await {
            Ok((opened, _)) => emit_native_open(operation, opened, cli.json),
            Err(refusal) => refusal.emit(operation, cli.json),
        };
    }
    let authorization = if let Some(installed) = &installed {
        Some(installed.authorization.clone())
    } else if cli.api_token_stdin {
        match auth_from_stdin() {
            Ok(value) => Some(value),
            Err(error) => {
                let value = reported(operation, error.outcome(), Some("API token"));
                emit_line(render(&value, cli.json));
                return response_exit_code(&value);
            }
        }
    } else {
        None
    };
    let configured = match &authorization {
        Some(authorization) => Ok(Some(SurfaceClient::new(
            &socket,
            server_uid,
            authorization.as_str(),
        ))),
        None => SurfaceClient::from_environment(&socket),
    };
    let configured = match configured {
        Ok(client) => client,
        Err(error) => {
            let value = reported(operation, error.outcome(), Some("local API credential"));
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
    };
    let service_socket = socket.clone();
    let mut lease = None;
    let mut stop = None;
    let paste = operation == OperationId::Paste && !invocation.uploads.is_empty();
    let mut shared_paste = None;
    let mut client = if let Some(client) = configured {
        if cli.agent.is_some() {
            let error = SurfaceError::TwoAgents;
            let value = reported(operation, error.outcome(), Some(&error.to_string()));
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
        client
    } else if operation.spec().build_refusal().is_some() {
        SurfaceClient::new(socket, server_uid, "")
    } else {
        let mut agent = cli.agent.as_deref().map(|name| crate::session::Agent {
            name,
            create: operation == OperationId::Up,
            ticket: invitation.as_ref().map(|text| text.trim()),
        });
        // The owner decides what an agent accepts, so the request names it and is not made as it.
        if let Some(crate::session::Decision::Consent(request)) = &mut invocation.decision {
            request.agent = agent.take().map(|agent| agent.name.to_owned());
        }
        let start = (cli.start_daemon || joining || operation == OperationId::Up).then_some(
            crate::session::Start {
                share: false,
                person,
            },
        );
        // Startup installs process-wide handlers even when we end up joining another
        // daemon. Listen across the handover so a signal there also ends the watch.
        if start.is_some() {
            let Ok(listener) = crate::Stop::listen() else {
                let error = SurfaceError::Startup;
                let value = reported(operation, error.outcome(), Some(&error.to_string()));
                emit_line(render(&value, cli.json));
                return response_exit_code(&value);
            };
            stop = Some(listener);
        }
        let connected =
            match daemon_state_for_socket(&socket, cli.state_dir.as_deref(), explicit_socket) {
                Ok(state) => {
                    let result = crate::session::connect(&state, agent, start).await;
                    if paste && matches!(result, Ok((_, None))) {
                        shared_paste = Some((state, agent));
                    }
                    result
                }
                Err(error) => Err(error),
            };
        match connected {
            Ok((client, started)) => {
                lease = started;
                // It ends with this command, and a delegate ends with its daemon.
                if operation == OperationId::DelegateCreate
                    && invocation.delegate_program.is_none()
                    && let Some(lease) = lease.take()
                {
                    lease.shutdown().await;
                    let value = reported(
                        operation,
                        Outcome::TargetUnavailable,
                        Some(
                            "no daemon is running, and one started here would end with this command and take the delegate along: keep one running with `rtk daemon run`, or use `rtk delegate run`",
                        ),
                    );
                    emit_line(render(&value, cli.json));
                    return response_exit_code(&value);
                }
                client
            }
            Err(error) => {
                let value = match &error {
                    SurfaceError::AgentRefused(outcome, reason) => {
                        rtkd_core::api::reported(operation, outcome.clone(), None, Some(reason))
                            .unwrap_or_else(|_| {
                                reported(
                                    operation,
                                    Outcome::Malformed,
                                    Some("agent ticket refusal"),
                                )
                            })
                    }
                    _ => reported(operation, error.outcome(), Some(&error.to_string())),
                };
                emit_line(render(&value, cli.json));
                return response_exit_code(&value);
            }
        }
    };
    if joining && lease.is_none() {
        let value = reported(
            operation,
            Outcome::PolicyDenied,
            Some(
                "The new computer needs a fresh installation. Stop its daemon first so this command can restart it after linking.",
            ),
        );
        emit_line(render(&value, cli.json));
        return response_exit_code(&value);
    }
    if operation != OperationId::DaemonStatus {
        warn_expiring(&client).await;
    }
    if let Some(decision) = invocation.decision.take() {
        let value = match crate::session::decide(&client, decision).await {
            Ok(value) => value,
            Err(error) => {
                let error = crate::session::unanswered(&client, &mut lease, error).await;
                reported(operation, error.outcome(), Some(&error.to_string()))
            }
        };
        emit_line(render(&value, cli.json));
        if let Some(lease) = lease {
            lease.shutdown().await;
        }
        return response_exit_code(&value);
    }
    if operation.spec().streaming {
        use tokio::io::AsyncWriteExt;
        let mut exit_code = 0;
        let mut stdout = tokio::io::stdout();
        let result = match await_with_daemon_shutdown(
            &mut stop,
            &mut lease,
            client.call_stream_to(
                operation.spec(),
                &invocation.arguments,
                Duration::from_secs(cli.timeout_seconds.max(1)),
                async |body| {
                    let value: Value =
                        serde_json::from_slice(body).map_err(|_| SurfaceError::OutcomeUnknown)?;
                    stdout
                        .write_all(format!("{}\n", render(&value, cli.json)).as_bytes())
                        .await
                        .map_err(|_| SurfaceError::OutcomeUnknown)?;
                    stdout
                        .flush()
                        .await
                        .map_err(|_| SurfaceError::OutcomeUnknown)?;
                    exit_code = response_exit_code(&value);
                    Ok(())
                },
            ),
        )
        .await
        {
            Ok(result) => result,
            Err(()) => return 130,
        };
        if let Err(error) = result {
            let error = crate::session::unanswered(&client, &mut lease, error).await;
            let reason = match error {
                SurfaceError::Malformed => malformed_arguments(operation, &invocation.arguments),
                _ => error.to_string(),
            };
            let value = reported(operation, error.outcome(), Some(&reason));
            emit_line(render(&value, cli.json));
            exit_code = response_exit_code(&value);
        }
        if let Some(lease) = lease {
            lease.shutdown().await;
        }
        return exit_code;
    }
    // A deposit is answered once its receiver took it, which may take most of a minute (§13.5).
    let least = match operation {
        OperationId::LinkPost | OperationId::Paste => 70,
        // A device whose clock is a little off waits up to a minute for the other's.
        OperationId::Enroll => ENROLL_PATIENCE,
        OperationId::Up => rtkd_core::supervisor::START_PATIENCE.as_secs(),
        _ => 1,
    };
    let call_timeout = crate::call_deadline(
        operation,
        Duration::from_secs(cli.timeout_seconds.max(least)),
    );
    if matches!(operation, OperationId::Report | OperationId::ReportPreserve) {
        eprintln!("{}", operation.spec().description);
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Disclosure,
            "warned about file keys before preparing a report"
        );
    }
    if let Some(warning) = invocation
        .invited
        .as_ref()
        .and_then(crate::invite_link::Told::warning)
    {
        eprintln!("{warning}");
    }
    if let Err(error) = crate::link::strengthen(&client, &mut invocation, call_timeout).await {
        let value = reported(operation, error.outcome(), Some("generated passphrase"));
        emit_line(render(&value, cli.json));
        if let Some(lease) = lease {
            lease.shutdown().await;
        }
        return response_exit_code(&value);
    }
    // A passphrase or pasted content reaches the daemon as a private transfer, never as a
    // command-line or JSON value, and is removed again once the call has been answered.
    for (index, upload) in invocation.uploads.iter().enumerate() {
        if let Err(error) = crate::transfer::upload(&client, upload, call_timeout).await {
            for staged in &invocation.uploads[..=index] {
                crate::transfer::discard(&client, staged.id, call_timeout).await;
            }
            let value = reported(operation, error, Some("private handoff"));
            emit_line(render(&value, cli.json));
            if let Some(lease) = lease {
                lease.shutdown().await;
            }
            return response_exit_code(&value);
        }
    }
    let mut interrupts = match &invocation.delegate_program {
        Some(_) => crate::delegate::Interrupts::listen().ok(),
        None => None,
    };
    let links_device = operation == OperationId::Enroll
        && serde_json::from_slice::<EnrollRequest>(&invocation.arguments).is_ok_and(|request| {
            matches!(
                request.link,
                Some(EnrollLink::AdmitDevice { .. } | EnrollLink::Approve { .. })
            )
        });
    if paste && stop.is_none() {
        stop = crate::Stop::listen().ok();
    }
    let begun = std::time::Instant::now();
    let authority_change = operation == OperationId::BackupManage
        && matches!(
            serde_json::from_slice::<BackupManageRequest>(&invocation.arguments),
            Ok(BackupManageRequest::Remove { .. }
                | BackupManageRequest::Change { backup: None, .. })
        );
    let bodies = loop {
        let call = async {
            if paste {
                return send_paste(
                    &mut client,
                    &invocation,
                    call_timeout,
                    shared_paste.as_ref(),
                )
                .await;
            }
            let call = async {
                let body = client
                    .call(operation.spec(), &invocation.arguments, call_timeout)
                    .await?;
                if operation == OperationId::Enroll {
                    complete_handover(&client, body, call_timeout).await
                } else {
                    Ok(body)
                }
            };
            match operation {
                OperationId::Up => crate::patiently("The installation is being set up", call).await,
                OperationId::Enroll if links_device => {
                    crate::patiently(
                        "The server has to record this identity's recovery code before another device is let in; this waits for it",
                        call,
                    )
                    .await
                }
                _ => call.await,
            }
        };
        let result = match await_with_daemon_shutdown(&mut stop, &mut lease, call).await {
            Ok(result) => result,
            Err(()) => {
                if paste {
                    eprintln!("{PASTE_UNFINISHED}");
                    for upload in &invocation.uploads {
                        crate::transfer::discard(&client, upload.id, Duration::from_secs(1)).await;
                    }
                }
                return 130;
            }
        };
        // One step of it met a limit of its own. What is done is kept, and the next call goes on.
        if operation == OperationId::Up
            && begun.elapsed() < call_timeout
            && let Ok(body) = &result
            && let Ok(value) = serde_json::from_slice::<Value>(body)
            && value["reply"]["outcome"] == Outcome::TimedOut.to_string()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        if operation == OperationId::DirectorySearch
            && let Ok(body) = &result
            && let Ok(value) = serde_json::from_slice::<Value>(body)
            && let Some(disclosure) = [
                rtk_net::fetch::DIRECT_FETCH_DISCLOSURE,
                rtk_net::fetch::USER_SET_DISCLOSURE,
            ]
            .into_iter()
            .find(|text| value["reply"]["reason"] == *text)
            && let Ok(mut search) =
                serde_json::from_slice::<DirectorySearchRequest>(&invocation.arguments)
            && !search.direct_fetch_disclosed
        {
            search.direct_fetch_disclosed = true;
            if let Ok(encoded) = serde_json::to_vec(&search) {
                eprintln!("{disclosure}");
                invocation.arguments = encoded;
                continue;
            }
        }
        // A daemon that knows no code made no backup. Whoever is at the terminal names one (§7.9).
        if matches!(
            operation,
            OperationId::BackupCreate | OperationId::SecretBackup
        ) && !cli.json
            && crate::backup_code::attended()
            && let Ok(body) = &result
            && let Ok(value) = serde_json::from_slice::<Value>(body)
            && let Some(principal) = value["reply"]["reason"]
                .as_str()
                .and_then(rtkd_core::recovery::backup_code_offered)
            && let Ok(mut request) = serde_json::from_slice::<Value>(&invocation.arguments)
        {
            let answer = tokio::task::spawn_blocking(move || crate::backup_code::ask(principal));
            match await_with_daemon_shutdown(&mut stop, &mut lease, answer).await {
                Ok(Ok(Some(key))) => {
                    request["recovery_key"] = key.into();
                    invocation.arguments = request.to_string().into_bytes();
                    continue;
                }
                Ok(_) => {}
                Err(()) => {
                    for upload in &invocation.uploads {
                        let wait = Duration::from_secs(1);
                        crate::transfer::discard(&client, upload.id, wait).await;
                    }
                    return 130;
                }
            }
        }
        if authority_change && rtk_env::failpoint!("backup.after_reply").is_err() {
            break Err(SurfaceError::OutcomeUnknown);
        }
        // Only the daemon knows whose link it is. It has sent nothing yet (§18.7).
        if operation == OperationId::Join
            && let Ok(body) = &result
            && let Ok(value) = serde_json::from_slice::<Value>(body)
            && value["reply"]["reason"] == rtk_sdk::GUEST_ROUTE
        {
            if !cli.json {
                eprintln!("{}", rtk_sdk::GUEST_ROUTE);
                let answer = tokio::task::spawn_blocking(confirm_join);
                match await_with_daemon_shutdown(&mut stop, &mut lease, answer).await {
                    Ok(Ok(true)) if accept_disclosure(&mut invocation) => continue,
                    Ok(_) => {}
                    Err(()) => {
                        for upload in &invocation.uploads {
                            let wait = Duration::from_secs(1);
                            crate::transfer::discard(&client, upload.id, wait).await;
                        }
                        return 130;
                    }
                }
            }
            let reason = format!(
                "{} To agree, run rtk join again with --accept-disclosure.",
                rtk_sdk::GUEST_ROUTE
            );
            let value = reported(operation, Outcome::CeremonyRequired, Some(&reason));
            break Ok(vec![value.to_string().into_bytes()]);
        }
        break result.map(|body| vec![body]);
    };
    for staged in &invocation.uploads {
        crate::transfer::discard(&client, staged.id, call_timeout).await;
    }
    let bodies = match bodies {
        Ok(bodies) => bodies,
        Err(error) => {
            let error = crate::session::unanswered(&client, &mut lease, error).await;
            let reason = match (&error, operation) {
                (SurfaceError::TimedOut, _) if paste => {
                    format!("The paste was not confirmed in time. {PASTE_UNFINISHED}")
                }
                _ if paste => format!("{error}. {PASTE_UNFINISHED}"),
                (SurfaceError::Malformed, _) => {
                    malformed_arguments(operation, &invocation.arguments)
                }
                (SurfaceError::DaemonDied, _) => error.to_string(),
                (_, OperationId::Up) => format!(
                    "{error}. The installation is not finished: `rtk up` goes on where it stopped"
                ),
                _ => error.to_string(),
            };
            let value = if authority_change {
                reported(
                    operation,
                    Outcome::OutcomeUnknown { reason: None },
                    Some(
                        "the authority may have committed the change. Run rtk backup list --at-authority before trying again",
                    ),
                )
            } else {
                reported(operation, error.outcome(), Some(&reason))
            };

            emit_line(render(&value, cli.json));
            if let Some(lease) = lease {
                lease.shutdown().await;
            }
            return response_exit_code(&value);
        }
    };
    let mut exit_code = 0;
    for body in bodies {
        if let Some(program) = invocation.delegate_program.take()
            && let Some(interrupts) = &mut interrupts
            && let Ok(rtk_api::dto::Response {
                reply: Reply::Completed { result },
                ..
            }) = serde_json::from_slice(&body)
        {
            let (answer, code) = crate::delegate::attend(
                &client,
                result,
                &program,
                interrupts,
                cli.json,
                call_timeout,
            )
            .await;
            match answer["reply"]["result"]["output"].as_str() {
                Some(output) if !cli.json => print!("{output}"),
                None if !cli.json && answer["reply"]["status"] == "completed" => {}
                _ => emit_line(render(&answer, cli.json)),
            }
            if let Some(lease) = lease {
                lease.shutdown().await;
            }
            return code;
        }
        let mut value: Value = match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => {
                let value = reported(
                    operation,
                    Outcome::OutcomeUnknown { reason: None },
                    Some("response"),
                );
                emit_line(render(&value, cli.json));
                if let Some(lease) = lease {
                    lease.shutdown().await;
                }
                return response_exit_code(&value);
            }
        };
        if let Some(side) = computer
            && value["reply"]["status"] == "completed"
        {
            let link = crate::computer::link(side, &client, call_timeout, &value);
            value = match await_with_daemon_shutdown(&mut stop, &mut lease, link).await {
                Ok(reply) => reply,
                Err(()) => return 130,
            };
        }
        if let Some(secret_value) = invocation.secret_value.take() {
            let custodian = installed.as_ref().map(|installed| installed.custodian_uid);
            value = ingest_secret(operation, value, secret_value, custodian).await;
            if value["reply"]["outcome"] == serde_json::json!(Outcome::ImportedPendingActivation)
                && let Some(secret) = invocation.shown_once.take()
            {
                value["reply"]["result"]["webhook_secret"] = Value::String(secret.to_string());
            }
        }
        if let Some(path) = invocation.replace_backup.as_deref()
            && value["reply"]["status"] == "completed"
        {
            let transfer = serde_json::from_value::<CompletedTransfer>(
                value["reply"]["result"]["replacement"].take(),
            );
            let outcome = match (invocation.uploads.first().map(|u| &u.source), transfer) {
                (Some(crate::transfer::Source::Bytes(original)), Ok(transfer)) => {
                    let id = transfer.upload;
                    let result =
                        replace_backup(&client, path, original, transfer, call_timeout).await;
                    crate::transfer::discard(&client, id, call_timeout).await;
                    result
                }
                _ => Err(Outcome::Malformed),
            };
            if let Err(error) = outcome {
                let reason = match error {
                    Outcome::OutcomeUnknown { .. } => {
                        "the replacement was published but durability is uncertain. Check the file with rtk backup list --backup before trying again"
                    }
                    Outcome::CasConflict => {
                        "the file is busy or changed. This command did not replace it"
                    }
                    _ => {
                        "the replacement could not be saved. This command did not replace the original"
                    }
                };
                value = reported(operation, error, Some(reason));
            }
        }
        let mut shown = false;
        let directory = invocation.bundle_output.as_deref();
        let qr = (operation == OperationId::BundleExport)
            .then(|| serde_json::from_slice::<BundleExportRequest>(&invocation.arguments).ok())
            .flatten()
            .filter(|request| request.qr);
        let print_qr = qr.is_some() && directory.is_none() && !cli.json;
        if (directory.is_some() || print_qr) && value["reply"]["status"] == "completed" {
            let result = &value["reply"]["result"];
            // What the backup holds and what it does not is read before the file is there.
            if let Some(contents) = crate::backup_contents(result) {
                eprintln!("{contents}");
            }
            let transfers = if operation == OperationId::BackupCreate {
                serde_json::json!({"items":[result["backup"]]})
            } else if operation == OperationId::BackupManage {
                serde_json::json!({"items":[result["replacement"]]})
            } else {
                result.clone()
            };
            match crate::transfer::export(&client, directory, &transfers, call_timeout, qr).await {
                Ok(receipts) => {
                    if operation == OperationId::BundleExport {
                        value["reply"]["result"] = receipts;
                    }
                    shown = print_qr;
                }
                Err(outcome) => {
                    let reason = if outcome == Outcome::BundleStale {
                        BundleExportRequest::RESTART_QR
                    } else if print_qr {
                        "cannot print QR codes"
                    } else {
                        "cannot write to a new directory"
                    };
                    value = reported(operation, outcome, Some(reason));
                }
            }
        }
        if matches!(operation, OperationId::Paste | OperationId::LinkCreate)
            && value["reply"]["status"] == "completed"
        {
            if !cli.json
                && let Some(notice) = value["reply"]["result"]["sharing_notice"].as_str()
            {
                eprintln!("{notice}");
            }
            match crate::link::deliver(&client, &mut value, call_timeout).await {
                Ok(Some(url)) => {
                    let passphrase = invocation.passphrase.take();
                    if cli.json {
                        if let Some(passphrase) = &passphrase {
                            value["reply"]["result"]["passphrase"] =
                                Value::String(passphrase.expose_secret().to_owned());
                        }
                    } else if operation == OperationId::Paste {
                        emit_line(url.as_str());
                        if let Some(passphrase) = &passphrase {
                            eprintln!(
                                "passphrase: {} (hand it over separately from the URL)",
                                passphrase.expose_secret()
                            );
                        }
                        shown = true;
                    } else if let Some(told) = &invocation.invited {
                        let link = value["reply"]["result"]["link"].as_str();
                        emit_line(told.text(link.unwrap_or("LINK"), url.as_str()));
                        shown = true;
                    } else if let Some(passphrase) = &passphrase {
                        value["reply"]["result"]["passphrase"] =
                            Value::String(passphrase.expose_secret().to_owned());
                    }
                }
                Ok(None) => {}
                Err(outcome) if paste => {
                    value = reported(operation, outcome, Some(PASTE_UNFINISHED))
                }
                Err(outcome) => value = reported(operation, outcome, Some("link handoff")),
            }
        }
        if value["reply"]["status"] == "completed"
            && let Some(pending) = invocation.ticket.take()
            && let Err(outcome) = crate::ticket::finish(pending, &mut value)
        {
            value = reported(operation, outcome, Some("enrollment ticket"));
        }
        if operation == OperationId::Enroll
            && value["reply"]["status"] == "completed"
            && value["reply"]["result"]["claim"].is_string()
        {
            submit_claim(&client, &mut value).await;
        }
        // An installed service is nobody's workspace: its identity lives in its own state.
        let enrollment =
            operation == OperationId::Enroll && value["reply"]["result"]["credential"].is_string();
        let named_agent = operation == OperationId::Up && cli.agent.is_some();
        if (enrollment || named_agent)
            && cli.service.is_none()
            && value["reply"]["status"] == "completed"
            && let Ok(cwd) = std::env::current_dir()
            && let Ok(device) = serde_json::from_value::<rtk_types::DeviceId>(
                value["reply"]["result"]["device"].clone(),
            )
            && crate::workspace::bind(&cwd, device).is_err()
        {
            // The device is enrolled, which nothing takes back: only the workspace's reference to
            // it could not be kept.
            let told = value["reply"]["result"]["note"]
                .as_str()
                .unwrap_or_default();
            value["reply"]["result"]["note"] = format!(
                "{told}{}The device is enrolled. This directory could not be bound to it, so specify the agent and its installation when you work here.",
                if told.is_empty() { "" } else { " " },
            )
            .into();
        }
        if let Some(side) = computer
            && value["reply"]["status"] == "completed"
        {
            match side {
                Computer::Add => {
                    if let Some(note) = value["reply"]["result"]["note"].as_str() {
                        eprintln!("{note}");
                    }
                    eprintln!("Copy the whole approval block, including the backslashes.");
                    if let Some(approval) = value["reply"]["result"]["approval"].as_str() {
                        emit_line(crate::computer::wrap_approval(approval));
                        shown = true;
                    }
                }
                Computer::Join => {
                    shown = true;
                    if let Some(initial) = lease.take() {
                        eprintln!(
                            "Linked. If interrupted, run `rtk daemon run` and `rtk up` here to continue."
                        );
                        initial.shutdown().await;
                        let state = cli
                            .state_dir
                            .clone()
                            .unwrap_or_else(crate::default_state_dir);
                        let mut restarted = None;
                        let notes =
                            crate::computer::open_notes(&state, &mut restarted, call_timeout);
                        let reply = await_with_daemon_shutdown(&mut stop, &mut lease, notes).await;
                        lease = restarted;
                        match reply {
                            Ok(reply) => value = reply,
                            Err(()) => {
                                if let Some(lease) = lease {
                                    lease.shutdown().await;
                                }
                                return 130;
                            }
                        }
                        shown = value["reply"]["status"] == "completed";
                    }
                }
            }
        }
        if registers_service && value["reply"]["status"] == "completed" {
            // The service takes the state over from the daemon this command started.
            if let Some(lease) = lease.take() {
                lease.shutdown().await;
            }
            let state = daemon_state_for_socket(&service_socket, cli.state_dir.as_deref(), false);
            value = match state {
                Ok(state) => install_service(&state, false).await,
                Err(error) => reported(
                    operation,
                    error.outcome(),
                    Some("the service's state directory"),
                ),
            };
        }
        if !shown {
            emit_line(render(&value, cli.json));
        }
        if let Some((platform, target, credential)) = invocation.direct_notify.take() {
            if value["reply"]["status"] == "completed" {
                let notice = async {
                    let space = serde_json::from_value(value["reply"]["result"]["space"].clone())
                        .map_err(|_| SurfaceError::Malformed)?;
                    let input = NotifyAddRequest {
                        platform,
                        target,
                        credential: Some(credential),
                        destinations: vec![NotifySpace {
                            space,
                            space_alias: "conversation".into(),
                        }],
                        mentions: false,
                        replies: false,
                        sender_alias: false,
                        choice: DigestChoice::EveryMessage,
                        cadence: DigestCadence::Immediate,
                    };
                    let bytes = serde_json::to_vec(&input).map_err(|_| SurfaceError::Malformed)?;
                    let response = client
                        .call(OperationId::NotifyAdd.spec(), &bytes, call_timeout)
                        .await?;
                    serde_json::from_slice::<Value>(&response).map_err(|_| SurfaceError::Malformed)
                }
                .await;
                value = notice.unwrap_or_else(|error| {
                    reported(
                        OperationId::NotifyAdd,
                        error.outcome(),
                        Some("direct space opened, notify registration unconfirmed"),
                    )
                });
                emit_line(render(&value, cli.json));
            } else if !cli.json {
                eprintln!(
                    "Notifications were not registered. Repeat the command after the peer joins."
                );
            }
        }
        let code = response_exit_code(&value);
        if code != 0 {
            exit_code = code;
        }
    }
    if let Some(lease) = lease {
        lease.shutdown().await;
    }
    exit_code
}

/// Allow the daemon to return its own timeout before the transport gives up.
const ENROLL_PATIENCE: u64 = rtkd_core::api::ENROLL_DEADLINE.as_secs() + 5;

async fn complete_handover(
    client: &SurfaceClient,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>, SurfaceError> {
    let invalid = || SurfaceError::OutcomeUnknown;
    let mut response: Response<EnrollmentResult> =
        serde_json::from_slice(&body).map_err(|_| invalid())?;
    let Reply::Completed { result } = &mut response.reply else {
        return Ok(body);
    };
    if result.handover_next.is_none() {
        return Ok(body);
    }
    result
        .collect_handover(
            async |page| {
                let request = serde_json::to_vec(&page).map_err(|_| invalid())?;
                let body = client
                    .call(OperationId::Enroll.spec(), &request, timeout)
                    .await?;
                let next: Response<EnrollmentResult> =
                    serde_json::from_slice(&body).map_err(|_| invalid())?;
                match next.reply {
                    Reply::Completed { result } => Ok(result),
                    _ => Err(invalid()),
                }
            },
            invalid,
        )
        .await?;
    serde_json::to_vec(&response).map_err(|_| invalid())
}

/// Send a ticket's claim to the organization's identity authority through the broker this machine
/// is connected to, so that nobody has to carry it. Where that is not possible now, the answer
/// keeps the claim and says why.
async fn submit_claim(client: &SurfaceClient, value: &mut Value) {
    let claim = value["reply"]["result"]["claim"].clone();
    let request = serde_json::json!({
        "new_device": false,
        "display_name": "",
        "link": { "step": "submit-claim", "claim": claim },
    });
    let body = request.to_string();
    let asked = client.call(
        OperationId::Enroll.spec(),
        body.as_bytes(),
        Duration::from_secs(ENROLL_PATIENCE),
    );
    let what = "waiting for the organization to admit this machine, up to a minute where a clock is a little off";
    let answer = match crate::patiently(what, asked).await {
        Ok(body) => serde_json::from_slice::<Value>(&body).ok(),
        Err(SurfaceError::TimedOut) => Some(reported(
            OperationId::Enroll,
            Outcome::TimedOut,
            Some(rtkd_core::api::ENROLL_TIMEOUT),
        )),
        Err(_) => None,
    };

    const MANUAL: &str = "Carry `claim` to the operator, who runs `rtk enroll --redeem CLAIM`, then run `rtk enroll --accept APPROVAL` here with the approval that prints.";
    let carried = match answer {
        Some(mut answer) => {
            // Delivery is unknown. Keep both the timeout and the exact submitted claim.
            if answer["reply"]["outcome"] == Outcome::TimedOut.to_string() {
                answer["reply"]["result"] = serde_json::json!({
                    "claim": claim,
                    "next": format!("The authority may already have acted. Repeat the same command on this machine to resume, or complete enrollment by hand. {MANUAL}"),
                });
                *value = answer;
                return;
            }
            let unsent = ["target-unavailable", "policy-input-stale"]
                .iter()
                .any(|outcome| answer["reply"]["outcome"] == *outcome);
            if !unsent {
                *value = answer;
                return;
            }
            answer["reply"]["reason"].clone()
        }
        None => Value::Null,
    };
    let result = &mut value["reply"]["result"];
    result["not_sent"] = if carried.is_null() {
        Value::String("the daemon did not answer".into())
    } else {
        carried
    };
    result["next"] = Value::String(match result["not_sent"].as_str() {
        Some(rtk_sdk::CLOCKS_APART) => "Set both clocks right, then repeat the same enrollment command on this machine.".into(),
        Some(rtk_sdk::DATED_AHEAD) => "Wait a minute, then repeat the same enrollment command on this machine.".into(),
        Some(rtkd_core::identity::ENROLL_TLS) => "Check the clock and server certificate, then repeat the same enrollment command on this machine.".into(),
        _ => format!("{MANUAL} Or run the same command again when the organization's server is reachable."),
    });
}

/// `rtk daemon run`: one daemon for every agent of the installation, in the foreground, until it
/// is interrupted. Commands and plugins of this account use it while it runs.
async fn run_daemon(cli: &Cli) -> i32 {
    let state = cli
        .state_dir
        .clone()
        .unwrap_or_else(crate::default_state_dir);
    let Ok(mut stop) = crate::Stop::listen() else {
        eprintln!("this system does not tell the daemon when to stop, so it does not start");
        return 4;
    };
    let mut lease = match crate::session::connect(
        &state,
        None,
        Some(crate::session::Start {
            share: true,
            person: false,
        }),
    )
    .await
    {
        Ok((_, Some(lease))) => lease,
        Ok((_, None)) => {
            eprintln!("a daemon is already running for {}", state.display());
            return 0;
        }
        Err(error) => {
            let value = reported(
                OperationId::DaemonStart,
                error.outcome(),
                Some(&error.to_string()),
            );
            emit_line(render(&value, cli.json));
            return response_exit_code(&value);
        }
    };
    eprintln!(
        "the daemon for {} is running; stop it with Ctrl-C",
        state.display()
    );
    tokio::select! {
        () = stop.asked() => {}
        () = lease.ended() => {
            eprintln!("the daemon ended by itself; what it wrote is above. Start it again with `rtk daemon run`");
            return 4;
        }
    }
    lease.shutdown().await;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// clap checks a command's arguments only when it is used, and some exist on one platform only.
    #[test]
    fn every_command_names_arguments_that_exist_here() {
        Cli::command().debug_assert();
    }

    /// PRD §12.5: a delegate's words do not pass for its author's.
    #[test]
    fn a_shown_snapshot_says_which_message_a_delegate_wrote() {
        let author = rtk_types::PrincipalId::from_bytes([1; 16]);
        let delegate = rtk_types::PrincipalId::from_bytes([2; 16]);
        let message = |on_behalf_of| rtk_links::snapshot::SnapshotMessage {
            message: rtk_types::MessageRef {
                space: rtk_types::SpaceId::from_bytes([3; 16]),
                seq: rtk_types::Seq(1),
                header_digest: rtk_types::HeaderDigest::from_bytes([4; 32]),
            },
            author,
            on_behalf_of,
            thread: rtk_types::ThreadId::from_bytes([5; 16]),
            at: rtk_types::Timestamp::from_millis(0),
            payload: rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "done".into(),
                supersedes: None,
            }),
            reply_to: None,
            refs: Vec::new(),
            attachments: Vec::new(),
        };
        let shown = render_snapshot(&rtk_links::snapshot::Snapshot {
            messages: vec![message(None), message(Some(delegate))],
            skipped: Vec::new(),
        });
        let shown = String::from_utf8(shown).unwrap();
        let named: Vec<_> = shown
            .lines()
            .filter(|line| line.starts_with(&author.to_string()))
            .map(|line| line.contains(&delegate.to_string()))
            .collect();
        assert_eq!(named, [false, true], "{shown}");
        assert!(shown.contains(&format!("{author} (delegate attribution unknown)")));
        assert!(shown.contains(&format!(
            "{author} (link creator names delegate {delegate})"
        )));
    }

    #[test]
    fn a_delegates_scope_is_required_unless_the_whole_request_is_given() {
        let parses =
            |args: &[&str]| Cli::try_parse_from(["rtk", "delegate"].iter().chain(args)).is_ok();
        assert!(parses(&["create", "--args", "{}"]));
        assert!(!parses(&["create"]));
        assert!(!parses(&["create", "--args", "{}", "--allow", "read"]));
        assert!(!parses(&["run", "--allow", "read", "--", "true"]));
    }

    #[cfg(feature = "rehearse")]
    #[test]
    fn failed_surface_check_names_the_scenario_seed_and_reason() {
        let mut report = rtk_harness::ScenarioResult {
            id: "H-RCH-4".into(),
            coverage: rtk_harness::Coverage::Rehearsed,
            evidence: EvidenceStatus::Rehearsed,
            checks: vec![("exchange".into(), true)],
            missing: vec![],
        };
        report.record_check("platform refusal".into(), false);
        let reason = rehearsal_failure(&report, 17);
        assert!(reason.contains("H-RCH-4 seed 17") && reason.contains("platform refusal"));
    }

    #[test]
    fn custodian_answers_are_not_discarded_after_the_plan() {
        let mut pending = serde_json::json!({
            "reply": {"status": "completed", "result": {"request": "request:aaaaaaaaaaaaaaaaaaaaaaaaaa"}}
        });
        apply_ingest_answer(
            OperationId::SecretPut,
            &mut pending,
            IngestAnswer::PendingActivation {
                exposure: vec!["the rtk process".to_owned()],
            },
        )
        .unwrap();
        assert_eq!(pending["reply"]["outcome"], "imported, pending-activation");
        assert!(
            pending["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("the rtk process")
        );

        let handle = rtk_types::SecretHandle::new(
            SecretHandleId::from_bytes([8; 16]),
            "imported".to_owned(),
            rtk_types::SecretKind::Token,
            Vec::new(),
            None,
            rtk_types::Timestamp::from_millis(1),
            Vec::new(),
        );
        let handle_id = handle.id().to_string();
        let mut sealed = serde_json::json!({
            "reply": {"status": "completed", "result": {"request": "request:aaaaaaaaaaaaaaaaaaaaaaaaaa"}}
        });
        apply_ingest_answer(
            OperationId::SecretPut,
            &mut sealed,
            IngestAnswer::Sealed {
                payload: rtk_proto::SecretPayload {
                    handle,
                    envelopes: Vec::new(),
                    policy: Vec::new(),
                    authority: None,
                },
                exposure: vec!["the rtk process".to_owned()],
                public: None,
                twin: None,
            },
        )
        .unwrap();
        assert_eq!(sealed["reply"]["result"]["handle"]["id"], handle_id);
        assert_eq!(sealed["reply"]["result"]["exposure"][0], "the rtk process");
    }

    #[test]
    fn typed_install_defaults_to_user_install() {
        let invocation = install_invocation(&InstallArgs {
            kt_trust: None,
            partner_orgs: None,
            fetch_partners: false,
            system: false,
            no_service: false,
            remove: false,
            args: None,
            installer: Vec::new(),
        })
        .unwrap();
        assert_eq!(invocation.operation, OperationId::Install);
        assert_eq!(invocation.arguments, br#"{"system":false}"#);
    }

    #[test]
    fn typed_send_builds_request_and_generates_idempotency_key() {
        let invocation = send_invocation(&SendArgs {
            space: Some("space:aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
            thread: None,
            text: Some("hello".to_owned()),
            idempotency_key: None,
            reply_to: None,
            automatic: false,
            directed: false,
            quote: None,
            mentions: Vec::new(),
            mention_roles: Vec::new(),
            mention_all: false,
            audience: Vec::new(),
            wake: None,
            multicast: false,
            refs: Vec::new(),
            args: None,
        })
        .unwrap();
        let request: MessageSendRequest = serde_json::from_slice(&invocation.arguments).unwrap();
        assert_eq!(request.text, "hello");
        assert_eq!(
            request.space.to_string(),
            "space:aaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            request.idempotency_key.to_string().len(),
            "request:".len() + 26
        );
        assert_eq!(
            invocation.generated_idempotency_key,
            Some(request.idempotency_key)
        );
    }

    #[test]
    fn explain_secret_continues_at_the_requested_sequence() {
        let id = rtk_types::SecretHandleId::from_bytes([8; 16]);
        assert!(
            matches!(explain_target("secret",&format!("{id}@17")).unwrap(), ExplainTarget::SecretLedger {handle,after:17} if handle==id)
        );
        assert!(explain_target("secret", &format!("{id}@-1")).is_err());
    }

    #[test]
    fn typed_explain_supports_bound_and_link() {
        let bound = explain_invocation(&ExplainArgs {
            target: Some("bound".to_owned()),
            id: Some(rtk_types::Param::QL.to_string()),
            diagram: false,
            args: None,
        })
        .unwrap();
        let request: ExplainRequest = serde_json::from_slice(&bound.arguments).unwrap();
        assert!(matches!(request.target, ExplainTarget::Bound(_)));

        let link = rtk_types::LinkId::from_bytes([4; 16]);
        let invocation = explain_invocation(&ExplainArgs {
            target: Some("link".to_owned()),
            id: Some(link.to_string()),
            diagram: true,
            args: None,
        })
        .unwrap();
        let request: ExplainRequest = serde_json::from_slice(&invocation.arguments).unwrap();
        assert!(matches!(request.target, ExplainTarget::Link(value) if value == link));
        assert!(request.diagram);
    }

    #[test]
    fn typed_dm_accepts_principal_and_requires_destination_for_secret_mounts() {
        let principal = PrincipalId::from_bytes([5; 16]);
        let invocation = dm_invocation(&DmArgs {
            target: Some(principal.to_string()),
            new: true,
            from_bridged: None,
            notify: Vec::new(),
            note: Some("hello".into()),
            args: None,
        })
        .unwrap();
        let request: DmRequest = serde_json::from_slice(&invocation.arguments).unwrap();
        assert_eq!(
            request,
            DmRequest::Direct {
                new: true,
                target: PrincipalTarget::Id { principal },
                note: Some("hello".into()),
            }
        );
        assert!(
            parse_secret_mounts(&RunArgs {
                secrets: vec!["NAME=secret:aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()],
                secret_files: Vec::new(),
                secret_stdin: None,
                enforcement: "X0".to_owned(),
                budget: None,
                args: None,
                command: vec!["true".to_owned()],
            })
            .is_err()
        );
    }

    #[test]
    fn native_open_keeps_the_fragment_for_local_opening() {
        let origin = rtk_net::Origin::parse("https://example.invalid").unwrap();
        let fragment = rtk_links::urls::Fragment::generate(origin.clone());
        let public =
            rtk_links::urls::PublicLinkUrl::new(origin, rtk_types::LinkId::from_bytes([7; 16]))
                .unwrap();
        let url = fragment.share(public.as_str()).unwrap().as_str().to_owned();
        let invocation = open_invocation(
            &OpenArgs {
                url: Zeroizing::new(url),
                redeem: false,
                passphrase_file: None,
                passphrase_stdin: false,
            },
            OperationId::LinkOpen,
        )
        .unwrap();
        assert!(invocation.native_open.is_some());
        assert!(!String::from_utf8_lossy(&invocation.arguments).contains('#'));
    }

    #[test]
    fn native_open_accepts_a_shortener_url() {
        let pinned = rtk_net::Origin::parse("https://example.invalid").unwrap();
        let shortener = rtk_net::Origin::parse("https://short.invalid").unwrap();
        let fragment = rtk_links::urls::Fragment::generate(pinned);
        let public =
            rtk_links::urls::PublicLinkUrl::new(shortener, rtk_types::LinkId::from_bytes([8; 16]))
                .unwrap();
        let url = fragment.share(public.as_str()).unwrap().as_str().to_owned();
        let invocation = open_invocation(
            &OpenArgs {
                url: Zeroizing::new(url),
                redeem: false,
                passphrase_file: None,
                passphrase_stdin: false,
            },
            OperationId::LinkOpen,
        )
        .unwrap();
        assert!(invocation.native_open.is_some());
        assert!(!String::from_utf8_lossy(&invocation.arguments).contains('#'));
    }

    #[test]
    fn custodian_refusal_is_reported_as_the_real_secret_outcome() {
        let mut value = serde_json::json!({
            "reply": {"status": "completed", "result": {}}
        });
        apply_ingest_answer(
            OperationId::SecretPut,
            &mut value,
            IngestAnswer::Refused(Outcome::PolicyDenied),
        )
        .unwrap();
        assert_eq!(value["reply"]["outcome"], "policy-denied");
        assert_eq!(response_exit_code(&value), 3);
        apply_ingest_answer(
            OperationId::SecretPut,
            &mut value,
            IngestAnswer::Refused(Outcome::BoundViolated {
                parameter: rtk_types::Param::QL,
            }),
        )
        .unwrap();
        assert!(value.to_string().contains("too weak"));
    }

    #[test]
    fn response_exit_code_rejects_unknown_present_outcomes() {
        let operation = OperationId::SecretPut;
        assert_eq!(
            response_exit_code(&reported(
                operation,
                Outcome::ImportedPendingActivation,
                None
            )),
            8
        );
        assert_eq!(
            response_exit_code(&serde_json::json!({
                "reply": {"status": "reported", "outcome": "future-outcome"}
            })),
            6
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_stream_uses_the_trusted_custodian_socket_and_preserves_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let directory = tempfile::tempdir().unwrap();
        let socket_path = directory.path().join("custodian.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let request = rtk_types::RequestId::from_bytes([9; 16]);
        let expected_path = format!("PUT /v1/imports/{request} HTTP/1.1");
        let plan = SecretIngestPlan {
            custodian_socket: socket_path.display().to_string(),
            request,
            proposal: None,
        };
        let answer = IngestAnswer::PendingActivation {
            exposure: vec!["the rtk process".to_owned()],
        };
        let expected = b"value-from-stdin".to_vec();
        let expected_body = expected.clone();
        let expected_answer = answer.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request_bytes = Vec::new();
            let mut chunk = [0_u8; 4096];
            let header_end = loop {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                request_bytes.extend_from_slice(&chunk[..read]);
                if let Some(end) = request_bytes
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                {
                    break end + 4;
                }
            };
            let header = std::str::from_utf8(&request_bytes[..header_end]).unwrap();
            assert!(header.contains(&expected_path));
            assert!(
                header
                    .lines()
                    .any(|line| { line.eq_ignore_ascii_case("authorization: Bearer test-token") })
            );
            let length = header
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .or_else(|| {
                    header
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                })
                .unwrap()
                .parse::<usize>()
                .unwrap();
            while request_bytes.len() < header_end + length {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                request_bytes.extend_from_slice(&chunk[..read]);
            }
            assert_eq!(
                &request_bytes[header_end..header_end + length],
                expected_body
            );
            let body = serde_json::to_vec(&answer).unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
        });
        let token = Zeroizing::new("Bearer test-token".to_owned());
        let received = stream_secret_plan_to(
            Zeroizing::new(expected),
            &plan,
            "imports",
            &token,
            &socket_path,
            nix::unistd::geteuid().as_raw(),
        )
        .await
        .unwrap();
        assert_eq!(received, expected_answer);
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_stream_rejects_untrusted_plan_socket_and_peer_uid() {
        use tokio::io::AsyncReadExt;

        let directory = tempfile::tempdir().unwrap();
        let trusted_path = directory.path().join("trusted.sock");
        let listener = tokio::net::UnixListener::bind(&trusted_path).unwrap();
        let request = rtk_types::RequestId::from_bytes([7; 16]);
        let wrong_plan = SecretIngestPlan {
            custodian_socket: directory.path().join("other.sock").display().to_string(),
            request,
            proposal: None,
        };
        let token = Zeroizing::new("Bearer test-token".to_owned());
        let mismatch = stream_secret_plan_to(
            Zeroizing::new(b"value".to_vec()),
            &wrong_plan,
            "imports",
            &token,
            &trusted_path,
            nix::unistd::geteuid().as_raw(),
        )
        .await;
        assert_eq!(mismatch.unwrap_err(), SurfaceError::Authentication);
        drop(listener);

        let peer_path = directory.path().join("peer.sock");
        let listener = tokio::net::UnixListener::bind(&peer_path).unwrap();
        let plan = SecretIngestPlan {
            custodian_socket: peer_path.display().to_string(),
            request,
            proposal: None,
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0_u8; 1];
            let read =
                tokio::time::timeout(Duration::from_millis(100), stream.read(&mut bytes)).await;
            assert!(matches!(read, Err(_) | Ok(Ok(0))));
        });
        let wrong_uid = stream_secret_plan_to(
            Zeroizing::new(b"value".to_vec()),
            &plan,
            "imports",
            &token,
            &peer_path,
            nix::unistd::geteuid().as_raw().saturating_add(1),
        )
        .await;
        assert_eq!(wrong_uid.unwrap_err(), SurfaceError::Authentication);
        server.await.unwrap();
    }
}
