//! The headless daemon's synchronous re-exec boundary and process entry points (§17.5).
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

use clap::{Parser, Subcommand};
use rtk_env::log::{self, Program, Step};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::{Error, Result, process::ProcessRole, service::Service};
use std::{io::Read, path::PathBuf, sync::Arc, time::Duration};

#[cfg(any(unix, windows))]
mod release;
#[cfg(all(any(unix, windows), feature = "broker"))]
mod server;

#[derive(Parser)]
#[command(name = "rtkd", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
/// Device enrollment, approval and local retirement (§4.3, §4.6).
#[cfg(any(unix, windows))]
#[derive(Subcommand)]
enum DeviceStep {
    /// Permanently stop this copy from using a suspected key. Stop the daemon first.
    /// Revoke the device separately and enroll a replacement in a fresh directory.
    Suspect {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Enroll this computer as your first device through organization sign-in or an invitation.
    /// Run `rtk connect` for the same state directory first, and only on a computer of your own
    /// where no agent runs.
    Enroll {
        #[arg(long)]
        state_dir: PathBuf,
        /// A file holding the invitation, or the enrollment link you were sent. Whoever has it can
        /// use it once, so delete it afterwards.
        #[arg(long, required_unless_present = "oidc", conflicts_with = "oidc")]
        invitation: Option<PathBuf>,
        /// Sign in at your organization's provider, then confirm and use your passkey.
        #[arg(long)]
        oidc: bool,
        /// Optional file holding the signed handover from the daemon's org-sign-in step.
        #[arg(long, requires = "oidc")]
        handover: Option<PathBuf>,
        /// Local agent selection file for a two-way SSH or OpenPGP identity attestation.
        #[arg(long)]
        attest: Option<PathBuf>,
    },
    /// Say whether the recovery code on your paper, which you type, is the one that a message names by
    /// its key. Only on a computer of your own where no agent runs. The code is kept nowhere, but what
    /// you type stays visible in the terminal and its scrollback: clear them afterwards.
    CheckCode {
        #[arg(long)]
        key: String,
    },
    /// Answer `rtk enroll --add-device`. For a system install, write down the recovery
    /// sheet before carrying back the final answer and comparison code. Keep the sheet private.
    Join {
        /// A directory of its own for this device's keys.
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// On the daemon's machine, as root: admit the first device of an installed service, whose
    /// answer comes on the input. Its operator cannot, because their agents hold the same
    /// credential.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Admit {
        /// The installed service: `endpoint` or `bridge-<platform>`.
        #[arg(long)]
        service: String,
        /// The code the device shows.
        #[arg(long)]
        code: String,
    },
    /// On the daemon's machine, as root: remove a device of an installed service's principal,
    /// also the one its person decides on. Everybody else has to be confirmed on that device.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Revoke {
        /// The installed service: `endpoint` or `bridge-<platform>`.
        #[arg(long)]
        service: String,
        /// The device, as `rtk device list` names it.
        #[arg(long)]
        device: rtk_types::DeviceId,
    },
    /// On the daemon's machine, as root: expel a member of the organization an installed service
    /// runs, for good. Everybody else has to confirm `rtk enroll --expel`.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Expel {
        /// The installed service: `endpoint` or `bridge-<platform>`.
        #[arg(long)]
        service: String,
        #[arg(long)]
        member: rtk_types::PrincipalId,
        /// With all agents that came in through it.
        #[arg(long)]
        with_agents: bool,
    },
    /// On the daemon's machine, as root: object to a recovery of an installed service's principal,
    /// within its 72 hours. The person's own device does that with `rtkd recovery object`.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Object {
        /// The installed service: `endpoint` or `bridge-<platform>`.
        #[arg(long)]
        service: String,
        /// The proposal the recovery is shown under.
        #[arg(long)]
        proposal: rtk_types::ProposalId,
    },
    /// Take on the identity the daemon's machine approved.
    Finish {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Show the proposal `rtk proposal get` printed, of any kind but a reveal, and sign it once its
    /// code is typed back.
    Confirm {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Read a secret's value here and nowhere else: prints a key for `rtk secret reveal`, confirms
    /// the proposal that printed, and shows the value the same command then seals to the key. A
    /// device with one controller key signs for the 72 hours in which your devices can object.
    Reveal {
        #[arg(long)]
        state_dir: PathBuf,
        /// After those 72 hours: show the value `rtk secret reveal` printed for the same key.
        #[arg(long)]
        finish: bool,
    },
    /// Show a controller statement given as JSON, and sign it with this device's controller keys
    /// once its code is typed back.
    Sign {
        #[arg(long)]
        state_dir: PathBuf,
        /// Add a controller signature from the agent named in this local file.
        #[arg(long)]
        signer: Option<PathBuf>,
        /// Return both key-bind signatures for this role binding using the selected agent.
        #[arg(long)]
        attest: Option<PathBuf>,
    },
}
/// The code is shown and typed here, and nowhere else.
#[cfg(any(unix, windows))]
#[derive(Subcommand)]
enum RecoveryStep {
    /// On your second device: receive the recovery code your daemon's device made, once.
    Save {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// When every device is lost: certify the new device whose request (`rtk enroll --recover`)
    /// comes on the input, with the code typed after it. Shows the code that replaces it.
    /// With `--state-dir`, when your own device is lost: make this one take its place. The text of
    /// `rtk enroll --recover-device` comes on the input.
    Use {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[command(flatten)]
        sealed: SealedCode,
    },
    /// Keep the code under a FIDO2 security key as well: asks the key for its PIN and its touch, then
    /// for the code, and writes a file that only this key opens. Needs libfido2's programs.
    Seal {
        /// Whose code it is.
        #[arg(long)]
        principal: rtk_types::PrincipalId,
        /// The file to write.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// The key, as `fido2-token -L` names it, where more than one is plugged in.
        #[arg(long, value_name = "DEVICE")]
        key_device: Option<String>,
    },
    /// On your own device: show who recovered with your code, and object once you confirmed that. It
    /// works within 72 hours, also after your daemon was removed.
    Object {
        #[arg(long)]
        state_dir: PathBuf,
        /// Also remove the device that recovery brought. This device has to be the one that decides
        /// for you.
        #[arg(long)]
        remove: bool,
    },
    /// Replace the code while you still have it and your devices: the text of `rtk enroll
    /// --change-code` comes on the input, with the code typed after it. Shows the new one.
    Change {
        #[command(flatten)]
        sealed: SealedCode,
        /// Rotate to a fresh PKCS#11 recovery signer instead of a printed code. It only signs, so
        /// this also shows a backup code that opens your backups.
        #[arg(long)]
        next_signer: Option<PathBuf>,
    },
    /// Sign an identity veto for the full hexadecimal digest of a pending decision.
    Veto {
        #[arg(long)]
        signer: PathBuf,
        #[arg(long)]
        principal: rtk_types::PrincipalId,
        #[arg(long)]
        digest: String,
    },
    /// Replace a lost code on the separate device holding the controller threshold.
    ChangeByControllers {
        #[arg(long)]
        state_dir: PathBuf,
        /// Local SSH, OpenPGP or PKCS#11 agent selection, once per external controller.
        #[arg(long)]
        controller: Vec<PathBuf>,
    },
    /// Agree with the code to the removal of a device: the text of `rtk enroll --remove-with-code`
    /// comes on the input, with the code typed after it. Shows the code that replaces it.
    Settle {
        #[command(flatten)]
        sealed: SealedCode,
    },
    /// Type the code to say what backups are sealed to, so that it opens them: `rtk backup create
    /// --recovery-key` takes what this prints where admission supplied no key.
    BackupKey {
        /// Your identity, as the sheet with the code names it.
        #[arg(long)]
        principal: rtk_types::PrincipalId,
    },
    /// Get a backup code of its own, where your recovery key only signs and so opens nothing (an
    /// OpenPGP card, a key on a PKCS#11 token). It is shown once. It opens backups and recovers
    /// nothing. Give the `recovery_key` this prints once to `rtk backup create --recovery-key`.
    BackupCode {
        /// Your identity.
        #[arg(long)]
        principal: rtk_types::PrincipalId,
        /// The recovery key that signs for the code: the selection of a PKCS#11 key, or a file that
        /// names `agent_file` and `binding_file` of an external recovery key. Without it only a user
        /// installation takes the code.
        #[arg(long)]
        signer: Option<PathBuf>,
    },
    /// As administrator, give one backup and its private key directly to the empty
    /// installed custodian. It restarts to adopt them. Keep the key away from agents.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    RestoreCustody {
        #[arg(long)]
        service: String,
        /// The output of rtk --json secret backup.
        #[arg(long)]
        backup: PathBuf,
        /// The administrator-only file from recovery open-backup.
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Have a custodian with new keys take the place of one that signed two uses of the same
    /// place, or whose state somebody else has (PRD §7.7). Its secrets end with it. Without
    /// `--discard-secrets` this only shows them.
    NewCustodian {
        /// The state directory of a user installation. Stop its daemon first.
        #[arg(long, required_unless_present = "service")]
        state_dir: Option<PathBuf>,
        /// An installed service, as administrator. Leave it running.
        #[arg(long, conflicts_with = "state_dir")]
        service: Option<String>,
        /// End the old custodian and every secret in it.
        #[arg(long)]
        discard_secrets: bool,
    },
    /// Type the code to unwrap the key of one backup, which `rtk backup restore --key-file` or
    /// `rtk secret restore --key-file` takes. This says first which code it is: your recovery code or
    /// backup code when the backup was made, which may have been replaced since.
    OpenBackup {
        /// What `rtk backup create` or `rtk backup fetch` wrote, or a file with what `rtk --json secret backup` printed.
        #[arg(long)]
        backup: PathBuf,
        /// Where the key goes: a new file.
        #[arg(long)]
        key_file: PathBuf,
    },
    /// On the device that takes the place of a lost one: take on what `rtk enroll
    /// --admit-recovery` printed. Repeat it with a newer answer to see whether it decides yet.
    Finish {
        #[arg(long)]
        state_dir: PathBuf,
    },
}
/// Take the code from a file instead of having it typed.
#[cfg(any(unix, windows))]
#[derive(clap::Args)]
struct SealedCode {
    /// Local selection for the Ed25519 recovery key in force on a PKCS#11 provider.
    #[arg(long, conflicts_with = "sealed")]
    signer: Option<PathBuf>,
    /// A file that `rtkd recovery seal` wrote. Your security key opens it.
    #[arg(long, value_name = "FILE")]
    sealed: Option<PathBuf>,
    /// The key, as `fido2-token -L` names it, where more than one is plugged in.
    #[arg(long, value_name = "DEVICE", requires = "sealed")]
    key_device: Option<String>,
}
#[cfg(any(unix, windows))]
impl SealedCode {
    fn kept(self) -> Option<rtkd_core::recovery_key::Sealed> {
        Some(rtkd_core::recovery_key::Sealed {
            file: self.sealed?,
            device: self.key_device,
        })
    }
}
/// Every step reads the text an earlier step printed on its input and shows what it signs.
#[cfg(any(unix, windows))]
#[derive(Subcommand)]
enum OrgRootStep {
    /// Create the operator key whose public half goes in the org's operators list.
    OperatorKey {
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Invite a person to enroll a first device. Give the private file only to that person.
    Invite {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// List current members and devices as an organization operator.
    Members {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// List the invitations nobody used yet, at the local authority service.
    Tickets {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        /// Cancel the one with this ID first.
        #[arg(long, value_name = "ID")]
        cancel: Option<String>,
    },
    /// End the probation of a member that came in through an invitation link, at the local
    /// authority service.
    EndProbation {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        principal: rtk_types::PrincipalId,
        /// And that of all agents that came in through it.
        #[arg(long)]
        with_agents: bool,
    },
    /// End a membership, or revoke just one device, at the local authority service.
    Revoke {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        principal: rtk_types::PrincipalId,
        #[arg(long)]
        device: Option<rtk_types::DeviceId>,
        /// With all agents that came in through it.
        #[arg(long)]
        with_agents: bool,
        /// It was stolen at most this long ago (`3d`, `12h`): with the agents that came in through
        /// it since then.
        #[arg(long, value_name = "TIME", value_parser = |text: &str| rtk_types::defaults::duration(text).ok_or("a number with s, m, h or d"), conflicts_with = "with_agents")]
        stolen_within: Option<rtk_types::DurationMs>,
    },
    /// Make an org root, or with `--signer` one of the org's signer keys, in a directory of its
    /// own, and print its public key.
    Create {
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        signer: bool,
    },
    /// Certify a new org's identity authority, described as JSON, and print the org's trust.
    Certify {
        #[arg(long, required_unless_present = "state_dir")]
        key_dir: Option<PathBuf>,
        /// Pin the first signer set of a stopped founder.
        #[arg(long, conflicts_with = "key_dir")]
        state_dir: Option<PathBuf>,
        #[command(flatten)]
        signers: NextSigners,
    },
    /// Certify the identity authority for another year. The root stays, and nobody pins anything
    /// again. Give what it prints to `install`.
    Renew {
        /// For a stopped founder, move the root offline and replace the online signing key.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// The present root's directory, on removable storage for a founder.
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Print a stopped founder's public trust for use on an offline signing machine.
    Export {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Make the next root and sign the change with the present one.
    Rotate {
        /// The present root's directory.
        #[arg(long, required_unless_present = "state_dir")]
        key_dir: Option<PathBuf>,
        /// The next root's directory.
        #[arg(long, required_unless_present = "state_dir")]
        new_key_dir: Option<PathBuf>,
        /// A stopped founder keeps both keys locally.
        #[arg(long, conflicts_with_all = ["key_dir", "new_key_dir"])]
        state_dir: Option<PathBuf>,
        #[command(flatten)]
        signers: NextSigners,
    },
    /// Add one signer's signature to a rotation.
    Sign {
        /// The signer's directory, or the `authority` directory of an authority the org named.
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Declare the present root stolen, since a time in milliseconds since 1970.
    Compromise {
        /// The present root's directory.
        #[arg(long, required_unless_present = "state_dir")]
        key_dir: Option<PathBuf>,
        /// The state of the stopped daemon that founded the org and keeps its root.
        #[arg(long, conflicts_with = "key_dir")]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        since: u64,
    },
    /// Make a root for an org whose root was stolen or lost. Everyone has to pin it by hand.
    Replace {
        /// Where the new root is kept.
        #[arg(long, required_unless_present = "state_dir")]
        new_key_dir: Option<PathBuf>,
        /// The state of the stopped daemon that founded the org. Its authority key is replaced
        /// too, and the credentials it issued are signed again.
        #[arg(long, conflicts_with_all = ["signers", "threshold"])]
        state_dir: Option<PathBuf>,
        /// With `--state-dir`: leave this principal out of the org; repeat it for each. They leave
        /// every space for good, and would need a new identity to come back.
        #[arg(long, requires = "state_dir")]
        without: Vec<rtk_types::PrincipalId>,
        /// Retain this suspect transfer of identity or controllers. Repeat for each decision.
        #[arg(
            long,
            requires = "state_dir",
            conflicts_with = "resume",
            value_name = "PRINCIPAL:POSITION"
        )]
        keep_decision: Vec<String>,
        /// Recover the committed replacement pin without making another root.
        #[arg(long, requires = "state_dir", conflicts_with = "without")]
        resume: bool,
        #[command(flatten)]
        signers: NextSigners,
    },
    /// Write the org's trust for its authority and its broker. Restart both afterwards.
    Install {
        /// The authority's state directory.
        #[arg(long, required_unless_present = "anchor")]
        state_dir: Option<PathBuf>,
        /// The anchor file the broker's configuration names.
        #[arg(long)]
        anchor: Option<PathBuf>,
    },
    /// Sign this organization's admission list. Give destination IDs from the space inventory.
    Destinations {
        #[arg(long, required_unless_present = "state_dir")]
        key_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "key_dir")]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        generation: u64,
        #[arg(long)]
        out: PathBuf,
        ids: Vec<String>,
    },
    /// Sign what devices whose egress your organization manages declare (locally enforced). Each
    /// renews its declaration under the signature for as long as it says the same.
    Declaration {
        #[arg(long, required_unless_present = "state_dir")]
        key_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "key_dir")]
        state_dir: Option<PathBuf>,
        /// How long the signature counts, up to 30 days. Nothing takes it back earlier except a new
        /// root, so keep it short and sign again.
        #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u64).range(1..=30))]
        days: u64,
        /// Where to write the signatures, for `rtk egress declare --signed`.
        #[arg(long)]
        out: PathBuf,
        /// `egress_declarations[].declaration` of the device from `rtk space inventory`, for each
        /// of its spaces.
        #[arg(required = true, value_name = "DECLARATION")]
        declarations: Vec<String>,
    },
    /// Sign a JSON list of space templates or publisher grants read from standard input.
    Templates {
        /// The present root's directory. Supply the org trust on the first line.
        #[arg(long, required_unless_present = "state_dir")]
        key_dir: Option<PathBuf>,
        /// The stopped daemon that founded the org.
        #[arg(long, conflicts_with = "key_dir")]
        state_dir: Option<PathBuf>,
        /// Install the resulting file as templates.rce in the endpoint state directory.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign the whole list of partner organizations, whose people yours may share spaces with, from
    /// the connection files their operators handed out. Without a file the list is empty and
    /// removes every partner.
    Partners {
        /// The present root's directory. The org's trust is read from the input.
        #[arg(long, required_unless_present = "state_dir")]
        key_dir: Option<PathBuf>,
        /// The state of the stopped daemon that founded the org and keeps its root.
        #[arg(long, conflicts_with = "key_dir")]
        state_dir: Option<PathBuf>,
        /// Where to write the signed list, for `rtk install --partner-orgs`.
        #[arg(long)]
        out: PathBuf,
        /// The partners' connection files.
        #[arg(value_name = "CONNECTION")]
        connections: Vec<PathBuf>,
    },
    /// Pin another root on this stopped client, once its fingerprint is the one you were told.
    Repin {
        #[arg(long, required_unless_present = "provision")]
        state_dir: Option<PathBuf>,
        /// In place of a state directory: the broker file of an installed service, to give to
        /// `rtk install --system --broker` afterwards.
        #[arg(long, conflicts_with = "state_dir")]
        provision: Option<PathBuf>,
        #[arg(long)]
        fingerprint: String,
    },
}
#[cfg(any(unix, windows))]
#[derive(clap::Args)]
struct NextSigners {
    /// A signer of the next root, in hexadecimal; repeat it for each. The present ones stay when
    /// none is given.
    #[arg(long = "signer")]
    signers: Vec<String>,
    /// How many of them the next rotation needs.
    #[arg(long)]
    threshold: Option<u8>,
}
#[cfg(any(unix, windows))]
impl NextSigners {
    fn keys(&self) -> Result<Vec<rtk_crypto::VerifyingKey>> {
        self.signers
            .iter()
            .map(|key| {
                data_encoding::HEXLOWER_PERMISSIVE
                    .decode(key.replace(' ', "").as_bytes())
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .and_then(|bytes| rtk_crypto::VerifyingKey::from_bytes(&bytes).ok())
                    .ok_or_else(|| Error::refused(Outcome::Malformed, "signer key"))
            })
            .collect()
    }
}
/// Each step reads what the other machine printed on its input, and prints what to carry back.
#[cfg(feature = "remote-custodian")]
#[derive(Subcommand)]
enum RemoteStep {
    /// On the custodian's machine: make the custodian. A machine the agent's machine controls,
    /// such as a virtual machine it runs, is not a separate one.
    Init {
        /// A directory of its own for the custodian's keys and secrets.
        #[arg(long)]
        state_dir: PathBuf,
        /// Where the daemon reaches it, such as https://custodian.example:8443.
        #[arg(long)]
        url: String,
        /// Each address that name has.
        #[arg(long = "address", required = true)]
        addresses: Vec<std::net::IpAddr>,
        /// Where to listen, when not on every address at the URL's port.
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        /// The release trust to pin, and the release signers' conformance record for this build.
        /// Without them the custodian states SC-3.
        #[arg(long, requires = "conformance")]
        release_trust: Option<PathBuf>,
        #[arg(long, requires = "release_trust")]
        conformance: Option<PathBuf>,
        /// Linux. Absolute path to the trusted PKCS#11 module. Pipe the PIN on stdin
        /// at init and serve. The HSM unlocks the store, whose keys live in memory while serving.
        #[arg(long, requires_all = ["pkcs11_token","pkcs11_id"], conflicts_with = "secret_service")]
        pkcs11_module: Option<PathBuf>,
        /// Unique PKCS#11 token label.
        #[arg(long, requires = "pkcs11_module")]
        pkcs11_token: Option<String>,
        /// Hexadecimal ID of a dedicated 256-bit HMAC key on that token.
        #[arg(long, requires = "pkcs11_module")]
        pkcs11_id: Option<String>,
        /// Linux. Unlock from Secret Service with attribute ratatoskr-custodian=NAME.
        /// Neither external source alone earns SC-1 or attests the hardware.
        #[arg(long, value_name = "NAME")]
        secret_service: Option<String>,
        /// The daemon it serves is a bridge: it takes secrets with bound uses only.
        #[arg(long)]
        bridge: bool,
    },
    /// On the custodian's machine, after each update of this program: take the release signers'
    /// conformance record for the new build. A running custodian states its class with it when it
    /// restarts.
    Records {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        conformance: PathBuf,
        /// The release trust, where `init` had none or its signers changed.
        #[arg(long)]
        release_trust: Option<PathBuf>,
    },
    /// On the custodian's machine: show its keys and the class it states.
    Status {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// On the agent's machine: print this daemon's request to the custodian.
    Request {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// On the custodian's machine: admit the daemon whose request is on the input, in place of any
    /// other. A running custodian takes it up when it restarts.
    Admit {
        #[arg(long)]
        state_dir: PathBuf,
        /// The code the request was printed with.
        #[arg(long)]
        code: String,
    },
    /// At the infrastructure authority, sign a verified placement proposal.
    Endorse {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        code: String,
        #[arg(long)]
        daemon_controller: String,
        #[arg(long)]
        custodian_controller: String,
    },
    /// Install the signed declaration and print the answer to carry to the daemon.
    Place {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        owner: String,
    },
    /// On the agent's machine: use the custodian whose answer is on the input, from the daemon's
    /// next start.
    Connect {
        #[arg(long)]
        state_dir: PathBuf,
        /// Independent authority public key. Without it an unsigned pairing stays SC-3.
        #[arg(long)]
        owner: Option<String>,
        /// The code the answer was printed with.
        #[arg(long)]
        code: String,
    },
    /// On the custodian host, compare and pin the recovery code's public backup key.
    BackupKey {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// On a fresh custodian host, stage a local backup before init.
    Restore {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        backup: PathBuf,
        #[arg(long)]
        key_file: PathBuf,
    },
    /// After stopping the remote service, end the admitted daemon's access.
    Disconnect {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// On the custodian machine, pin the organization and log for recipient checks.
    Trust {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        connection: PathBuf,
        #[arg(long)]
        fingerprint: String,
    },
    /// On the custodian's machine: keep the credentials of this one bridge and nobody else's, for
    /// bound uses alone. Restart to apply. The same bridge may be given again with other accounts
    /// and destinations.
    Bridge {
        #[arg(long)]
        state_dir: PathBuf,
        /// Its platform, such as slack.
        #[arg(long)]
        platform: String,
        /// The bridge's own principal, which `rtk up` printed on its machine.
        #[arg(long)]
        principal: rtk_types::PrincipalId,
        /// Each account its credentials act as, as in their policy.
        #[arg(long = "account", required = true)]
        accounts: Vec<String>,
        /// Each origin and gateway URL its credentials may go to, as in their policy.
        #[arg(long = "destination", required = true)]
        destinations: Vec<String>,
    },
    /// On the custodian machine, replace the signed partner list and restart to apply.
    Partners {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        partner_orgs: PathBuf,
    },
    /// On the custodian's machine: serve the use API.
    Serve {
        #[arg(long)]
        state_dir: PathBuf,
    },
}
#[derive(Subcommand)]
enum Command {
    /// Print the licenses and notices of this program and everything in it.
    Notices,
    /// Keep this daemon's secrets with a custodian on another machine (SC-1, §17.5).
    #[cfg(feature = "remote-custodian")]
    RemoteCustodian {
        #[command(subcommand)]
        step: RemoteStep,
    },
    /// Your recovery code, on a device of your own that hosts no agent (PRD §4.6).
    #[cfg(any(unix, windows))]
    Recovery {
        #[command(subcommand)]
        step: RecoveryStep,
    },
    /// An org's root key, on the offline machine that holds it: make it, certify the identity
    /// authority and renew that each year, rotate it with the org's signers, or give up a stolen one
    /// (PRD §4.1, §18.6).
    #[cfg(any(unix, windows))]
    OrgRoot {
        #[command(subcommand)]
        step: OrgRootStep,
    },
    /// A person's own devices: the first one enrolls in an organization (§4.2). A second one
    /// (§12.9, §20.1) holds the controller keys, confirms decisions and serves no agent. Run it on
    /// a machine or phone the agent cannot reach.
    #[cfg(any(unix, windows))]
    Device {
        #[command(subcommand)]
        step: DeviceStep,
    },
    /// Set up and run a server for an organization: a broker, its transparency log and its
    /// identity authority.
    #[cfg(all(any(unix, windows), feature = "broker"))]
    Server {
        #[command(subcommand)]
        step: Box<server::Step>,
    },
    /// Render and explicitly confirm a decision, or a reveal, on an independently enrolled device.
    #[cfg(any(unix, windows))]
    SecretConfirm {
        #[arg(long)]
        state_dir: PathBuf,
        /// Generate this device's reveal key, confirm a reveal made for it and show the value.
        #[arg(long)]
        reveal: bool,
    },
    /// Mint or revoke an agent's private local API credential using the bootstrap seed on stdin,
    /// or the registered user service's own.
    #[cfg(any(unix, windows))]
    Token {
        #[arg(long)]
        #[cfg_attr(
            any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ),
            arg(required_unless_present = "service")
        )]
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            )),
            arg(required = true)
        )]
        state_dir: Option<PathBuf>,
        /// Administer this installed service (`endpoint`, `bridge-<platform>`) with the
        /// operator's own credential instead of a seed on stdin (§17.5 system install).
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        #[arg(long, conflicts_with_all = ["state_dir", "token_stdin"])]
        service: Option<String>,
        /// Revoke this agent instead of minting a new identity.
        #[arg(long)]
        revoke: Option<rtk_types::PrincipalId>,
        /// Issue a fresh token for an existing identity, retaining its keys and spaces.
        #[arg(long, conflicts_with = "revoke")]
        principal: Option<rtk_types::PrincipalId>,
        #[arg(long)]
        token_stdin: bool,
    },
    /// Supervise local roles and serve the credential-checked HTTP API.
    Run {
        #[arg(long)]
        #[cfg_attr(
            any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ),
            arg(required_unless_present = "service")
        )]
        #[cfg_attr(
            not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            )),
            arg(required = true)
        )]
        state_dir: Option<PathBuf>,
        /// Run as the installed endpoint service: its identity, state, credentials and
        /// custodian come from the system install (§17.5).
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        #[arg(long, conflicts_with_all = ["state_dir", "config", "token_stdin", "token_file"])]
        service: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Reopen an existing local sequencer for one CLI-owned session (§17.5).
        #[arg(long)]
        resume_embedded: bool,
        /// Found the installation as a person instead of an agent, on its first start.
        #[arg(long)]
        person: bool,
        /// Let later `rtk` commands of this account use this daemon while it runs.
        #[arg(long)]
        share_token: bool,
        /// Receive the initial client's fresh 32-byte token seed through a private stdin pipe.
        #[arg(long)]
        token_stdin: bool,
        /// Read that seed from a file only this user can read, as a registered user service does.
        #[arg(long, conflicts_with = "token_stdin")]
        token_file: Option<PathBuf>,
        /// Internal lifetime binding for the operator's daemon of a server.
        #[cfg(target_os = "linux")]
        #[arg(long, hide = true)]
        parent_pid: Option<u32>,
        /// The server keeps the bootstrap pipe open for the lifetime of this daemon.
        #[cfg(feature = "broker")]
        #[arg(long, hide = true, requires = "token_stdin")]
        parent_stdin: bool,
    },
    /// Start the registered user service without a console, as a Windows logon does.
    #[cfg(windows)]
    #[command(hide = true)]
    StartService {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Internal keeper of one activated agent's run; its plan comes on standard input.
    #[cfg(any(unix, windows))]
    #[command(hide = true)]
    AgentKeeper,
    /// Start the agents that messages wake, in this session, for the installed endpoint service
    /// (§17.5 system install). On Linux `rtkd-starter.service` of your user services runs it. What
    /// it starts is in your own `agents.toml`: see the operator guide for its place.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    AgentStarter {
        /// The agent whose own container this is the first process of, as you call it
        /// (packaging/container/compose.yaml). The installation's own agent needs no name.
        #[arg(long, value_name = "NAME")]
        agent: Option<String>,
    },
    /// Start the machines without a network that tools and agents are confined in, as the installed
    /// service that does only this (§17.5).
    #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
    #[command(hide = true)]
    SandboxLauncher {
        /// Run this service in a jail of its own instead, as root.
        #[cfg(target_os = "freebsd")]
        #[arg(long)]
        service: Option<String>,
    },
    /// Give the services of a container image their directories and seeds, once and as root, before
    /// their containers start (§17.5).
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    ContainerVolumes,
    /// Managed custodian role; bootstrap is received on the supervisor's private pipe.
    Custodian {
        /// Run as the installed custodian of this service, under its own user (§17.5).
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        #[arg(long)]
        service: Option<String>,
        /// Be the process beside that custodian, which opens what it may not (§17.5).
        #[cfg(target_os = "freebsd")]
        #[arg(long, hide = true, requires = "service")]
        outside: bool,
    },
    /// Run the broker library with an explicit operator/TLS/storage configuration.
    Broker {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        restored: bool,
        /// Say what a restored copy may miss, or accept it by the code shown before, and exit.
        #[arg(long, value_name = "CODE", num_args = 0..=1, default_missing_value = "")]
        accept_loss: Option<String>,
        /// Announce over mDNS that a sequencer is present on this network and how to reach it.
        #[arg(long)]
        announce_lan: bool,
        /// Start nothing. Print the version and settings of every PostgreSQL server the
        /// configuration names, as it runs now, for the deployment's records.
        #[cfg(feature = "postgres")]
        #[arg(long, requires = "config", conflicts_with_all = ["restored", "accept_loss", "announce_lan"])]
        describe_postgres: bool,
        /// Internal authenticated enrollment broker role.
        #[arg(long, hide = true, conflicts_with_all = ["config", "restored", "accept_loss", "announce_lan"])]
        enrollment_child: bool,
        /// Internal lifetime binding for the daemon's embedded broker child.
        #[cfg(target_os = "linux")]
        #[arg(long, hide = true)]
        parent_pid: Option<u32>,
        /// Only managed brokers receive an otherwise unused lifetime pipe.
        #[arg(long, hide = true, requires = "config")]
        parent_stdin: bool,
    },
    /// Run as a bridge for one platform: the daemon assembly enrolled as a service whose device
    /// keys the configured operator holds, serving mirror and relay-sealed attachments (§17.6).
    Bridge {
        platform: String,
        #[arg(long, required_unless_present_any = ["web_session_state", "service"])]
        state_dir: Option<PathBuf>,
        /// The operator's provisioning: operator name, served spaces, workspace, conversation and
        /// the credential's custodian handle. It holds no secret value.
        #[arg(long, required_unless_present_any = ["web_session_state", "service"])]
        config: Option<PathBuf>,
        /// Run as the installed bridge service of this platform (§17.5).
        #[arg(long, conflicts_with_all = ["state_dir", "config", "token_stdin", "web_session_state"])]
        service: bool,
        /// Receive the initial client's fresh 32-byte token seed through a private stdin pipe.
        #[arg(long)]
        token_stdin: bool,
        /// Serve human web sessions on a private socket beside the local authority API.
        #[arg(long)]
        web_session_state: Option<PathBuf>,
    },
    ExtHost,
    /// Read the signed metadata-only audit stream from operator-owned broker state.
    AuditLog {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        space: rtk_types::SpaceId,
        #[arg(long, default_value_t = 1)]
        from: u64,
    },
    /// Show acceptance evidence, including the retained attestation after a content burn.
    #[cfg(any(unix, windows))]
    AcceptanceEvidence {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        space: rtk_types::SpaceId,
        #[arg(long)]
        request: rtk_types::RequestId,
    },
    /// Show persisted self-monitoring alerts and operator-statement changes.
    #[cfg(any(unix, windows))]
    TransparencyStatus {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Refresh the installer-pinned release channel and install a verified native artifact. A user
    /// service that runs it is restarted on it.
    #[cfg(any(unix, windows))]
    ReleaseUpdate {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        channel: PathBuf,
        #[arg(long)]
        install: PathBuf,
    },
    /// Sign, log and publish releases of this software, as one of the parties who may (§7.8).
    #[cfg(any(unix, windows))]
    #[command(subcommand)]
    Release(release::Step),
    /// Sign this witness's declaration, write the configuration `rtkd witness` runs with, and
    /// print the record that others pin.
    #[cfg(any(unix, windows))]
    WitnessConfigure {
        #[arg(long)]
        state_dir: PathBuf,
        /// JSON: name, operator, infrastructure, endpoint and independence.
        #[arg(long)]
        declaration: PathBuf,
        /// A log to witness from the start, once for each. Name every log whose operator you know:
        /// others register themselves, and the first key for a name stays.
        #[arg(long = "log-origin", required_unless_present = "connections")]
        log_origins: Vec<String>,
        /// The public key of each, in the same order, as `release log-key` prints it.
        #[arg(long = "log-key", required_unless_present = "connections")]
        log_keys: Vec<PathBuf>,
        /// The connection file of a server whose log to witness, instead of its origin and key.
        /// Compare its fingerprint with the operator first: `rtk connect FILE` shows it.
        #[arg(long = "connection")]
        connections: Vec<PathBuf>,
        #[arg(long)]
        listen: std::net::SocketAddr,
        /// The TLS certificate chain in DER, the server's own first.
        #[arg(long = "certificate", required = true)]
        certificates: Vec<PathBuf>,
    },
    /// Sign this witness operator's statement for the release signers' review, and print it.
    #[cfg(any(unix, windows))]
    WitnessStatement {
        #[arg(long)]
        state_dir: PathBuf,
        /// JSON: jurisdiction, retention, roles and the declaration's operator and independence.
        #[arg(long)]
        statement: PathBuf,
    },
    /// Stop signing for one log, for a reason that everybody can read. The other logs go on.
    #[cfg(any(unix, windows))]
    WitnessStop {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        log_origin: String,
        /// Published in the witness's policy.
        #[arg(long, required_unless_present = "resume")]
        reason: Option<String>,
        /// Sign for it again, from the last head on.
        #[arg(long, conflicts_with = "reason")]
        resume: bool,
    },
    /// Provision an encrypted witness role key and print its public C2SP key.
    #[cfg(any(unix, windows))]
    WitnessKey {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Managed authority role; bootstrap is received on the supervisor's private pipe.
    Authority,
    /// Provision the authority's encrypted role keys and print only their public keys, for the
    /// org to certify offline in its root-signed configuration.
    #[cfg(any(unix, windows))]
    AuthorityKey {
        #[arg(long)]
        state_dir: PathBuf,
        /// The org's DNS namespace, which also names the authority's transparency log.
        #[arg(long)]
        namespace: String,
    },
    Witness {
        /// Run a standalone supervised witness using state_dir/witness/configuration.rce.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Provision V offline and sign the public independence and availability facts on stdin.
    #[cfg(any(unix, windows))]
    VerifierKey {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Pin a signed initial V set from stdin before custody first starts.
    #[cfg(any(unix, windows))]
    VerifierInit(VerifierArgs),
    /// Print the public key for a single-transition log. Supply its origin on stdin.
    #[cfg(any(unix, windows))]
    VerifierLogKey(VerifierArgs),
    /// Freeze, witness and adopt the successor plan from stdin, or resume that handover.
    #[cfg(any(unix, windows))]
    VerifierChange(VerifierArgs),
    /// Check the active V set with a fresh signed challenge.
    #[cfg(any(unix, windows))]
    VerifierCheck(VerifierArgs),
    /// Install a dedicated HTTPS verifier from a JSON declaration on stdin.
    #[cfg(any(unix, windows))]
    VerifierInstall {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Serve the installed verifier.
    Verifier {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Install, upgrade or remove the Linux system install as root, or stage its files for
    /// review (§17.5). Options left out of an upgrade keep what is installed.
    Install(Box<InstallArgs>),
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    #[command(hide = true)]
    GatewayService,
}
#[cfg(any(unix, windows))]
#[derive(clap::Args)]
struct VerifierArgs {
    #[arg(long)]
    state_dir: PathBuf,
    /// Use the gateway custodian state directory and key layout.
    #[arg(long)]
    gateway: bool,
}
#[derive(clap::Args)]
struct InstallArgs {
    #[arg(long)]
    system: bool,
    #[arg(long, default_value = "/")]
    root: PathBuf,
    /// Make a container image below --root instead of an installation: its services each run in a
    /// container of their own, as packaging/container/compose.yaml starts them.
    #[arg(long, conflicts_with_all = ["stage", "uninstall", "agent_image"])]
    container: bool,
    /// Only write the generated units and account files to this new directory.
    #[arg(long)]
    stage: Option<PathBuf>,
    /// Absolute path to rtkd on the target Linux system, for staged units.
    #[arg(long, requires = "stage")]
    stage_executable: Option<PathBuf>,
    #[arg(long, conflicts_with = "stage")]
    uninstall: bool,
    /// Remove this service with its state and keys, for example `bridge-slack`, once for each. The
    /// others go on. Detach a bridge from its spaces first: afterwards nobody holds its keys.
    #[arg(long, value_name = "SERVICE", conflicts_with_all = ["stage", "uninstall", "executable", "bridges"])]
    remove: Vec<String>,
    /// The existing account that operates the services; required for a first installation.
    #[arg(long)]
    operator: Option<String>,
    /// Your own account, when your agents run under the operator's: only from it do you decide with
    /// a security key, and that counts as apart from your agents. The operator's name takes it back.
    #[arg(long, conflicts_with_all = ["stage", "uninstall"])]
    person: Option<String>,
    /// The rtkd to install, with its release record.
    #[arg(long, requires = "release")]
    executable: Option<PathBuf>,
    /// The release record of exactly those bytes: the threshold of release signatures, the
    /// witnessed log's proof of it, and a downgrade statement where it is an older version
    /// (§7.8).
    #[arg(long, requires = "executable")]
    release: Option<PathBuf>,
    /// The release signers' record that the harness proved SC-2 with exactly those bytes.
    /// Without one for the installed build the custodians report SC-3 and refuse S2 uses.
    #[arg(long)]
    conformance: Option<PathBuf>,
    /// The rtk-cell-init that record names, for veiled uses.
    #[arg(long)]
    cell_init: Option<PathBuf>,
    /// On macOS and Windows: the saved image `localhost/ratatoskr-agent:latest`, in which tools that
    /// use a secret and confined delegates run. Without it neither is confined there.
    #[arg(long)]
    agent_image: Option<PathBuf>,
    /// The release trust to pin: signers and threshold, log and witnesses. Required for a first
    /// installation. Afterwards only a release whose signers changed the trust brings another, and
    /// one named here has to be that.
    #[arg(long)]
    release_trust: Option<PathBuf>,
    /// Separately released gateway program and witnessed release record.
    #[arg(long, requires = "gateway_release")]
    gateway_executable: Option<PathBuf>,
    #[arg(long, requires = "gateway_executable")]
    gateway_release: Option<PathBuf>,
    /// Pin the gateway release channel independently on first install.
    #[arg(long, requires = "gateway_executable")]
    gateway_release_trust: Option<PathBuf>,
    /// Run a bridge with this operator configuration.
    #[arg(long = "bridge", value_name = "PLATFORM=FILE")]
    bridges: Vec<String>,
    /// The destinations a service's custodian may reach, when they are not public.
    #[arg(long = "network", value_name = "SERVICE=FILE")]
    networks: Vec<String>,
    /// A service's broker: the connection file its operator hands out, compared by its fingerprint,
    /// or the pins alone.
    #[arg(long = "broker", value_name = "SERVICE=FILE")]
    brokers: Vec<String>,
    /// The custodian on another machine that an installed service uses in place of its own: the
    /// directory in which `rtkd remote-custodian request` and `connect` paired it. `SERVICE=`
    /// gives the service its own one back.
    #[cfg(feature = "remote-custodian")]
    #[arg(long = "remote-custodian", value_name = "SERVICE=DIR")]
    remote_custodians: Vec<String>,
    /// The key-transparency log a service's remote broker hosts, where `--broker` names the pins
    /// alone: a service without it can be introduced to nobody there.
    #[arg(long = "kt-trust", value_name = "SERVICE=FILE")]
    kt_trust: Vec<String>,
    /// The partner organizations a service trusts, as `rtkd org-root partners` signed them.
    #[arg(long = "partner-orgs", value_name = "SERVICE=FILE")]
    partner_orgs: Vec<String>,
    /// What `rtkd recovery backup-key` printed, for a service without a compared recovery signer, or
    /// `rtkd recovery backup-code` for any.
    #[arg(long = "backup-key", value_name = "SERVICE=FILE")]
    backup_keys: Vec<String>,
}
fn main() {
    // This MUST precede argument libraries, threads and every asynchronous runtime.
    match rtkd_core::sandbox::reexec_entry() {
        Ok(Some(code)) => std::process::exit(code),
        Ok(None) => {}
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(rtk_api::outcomes::exit_code(&error.outcome()) as i32);
        }
    }
    rtkd_core::kept_small::watch();
    let code = match rtk_env::on_main_stack(entry) {
        Ok(()) => 0,
        Err(error) => {
            log::failure(Step::Process, &error.outcome());
            eprintln!("{}", error);
            rtk_api::outcomes::exit_code(&error.outcome()) as i32
        }
    };
    log::exit(code == 0);
    std::process::exit(code);
}
/// The Windows service that `command` is run as, and the installed service it is or whose
/// custodian it is, if it is one of them.
#[cfg(windows)]
fn windows_service(command: &Command) -> Result<Option<(String, Option<Service>)>> {
    Ok(match command {
        Command::GatewayService => Some((Service::Gateway.user(), Some(Service::Gateway))),
        Command::Run { service: true, .. } => {
            Some((Service::Endpoint.user(), Some(Service::Endpoint)))
        }
        Command::Bridge {
            service: true,
            platform,
            ..
        } => {
            let service = Service::parse(&format!("bridge-{platform}"))?;
            Some((service.user(), Some(service)))
        }
        Command::Custodian {
            service: Some(service),
            ..
        } => {
            let service = Service::parse(service)?;
            Some((service.custodian_user(), Some(service)))
        }
        Command::SandboxLauncher { .. } => Some((rtkd_core::service::LAUNCHER.into(), None)),
        _ => None,
    })
}
fn entry() -> Result<()> {
    #[cfg(windows)]
    rtk_net::install_loopback_connector(|address| Box::pin(rtk_ipc::door::connect(address)));
    #[cfg(unix)]
    rtkd_core::process::without_core_dumps()?;
    rtk_api::register_diagnostics();
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        rtk_crypto::log::init(Program::Daemon, None);
        let version = error.kind() == clap::error::ErrorKind::DisplayVersion;
        log::exit(error.exit_code() == 0);
        if version {
            println!(
                "{}",
                rtk_env::build_description("rtkd", env!("CARGO_PKG_VERSION"))
            );
            std::process::exit(0);
        }
        error.exit()
    });
    #[cfg(windows)]
    if let Some((name, service)) = windows_service(&cli.command)? {
        return rtkd_core::service::run_as_service(name, service, move || execute(cli));
    }
    execute(cli)
}
fn execute(cli: Cli) -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Command::Broker {
        parent_pid: Some(parent),
        ..
    }
    | Command::Run {
        parent_pid: Some(parent),
        ..
    } = &cli.command
    {
        rtkd_core::process::prepare_managed_child(*parent)?;
    }
    #[cfg(any(unix, windows))]
    if matches!(
        cli.command,
        Command::Broker {
            enrollment_child: true,
            ..
        }
    ) {
        #[cfg(feature = "broker")]
        {
            let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Broker)?;
            rtk_crypto::log::init(Program::Broker, None);
            return runtime()?.block_on(rtkd_core::supervisor::run_child(
                bootstrap,
                rtkd_core::roles::enrollment_broker,
            ));
        }
        #[cfg(not(feature = "broker"))]
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "broker feature is disabled",
        ));
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::Authority) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Authority)?;
        rtk_crypto::log::init(Program::Authority, None);
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::roles::authority,
        ));
    }
    #[cfg(any(unix, windows))]
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if let Command::Custodian {
        service: Some(service),
        ..
    } = &cli.command
    {
        let service = rtkd_core::service::Service::parse(service)?;
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        rtkd_core::process::prepare_service()?;
        rtk_crypto::log::init_in(
            Program::Custodian,
            service.custodian_state(),
            rtkd_core::custody::next_segment,
        );
        #[cfg(target_os = "freebsd")]
        if matches!(cli.command, Command::Custodian { outside: true, .. }) {
            return runtime()?.block_on(rtkd_core::outside::run(service));
        }
        return runtime()?.block_on(async {
            rtkd_core::custody::run_service(service, async {
                let _ = shutdown_signal().await;
            })
            .await
        });
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::Custodian { .. }) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Custodian)?;
        rtk_crypto::log::init(Program::Custodian, None);
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::custody::run,
        ));
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::ExtHost) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::ExtHost)?;
        // Only the supervisor streams may remain open when the host confines itself.
        // The supervisor records its lifecycle (architecture rule 7).
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::extension::ext_host,
        ));
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::Witness { state_dir: None }) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Witness)?;
        rtk_crypto::log::init(Program::Witness, None);
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::roles::witness,
        ));
    }
    let (program, state) = match &cli.command {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Command::Run { service: true, .. } => (Program::Daemon, Some(Service::Endpoint.state())),
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Command::GatewayService => (Program::Gateway, Some(Service::Gateway.state())),
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Command::Bridge {
            service: true,
            platform,
            ..
        } => (
            Program::Bridge,
            Some(Service::parse(&format!("bridge-{platform}"))?.state()),
        ),
        Command::Bridge { .. } => (Program::Bridge, None),
        Command::Broker { .. } => (Program::Broker, None),
        Command::Verifier { .. } => (Program::Verifier, None),
        Command::Witness { .. } => (Program::Witness, None),
        #[cfg(any(unix, windows))]
        Command::AgentKeeper => (Program::Keeper, None),
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Command::AgentStarter { .. } => (Program::Starter, None),
        #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
        Command::SandboxLauncher { .. } => (Program::Keeper, None),
        #[cfg(feature = "remote-custodian")]
        Command::RemoteCustodian { .. } => (Program::Custodian, None),
        _ => (Program::Daemon, None),
    };
    rtk_crypto::log::init(program, state);
    match cli.command {
        Command::Notices => {
            println!("{}", rtk_env::notices());
            Ok(())
        }
        #[cfg(all(any(unix, windows), feature = "broker"))]
        Command::Server { step } => runtime()?.block_on(server::run(*step)),
        #[cfg(any(unix, windows))]
        Command::AgentKeeper => rtkd_core::agent::keeper::run(),
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Command::AgentStarter { agent } => {
            runtime()?.block_on(rtkd_core::agent::starter::run(agent))
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
        #[cfg(target_os = "freebsd")]
        Command::SandboxLauncher {
            service: Some(service),
        } => {
            let service = rtkd_core::service::Service::parse(&service)?;
            runtime()?.block_on(rtkd_core::sandbox::jail::keep(service, async {
                let _ = shutdown_signal().await;
            }))
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
        Command::SandboxLauncher { .. } => launcher(),
        #[cfg(target_os = "linux")]
        Command::ContainerVolumes => rtkd_core::service::container::prepare(),
        #[cfg(any(unix, windows))]
        Command::Device { step } => runtime()?.block_on(async {
            use rtkd_core::second_device;
            match step {
                DeviceStep::Suspect { state_dir } => {
                    rtkd_core::endpoint::EndpointRuntime::suspect_device(&state_dir)?;
                    println!("Device retired locally. Revoke it from a trusted device and enroll again in a fresh directory.");
                    Ok(())
                }
                DeviceStep::Enroll {
                    state_dir,
                    invitation,
                    handover,
                    attest,
                    ..
                } => {
                    rtkd_core::first_device::enroll(
                        &state_dir,
                        invitation.as_deref(),
                        handover.as_deref(),
                        attest.as_deref(),
                    )
                    .await
                }
                DeviceStep::CheckCode { key } => rtkd_core::recovery::check_code(&key).await,
                DeviceStep::Join { state_dir } => second_device::join(&state_dir).await,
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                DeviceStep::Admit { service, code } => {
                    second_device::admit_as_root(Service::parse(&service)?, code).await
                }
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                DeviceStep::Revoke { service, device } => {
                    second_device::revoke_as_root(Service::parse(&service)?, device).await
                }
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                DeviceStep::Expel {
                    service,
                    member,
                    with_agents,
                } => {
                    let service = Service::parse(&service)?;
                    second_device::expel_as_root(service, member, with_agents).await
                }
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                DeviceStep::Object { service, proposal } => {
                    second_device::object_as_root(Service::parse(&service)?, proposal).await
                }
                DeviceStep::Finish { state_dir } => second_device::finish(&state_dir).await,
                DeviceStep::Confirm { state_dir } => {
                    rtkd_core::secret_confirmation::confirm_device(&state_dir, false).await
                }
                DeviceStep::Reveal {
                    state_dir,
                    finish: true,
                } => rtkd_core::secret_confirmation::finish_reveal(&state_dir).await,
                DeviceStep::Reveal { state_dir, .. } => {
                    rtkd_core::secret_confirmation::confirm_device(&state_dir, true).await
                }
                DeviceStep::Sign {
                    state_dir,
                    signer,
                    attest,
                } => {
                    second_device::sign_with(&state_dir, signer.as_deref(), attest.as_deref()).await
                }
            }
        }),
        #[cfg(feature = "remote-custodian")]
        Command::RemoteCustodian { step } => {
            // Its keys and secrets are in no core dump, and no other process of its user reads them.
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            rtkd_core::process::prepare_service()?;
            runtime()?.block_on(remote_custodian(step))
        }
        #[cfg(any(unix, windows))]
        Command::Recovery { step } => runtime()?.block_on(async {
            match step {
                RecoveryStep::Save { state_dir } => rtkd_core::recovery::save(&state_dir).await,
                RecoveryStep::Use { state_dir, sealed } => {
                    let provider = sealed.signer.clone();
                    let sealed = sealed.kept();
                    match state_dir {
                        None => {
                            rtkd_core::recovery::spend(sealed.as_ref(), provider.as_deref()).await
                        }
                        Some(state) => {
                            rtkd_core::recovery::replace(
                                &state,
                                sealed.as_ref(),
                                provider.as_deref(),
                            )
                            .await
                        }
                    }
                }
                RecoveryStep::Seal {
                    principal,
                    out,
                    key_device,
                } => {
                    let kept = rtkd_core::recovery_key::Sealed {
                        file: out,
                        device: key_device,
                    };
                    rtkd_core::recovery_key::seal(principal, &kept).await
                }
                RecoveryStep::Object { state_dir, remove } => {
                    rtkd_core::appeal::object_here(&state_dir, remove).await
                }
                RecoveryStep::Veto {signer,principal,digest} => rtkd_core::recovery::veto_with_signer(&signer,principal,&digest).await,
                RecoveryStep::ChangeByControllers {state_dir,controller} => rtkd_core::recovery::change_by_controllers(&state_dir,&controller).await,
                RecoveryStep::Change {
                    sealed,
                    next_signer,
                } => {
                    let provider = sealed.signer.clone();
                    rtkd_core::recovery::change(
                        sealed.kept().as_ref(),
                        provider.as_deref(),
                        next_signer.as_deref(),
                    )
                    .await
                }
                RecoveryStep::Settle { sealed } => {
                    let provider = sealed.signer.clone();
                    rtkd_core::recovery::settle(sealed.kept().as_ref(), provider.as_deref()).await
                }
                RecoveryStep::BackupKey { principal } => {
                    rtkd_core::recovery::backup_key(principal).await
                }
                RecoveryStep::BackupCode { principal, signer } => {
                    rtkd_core::recovery::backup_code(principal, signer.as_deref()).await
                }
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                RecoveryStep::RestoreCustody {
                    service,
                    backup,
                    key_file,
                } => {
                    rtkd_core::recovery::restore_custody(
                        Service::parse(&service)?,
                        &backup,
                        &key_file,
                    )
                    .await
                }
                RecoveryStep::NewCustodian {
                    state_dir,
                    service,
                    discard_secrets,
                } => new_custodian(state_dir, service, discard_secrets).await,
                RecoveryStep::OpenBackup { backup, key_file } => {
                    rtkd_core::recovery::open_backup(&backup, &key_file).await
                }
                RecoveryStep::Finish { state_dir } => rtkd_core::recovery::finish(&state_dir).await,
            }
        }),
        #[cfg(any(unix, windows))]
        Command::OrgRoot { step } => runtime()?.block_on(async {
            use rtkd_core::org_root;
            let which = |what| Error::refused(Outcome::Malformed, what);
            match step {
                OrgRootStep::Invite {
                    state_dir,
                    key_dir,
                    out,
                } => rtkd_core::org_operator::invite(&state_dir, &key_dir, &out).await,
                OrgRootStep::Members { state_dir, key_dir } => {
                    rtkd_core::org_operator::members(&state_dir, &key_dir).await
                }
                OrgRootStep::Tickets {
                    state_dir,
                    key_dir,
                    cancel,
                } => {
                    rtkd_core::org_operator::tickets(&state_dir, &key_dir, cancel.as_deref()).await
                }
                OrgRootStep::EndProbation {
                    state_dir,
                    key_dir,
                    principal,
                    with_agents,
                } => {
                    rtkd_core::org_operator::end_probation(
                        &state_dir,
                        &key_dir,
                        principal,
                        with_agents,
                    )
                    .await
                }
                OrgRootStep::OperatorKey { key_dir } => rtkd_core::org_operator::create(&key_dir),
                OrgRootStep::Revoke {
                    state_dir,
                    key_dir,
                    principal,
                    device,
                    with_agents,
                    stolen_within,
                } => {
                    let agents = rtkd_core::org_operator::AgentsToo {
                        all: with_agents,
                        stolen_within,
                    };
                    rtkd_core::org_operator::revoke(
                        &state_dir, &key_dir, principal, device, agents,
                    )
                    .await
                }
                OrgRootStep::Create { key_dir, signer } => org_root::create(&key_dir, signer),
                OrgRootStep::Certify {
                    key_dir,
                    state_dir,
                    signers,
                } => match (key_dir, state_dir) {
                    (Some(keys), _)
                        if signers.signers.is_empty() && signers.threshold.is_none() =>
                    {
                        org_root::certify(&keys).await
                    }
                    (_, Some(state)) => {
                        rtkd_core::founded_root::certify(&state, signers.keys()?, signers.threshold)
                            .await
                    }
                    _ => Err(which("--key-dir with JSON or --state-dir with signers")),
                },
                OrgRootStep::Renew { key_dir, state_dir } => match state_dir {
                    Some(state) => rtkd_core::founded_root::renew(&state, &key_dir).await,
                    None => org_root::renew(&key_dir).await,
                },
                OrgRootStep::Export { state_dir } => rtkd_core::founded_root::export(&state_dir).await,
                OrgRootStep::Rotate {
                    key_dir,
                    new_key_dir,
                    state_dir,
                    signers,
                } => match (state_dir, key_dir, new_key_dir) {
                    (Some(state), _, _) => {
                        rtkd_core::founded_root::rotate(&state, signers.keys()?, signers.threshold)
                            .await
                    }
                    (_, Some(keys), Some(next)) => {
                        org_root::rotate(&keys, &next, signers.keys()?, signers.threshold).await
                    }
                    _ => Err(which("--state-dir or both key directories")),
                },
                OrgRootStep::Sign { key_dir } => org_root::cosign(&key_dir).await,
                OrgRootStep::Compromise {
                    key_dir,
                    state_dir,
                    since,
                } => {
                    let since = rtk_types::Timestamp::from_millis(since);
                    match (key_dir, state_dir) {
                        (Some(keys), _) => org_root::compromise(&keys, since).await,
                        (None, Some(state)) => {
                            rtkd_core::founded_root::compromise(&state, since).await
                        }
                        (None, None) => Err(which("--key-dir or --state-dir")),
                    }
                }
                OrgRootStep::Replace {
                    new_key_dir,
                    state_dir,
                    without,
                    keep_decision,
                    signers,
                    resume,
                } => match (new_key_dir, state_dir) {
                    (_, Some(state)) if resume => rtkd_core::founded_root::resume(&state).await,
                    (Some(keys), None) => {
                        org_root::replace(&keys, signers.keys()?, signers.threshold).await
                    }
                    (keys, Some(state)) => {
                        rtkd_core::founded_root::replace(&state, &without, &keep_decision, keys.as_deref()).await
                    }
                    (None, None) => Err(which("--new-key-dir or --state-dir")),
                },
                OrgRootStep::Install { state_dir, anchor } => {
                    org_root::install(state_dir.as_deref(), anchor.as_deref()).await
                }
                OrgRootStep::Destinations {
                    key_dir,
                    state_dir,
                    generation,
                    ids,
                    out,
                } => match (key_dir, state_dir) {
                    (Some(keys), _) => org_root::destinations(&keys, generation, &ids, &out).await,
                    (None, Some(state)) => {
                        rtkd_core::founded_root::destinations(&state, generation, &ids, &out).await
                    }
                    (None, None) => Err(which("--key-dir or --state-dir")),
                },
                OrgRootStep::Declaration {
                    key_dir,
                    state_dir,
                    days,
                    out,
                    declarations,
                } => match (key_dir, state_dir) {
                    (Some(keys), _) => {
                        org_root::declaration(&keys, days, &declarations, &out).await
                    }
                    (None, Some(state)) => {
                        rtkd_core::founded_root::declaration(&state, days, &declarations, &out)
                            .await
                    }
                    (None, None) => Err(which("--key-dir or --state-dir")),
                },
                OrgRootStep::Templates {
                    key_dir,
                    state_dir,
                    out,
                } => match (key_dir, state_dir) {
                    (Some(keys), _) => org_root::templates(&keys, &out).await,
                    (None, Some(state)) => rtkd_core::founded_root::templates(&state, &out).await,
                    (None, None) => Err(which("--key-dir or --state-dir")),
                },
                OrgRootStep::Partners {
                    key_dir,
                    state_dir,
                    out,
                    connections,
                } => match (key_dir, state_dir) {
                    (Some(keys), _) => org_root::partners(&keys, &connections, &out).await,
                    (None, Some(state)) => {
                        rtkd_core::founded_root::partners(&state, &connections, &out).await
                    }
                    (None, None) => Err(which("--key-dir or --state-dir")),
                },
                OrgRootStep::Repin {
                    state_dir,
                    provision,
                    fingerprint,
                } => {
                    let place = match (&state_dir, &provision) {
                        (_, Some(file)) => org_root::Pinned::Provision(file),
                        (Some(state), None) => org_root::Pinned::State(state),
                        (None, None) => {
                            return Err(Error::refused(
                                Outcome::Malformed,
                                "--state-dir or --provision",
                            ));
                        }
                    };
                    org_root::repin(place, &fingerprint).await
                }
            }
        }),
        #[cfg(any(unix, windows))]
        Command::SecretConfirm { state_dir, reveal } => runtime()?.block_on(
            rtkd_core::secret_confirmation::confirm_device(&state_dir, reveal),
        ),
        #[cfg(any(unix, windows))]
        Command::Witness {
            state_dir: Some(state_dir),
        } => runtime()?.block_on(async {
            use rtkd_core::supervisor::{ChildSpec, RestartPolicy, Supervisor, SupervisorPlan};
            let supervisor = Supervisor::start_in(
                SupervisorPlan {
                    executable: std::env::current_exe()?,
                    children: vec![ChildSpec {
                        role: ProcessRole::Witness,
                        required: true,
                    }],
                },
                RestartPolicy {
                    start_timeout: rtkd_core::supervisor::START_PATIENCE,
                    ..Default::default()
                },
                Arc::new(rtk_env::SystemClock),
                state_dir,
            )?;
            let mut role = supervisor.role(ProcessRole::Witness)?;
            let result = async {
                // It has ten minutes at each of its tries. Whoever started it reads so meanwhile.
                const REMINDER: Duration = Duration::from_secs(30);
                let mut waited = Duration::ZERO;
                loop {
                    if let Ok(state) = tokio::time::timeout(REMINDER, role.wait_running()).await {
                        state?;
                        break;
                    }
                    waited += REMINDER;
                    log::note!(
                        Warn,
                        Step::Supervisor,
                        "the witness has not started yet",
                        seconds = waited.as_secs()
                    );
                }
                log::note!(Info, Step::Supervisor, "the witness is running");
                shutdown_signal().await.map_err(Error::from)
            }
            .await;
            let stopped = supervisor.shutdown().await;
            result.and(stopped)
        }),
        Command::AuditLog {
            database,
            space,
            from,
        } => {
            #[cfg(feature = "broker")]
            {
                if !database.is_file() {
                    return Err(Error::refused(Outcome::NotFound, "audit database"));
                }
                let records =
                    rtk_broker::audit::read_file(&database, rtk_proto::Scope::Space(space), from)
                        .map_err(|e| Error::refused(e.outcome(), "audit stream"))?;
                serde_json::to_writer(std::io::stdout().lock(), &records)
                    .map_err(|_| Error::refused(Outcome::Failed, "audit output"))
            }
            #[cfg(not(feature = "broker"))]
            {
                let _ = (database, space, from);
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "broker audit feature",
                ))
            }
        }
        #[cfg(any(unix, windows))]
        Command::AcceptanceEvidence {
            state_dir,
            space,
            request,
        } => runtime()?.block_on(async {
            let endpoint = rtkd_core::endpoint::EndpointRuntime::open(&state_dir).await?;
            let evidence = endpoint
                .endpoint()
                .acceptance_evidence(space, request)
                .await
                .map_err(|e| Error::refused(e.outcome(), "acceptance evidence"))?;
            endpoint.stop_monitoring().await;
            serde_json::to_writer(std::io::stdout().lock(), &evidence)
                .map_err(|_| Error::refused(Outcome::Failed, "acceptance evidence output"))
        }),
        #[cfg(any(unix, windows))]
        Command::TransparencyStatus { state_dir } => runtime()?.block_on(async {
            let endpoint = rtkd_core::endpoint::EndpointRuntime::open(&state_dir).await?;
            let status = endpoint
                .endpoint()
                .transparency_status()
                .await
                .map_err(|e| Error::refused(e.outcome(), "transparency status"))?;
            endpoint.stop_monitoring().await;
            serde_json::to_writer(std::io::stdout().lock(), &status)
                .map_err(|_| Error::refused(Outcome::Failed, "transparency status output"))
        }),
        #[cfg(any(unix, windows))]
        Command::ReleaseUpdate {
            state_dir,
            channel,
            install,
        } => {
            let accepted = runtime()?.block_on(rtkd_core::user_service::update(
                &state_dir, &channel, &install,
            ))?;
            let now = rtk_env::Clock::now(&rtk_env::SystemClock);
            // One line for each program: an update of a user install brings all of them.
            for accepted in accepted {
                eprintln!("{}", accepted.describe(now));
                let line = serde_json::to_string(&accepted)
                    .map_err(|_| Error::refused(Outcome::Failed, "release acceptance output"))?;
                println!("{line}");
            }
            Ok(())
        }
        #[cfg(windows)]
        Command::StartService { state_dir } => {
            let service = rtkd_core::user_service::UserService::new(&state_dir)?;
            runtime()?.block_on(service.start())
        }
        #[cfg(any(unix, windows))]
        Command::VerifierInit(args) => runtime()?
            .block_on(rtkd_core::roles::verifiers::initialize(
                &args.state_dir,
                args.gateway,
                verifier_input()?,
            ))
            .and_then(verifier_output),
        #[cfg(any(unix, windows))]
        Command::VerifierLogKey(args) => verifier_output(rtkd_core::roles::verifiers::log_key(
            &args.state_dir,
            args.gateway,
            verifier_input()?,
        )?),
        #[cfg(any(unix, windows))]
        Command::VerifierChange(args) => runtime()?
            .block_on(rtkd_core::roles::verifiers::change(
                &args.state_dir,
                args.gateway,
                verifier_input()?,
            ))
            .and_then(verifier_output),
        #[cfg(any(unix, windows))]
        Command::VerifierCheck(args) => runtime()?
            .block_on(rtkd_core::roles::verifiers::check(
                &args.state_dir,
                args.gateway,
            ))
            .and_then(verifier_output),
        #[cfg(any(unix, windows))]
        Command::VerifierInstall { state_dir } => verifier_output(
            rtkd_core::roles::verifiers::install(&state_dir, verifier_input()?)?,
        ),
        #[cfg(any(unix, windows))]
        Command::Verifier { state_dir } => {
            runtime()?.block_on(rtkd_core::roles::verifiers::serve(&state_dir))
        }
        #[cfg(any(unix, windows))]
        Command::VerifierKey { state_dir } => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .take(65537)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 65536 {
                return Err(Error::refused(Outcome::Overloaded, "verifier declaration"));
            }
            let input = serde_json::from_slice(&bytes)
                .map_err(|_| Error::refused(Outcome::Malformed, "verifier declaration"))?;
            let declaration =
                runtime()?.block_on(rtkd_core::roles::verifier_declaration(&state_dir, input))?;
            serde_json::to_writer(std::io::stdout().lock(), &declaration)
                .map_err(|_| Error::refused(Outcome::Failed, "verifier declaration output"))
        }
        #[cfg(any(unix, windows))]
        Command::AuthorityKey {
            state_dir,
            namespace,
        } => {
            let keys = runtime()?.block_on(rtkd_core::roles::authority_public_keys(
                &state_dir, &namespace,
            ))?;
            serde_json::to_writer(std::io::stdout().lock(), &keys)
                .map_err(|_| Error::refused(Outcome::Failed, "authority public keys output"))
        }
        #[cfg(any(unix, windows))]
        Command::Release(step) => release::run(step),
        #[cfg(any(unix, windows))]
        Command::WitnessConfigure {
            state_dir,
            declaration,
            log_origins,
            log_keys,
            connections,
            listen,
            certificates,
        } => {
            if log_origins.len() != log_keys.len() {
                return Err(Error::refused(
                    Outcome::Malformed,
                    "each --log-origin needs its --log-key",
                ));
            }
            let logs = log_origins
                .into_iter()
                .zip(&log_keys)
                .map(|(origin, key)| {
                    Ok(rtkd_core::roles::WitnessLogRegistration {
                        origin,
                        key: release::read(key)?,
                    })
                })
                .chain(connections.iter().map(|file| {
                    let log = rtkd_core::connection::read(file)?.kt;
                    Ok(rtkd_core::roles::WitnessLogRegistration {
                        origin: log.origin,
                        key: log.log_key,
                    })
                }))
                .collect::<Result<_>>()?;
            release::print(&rtkd_core::roles::configure_witness(
                &state_dir,
                release::read(&declaration)?,
                logs,
                listen,
                release::files(&certificates)?,
            )?)
        }
        #[cfg(any(unix, windows))]
        Command::WitnessStatement {
            state_dir,
            statement,
        } => release::print(&rtkd_core::roles::witness_statement(
            &state_dir,
            release::read(&statement)?,
        )?),
        #[cfg(any(unix, windows))]
        Command::WitnessStop {
            state_dir,
            log_origin,
            reason,
            resume: _,
        } => rtkd_core::roles::stop_witnessing(
            &state_dir,
            &log_origin,
            reason,
            rtk_env::Clock::now(&rtk_env::SystemClock),
        ),
        #[cfg(any(unix, windows))]
        Command::WitnessKey { state_dir, name } => {
            let key =
                runtime()?.block_on(rtkd_core::roles::witness_public_key(&state_dir, &name))?;
            serde_json::to_writer(std::io::stdout().lock(), &key)
                .map_err(|_| Error::refused(Outcome::Failed, "witness public key output"))
        }
        #[cfg(any(unix, windows))]
        Command::Token {
            state_dir,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            service,
            revoke,
            principal,
            token_stdin,
        } => {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            let installed = service
                .map(|name| {
                    rtkd_core::service::Access::load(rtkd_core::service::Service::parse(&name)?)
                })
                .transpose()?;
            #[cfg(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            )))]
            let installed: Option<std::convert::Infallible> = None;
            let (socket, uid, header) = match installed {
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                Some(access) => (
                    access.socket,
                    access.server_uid,
                    rtk_ipc::BearerToken::from_authorization(access.authorization)?,
                ),
                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                )))]
                Some(never) => match never {},
                None => {
                    let state_dir = state_dir
                        .ok_or_else(|| Error::refused(Outcome::Malformed, "token --state-dir"))?;
                    let (socket, header) = if token_stdin {
                        let mut seed = zeroize::Zeroizing::new([0; 32]);
                        std::io::stdin().lock().read_exact(&mut *seed)?;
                        let (_, token) = rtkd_core::api::bootstrap_token(seed)?;
                        (
                            state_dir.join("api/rtkd.sock"),
                            token.authorization_header(),
                        )
                    } else {
                        let service = rtkd_core::user_service::UserService::new(&state_dir)?;
                        let header = service.authorization()?.ok_or_else(|| {
                            Error::refused(
                                Outcome::PolicyDenied,
                                "token administration requires --token-stdin or a registered service",
                            )
                        })?;
                        (service.socket()?, header)
                    };
                    (socket, rtk_ipc::current_user_id(), header)
                }
            };
            runtime()?.block_on(async {
                if let Some(principal) = revoke {
                    rtkd_core::api::revoke_local_agent(&socket, uid, &header, principal).await
                } else {
                    let agent = match principal {
                        Some(principal) => {
                            rtkd_core::api::issue_local_agent(&socket, uid, &header, principal)
                                .await?
                        }
                        None => rtkd_core::api::mint_local_agent(&socket, uid, &header).await?,
                    };
                    use std::io::Write;
                    // Explicit credential handoff on stdout; never tracing, argv or TOML.
                    let mut output = std::io::stdout().lock();
                    writeln!(output, "{}", agent.principal)?;
                    writeln!(output, "{}", agent.authorization.as_str())?;
                    Ok(())
                }
            })
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Command::Run { service: true, .. } => run_service(Service::Endpoint, None),
        Command::Run {
            state_dir,
            config,
            resume_embedded,
            person,
            share_token,
            token_stdin,
            token_file,
            #[cfg(feature = "broker")]
            parent_stdin,
            ..
        } => {
            let state_dir =
                state_dir.ok_or_else(|| Error::refused(Outcome::Malformed, "run --state-dir"))?;
            let seed = match token_file {
                #[cfg(any(unix, windows))]
                Some(path) => rtkd_core::user_service::read_token(&path)?,
                _ if token_stdin => {
                    let mut seed = zeroize::Zeroizing::new([0; 32]);
                    std::io::stdin().lock().read_exact(&mut *seed)?;
                    seed
                }
                _ => {
                    return Err(Error::refused(
                        Outcome::PolicyDenied,
                        "run requires a client token through --token-stdin or --token-file",
                    ));
                }
            };
            let config = match config {
                Some(path) => rtkd_core::config::DaemonConfig::load(path),
                None => daemon_config(&state_dir),
            };
            #[cfg(any(unix, windows))]
            {
                let ended = config.and_then(|config| {
                    runtime()?.block_on(run(
                        state_dir,
                        config,
                        seed,
                        resume_embedded,
                        person,
                        share_token,
                        None,
                        None,
                        #[cfg(feature = "broker")]
                        shutdown_or_parent(parent_stdin),
                        #[cfg(not(feature = "broker"))]
                        shutdown_signal(),
                    ))
                });
                if let (Err(error), true) = (&ended, resume_embedded) {
                    // The command that started it reads the reason here. It may be gone by now.
                    let _ = std::io::Write::write_all(
                        &mut std::io::stdout(),
                        error.to_string().as_bytes(),
                    );
                }
                ended
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (
                    state_dir,
                    config,
                    seed,
                    resume_embedded,
                    person,
                    share_token,
                );
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "local IPC construction",
                ))
            }
        }
        Command::Broker {
            config: Some(config),
            restored,
            accept_loss,
            announce_lan,
            #[cfg(feature = "postgres")]
            describe_postgres,
            parent_stdin,
            ..
        } => {
            #[cfg(feature = "broker")]
            {
                if announce_lan && !cfg!(feature = "lan") {
                    return Err(Error::refused(
                        Outcome::CapabilityAbsent,
                        "lan feature is disabled",
                    ));
                }
                runtime()?.block_on(async move {
                    let failed = |error: rtk_broker::BrokerError| {
                        eprintln!("the broker does not start: {error}");
                        service_error(error)
                    };
                    let config = rtk_broker::BrokerConfig::load(&config).map_err(failed)?;
                    #[cfg(feature = "postgres")]
                    if describe_postgres {
                        let servers = config.describe_postgres().await.map_err(service_error)?;
                        let record = serde_json::json!({
                            "at": rtk_env::Clock::now(&rtk_env::SystemClock),
                            "rtkd": env!("CARGO_PKG_VERSION"),
                            "postgres": servers,
                        });
                        println!("{record:#}");
                        return Ok(());
                    }
                    if let Some(code) = accept_loss {
                        return server::accept_loss(&config, restored, &code)
                            .await
                            .map_err(failed);
                    }
                    if announce_lan && config.server.client_ca.is_none() {
                        // §5.1: a sequencer found on a local network is reached over mutual TLS.
                        return Err(Error::refused(
                            Outcome::PolicyDenied,
                            "--announce-lan needs server.client_ca",
                        ));
                    }
                    let live = rtkd_core::extension::LivePolicy::load(&config.state.dir)?;
                    let policy = live.as_ref().map(|policy| policy.extension());
                    let broker = rtk_broker::launch_with_metadata(&config, restored, policy)
                        .await
                        .map_err(failed)?;
                    if let Some(why) = &broker.copied {
                        eprintln!("{}", server::restored(&broker.report, why));
                    }
                    #[cfg(feature = "lan")]
                    let announced = if announce_lan {
                        match rtkd_core::lan::Announced::start(broker.local_addr.port()) {
                            Ok(announced) => Some(announced),
                            Err(error) => {
                                broker.shutdown().await;
                                return Err(error);
                            }
                        }
                    } else {
                        None
                    };
                    let stop = async {
                        tokio::select! {
                            stopped = shutdown_or_parent(parent_stdin) => stopped,
                            () = broker.stood_down() => {
                                Err(std::io::Error::other(rtk_broker::STOOD_DOWN))
                            }
                        }
                    };
                    let stopped = match live {
                        Some(policy) => policy.serve_until(stop).await,
                        None => stop.await,
                    };
                    #[cfg(feature = "lan")]
                    if let Some(announced) = announced
                        && let Err(error) = announced.withdraw().await
                    {
                        log::failure(Step::Discovery, &error.outcome());
                    }
                    broker.shutdown().await;
                    stopped.map_err(Error::from)
                })
            }
            #[cfg(not(feature = "broker"))]
            {
                let _ = (config, restored, accept_loss, announce_lan, parent_stdin);
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "broker feature is disabled",
                ))
            }
        }
        Command::Install(args) => install(*args),
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Command::GatewayService => {
            runtime()?.block_on(rtkd_core::custody::gateway_service(async {
                let _ = shutdown_signal().await;
            }))
        }
        Command::Bridge {
            platform,
            state_dir,
            config,
            service,
            token_stdin,
            web_session_state,
        } => {
            let ProcessRole::Bridge(platform) = ProcessRole::parse(&["bridge".into(), platform])?
            else {
                unreachable!("parsed bridge")
            };
            #[cfg(all(any(unix, windows), feature = "opaque"))]
            if let Some(state) = web_session_state {
                return runtime()?.block_on(rtkd_core::roles::bridge::serve(
                    &state,
                    platform,
                    shutdown_signal(),
                ));
            }
            #[cfg(not(all(any(unix, windows), feature = "opaque")))]
            let _ = web_session_state;
            #[cfg(all(any(unix, windows), feature = "notify"))]
            {
                if service {
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "freebsd",
                        windows
                    ))]
                    {
                        let service = Service::Bridge(platform);
                        let role = rtkd_core::bridge_role::Role {
                            platform,
                            config: rtkd_core::bridge_role::BridgeConfig::load(
                                &service.configured("bridge", "toml"),
                            )?,
                        };
                        role.platform()?;
                        return run_service(service, Some(role));
                    }
                    #[cfg(not(any(
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "freebsd",
                        windows
                    )))]
                    return Err(Error::refused(
                        Outcome::CapabilityAbsent,
                        "system service installation on this platform",
                    ));
                }
                let (Some(state_dir), Some(config)) = (state_dir, config) else {
                    return Err(Error::refused(
                        Outcome::Malformed,
                        "bridge --state-dir and --config",
                    ));
                };
                if !token_stdin {
                    return Err(Error::refused(
                        Outcome::PolicyDenied,
                        "bridge requires a client token through --token-stdin",
                    ));
                }
                let role = rtkd_core::bridge_role::Role {
                    platform,
                    config: rtkd_core::bridge_role::BridgeConfig::load(&config)?,
                };
                // A platform this build cannot serve is refused before anything starts.
                role.platform()?;
                let mut seed = zeroize::Zeroizing::new([0; 32]);
                std::io::stdin().lock().read_exact(&mut *seed)?;
                let daemon = daemon_config(&state_dir)?;
                runtime()?.block_on(run(
                    state_dir,
                    daemon,
                    seed,
                    false,
                    false,
                    false,
                    Some(role),
                    None,
                    shutdown_signal(),
                ))
            }
            #[cfg(not(all(any(unix, windows), feature = "notify")))]
            {
                let _ = (platform, state_dir, config, service, token_stdin);
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "bridges are not built into this daemon (PRD §22.8)",
                ))
            }
        }
        Command::Broker { config: None, .. } => Err(Error::refused(
            if cfg!(feature = "broker") {
                Outcome::TargetUnavailable
            } else {
                Outcome::CapabilityAbsent
            },
            if cfg!(feature = "broker") {
                "broker requires operator, TLS and store configuration"
            } else {
                "broker feature is disabled"
            },
        )),
        Command::Custodian { .. } => Err(Error::refused(
            Outcome::CapabilityAbsent,
            "custodian IPC construction",
        )),
        Command::ExtHost => Err(Error::refused(
            Outcome::CapabilityAbsent,
            "extension process isolation construction",
        )),
        #[cfg(not(any(unix, windows)))]
        Command::Verifier { .. } => Err(Error::refused(Outcome::CapabilityAbsent, "verifier")),
        Command::Authority | Command::Witness { .. } => Err(Error::refused(
            Outcome::TargetUnavailable,
            "role requires authenticated deployment configuration",
        )),
    }
}
#[cfg(any(unix, windows))]
fn verifier_input() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(1_048_577)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err(Error::refused(Outcome::Overloaded, "verifier installation"));
    }
    Ok(bytes)
}
#[cfg(any(unix, windows))]
fn verifier_output(report: serde_json::Value) -> Result<()> {
    serde_json::to_writer(std::io::stdout().lock(), &report)
        .map_err(|_| Error::refused(Outcome::Failed, "verifier report"))
}

fn daemon_config(state_dir: &std::path::Path) -> Result<rtkd_core::config::DaemonConfig> {
    let path = state_dir.join("daemon.toml");
    if path.try_exists()? {
        rtkd_core::config::DaemonConfig::load(path)
    } else {
        Ok(Default::default())
    }
}
#[cfg(feature = "notify")]
type BridgeRole = rtkd_core::bridge_role::Role;
#[cfg(not(feature = "notify"))]
type BridgeRole = std::convert::Infallible;

/// Run `service` as its installed unit does: with its own user's state, the seeds it was handed,
/// what the administrator configured for it, and the custodian installed for it.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn run_service(service: Service, bridge: Option<BridgeRole>) -> Result<()> {
    #[cfg(target_os = "freebsd")]
    rtkd_core::service::require_enclosed()?;
    let state = service.state();
    rtkd_core::service::adopt(service, "broker", &state.join("remote-broker.rce"))?;
    rtkd_core::service::adopt(service, "network", &state.join("custodian-network.rce"))?;
    rtkd_core::service::adopt(service, "kt-trust", &state.join("kt-trust.rce"))?;
    rtkd_core::service::adopt(
        service,
        "partner-orgs",
        &state.join(rtkd_core::partners::FILE),
    )?;
    let config = daemon_config(&state)?;
    let seed = rtkd_core::service::credential("api")?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    rtkd_core::service::await_custodian(service)?;
    let custodian = Arc::new(rtkd_core::custody::ServicePeer::open(service)?);
    runtime()?.block_on(run(
        state,
        config,
        seed,
        false,
        false,
        false,
        bridge,
        Some((service, custodian)),
        shutdown_signal(),
    ))
}
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
type InstalledCustodian = (Service, Arc<rtkd_core::custody::ServicePeer>);
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
type InstalledCustodian = std::convert::Infallible;

/// The names an option repeats as `NAME=FILE`.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn named<T: Ord>(
    values: Vec<String>,
    parse: impl Fn(&str) -> Result<T>,
) -> Result<std::collections::BTreeMap<T, PathBuf>> {
    let count = values.len();
    let named: std::collections::BTreeMap<_, _> = values
        .iter()
        .map(|value| {
            let (name, file) = value
                .split_once('=')
                .ok_or_else(|| Error::refused(Outcome::Malformed, "expected NAME=FILE"))?;
            Ok((parse(name)?, PathBuf::from(file)))
        })
        .collect::<Result<_>>()?;
    if named.len() != count {
        return Err(Error::refused(Outcome::Malformed, "a name given twice"));
    }
    Ok(named)
}

fn install(args: InstallArgs) -> Result<()> {
    if !args.system {
        return Err(Error::refused(
            Outcome::Malformed,
            "install requires --system",
        ));
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    let bridges = named(args.bridges, |name| {
        match ProcessRole::parse(&["bridge".into(), name.into()])? {
            ProcessRole::Bridge(platform) => Ok(platform),
            _ => Err(Error::refused(Outcome::Malformed, "bridge platform")),
        }
    })?;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    if args.gateway_executable.is_some() {
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "installed gateway custody is unavailable on this platform",
        ));
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    let gateway = args
        .gateway_executable
        .zip(args.gateway_release)
        .map(|(executable, release)| rtkd_core::service::GatewayRelease {
            executable,
            release,
            trust: args.gateway_release_trust,
        });
    if let Some(stage) = args.stage {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let bridges = bridges.into_keys().map(Service::Bridge);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )))]
        let bridges = std::iter::empty();
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let bridges = bridges.chain(gateway.map(|_| Service::Gateway));
        return rtkd_core::service::SystemInstall::native(
            &rtkd_core::service::SystemInstallRequest {
                executable: args
                    .stage_executable
                    .unwrap_or_else(|| format!("{}/rtkd", rtkd_core::service::PREFIX).into()),
                services: std::iter::once(Service::Endpoint).chain(bridges).collect(),
                cells: false,
                launcher: false,
                operator: args
                    .operator
                    .clone()
                    .unwrap_or_else(|| "operator-account".into()),
            },
        )?
        .write(&stage)
        .map(|_| ());
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    {
        if args.uninstall {
            return rtkd_core::service::uninstall(&args.root);
        }
        #[cfg(windows)]
        if args.person.is_some() {
            return Err(Error::refused(
                Outcome::CapabilityAbsent,
                "an account apart from the agents' on Windows; decide on a second device instead",
            ));
        }
        #[cfg(windows)]
        if args.container {
            return Err(Error::refused(
                Outcome::CapabilityAbsent,
                "container images are made on Linux",
            ));
        }
        if !args.remove.is_empty() {
            let services = args
                .remove
                .iter()
                .map(|name| Service::parse(name))
                .collect::<Result<_>>()?;
            return rtkd_core::service::remove_services(&args.root, &services);
        }
        rtkd_core::service::SystemInstaller {
            root: args.root,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
            container: args.container,
            operator: args.operator,
            #[cfg(unix)]
            person: args.person,
            executable: args.executable,
            release: args.release,
            conformance: args.conformance,
            cell_init: args.cell_init,
            agent_image: args.agent_image,
            release_trust: args.release_trust,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            gateway,
            bridges,
            networks: named(args.networks, Service::parse)?,
            brokers: named(args.brokers, Service::parse)?,
            #[cfg(feature = "remote-custodian")]
            remote_custodians: named(args.remote_custodians, Service::parse)?,
            #[cfg(not(feature = "remote-custodian"))]
            remote_custodians: Default::default(),
            kt_trust: named(args.kt_trust, Service::parse)?,
            partner_orgs: named(args.partner_orgs, Service::parse)?,
            backup_keys: named(args.backup_keys, Service::parse)?,
        }
        .apply()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    Err(Error::refused(
        Outcome::CapabilityAbsent,
        "system service installation on this platform",
    ))
}
#[cfg(any(unix, windows))]
async fn new_custodian(
    state_dir: Option<PathBuf>,
    service: Option<String>,
    discard: bool,
) -> Result<()> {
    if let Some(state) = state_dir {
        return rtkd_core::custody::succeed(&state, discard).await;
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if let Some(service) = service {
        return rtkd_core::custody::succeed_installed(Service::parse(&service)?, discard).await;
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    let _ = service;
    Err(Error::refused(
        Outcome::CapabilityAbsent,
        "installed services on this system",
    ))
}

#[cfg(feature = "remote-custodian")]
async fn remote_custodian(step: RemoteStep) -> Result<()> {
    use rtkd_core::custody::remote_host;
    match step {
        RemoteStep::Init {
            state_dir,
            url,
            addresses,
            listen,
            release_trust,
            conformance,
            pkcs11_module,
            pkcs11_token,
            pkcs11_id,
            secret_service,
            bridge,
        } => {
            use remote_host::KeySource;
            let source = match (pkcs11_module, pkcs11_token, pkcs11_id, secret_service) {
                (Some(module), Some(token), Some(id), None) => {
                    KeySource::Pkcs11 { module, token, id }
                }
                (None, None, None, Some(name)) => KeySource::SecretService { name },
                (None, None, None, None) => KeySource::Machine,
                _ => {
                    return Err(Error::refused(
                        Outcome::Malformed,
                        "choose one complete custodian key source",
                    ));
                }
            };
            remote_host::init(
                &state_dir,
                &url,
                addresses,
                listen,
                release_trust.as_deref(),
                conformance.as_deref(),
                source,
                bridge,
            )
            .await
        }
        RemoteStep::Records {
            state_dir,
            conformance,
            release_trust,
        } => remote_host::records(&state_dir, release_trust.as_deref(), &conformance),
        RemoteStep::Status { state_dir } => remote_host::status(&state_dir),
        RemoteStep::Request { state_dir } => remote_host::request(&state_dir),
        RemoteStep::Admit { state_dir, code } => remote_host::admit(&state_dir, &code).await,
        RemoteStep::Endorse {
            state_dir,
            code,
            daemon_controller,
            custodian_controller,
        } => {
            remote_host::endorse(&state_dir, &code, [daemon_controller, custodian_controller]).await
        }
        RemoteStep::Place { state_dir, owner } => remote_host::place(&state_dir, &owner).await,
        RemoteStep::Connect {
            state_dir,
            code,
            owner,
        } => remote_host::connect(&state_dir, &code, owner.as_deref()).await,
        RemoteStep::BackupKey {
            state_dir,
            file,
            name,
        } => remote_host::backup_key(&state_dir, &file, &name),
        RemoteStep::Restore {
            state_dir,
            backup,
            key_file,
        } => remote_host::restore(&state_dir, &backup, &key_file),
        RemoteStep::Disconnect { state_dir } => remote_host::disconnect(&state_dir),
        RemoteStep::Bridge {
            state_dir,
            platform,
            principal,
            accounts,
            destinations,
        } => {
            let ProcessRole::Bridge(platform) = ProcessRole::parse(&["bridge".into(), platform])?
            else {
                unreachable!("parsed bridge")
            };
            remote_host::bridge(&state_dir, platform, principal, accounts, destinations)
        }
        RemoteStep::Partners {
            state_dir,
            partner_orgs,
        } => remote_host::partners(&state_dir, &partner_orgs),
        RemoteStep::Trust {
            state_dir,
            connection,
            fingerprint,
        } => remote_host::trust(&state_dir, &connection, &fingerprint),
        RemoteStep::Serve { state_dir } => {
            remote_host::serve(&state_dir, async {
                let _ = shutdown_signal().await;
            })
            .await
        }
    }
}
fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(rtk_env::STACK)
        .enable_all()
        .build()
        .map_err(Error::from)
}
/// Only a server-owned pipe carries a lifetime after bootstrap. Other clients send the
/// same seed and close their writer immediately.
#[cfg(feature = "broker")]
async fn shutdown_or_parent(parent_stdin: bool) -> std::io::Result<()> {
    tokio::select! {
        signal = shutdown_signal() => signal,
        closed = rtk_broker::parent_closed(), if parent_stdin => closed,
    }
}

/// The installed sandbox launcher, until its service manager stops it.
#[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
fn launcher() -> Result<()> {
    runtime()?.block_on(rtkd_core::sandbox::launcher::run(
        async {
            let _ = shutdown_signal().await;
        },
        rtkd_core::service::notify_ready,
    ))
}
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminate.recv() => Ok(()) }
    }
    #[cfg(windows)]
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        () = rtkd_core::service::stop_requested() => Ok(()),
    }
    #[cfg(not(any(unix, windows)))]
    tokio::signal::ctrl_c().await
}
#[cfg(any(unix, windows, feature = "broker"))]
fn service_error(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "daemon service")
}

#[cfg(any(unix, windows))]
struct Control {
    context: Arc<rtkd_core::ops::DispatchContext>,
    /// Why the provisioned identity authority was not started, answered to every authority call.
    authority_refusal: Option<Outcome>,
}
#[cfg(any(unix, windows))]
impl rtkd_core::api::ApiExecutor for Control {
    async fn execute(
        &self,
        caller: rtkd_core::api::ApiCaller,
        request: rtk_api::Request,
    ) -> Result<serde_json::Value> {
        rtkd_core::ops::dispatch_with_caller(
            Some(caller),
            request.operation(),
            request,
            self.context.clone(),
        )
        .await
    }
    fn bridge_state(&self) -> Option<&std::path::Path> {
        Some(&self.context.state_dir)
    }
    async fn authority_call(
        &self,
        caller: rtkd_core::api::ApiCaller,
        frame: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        // Revocation takes effect before an already authenticated request reaches the role.
        if !self.context.tokens.is_active(caller.token) {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "local API token revoked",
            ));
        }
        if let Some(outcome) = &self.authority_refusal {
            return Err(Error::refused(
                outcome.clone(),
                "identity authority provisioning",
            ));
        }
        let (_, role) = self
            .context
            .peers
            .iter()
            .find(|(role, _)| *role == ProcessRole::Authority)
            .ok_or_else(|| {
                Error::refused(
                    Outcome::TargetUnavailable,
                    "authority role is not configured",
                )
            })?;
        // Only the direct TLS listener can supply a remote peer quota identity.
        if !matches!(frame.first(), Some(0 | 1)) {
            return Err(Error::refused(Outcome::Malformed, "local authority frame"));
        }
        role.call_private(frame).await
    }
    async fn apply_authority_feeds(
        &self,
        caller: rtkd_core::api::ApiCaller,
        feeds: rtkd_core::api::SignedAuthorityFeeds,
    ) -> rtkd_core::Result<()> {
        self.context.apply_authority_feeds(caller, feeds).await
    }
    async fn mint_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
    ) -> Result<rtkd_core::api::MintedAgent> {
        self.context.mint_agent(caller).await
    }
    async fn consent_step(
        &self,
        caller: rtkd_core::api::ApiCaller,
        request: rtkd_core::consent::Request,
    ) -> Result<serde_json::Value> {
        self.context.consent_step(caller, request).await
    }
    async fn key_step(
        &self,
        caller: rtkd_core::api::ApiCaller,
        step: rtkd_core::security_key::KeyStep,
    ) -> Result<serde_json::Value> {
        self.context.key_step(caller, step).await
    }
    async fn decide_in_shell(
        &self,
        caller: rtkd_core::api::ApiCaller,
        proposal: rtk_types::ProposalId,
        decision: rtkd_core::ceremony::ShellDecision,
    ) -> Result<serde_json::Value> {
        self.context
            .clone()
            .decide_in_shell(caller, proposal, decision)
            .await
    }
    async fn named_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
        name: String,
        create: bool,
        ticket: Option<zeroize::Zeroizing<String>>,
    ) -> Result<rtkd_core::api::AgentCredential> {
        self.context.named_agent(caller, name, create, ticket).await
    }
    async fn revoke_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<()> {
        self.context.revoke_agent(caller, principal).await
    }
    async fn issue_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<rtkd_core::api::MintedAgent> {
        self.context.issue_agent(caller, principal).await
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.context.changes.subscribe()
    }
    fn delegates(&self) -> Option<&rtkd_core::delegates::Delegates> {
        Some(&self.context.delegates)
    }
}
#[cfg(any(unix, windows))]
#[allow(
    clippy::too_many_arguments,
    reason = "each is one independent fact about this launch, passed on once"
)]
async fn run(
    state_dir: PathBuf,
    config: rtkd_core::config::DaemonConfig,
    seed: zeroize::Zeroizing<[u8; 32]>,
    resume_embedded: bool,
    person: bool,
    share_token: bool,
    bridge: Option<BridgeRole>,
    installed: Option<InstalledCustodian>,
    signal: impl Future<Output = std::io::Result<()>>,
) -> Result<()> {
    use rtkd_core::{
        api::LocalApi,
        platform::{ClassContext, HostProbe, Platform, class_report},
        supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
    };
    let startup = log::Span::begin(Step::Attach, None);
    rtk_ipc::ensure_secure_socket_dir(&state_dir)?;
    let state_dir = state_dir.canonicalize()?;
    // Before anything of it reaches the network.
    let _operator = rtkd_core::server::hold_operator(&state_dir)?;
    #[cfg(feature = "broker")]
    rtk_broker::place::check_embedded_machine(&state_dir.join("broker")).map_err(|error| {
        Error::Explained {
            outcome: error.outcome(),
            reason: error.to_string(),
        }
    })?;
    rtkd_core::endpoint::EndpointRuntime::check_layout(&state_dir)?;
    if installed.is_some() {
        config.require_installed()?;
    } else {
        config.require_commands()?;
    }
    // A configured remote custodian (§17.5, SC-1) replaces the custodian child: no local
    // custodian runs, and every gate call goes to its use API.
    // An installed service takes that choice from its administrator alone.
    let remote = match &installed {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Some((service, _)) => rtkd_core::service::remote_custodian(*service)?,
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )))]
        Some(never) => match *never {},
        None => config.remote_custodian().cloned(),
    };
    if let Some(remote) = &remote
        && bridge.is_some()
        && !remote.bridge
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a bridge's custodian lets a secret into bound uses only; set that machine's up with `rtkd remote-custodian init --bridge`",
        ));
    }
    // The authority is supervised where the operator provisioned its root-signed configuration.
    // It serves enrollment and status monitoring and nothing the endpoint needs, so neither a
    // configuration that authorizes nothing nor a role that cannot start stops the daemon:
    // authority calls are refused, with the typed reason where it is known, and the supervisor
    // restarts a failed role with backoff.
    let mut plan = SupervisorPlan::user(std::env::current_exe()?);
    for child in &mut plan.children {
        if child.role == ProcessRole::Custodian {
            child.required = false;
        }
    }
    if remote.is_some() || installed.is_some() {
        plan.children
            .retain(|child| child.role != ProcessRole::Custodian);
    }
    let authority = match rtkd_core::roles::authority_provisioning(&state_dir) {
        Ok(Some(_)) => {
            plan.children.push(rtkd_core::supervisor::ChildSpec {
                role: ProcessRole::Authority,
                required: false,
            });
            Ok(true)
        }
        Ok(None) => Ok(false),
        Err(error) => {
            log::failure(Step::Enrollment, &error.outcome());
            Err(error.outcome())
        }
    };
    let enrollment = state_dir
        .join("authority/enrollment-broker.toml")
        .try_exists()
        .unwrap_or_else(|error| {
            log::note!(
                Error,
                Step::Enrollment,
                "could not check for enrollment configuration",
                outcome = Outcome::Failed,
                development_detail = log::causes(&error)
            );
            false
        });
    let enrollment_enabled = enrollment && cfg!(feature = "broker") && authority == Ok(true);
    if enrollment_enabled {
        plan.children.push(rtkd_core::supervisor::ChildSpec {
            role: ProcessRole::Broker,
            required: false,
        });
    } else if enrollment {
        log::note!(
            Refused,
            Step::Enrollment,
            "enrollment requires broker support and a running authority",
            broker = cfg!(feature = "broker"),
            authority = authority == Ok(true),
            outcome = Outcome::CapabilityAbsent
        );
    }
    #[cfg(target_os = "linux")]
    {
        #[cfg(feature = "notify")]
        let beside = bridge
            .as_ref()
            .and_then(|role| role.config.agents_of.as_deref());
        #[cfg(not(feature = "notify"))]
        let beside = None;
        rtkd_core::custody::ConfinedPeer::agents_of(&state_dir, beside)?;
    }
    // With a remote custodian and no authority, nothing is supervised.
    let supervisor = std::sync::OnceLock::new();
    let bridged = bridge.is_some();
    let supervise = || -> Result<()> {
        if plan.children.is_empty() {
            return Ok(());
        }
        let _ = supervisor.set(Supervisor::start_for(
            plan.clone(),
            RestartPolicy {
                start_timeout: rtkd_core::supervisor::START_PATIENCE,
                ..Default::default()
            },
            Arc::new(rtk_env::SystemClock),
            state_dir.clone(),
            bridged,
        )?);
        Ok(())
    };
    // An installed service supervises only roles that issue something to others. They start once
    // this version is the one that stays (below): what they issued before that, going back to the
    // previous version would take away.
    if installed.is_none() {
        supervise()?;
    }
    let supervised = |role: ProcessRole| match supervisor.get() {
        Some(supervisor) => supervisor.role(role),
        None => Err(Error::refused(Outcome::Malformed, "unsupervised role")),
    };
    let stopping = tokio::sync::Notify::new();
    let serve = async {
        #[cfg(target_os = "linux")]
        let mut confinement = None;
        let (custodian_peer, mut peers) = match &remote {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            None if installed.is_some() => {
                let Some((_, peer)) = &installed else {
                    unreachable!("an installed custodian")
                };
                let peer = rtkd_core::custody::CustodianPeer::Service(peer.clone());
                // Its unit started first. Without it, or with somebody else on its socket, an
                // installed service does not serve (§17.5): the service manager starts it again.
                peer.describe().await?;
                (peer, Vec::new())
            }
            None => {
                let custodian = supervised(ProcessRole::Custodian)?;
                let peer = rtkd_core::custody::CustodianPeer::Local(custodian.clone());
                #[cfg(target_os = "linux")]
                {
                    confinement = Some(Arc::new(rtkd_core::custody::ConfinedPeer::open(
                        custodian.clone(),
                        state_dir.clone(),
                        bridge.is_some(),
                    )?));
                }
                (peer, vec![(ProcessRole::Custodian, custodian)])
            }
            #[cfg(feature = "remote-custodian")]
            Some(remote) => (
                rtkd_core::custody::CustodianPeer::Remote(Arc::new(
                    rtkd_core::custody::RemoteCustodian::configured(remote.clone()),
                )),
                Vec::new(),
            ),
            #[cfg(not(feature = "remote-custodian"))]
            Some(_) => {
                return Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "remote custodian selection is not built",
                ));
            }
        };
        let report = rtkd_core::platform::classify(
            &HostProbe::unsupported(Platform::current()),
            ClassContext {
                install: config.install(),
                ..Default::default()
            },
        );
        // Without a separated custodian; `current_classes` adds what one earns now. No cell runs
        // beside a remote one (§7.11 T-CELL).
        let (changes, _) = tokio::sync::watch::channel(0);
        let release_signers = config.release_signers(&state_dir)?;
        log::note!(
            Info,
            Step::Process,
            "who vouches for this build here",
            signers = release_signers.keys.len(),
            threshold = release_signers.threshold
        );
        let config_store = rtkd_core::config::ConfigStore::open(
            state_dir.join("daemon.toml"),
            config.clone(),
            Arc::new(
                rtk_crypto::ComputePool::new(
                    std::num::NonZeroUsize::MIN,
                    std::num::NonZeroUsize::new(16).expect("bounded queue"),
                )
                .map_err(|error| Error::refused(error.outcome(), "configuration compute pool"))?,
            ),
        )?
        .with_release_signers(release_signers.clone());
        #[cfg(feature = "notify")]
        let enroll = match &bridge {
            Some(role) => role.enroll_as()?,
            None if person => rtkd_core::endpoint::EnrollAs::Person,
            None => rtkd_core::endpoint::EnrollAs::Agent,
        };
        #[cfg(not(feature = "notify"))]
        let enroll = {
            let _ = &bridge;
            match person {
                true => rtkd_core::endpoint::EnrollAs::Person,
                false => rtkd_core::endpoint::EnrollAs::Agent,
            }
        };
        rtkd_core::second_device::require_not_second_device(&state_dir)?;
        let endpoint = rtkd_core::endpoint::EndpointRuntime::open_as(&state_dir, &enroll).await?;
        let lifecycle = rtkd_core::ops::daemon::Lifecycle::default();
        let veiled_unavailable = lifecycle.prepare_custody(&custodian_peer, &endpoint).await;
        let classes = class_report(&report, veiled_unavailable || remote.is_some())?;
        if rtk_env::JsonLinesSink::requested() {
            let sink = rtk_env::JsonLinesSink::create_run(
                &state_dir.join("endpoint-decisions.jsonl"),
                |path| rtk_crypto::private_fs::create(path),
            )?;
            endpoint.endpoint().trace_decisions(Arc::new(sink));
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows,
            feature = "remote-custodian"
        ))]
        let endpoint = match &custodian_peer {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            rtkd_core::custody::CustodianPeer::Service(peer) => {
                endpoint.with_custodian(rtkd_core::custody::Separated::Service(peer.clone()))
            }
            #[cfg(feature = "remote-custodian")]
            rtkd_core::custody::CustodianPeer::Remote(remote) => {
                endpoint.with_custodian(rtkd_core::custody::Separated::Remote(remote.clone()))
            }
            _ => endpoint,
        };
        #[cfg(target_os = "linux")]
        let endpoint = match &confinement {
            Some(peer) => {
                endpoint.with_custodian(rtkd_core::custody::Separated::Confined(peer.clone()))
            }
            None => endpoint,
        };
        endpoint
            .endpoint()
            .configure_operational_defaults(config.operational().clone())
            .await
            .map_err(service_error)?;
        endpoint
            .endpoint()
            .configure_security_bounds(config.security_bounds()?)
            .await
            .map_err(service_error)?;
        endpoint
            .endpoint()
            .configure_release_signers(release_signers.keys.clone())
            .await
            .map_err(service_error)?;
        endpoint
            .endpoint()
            .configure_agent_tickets(config.agent_tickets())
            .await
            .map_err(service_error)?;
        rtkd_core::consent::apply(&endpoint, &endpoint, config.consent()).await?;
        // As its org's identity authority, the daemon verifies a human's passkey assertions for
        // its configured WebAuthn relying party (§4.2); without one it enrolls no human.
        if let Some(relying_party) = config.webauthn()? {
            rtkd_core::identity::install_webauthn(endpoint.endpoint(), relying_party)?;
        }
        let running = if remote.is_some() {
            vec![rtk_api::dto::DaemonRole::Endpoint]
        } else {
            vec![
                rtk_api::dto::DaemonRole::Endpoint,
                rtk_api::dto::DaemonRole::Custodian,
            ]
        };
        // The stores of the installation's other agents open before anything acts for anyone.
        let (tokens, bootstrap) = rtkd_core::api::bootstrap_token(seed)?;
        let endpoint = Arc::new(endpoint);
        let agents = rtkd_core::api::AgentDirectory::open(
            bootstrap.id(),
            &tokens,
            &state_dir,
            endpoint.clone(),
        )
        .await?;
        agents
            .configure_operational_defaults(config.operational())
            .await?;
        agents
            .configure_security_bounds(config.security_bounds()?)
            .await?;
        agents
            .configure_release_signers(&release_signers.keys)
            .await?;
        let delegates = rtkd_core::delegates::Delegates::default();
        delegates.open(&state_dir, &endpoint, &agents).await?;
        agents.apply_consent(config.consent()).await?;
        // Every store opened under this version. What follows attaches to a broker and acts for its
        // principals: from here on an upgrade is not taken back.
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some((service, custodian)) = &installed {
            custodian.installation().mark_serving(*service)?;
            supervise()?;
        }
        if authority == Ok(true) {
            // Its readiness is not awaited: the endpoint binds its API whether or not it starts.
            peers.push((ProcessRole::Authority, supervised(ProcessRole::Authority)?));
        }
        if enrollment_enabled {
            peers.push((ProcessRole::Broker, supervised(ProcessRole::Broker)?));
        }
        // Every start reopens an installation's local broker: the links it serves live until
        // their own expiry (PRD §13.4), not until the daemon stops. Only up can bootstrap one;
        // resuming never recreates a missing store.
        let mut resume_again = false;
        let resumed = if endpoint.remote_broker(&config)?.is_none() {
            endpoint
                .resume_embedded_broker()
                .await
                .unwrap_or_else(|error| {
                    log::retry(Step::Broker, 1, &error.outcome());
                    resume_again = true;
                    false
                })
        } else {
            false
        };
        // A machine that joined somebody else's broker attaches at every start. One that waits
        // for its identity attaches once it has one, and one that cannot reach the broker now
        // keeps trying below.
        let attached = match config.broker_endpoint() {
            Some(broker) if endpoint.endpoint().identity().await.is_ok() => {
                match endpoint.start_remote_broker(broker).await {
                    Ok(()) => true,
                    Err(error) => {
                        log::failure(Step::Attach, &error.outcome());
                        false
                    }
                }
            }
            _ => false,
        };
        // Only a one-command session must see its broker accept a send before it ends.
        let embedded_broker = (resumed || attached) && resume_embedded;
        let context = Arc::new(rtkd_core::ops::DispatchContext {
            endpoint: Some(endpoint.clone()),
            config: config_store,
            classes,
            running,
            peers,
            custodian: Some(custodian_peer.clone()),
            state_dir: state_dir.clone(),
            embedded_broker,
            gateway: Default::default(),
            delegates,
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents,
            caller: None,
            lifecycle,
        });
        #[cfg(target_os = "linux")]
        if let Some(peer) = confinement {
            peer.watch(
                endpoint.clone(),
                context.agents.clone(),
                context.config.clone(),
            )
            .await;
            let _ = context.lifecycle.confinement.set(peer);
        }
        context.agents.attach().await;
        context.resume_endpoints().await;
        context.resume_calls().await;
        // A bridge process serves its platform's attachments through its custodian, and nothing
        // else: a bridge is no recipient of notices, attaches no bridges and has no note-to-self
        // space (PRD §6.11, §17.6). Every other daemon delivers its own notify registrations and
        // runs the attaching principal's side of its bridges.
        #[cfg(feature = "notify")]
        let (notify, bridges, webhooks, for_agents, bridge_service) = match bridge {
            Some(role) => (
                None,
                None,
                None,
                None,
                Some(rtkd_core::bridge_role::BridgeServiceWorker::start(
                    context.clone(),
                    custodian_peer,
                    role,
                )?),
            ),
            None => (
                Some(rtkd_core::notify_worker::NotifyWorker::start(
                    context.clone(),
                    custodian_peer.clone(),
                )),
                Some(rtkd_core::bridge_worker::BridgeWorker::start(
                    context.clone(),
                )),
                Some(rtkd_core::webhooks::WebhookWorker::start(
                    context.clone(),
                    custodian_peer.clone(),
                )),
                Some(rtkd_core::agent_services::AgentServices::start(
                    context.clone(),
                    custodian_peer,
                )),
                None,
            ),
        };
        #[cfg(not(feature = "notify"))]
        drop(custodian_peer);
        let reattach = config
            .broker_endpoint()
            .filter(|_| !attached)
            .map(str::to_owned)
            .zip(context.endpoint.clone())
            .map(|(broker, runtime)| {
                let stop = context.lifecycle.shutdown.clone();
                tokio::spawn(rtk_env::log::task(rtk_env::log::Step::Worker, async move {
                    loop {
                        tokio::select! {
                            () = stop.cancelled() => return,
                            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                        }
                        if runtime.endpoint().identity().await.is_ok()
                            && runtime.start_remote_broker(&broker).await.is_ok()
                        {
                            return;
                        }
                    }
                }))
            });
        let resuming = resume_again.then(|| {
            let context = context.clone();
            tokio::spawn(rtk_env::log::task(rtk_env::log::Step::Broker, async move {
                let mut attempt = 1;
                let mut pause = std::time::Duration::from_secs(5);
                loop {
                    tokio::select! {
                        () = context.lifecycle.shutdown.cancelled() => return,
                        () = tokio::time::sleep(pause) => {}
                    }
                    let Ok(runtime) = context.endpoint() else {
                        return;
                    };
                    match runtime.resume_embedded_broker().await {
                        Ok(_) => break,
                        Err(error) => {
                            attempt += 1;
                            log::retry(Step::Broker, attempt, &error.outcome());
                        }
                    }
                    pause = (pause * 2).min(std::time::Duration::from_secs(60));
                }
            }))
        });
        let attached_agents = tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Attach,
            context
                .agents
                .clone()
                .keep_attached(context.lifecycle.shutdown.clone()),
        ));
        // Keep the principal's identity journal current and publish its state in KT.
        let maintenance = context.endpoint.clone().map(|runtime| {
            tokio::spawn(rtk_env::log::task(
                rtk_env::log::Step::Maintenance,
                rtkd_core::identity::run_maintenance(
                    runtime,
                    context.agents.clone(),
                    config.consent().clone(),
                    context.lifecycle.shutdown.clone(),
                ),
            ))
        });
        let enrollment = context
            .endpoint
            .clone()
            .filter(|_| config.broker_endpoint().is_some())
            .map(|runtime| {
                tokio::spawn(rtk_env::log::task(
                    rtk_env::log::Step::Enrollment,
                    rtkd_core::identity::serve_enrollment(runtime, context.clone()),
                ))
            });
        let executor = Arc::new(Control {
            context: context.clone(),
            authority_refusal: authority.err(),
        });
        let socket = config.api_socket(&state_dir);
        let caller = rtk_ipc::current_user_id();
        // An installed service serves its operator's account, not its own (§4.9).
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let (socket, caller) = match &installed {
            Some((service, custodian)) => (
                service.api_socket(),
                custodian.installation().operator_uid(),
            ),
            None => (socket, caller),
        };
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let person = installed
            .as_ref()
            .and_then(|(_, custodian)| custodian.installation().person_uid());
        // Published before the socket exists: whoever reaches the socket finds the token.
        rtkd_core::api::SharedToken::clear(&state_dir)?;
        let _shared = share_token
            .then(|| rtkd_core::api::SharedToken::publish(&state_dir, &bootstrap))
            .transpose()?;
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let api = if installed.is_some() {
            LocalApi::bind_installed(&socket, caller, person, tokens, executor, config.loopback())
                .await?
        } else {
            LocalApi::bind(&socket, caller, tokens, executor, config.loopback()).await?
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )))]
        let api = LocalApi::bind(&socket, caller, tokens, executor, config.loopback()).await?;
        // The installed service chooses the keeper from the administrator's list or the session (§17.5).
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let host = match &installed {
            Some((service @ Service::Endpoint, custodian)) => rtkd_core::agent::Host::session(
                rtkd_core::agent::starter::Starter::of(
                    custodian.installation(),
                    &service.starter_socket(),
                )
                .await?,
            ),
            _ => rtkd_core::agent::Host::Here,
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )))]
        let host = rtkd_core::agent::Host::Here;
        // Agents are woken only by a daemon that stays: one that a single command owns would end
        // the agent with itself (PRD §11.7). Wakes it receives stay due for the next. A shared
        // one stays: `rtk daemon run`, the user service and `rtk-mcp` keep it.
        let of_one_command = resume_embedded && !share_token;
        let agents = if of_one_command || matches!(enroll, rtkd_core::endpoint::EnrollAs::Bridge(_))
        {
            None
        } else {
            Some(rtkd_core::agent::AgentWorker::start(context.clone(), host).await?)
        };
        // An installed service has no session behind it to attach its broker.
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let attaching = if installed.is_some() {
            rtkd_core::service::notify_ready()?;
            let runtime = context.endpoint()?;
            let stop = context.lifecycle.shutdown.clone();
            Some(tokio::spawn(rtk_env::log::task(
                rtk_env::log::Step::Worker,
                async move { runtime.attach_provisioned(stop).await },
            )))
        } else {
            None
        };
        let admission = tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Admission,
            context.clone().run_admission(),
        ));
        let readmission = tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Readmission,
            context.clone().run_readmission(),
        ));
        let introductions = tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Introductions,
            context.clone().run_introductions(),
        ));
        let archives = tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Archives,
            context.clone().run_archives(),
        ));
        let reminders = tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Reminders,
            context.clone().run_reminders(),
        ));
        let secrets = tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Reception,
            context.clone().run_secret_reception(),
        ));
        let mut signal_result = Ok(());
        let operator_runtime = context.endpoint()?;
        let retention_endpoint = operator_runtime.endpoint().clone();
        startup.finish(None);
        let api_result = api
            .run(async {
                tokio::pin!(signal);
                loop {
                    // Register the OS signal before admitting work, and stop admission when
                    // shutdown is already requested. An admitted durable pass still finishes.
                    tokio::select! {
                        biased;
                        result = &mut signal => { signal_result = result; break; },
                        _ = context.lifecycle.shutdown.cancelled() => break,
                        _ = std::future::ready(()) => {},
                    }
                    // Once admitted, the durable rewrap/removal pass finishes before shutdown
                    // releases its endpoint, key store or compute pool (PRD §7.10, §25 C1).
                    if let Err(error) = retention_endpoint.maintain_disclosure_details().await {
                        log::failure(Step::Disclosure, &error.outcome());
                    }
                    if let Err(error) = context.agents.maintain_disclosure_details().await {
                        log::failure(Step::Disclosure, &error.outcome());
                    }
                    let day = rtk_types::DurationMs::from_days(1).as_millis();
                    let now = retention_endpoint.now().as_millis();
                    let delay = (day - now % day).min(60_000);
                    let deadline =
                        tokio::time::Instant::now() + std::time::Duration::from_millis(delay);
                    // Monitor without requiring an inventory read. Failed reads retain the
                    // last authenticated statement; they never improve a label (PRD §3.8).
                    let monitor = async {
                        if let Err(error) = operator_runtime.refresh_broker_operator_labels().await
                        {
                            log::failure(Step::Operator, &error.outcome());
                        }
                        context.agents.refresh_operator_labels().await;
                        operator_runtime.renew_derivative_consent().await;
                        context.agents.renew_derivative_consent().await;
                    };
                    let stopped = async {
                        tokio::select! {
                            biased;
                            result = &mut signal => result,
                            _ = context.lifecycle.shutdown.cancelled() => Ok(()),
                        }
                    };
                    if let Some(result) =
                        rtkd_core::wait_for_label_maintenance_tick(monitor, deadline, stopped).await
                    {
                        signal_result = result;
                        break;
                    }
                }
                stopping.notify_one();
            })
            .await;
        if let Some(agents) = agents {
            agents.shutdown().await;
        }
        #[cfg(feature = "notify")]
        {
            if let Some(for_agents) = for_agents {
                for_agents.shutdown().await;
            }
            if let Some(notify) = notify {
                notify.shutdown().await;
            }
            if let Some(webhooks) = webhooks {
                webhooks.shutdown().await;
            }
            if let Some(bridges) = bridges {
                bridges.shutdown().await;
            }
            if let Some(service) = bridge_service {
                service.shutdown().await;
            }
        }
        context.delegates.shutdown().await;
        context.close_joins().await;
        context.lifecycle.shutdown.cancel();
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(attaching) = attaching {
            let _ = attaching.await;
        }
        let _ = admission.await;
        let _ = readmission.await;
        let _ = introductions.await;
        let _ = archives.await;
        let _ = reminders.await;
        let _ = secrets.await;
        let _ = attached_agents.await;
        if let Some(maintenance) = maintenance {
            let _ = maintenance.await;
        }
        for task in [reattach, enrollment, resuming].into_iter().flatten() {
            let _ = task.await;
        }
        context.gateway.shutdown().await;
        // Agents can still need the owner's broker while closing their sessions.
        context.agents.shutdown().await;
        operator_runtime.shutdown().await;
        api_result?;
        signal_result.map_err(Error::from)
    };
    // The owning CLI gives the process five seconds. Share one deadline across
    // API drain, workers, agent sessions and broker exit, leaving a second for
    // the supervisor to reap its children and the runtime to drop. A durable
    // retirement pass already admitted above finishes before the clock starts.
    let result = tokio::select! {
        result = serve => result,
        () = async {
            stopping.notified().await;
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        }, if resume_embedded => Err(Error::refused(Outcome::TimedOut, "daemon shutdown")),
    };
    let cleanup = match supervisor.into_inner() {
        Some(supervisor) => supervisor.shutdown().await,
        None => Ok(()),
    };
    result.and(cleanup)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    /// clap checks a command's arguments only when it is used, and some exist on one platform only.
    #[test]
    fn every_command_names_arguments_that_exist_here() {
        super::Cli::command().debug_assert();
    }
}
