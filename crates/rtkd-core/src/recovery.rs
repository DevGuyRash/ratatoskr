//! The native client of a person's recovery code (PRD §4.6, §4.2, §20.1): the only place a code is
//! shown, and the only place it is typed.
//!
//! - A person's own device makes the code in force when it is linked and shows it once
//!   ([`crate::second_device::finish`]).
//! - [`save`], on a device that decides without having been linked that way: the daemon releases the
//!   code its device made at enrollment, sealed to a key made here, once the person confirmed that
//!   here.
//! - [`change`], on any device of the person that hosts no agent, while they still have the code and
//!   their devices: the code hands over to a fresh one, and a device agrees to it.
//! - [`spend`], on any device of the person that hosts no agent, when every device of the principal
//!   is lost: the new device's request and the code go in; a certificate for that device and the
//!   change to a fresh code come out. The person has the fresh code before anything signed with the
//!   old one leaves this process, so an interruption never costs both.
//! - [`replace`], when only the person's own device is lost, the one that decided for them (§12.9):
//!   it runs on the device that takes its place, and the code also names the controller keys made
//!   there. They take over once the objection window closed without an objection. [`finish`] takes
//!   on what the daemon hands back.
//! - [`backup_key`]: the code says what its person's backups are sealed to (§7.9). Whoever makes a
//!   new code says it for that one as well.
//! - [`backup_code`]: a recovery key that only signs opens nothing, so its person gets a backup code
//!   of their own. It opens backups and recovers nothing.
//! - [`open_backup`]: the code unwraps the key of one backup. That key goes to the machine that
//!   restores it, so neither the code nor what opens every other backup ever gets there.
//!
//! Each step that takes the code takes it from a file that the person's security key opens as well
//! ([`crate::recovery_key`]).
//!
//! No code, and nothing it is derived from, goes into an argument or leaves the machine it was made
//! on, except to the person's eyes.

use crate::{
    Error, Result,
    authority_backup::AuthorityBackup,
    endpoint::{EndpointRuntime, RemoteBrokerProvision},
    ops::domain,
    recovery_key::Sealed,
    second_device,
    secret_confirmation::DeviceInput,
};
use rtk_crypto::{HpkeEnvelope, KeyStore, OsRng, VerifyingKey, X25519Public, X25519Secret};
use rtk_identity::{
    BackupKeyBinding, CodeChangeRequest, ControllerRecovery, DeviceSetRecoveryRemoval,
    LinkApproval, RecoveredControllers, RecoveryAdmission, RecoveryCode, RecoveryKeyRotation,
    RecoveryProof, RecoveryRequest, RecoveryState, SettlementProof, SettlementRequest,
};
use rtk_proto::{Admitter, ControllerSet, DeviceCertificate, Signed};
use rtk_sdk::{RecoverySetupDecision, TypedDecision};
use rtk_types::{ClientClass, HasOutcome, KeyCustody, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{path::Path, time::Duration};
use zeroize::Zeroizing;

const MAX_TEXT: usize = crate::device_handover::PAGE;
const CODE_BYTES: usize = 16;
/// A backup as `rtk backup create` or `rtk secret backup` hands it out.
pub const MAX_BACKUP: u64 = 24 * 1024 * 1024;
/// The admission a replacing device printed, beside its keys.
const ADMISSION: &str = "recovery-admission.rce";
/// How long a person has to find and type a code.
pub(crate) const PERSON: Duration = Duration::from_secs(15 * 60);

const NO_CODE: &str = "This identity has no recovery code, and none can be made any more. Keep at least one of its devices: if all are lost, only whoever runs its organization can issue it anew.";
const UNREAD: &str = "This device could not read the journal of this identity from its server, which may be out of reach now. So it cannot tell whether a recovery code was made before, and makes none. Nothing was changed. Check that the server runs and that this computer reaches it, and run this command again.";
/// The proposal to hand over the recovery code of this device's principal, which is made now where
/// there is none ([`rtk_sdk::Endpoint::prepare_recovery_handoff`]). The journal is read before one is
/// made: a device restored from an older backup does not know the code it made since, and a second
/// one would never count (§4.6).
pub(crate) async fn prepare_handoff(
    runtime: &EndpointRuntime,
) -> Result<Option<rtk_types::ProposalId>> {
    let endpoint = runtime.endpoint();
    let facts = endpoint.identity_facts(runtime.principal()).await;
    let facts = facts.map_err(domain)?;
    if facts.recovery_key.is_none() && facts.chain.len() == 1 {
        match runtime.sequencer().await {
            Ok(client) => {
                let read = endpoint.sync_identity(&client).await;
                read.map_err(|error| crate::endpoint::assembly(error, UNREAD))?;
            }
            // A device that never read its journal has not been at a server yet, so there is none.
            Err(_) if endpoint.identity_journal_through().await.map_err(domain)? == 0 => {}
            Err(error) => return Err(crate::endpoint::assembly(error, UNREAD)),
        }
    }
    let proposal = endpoint.prepare_recovery_handoff().await;
    proposal.map_err(|error| crate::endpoint::assembly(error, "recovery proposal"))
}
/// What a person reads about a first code that counts and that nobody confirmed (§4.6).
pub(crate) fn unconfirmed(code: &rtk_kt::MonitorAlert) -> String {
    format!(
        "The identity journal names a {}.",
        rtk_sdk::describe_alert(code)
    )
}
pub(crate) const DIFFERENT_CODE: &str = "Your organization's authority registered a different first code from the one in the identity journal. Neither code can recover this identity. Accepting an alert cannot change that registration. Keep this device and your backups. Ask your organization for a new invitation, enroll on a new device with `rtkd device enroll --invitation FILE`, and verify the new identity with your contacts before retiring this one.";

pub(crate) const UNREGISTERED: &str = "This device cannot confirm that your organization's authority has registered the first recovery code. Do not rely on the code yet. Keep your first device, reconnect it to the server and run `rtk up` again. Check the recovery note before relying on your code.";

/// What to tell the owner about a proposed or completed code handoff.
pub(crate) async fn handoff_note(
    runtime: &EndpointRuntime,
    proposed: bool,
) -> Result<Option<String>> {
    let endpoint = runtime.endpoint();
    if let Some(code) = endpoint.foreign_first_code().await.map_err(domain)? {
        return Ok(Some(unconfirmed(&code)));
    }
    if !endpoint.is_recoverable().await.map_err(domain)? {
        return Ok(Some(NO_CODE.to_owned()));
    }
    if let Err(error) = crate::roles::enrollment::require_registration(runtime).await {
        return Ok(Some(error.reason().unwrap_or(UNREGISTERED).to_owned()));
    }
    if proposed {
        return Ok(None);
    }
    let recorded = endpoint.recovery_code_recorded().await.map_err(domain)?;
    let which = recorded.map_or_else(String::new, |(key, at)| {
        format!(
            " The server recorded it at {}. `rtkd device check-code --key {}`, on a computer of your own where no agent runs, says whether the code on your paper is this one.",
            at.rfc3339(),
            data_encoding::HEXLOWER.encode(&key.to_bytes())
        )
    });
    let accepted = endpoint.accepted_first_codes().await.map_err(domain)?;
    let accepted: String = accepted
        .iter()
        .map(|code| format!(" {}", code.describe()))
        .collect();
    Ok(Some(format!(
        "This identity already has a recovery code. It is not kept on this device, so it cannot be shown here.{which} If nobody has it on paper, losing every device means a new identity from your organization.{accepted}"
    )))
}
/// Whether the recovery code brings back a lost device that decides for a person (§12.9). Without
/// it, a recovery brings a device and never a controller.
const REPLACES_DECIDING_DEVICE: bool = true;
/// Refuse a recovery that brings controllers where this build does not offer it.
pub(crate) fn offered() -> Result<()> {
    if REPLACES_DECIDING_DEVICE {
        return Ok(());
    }
    Err(Error::refused(
        Outcome::CapabilityAbsent,
        "this version cannot replace the device that decides for you: the recovery code brings back your computer, and whoever runs your organization can issue your identity anew",
    ))
}

/// The code as a person writes it down: its 128 bits and a check byte, in groups of four.
pub fn written(code: &[u8; CODE_BYTES]) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0; CODE_BYTES + 1]);
    bytes[..CODE_BYTES].copy_from_slice(code);
    bytes[CODE_BYTES] = rtk_crypto::sha256(code)[0];
    let text = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(bytes.as_ref()));
    let mut grouped = Zeroizing::new(String::with_capacity(text.len() * 2));
    for (index, symbol) in text.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(symbol);
    }
    grouped
}

/// The code a person typed. A slip in it is found here in 255 of 256 cases, before anything is signed.
/// Any other makes another code, and nothing that one signs is accepted.
pub fn typed(text: &str) -> Result<Zeroizing<[u8; CODE_BYTES]>> {
    let wrong = || Error::malformed("recovery code: compare it with what you wrote down");
    // Base32 has no 0, 1 or 8: what looks like them is O, I or B.
    let text: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-')
            .map(|symbol| match symbol.to_ascii_uppercase() {
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                symbol => symbol,
            })
            .collect(),
    );
    let bytes = Zeroizing::new(
        data_encoding::BASE32_NOPAD
            .decode(text.as_bytes())
            .map_err(|_| wrong())?,
    );
    let (code, check) = bytes.split_first_chunk::<CODE_BYTES>().ok_or_else(wrong)?;
    if check != &rtk_crypto::sha256(code)[..1] {
        return Err(wrong());
    }
    Ok(Zeroizing::new(*code))
}

/// Print one line for the person or the next step.
pub(crate) fn print(value: &serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}")?;
    output.flush()?;
    Ok(())
}

/// One record a daemon printed: its text, or the CLI's reply that holds it at `result/field`.
async fn carried<T: DeserializeOwned + Serialize>(
    input: &mut DeviceInput,
    field: &str,
    what: &'static str,
) -> Result<T> {
    let line = input.text(MAX_TEXT, what).await?;
    printed(&line, field, what)
}

/// The same from a file. This client prints its own records at `field`.
fn printed<T: DeserializeOwned + Serialize>(
    line: &[u8],
    field: &str,
    what: &'static str,
) -> Result<T> {
    read_field(line, field, what, |encoded| {
        let bytes = data_encoding::BASE64
            .decode(encoded.as_bytes())
            .map_err(|_| Error::malformed(what))?;
        rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed(what))
    })
}

fn read_field<T>(
    line: &[u8],
    field: &str,
    what: &'static str,
    decode: impl FnOnce(&str) -> Result<T>,
) -> Result<T> {
    let line = std::str::from_utf8(line)
        .map_err(|_| Error::malformed(what))?
        .trim();
    let reply = serde_json::from_str::<serde_json::Value>(line).ok();
    let encoded = match &reply {
        Some(reply) => reply
            .pointer(&format!("/reply/result/{field}"))
            .or_else(|| reply.get(field))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::malformed(what))?,
        None => line,
    };
    decode(encoded)
}

fn text<T: Serialize>(value: &T) -> Result<String> {
    Ok(data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}

/// What a person is told wherever they recover: only their own devices and backups say whom they had
/// blocked (§12.9), and the server cannot give that back.
pub(crate) const RECOVERY_CONSENT: &str = "Only surviving devices and backups know whom you blocked. On the recovered device contact, admission, dispatch, secrets, wakes, mentions and reply notifications stay closed until a controller approves `rtk consent reset`. Restore your backup or repeat your blocks before approving. Without a copy you must enter the names again.";

/// What the person keeps. Whoever holds it can take over the identity, and it says so (§4.6).
fn sheet(principal: PrincipalId, code: &[u8; CODE_BYTES]) -> serde_json::Value {
    serde_json::json!({
        "principal": principal,
        "code": written(code).as_str(),
        "note": "Write down the principal and the code and keep them apart from your devices. Anyone who holds the code can recover as you; type it only into `rtkd recovery` on a device of your own. It also opens the backups made while it counts. When another code replaces it, make a new backup, and then destroy this code and the old backups together. If you lose it, those backups stay closed unless you gave them a passphrase or a passkey as well.",
    })
}

/// A backup code of its own (§7.9, §4.11). It is kept nowhere: whoever makes one shows it once.
pub struct NewBackupCode {
    principal: PrincipalId,
    code: Zeroizing<[u8; CODE_BYTES]>,
    made_at: Timestamp,
}

impl NewBackupCode {
    pub fn make(principal: PrincipalId) -> Self {
        Self {
            principal,
            code: fresh(),
            made_at: rtk_env::Clock::now(&rtk_env::SystemClock),
        }
    }

    /// What a person writes down.
    pub fn written(&self) -> Zeroizing<String> {
        written(&self.code)
    }

    /// How every backup that it opens names it.
    pub fn name(&self) -> Result<String> {
        Ok(backup_key_name(
            &signer(&self.code)?.backup_key().public_key(),
        ))
    }

    /// What the person has to know of it.
    pub fn note(&self) -> Result<String> {
        Ok(format!(
            "This backup code opens the backups that name it: {}. It opens no others, and it does not recover your identity. Anyone who holds it can read those backups, so keep it apart from your devices. It is not kept anywhere and cannot be shown again. If you lose it, those backups stay closed unless you gave them a passphrase or a passkey as well: get a new code then, and make a new backup.",
            self.name()?
        ))
    }

    /// The `recovery_key` of a code that nothing but this computer vouches for.
    pub fn recovery_key(&self) -> Result<String> {
        text(
            &signer(&self.code)?
                .bind_backup_code(self.principal, self.made_at, None)
                .map_err(domain)?,
        )
    }

    /// The same, signed by the recovery key in force.
    fn signed_by(&self, key: &rtk_crypto::SigningKey) -> Result<Signed<BackupKeyBinding>> {
        Signed::sign(
            BackupKeyBinding {
                principal: self.principal,
                key: signer(&self.code)?.backup_key().public_key(),
                made_at: Some(self.made_at),
                code: None,
            },
            key,
        )
        .map_err(domain)
    }

    /// The same, granted by an external recovery key.
    async fn granted_by(&self, role: &RoleSigner) -> Result<Signed<BackupKeyBinding>> {
        let code = signer(&self.code)?;
        let grant = code.backup_code_grant(self.principal, self.made_at);
        let signature = role
            .agent
            .detached(rtk_identity::BACKUP_CODE_GRANT, &grant)
            .await?;
        code.bind_backup_code(self.principal, self.made_at, Some(signature))
            .map_err(domain)
    }

    async fn written_down(&self, input: &mut DeviceInput) -> Result<()> {
        print(&serde_json::json!({
            "principal": self.principal,
            "backup_code": self.written().as_str(),
            "name": self.name()?,
            "note": self.note()?,
        }))?;
        input
            .confirmed_by_human(None, |code| {
                print(&serde_json::json!({
                    "rendered": "Confirm once you have written down the backup code and its name.",
                    "code": code,
                }))
            })
            .await
    }
}

/// How to get a code where a daemon knows none.
pub(crate) fn get_a_backup_code(principal: PrincipalId, installed: bool) -> String {
    match installed {
        true => format!(
            "If your recovery key only signs, `rtkd recovery backup-code --principal {principal} --signer FILE` gives you a backup code of its own"
        ),
        false => format!("{OFFER}{principal}` gives you a backup code of its own"),
    }
}
const OFFER: &str = "Or `rtkd recovery backup-code --principal ";

/// Whose backup code can be made in place, where a daemon refused a backup with `reason` because it
/// knows no code.
pub fn backup_code_offered(reason: &str) -> Option<PrincipalId> {
    let (_, rest) = reason.split_once(OFFER)?;
    rest.split_once('`')?.0.parse().ok()
}

/// Give a person a backup code of their own. The recovery key that `provider` selects signs for it.
/// Without one only the computer that is given its `recovery_key` takes it, and no installed service
/// does.
pub async fn backup_code(principal: PrincipalId, provider: Option<&Path>) -> Result<()> {
    let held = Held::of(None, provider)?;
    if let Held::Role(role) = &held {
        role.belongs_to(principal)?;
    }
    let mut input = DeviceInput::stdin();
    let code = NewBackupCode::make(principal);
    code.written_down(&mut input).await?;
    let (recovery_key, taken) = match &held {
        Held::Hardware(key) => (
            text(&code.signed_by(key)?)?,
            "Your recovery key signed for this code.",
        ),
        Held::Role(role) => (
            text(&code.granted_by(role).await?)?,
            "Your external recovery key signed for this code.",
        ),
        Held::Typed | Held::Opened(..) => (
            code.recovery_key()?,
            "No recovery key signed for this code, so an installed service does not take it. If you have a recovery key, use `--signer`.",
        ),
    };
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "a person wrote down a new backup code",
        principal
    );
    print(&serde_json::json!({
        "recovery_key": recovery_key,
        "name": code.name()?,
        "note": format!("{taken} Give `recovery_key` once to `rtk backup create --recovery-key` on each of your computers. Backups made from then on name this code. Keep the earlier one for earlier backups."),
    }))
}

/// The same for the code a device of the person holds.
pub(crate) fn sheet_of(principal: PrincipalId, code: &[u8]) -> Result<serde_json::Value> {
    let code: Zeroizing<[u8; CODE_BYTES]> = Zeroizing::new(
        code.try_into()
            .map_err(|_| Error::malformed("recovery code"))?,
    );
    Ok(sheet(principal, &code))
}

/// The code stays sealed to this one recipient until the person acknowledges the sheet.
/// A restart needs only the same device keystore and the sealed release.
pub(crate) struct CodeRecipient {
    slot: &'static str,
    key: X25519Secret,
}

impl CodeRecipient {
    pub(crate) fn load(runtime: &EndpointRuntime, slot: &'static str) -> Result<Option<Self>> {
        Ok(runtime
            .identity_keys()?
            .agreement_key(slot)
            .map_err(domain)?
            .map(|key| Self { slot, key }))
    }

    pub(crate) fn create(runtime: &EndpointRuntime, slot: &'static str) -> Result<Self> {
        let recipient = Self::fresh(slot);
        recipient.keep(runtime)?;
        Ok(recipient)
    }

    fn fresh(slot: &'static str) -> Self {
        Self {
            slot,
            key: X25519Secret::generate(&mut OsRng),
        }
    }

    fn keep(&self, runtime: &EndpointRuntime) -> Result<()> {
        runtime
            .identity_keys()?
            .put_agreement_key(self.slot, &self.key)
            .map_err(domain)
    }

    pub(crate) fn invitation(&self, grant: rtk_identity::TicketGrant) -> Result<Zeroizing<String>> {
        rtk_sdk::TicketHandoff::open(grant, &self.key)
            .map_err(domain)?
            .to_text()
            .map_err(domain)
    }

    pub(crate) fn public_key(&self) -> X25519Public {
        self.key.public_key()
    }

    pub(crate) fn open(
        &self,
        proposal: rtk_types::ProposalId,
        sealed: &HpkeEnvelope,
    ) -> Result<Zeroizing<[u8; CODE_BYTES]>> {
        let bytes = rtk_crypto::hpke_open(
            &self.key,
            rtk_sdk::RECOVERY_CODE_CONTEXT,
            proposal.as_bytes(),
            sealed,
        )
        .map_err(|_| Error::refused(Outcome::DecryptFailed, "sealed recovery code"))?;
        Ok(Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::malformed("recovery code"))?,
        ))
    }

    pub(crate) async fn finish(
        &self,
        runtime: &EndpointRuntime,
        input: &mut DeviceInput,
        prompt: impl FnOnce(&str) -> Result<()>,
    ) -> Result<()> {
        input.confirmed_by_human(None, prompt).await?;
        self.discard(runtime)
    }

    pub(crate) fn discard(&self, runtime: &EndpointRuntime) -> Result<()> {
        runtime.identity_keys()?.remove(self.slot).map_err(domain)?;
        Ok(())
    }
}

/// On the person's second device: receive the recovery code of its principal, once.
pub async fn save(state: &Path) -> Result<()> {
    let device = crate::secret_confirmation::ConfirmingDevice::open(state).await?;
    let mut input = DeviceInput::stdin();
    const SLOT: &str = "recovery-save";
    let pending = CodeRecipient::load(&device.endpoint, SLOT)?;
    let fresh = pending.is_none();
    let recipient = pending.unwrap_or_else(|| CodeRecipient::fresh(SLOT));
    print(&serde_json::json!({
        "recipient": data_encoding::HEXLOWER.encode(&recipient.public_key().to_bytes()),
        "device": device.endpoint.device(),
    }))?;
    let proposal = input
        .artifact::<rtk_proto::Proposal>("proposal", "recovery proposal")
        .await?;
    let TypedDecision::RecoverySetup(RecoverySetupDecision {
        key,
        recipient: Some(named),
    }) = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("recovery proposal"))?
    else {
        return Err(Error::malformed("recovery proposal"));
    };
    // One that names another key would release the code to whoever holds that one.
    if named != recipient.public_key() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the proposal releases the code to another client",
        ));
    }
    if device
        .endpoint
        .endpoint()
        .recovery_signer()
        .await
        .map_err(domain)?
        != Some(key)
    {
        return Err(Error::denied(
            "the proposed recovery signer is not in force on this device",
        ));
    }
    let confirmation = device.confirm(&mut input, &proposal).await?;
    // Once the confirmation leaves, the only copy may be sealed to this key.
    if fresh {
        recipient.keep(&device.endpoint)?;
    }
    print(&serde_json::json!({ "confirmation": text(&confirmation)? }))?;
    let sealed: HpkeEnvelope = carried(&mut input, "recovery_code", "sealed recovery code").await?;
    let code = recipient.open(proposal.id, &sealed)?;
    if signer(&code)?.verifying_key() != key {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is not the code the principal's devices know",
        ));
    }
    print(&sheet(proposal.principal, &code))?;
    recipient.finish(&device.endpoint, &mut input, |confirm| {
        print(&serde_json::json!({
            "rendered": "Confirm once you have written down the principal and recovery code. Until then you can repeat the same steps on these devices.",
            "code": confirm,
        }))
    }).await
}

pub(crate) fn signer(code: &[u8; CODE_BYTES]) -> Result<RecoveryCode> {
    RecoveryCode::from_bytes(code).map_err(domain)
}

fn fingerprint(key: &VerifyingKey) -> String {
    data_encoding::HEXLOWER.encode(&key.to_bytes()[..8])
}

/// Recover onto the device whose request comes first on the input, with the code typed after it.
pub async fn spend(sealed: Option<&Sealed>, provider: Option<&Path>) -> Result<()> {
    let held = Held::of(sealed, provider)?;
    let mut input = DeviceInput::stdin();
    let request: RecoveryRequest = carried(&mut input, "handover", "recovery request").await?;
    let Authorized {
        proof, backup_key, ..
    } = authorize(&mut input, &request, None, held).await?;
    print(&serde_json::json!({ "handover": text(&proof)?, "recovery_key": text(&backup_key)? }))
}

/// How a person tells one code's key from another's.
pub(crate) fn backup_key_name(key: &X25519Public) -> String {
    data_encoding::HEXLOWER.encode(&key.to_bytes()[..10])
}

/// What [`backup_key`] printed, in a file.
#[cfg(any(
    feature = "remote-custodian",
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn printed_backup_key(text: &[u8]) -> Result<Signed<BackupKeyBinding>> {
    printed(text, "recovery_key", "backup key")
}

/// Have the code say what backups of `principal` are sealed to (§7.9). It is public: whoever has it
/// can seal a backup and open none.
pub async fn backup_key(principal: PrincipalId) -> Result<()> {
    let mut input = DeviceInput::stdin();
    print(&serde_json::json!({
        "rendered": format!("Backups of principal {principal} will be sealed to your recovery code. Type the recovery code."),
    }))?;
    let code = typed_code(&mut input).await?;
    print(&said_of_backups(principal, &signer(&code)?)?)
}

/// The same for a code that `device finish` just showed.
pub(crate) fn named_backup_key(principal: PrincipalId, code: &[u8]) -> Result<serde_json::Value> {
    said_of_backups(principal, &RecoveryCode::from_bytes(code).map_err(domain)?)
}

fn said_of_backups(principal: PrincipalId, code: &RecoveryCode) -> Result<serde_json::Value> {
    let binding = code.bind_backup_key(principal).map_err(domain)?;
    Ok(serde_json::json!({
        "recovery_key": text(&binding)?,
        "name": backup_key_name(&binding.statement.key),
        "note": "This public key opens nothing. Your recovery code opens the backups that name it. A system install learns it during device admission, and code changes carry it automatically. Where it is missing, give `recovery_key` once to `rtk backup create --recovery-key`.",
    }))
}

/// A backup as it was carried here: of an endpoint, or of a custodian's keys and secrets.
enum Carried {
    Endpoint(Box<rtk_sdk::BackupEnvelope>),
    /// What `rtk backup fetch` got from the authority.
    Authority(Vec<u8>),
    Custody(Box<rtk_proto::CustodyBackup>),
}

fn carried_backup(path: &Path) -> Result<Carried> {
    use std::io::Read;
    let what = "backup file";
    // `rtk backup create` writes one file into a new directory, which names it too.
    let path = match path.is_dir() {
        true => path.join("000001.rtk"),
        false => path.to_owned(),
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_BACKUP + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BACKUP {
        return Err(Error::malformed(what));
    }
    if AuthorityBackup::parse(&bytes)?.is_some() {
        return Ok(Carried::Authority(bytes));
    }
    match crate::ops::parse_backup(&bytes) {
        Ok(envelope) => Ok(Carried::Endpoint(Box::new(envelope))),
        Err(_) => {
            printed(&bytes, "backup", what).map(|custody| Carried::Custody(Box::new(custody)))
        }
    }
}

#[cfg(feature = "remote-custodian")]
pub(crate) fn custody_file(path: &Path) -> Result<rtk_proto::CustodyBackup> {
    match carried_backup(path)? {
        Carried::Custody(backup) => Ok(*backup),
        Carried::Endpoint(_) | Carried::Authority(_) => {
            Err(Error::malformed("expected custody backup"))
        }
    }
}

/// Which code a person looks for to open a backup that names `key`.
pub(crate) fn code_of_backup(key: &X25519Public, backup_code: bool) -> String {
    format!(
        "the {} named {}",
        if backup_code {
            "backup code"
        } else {
            "recovery code"
        },
        backup_key_name(key)
    )
}

/// Unwrap the key of the backup at `backup` with the code the person types, into the new file
/// `key_file` (§7.9, §7.11).
pub async fn open_backup(backup: &Path, key_file: &Path) -> Result<()> {
    use std::io::Write;
    let carried = carried_backup(backup)?;
    let (holds, code) = match &carried {
        Carried::Endpoint(envelope) => {
            let Some(key) = envelope.plan.recovery else {
                return Err(Error::refused(
                    Outcome::DecryptFailed,
                    "no code opens this backup: it was made with a passphrase or a passkey alone. Restore it with that, and then make a new backup",
                ));
            };
            (
                format!(
                    "This backup of your contacts and settings, and of the messages you put in, is readable until {}.",
                    envelope.expires().rfc3339()
                ),
                code_of_backup(&key, envelope.backup_code),
            )
        }
        Carried::Authority(bytes) => {
            let (key, backup_code) = authority_copy(bytes)?.opened_by();
            (
                "This backup of your contacts and settings, and of the messages you put in, comes from your organization's authority.".to_owned(),
                code_of_backup(&key, backup_code),
            )
        }
        Carried::Custody(custody) => (
            "This backup holds a custodian's keys and secrets. Whoever gets its key can read them all.".to_owned(),
            format!("the code named {}", backup_key_name(&custody.recovery_key)),
        ),
    };
    let mut input = DeviceInput::stdin();
    print(&serde_json::json!({
        "rendered": format!("{holds} Type {code}. Your paper or `rtkd recovery backup-key` tells the name of a code."),
    }))?;
    let code = typed_code(&mut input).await?;
    let recovery = signer(&code)?.backup_key();
    let key = match &carried {
        Carried::Endpoint(envelope) => envelope.unwrap_key(&recovery).map_err(domain),
        Carried::Authority(bytes) => both_keys(bytes, &recovery),
        Carried::Custody(custody) => rtk_custodian::backup::unwrap_key(custody, &recovery)
            .map(|seed| Zeroizing::new(seed.to_vec()))
            .map_err(domain),
    }
    .map_err(|error| match error.outcome() {
        Outcome::DecryptFailed => Error::refused(
            Outcome::DecryptFailed,
            "this code does not open the backup: look for the one it names",
        ),
        _ => error,
    })?;
    let mut file = rtk_crypto::private_fs::create(key_file)?;
    file.write_all(&key)?;
    file.sync_all()?;
    print(&serde_json::json!({
        "key_file": key_file.to_string_lossy(),
        "note": "It opens only this backup. For installed custody give it privately to the administrator for `rtkd recovery restore-custody --service SERVICE --backup FILE --key-file KEY`. Keep it away from agents. For user custody use `rtk secret restore --key-file`, for an endpoint use `rtk backup restore --key-file`. Delete the key afterwards.",
    }))
}

fn authority_copy(bytes: &[u8]) -> Result<AuthorityBackup<'_>> {
    AuthorityBackup::parse(bytes)?.ok_or_else(|| Error::malformed("backup from the authority"))
}

/// The key of the authority's copy, and that of the backup in it.
fn both_keys(bytes: &[u8], recovery: &X25519Secret) -> Result<Zeroizing<Vec<u8>>> {
    let copy = authority_copy(bytes)?;
    let mut keys = copy.key_by(recovery)?;
    let envelope = crate::ops::parse_backup(&copy.open(&keys)?)?;
    let inner = envelope.unwrap_key(recovery).map_err(domain)?;
    // In one allocation, so that no copy stays behind.
    let mut both = Zeroizing::new(Vec::with_capacity(keys.len() + inner.len()));
    both.append(&mut keys);
    both.extend_from_slice(&inner);
    Ok(both)
}

/// Give only the key of this backup to the installed custodian (§7.9, §17.5).
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub async fn restore_custody(
    service: crate::service::Service,
    backup: &Path,
    key_file: &Path,
) -> Result<()> {
    use std::io::Read;
    crate::second_device::require_root()?;
    let Carried::Custody(backup) = carried_backup(backup)? else {
        return Err(Error::malformed(
            "expected the output of rtk --json secret backup",
        ));
    };
    let mut key = Zeroizing::new(Vec::with_capacity(33));
    rtk_crypto::private_fs::open(key_file)
        .map_err(|_| Error::denied("the key file must be private to the administrator"))?
        .take(33)
        .read_to_end(&mut key)?;
    if key.len() != 32 {
        return Err(Error::malformed(
            "expected the key file from rtkd recovery open-backup",
        ));
    }
    let staged = crate::custody::restore_installed(service, backup, &key).await?;
    print(&serde_json::json!({
        "staged_custodian": staged,
        "service": service.name(),
        "note": "The custodian will restart to adopt this backup. Delete the key file. Check daemon status for the custodian class and secret list for the restored handles before using them.",
    }))
}

/// Say whether the code a person types is the one with `key`, as an alert or a note names it. The
/// code is kept nowhere.
pub async fn check_code(key: &str) -> Result<()> {
    let key = data_encoding::HEXLOWER_PERMISSIVE
        .decode(key.trim().as_bytes())
        .ok()
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes.try_into().ok()?).ok())
        .ok_or_else(|| Error::malformed("key of a recovery code"))?;
    eprintln!(
        "rtkd: type the recovery code from your paper. It stays visible in this terminal: clear it and its scrollback afterwards"
    );
    let code = typed_code(&mut DeviceInput::stdin()).await?;
    let code = RecoveryCode::from_bytes(code.as_ref()).map_err(domain)?;
    print(&serde_json::json!({ "same_code": code.verifying_key() == key }))
}

/// The code the person types now.
pub(crate) async fn typed_code(input: &mut DeviceInput) -> Result<Zeroizing<[u8; CODE_BYTES]>> {
    let line = input.text_within(256, "recovery code", PERSON).await?;
    typed(std::str::from_utf8(&line).map_err(|_| Error::malformed("recovery code"))?)
}

/// Where the code in force comes from: the person types it, or their security key opened it
/// ([`crate::recovery_key`]).
struct RoleSigner {
    agent: crate::external_signing::Agent,
    grant: rtk_api::dto::KeyBindRequest,
}

impl RoleSigner {
    fn belongs_to(&self, principal: PrincipalId) -> Result<()> {
        if self
            .grant
            .statement
            .decode()
            .map_err(domain)?
            .statement
            .principal
            != principal
        {
            return Err(Error::denied("recovery role belongs to another principal"));
        }
        Ok(())
    }
}

enum CurrentSigner {
    Role(RecoveryCode, Box<RoleSigner>),
    Code(RecoveryCode),
    Hardware(rtk_crypto::SigningKey),
}
impl CurrentSigner {
    async fn mandate(
        &self,
        action: rtk_identity::RecoveryAction,
        next: Option<VerifyingKey>,
    ) -> Result<Option<Box<rtk_identity::RecoveryRoleUse>>> {
        let Self::Role(_, role) = self else {
            return Ok(None);
        };
        let mandate = rtk_identity::RecoveryMandate {
            authorization: role.grant.statement.decode().map_err(domain)?,
            evidence: role.grant.evidence.decode().map_err(domain)?,
            action,
            delegate: self.verifying_key(),
            next,
        };
        let signature = role
            .agent
            .detached(rtk_identity::RECOVERY_MANDATE, &mandate)
            .await?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "external recovery action signed",
            principal = mandate.authorization.statement.principal
        );
        Ok(Some(Box::new(rtk_identity::RecoveryRoleUse {
            mandate,
            signature,
        })))
    }

    fn verifying_key(&self) -> VerifyingKey {
        match self {
            Self::Code(code) | Self::Role(code, _) => code.verifying_key(),
            Self::Hardware(key) => key.verifying_key(),
        }
    }
    fn sign<T: rtk_proto::Statement>(&self, value: &T) -> Result<rtk_crypto::Signature> {
        match self {
            Self::Code(code) | Self::Role(code, _) => code.sign(value).map_err(domain),
            Self::Hardware(key) => key.sign(value.statement_class(), value).map_err(domain),
        }
    }
}

enum Held {
    Role(Box<RoleSigner>),
    Hardware(rtk_crypto::SigningKey),
    Typed,
    Opened(PrincipalId, RecoveryCode),
}

impl Held {
    /// Before anything else reads the terminal, on which the security key's PIN is typed.
    fn of(sealed: Option<&Sealed>, provider: Option<&Path>) -> Result<Self> {
        if let Some(path) = provider {
            if sealed.is_some() {
                return Err(Error::malformed(
                    "choose a sealed code or a recovery signer",
                ));
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct SelectedRole {
                agent_file: std::path::PathBuf,
                binding_file: std::path::PathBuf,
            }
            if let Ok(paths) =
                serde_json::from_str::<SelectedRole>(&crate::external_signing::public_file(path)?)
            {
                let agent = crate::external_signing::Agent::read(&paths.agent_file)?;
                let grant: rtk_api::dto::KeyBindRequest = serde_json::from_str(
                    &crate::external_signing::public_file(&paths.binding_file)?,
                )
                .map_err(|_| Error::malformed("recovery role grant"))?;
                let statement = grant.statement.decode().map_err(domain)?;
                let now = rtk_env::Clock::now(&rtk_env::SystemClock);
                if !matches!(&statement.statement.body,rtk_proto::ControllerStatementBody::RoleBinding(b) if b.role==rtk_proto::BindingRole::RecoverySigner && b.key==agent.key && b.validity_start<=now && now<b.expiry)
                {
                    return Err(Error::denied(
                        "choose a current recovery role for this agent",
                    ));
                }
                return Ok(Self::Role(Box::new(RoleSigner { agent, grant })));
            }
            return Ok(Self::Hardware(crate::provider::selected(
                path,
                rtk_crypto::KeyClass::RecoverySigner,
            )?));
        }
        Ok(match sealed {
            None => Self::Typed,
            Some(sealed) => {
                let (principal, code) = crate::recovery_key::open(sealed)?;
                Self::Opened(principal, code)
            }
        })
    }

    /// Show what the code of `principal` is used for, and get it.
    async fn asked(
        self,
        input: &mut DeviceInput,
        principal: PrincipalId,
        rendered: String,
    ) -> Result<CurrentSigner> {
        match self {
            Self::Role(role) => {
                role.belongs_to(principal)?;
                crate::org_root::confirmed(
                    input,
                    format!("{rendered} Sign this recovery action with the selected external key."),
                )
                .await?;
                Ok(CurrentSigner::Role(
                    RecoveryCode::generate(&mut OsRng),
                    role,
                ))
            }
            Self::Hardware(key) => {
                crate::org_root::confirmed(
                    input,
                    format!(
                        "{rendered} Authorize this change with recovery signer {}.",
                        fingerprint(&key.verifying_key())
                    ),
                )
                .await?;
                Ok(CurrentSigner::Hardware(key))
            }
            Self::Typed => {
                print(
                    &serde_json::json!({ "rendered": format!("{rendered} Type the recovery code.") }),
                )?;
                let code = typed_code(input).await?;
                signer(&code).map(CurrentSigner::Code)
            }
            Self::Opened(of, code) if of == principal => {
                print(
                    &serde_json::json!({ "rendered": format!("{rendered} Your security key opened the recovery code.") }),
                )?;
                Ok(CurrentSigner::Code(code))
            }
            Self::Opened(..) => Err(Error::refused(
                Outcome::PolicyDenied,
                "the file holds the code of another principal",
            )),
        }
    }
}

/// The change of `principal`'s code from `old` to `next`, signed with the old one.
fn handed_over(
    old: &CurrentSigner,
    principal: PrincipalId,
    next: &[u8; CODE_BYTES],
    at: Timestamp,
    role: Option<Box<rtk_identity::RecoveryRoleUse>>,
) -> Result<Signed<RecoveryKeyRotation>> {
    let rotation = RecoveryKeyRotation {
        old_key: role.is_none().then(|| old.verifying_key()),
        role,
        controllers: None,
        principal,
        new_key: signer(next)?.verifying_key(),
        backup_key: Some(Box::new(
            signer(next)?.bind_backup_key(principal).map_err(domain)?,
        )),
        rotated_at: at,
    };
    Ok(Signed {
        signature: old.sign(&rotation)?,
        statement: rotation,
    })
}

/// §4.11. The separate device makes the new code itself, so the requesting daemon
/// cannot substitute a key for one the person just recorded.
pub async fn change_by_controllers(state: &Path, controllers: &[std::path::PathBuf]) -> Result<()> {
    let runtime = second_device::second_device(state).await?;
    let endpoint = runtime.endpoint();
    let mut input = DeviceInput::stdin();
    let request: CodeChangeRequest =
        carried(&mut input, "handover", "request for a new recovery code").await?;
    dated(request.not_before)?;
    // Opening a deciding device alone does not start a session. Read current
    // controllers only from the broker pinned when this device joined.
    let home = runtime.broker_provision().await?;
    runtime.start_remote_broker(&home.endpoint).await?;
    let client = runtime.sequencer().await?;
    let history = endpoint.sync_identity(&client).await.map_err(domain)?;
    let own = endpoint.code_change_request().await.map_err(domain)?;
    if own.principal != request.principal || own.signer != request.signer {
        return Err(Error::denied(
            "this request does not replace your current code",
        ));
    }
    let keys = runtime.identity_keys()?;
    let mut signers = Vec::new();
    for name in second_device::CONTROLLER_KEYS {
        if let Some(key) = keys.signing_key(name).map_err(domain)? {
            signers.push(key);
        }
    }
    let next = fresh();
    let code = signer(&next)?;
    let (mut proof, bare) = rtk_identity::ControllerHandover::prepare(
        &request,
        &history,
        &code,
        &signers.iter().collect::<Vec<_>>(),
    )
    .map_err(domain)?;
    crate::org_root::confirmed(&mut input, format!("Use your controllers to replace the recovery code of {} at the request of device {}. The previous code will no longer recover your identity. Keep it for old backups.", request.principal, request.device)).await?;
    if !controllers.is_empty() {
        let source = runtime.kt_reader().await?;
        for path in controllers {
            let agent = crate::external_signing::Agent::read(path)?;
            let id = agent.key.id().map_err(domain)?;
            if !proof.set.keys().contains(&agent.key)
                || proof.signatures.iter().any(|(key, _)| *key == id)
            {
                return Err(Error::denied(
                    "choose distinct controllers in the current set",
                ));
            }
            let grant = endpoint
                .handover_grant(id, Some(&source))
                .await
                .map_err(domain)?;
            let signature = agent
                .detached(rtk_identity::CONTROLLER_HANDOVER, &(&proof.set, &bare))
                .await?;
            proof.grants.push(grant);
            proof.signatures.push((id, signature));
        }
    }
    let change = proof.finish(bare, &code, &history).map_err(domain)?;
    written_down(&mut input, request.principal, &next).await?;
    let backup = change
        .statement
        .backup_key
        .as_ref()
        .ok_or_else(|| Error::denied("missing backup key"))?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "controllers approved a new recovery code",
        principal = request.principal
    );
    print(&serde_json::json!({"handover":text(&change)?, "recovery_key":text(backup)?}))
}

/// Replace the code while the person still has it and their devices (§4.6, §4.11). The daemon's
/// request comes first on the input, with the code typed after it.
pub async fn change(
    sealed: Option<&Sealed>,
    provider: Option<&Path>,
    next_signer: Option<&Path>,
) -> Result<()> {
    let held = Held::of(sealed, provider)?;
    let mut input = DeviceInput::stdin();
    let request: CodeChangeRequest =
        carried(&mut input, "handover", "request for a new recovery code").await?;
    dated(request.not_before)?;
    let rendered = format!(
        "Replace the recovery code of principal {}, which device {} asks for. The code you have now is used up by it.",
        request.principal, request.device,
    );
    let old = held.asked(&mut input, request.principal, rendered).await?;
    if old.verifying_key() != request.signer {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is not the code that counts now, so nothing was changed: look for the one you wrote down last",
        ));
    }
    if let Some(path) = next_signer {
        let next = crate::provider::selected(path, rtk_crypto::KeyClass::RecoverySigner)?;
        let new_key = next.verifying_key();
        if new_key == request.signer {
            return Err(Error::denied("select a fresh recovery key"));
        }
        crate::org_root::confirmed(&mut input,format!("Replace the only recovery signer of {} with {}. Losing access to the provider loses recovery. This key only signs, so a backup code of its own opens your backups from now on: it is shown next. Keep the previous code for the backups made with it.",request.principal,fingerprint(&new_key))).await?;
        let code = NewBackupCode::make(request.principal);
        code.written_down(&mut input).await?;
        // This also exercises the exact selected private key before the current code is used up.
        let backup_key = code.signed_by(&next)?;
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            principal: request.principal,
            new_key,
            backup_key: Some(Box::new(backup_key.clone())),
            old_key: Some(request.signer),
            rotated_at: dated(request.not_before)?,
        };
        let signed = Signed {
            signature: old.sign(&rotation)?,
            statement: rotation,
        };
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "verified the selected recovery key and prepared its rotation for the existing device",
            principal = request.principal
        );
        return print(
            &serde_json::json!({ "handover": text(&signed)?, "recovery_key": text(&backup_key)? }),
        );
    }
    let next = fresh();
    let backup_key = signer(&next)?
        .bind_backup_key(request.principal)
        .map_err(domain)?;
    written_down(&mut input, request.principal, &next).await?;
    let at = dated(request.not_before)?;
    let rotation = handed_over(&old, request.principal, &next, at, None)?;
    print(&serde_json::json!({ "handover": text(&rotation)?, "recovery_key": text(&backup_key)? }))
}

/// Refuse to sign a handover dated far ahead by a daemon with a different clock.
fn dated(not_before: Timestamp) -> Result<Timestamp> {
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    if not_before.is_ahead_of(now) {
        return Err(Error::refused(
            Outcome::PolicyInputStale,
            "the daemon asks for a date far ahead of this device's clock: compare the two clocks and start again",
        ));
    }
    Ok(now.max(not_before))
}

pub(crate) fn fresh() -> Zeroizing<[u8; CODE_BYTES]> {
    let mut next = Zeroizing::new([0; CODE_BYTES]);
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, next.as_mut());
    next
}

/// Show the code that will replace the one typed, until the person has it on paper.
pub(crate) async fn written_down(
    input: &mut DeviceInput,
    principal: PrincipalId,
    next: &[u8; CODE_BYTES],
) -> Result<()> {
    print(&sheet(principal, next))?;
    input
        .confirmed_by_human(None, |code| {
            print(&serde_json::json!({
                "rendered": "Confirm once you have written down the new code. Keep the old one as well until the step on your daemon says that the new one counts: until then the old one does.",
                "code": code,
            }))
        })
        .await
}

/// Agree with the code to the removal of a device (§4.6, §4.11). The daemon's request comes first on
/// the input, with the code typed after it.
pub async fn settle(sealed: Option<&Sealed>, provider: Option<&Path>) -> Result<()> {
    let held = Held::of(sealed, provider)?;
    let mut input = DeviceInput::stdin();
    let request: SettlementRequest = carried(&mut input, "handover", "removal request").await?;
    dated(request.not_before)?;
    let rendered = format!(
        "Remove device {} of principal {}, together with its device {}. It cannot object to that, also if it is the one that decides for you, and every objection to a recovery that was made so far is settled.",
        request.removed, request.principal, request.device,
    );
    let old = held.asked(&mut input, request.principal, rendered).await?;
    let next = fresh();
    let backup_key = signer(&next)?
        .bind_backup_key(request.principal)
        .map_err(domain)?;
    written_down(&mut input, request.principal, &next).await?;
    let at = dated(request.not_before)?;
    let role = old
        .mandate(
            rtk_identity::RecoveryAction::Remove(request.removed),
            Some(signer(&next)?.verifying_key()),
        )
        .await?;
    let consent = DeviceSetRecoveryRemoval {
        role: role.clone(),
        principal: request.principal,
        device: request.removed,
        removed_at: at,
    };
    let proof = SettlementProof {
        consent: Signed {
            signature: old.sign(&consent)?,
            statement: consent,
        },
        rotation: handed_over(&old, request.principal, &next, at, role)?,
    };
    print(&serde_json::json!({ "handover": text(&proof)?, "recovery_key": text(&backup_key)? }))
}

/// Produce the public identity.veto request for an exact pending decision (§4.6).
pub async fn veto_with_signer(provider: &Path, principal: PrincipalId, digest: &str) -> Result<()> {
    let change: [u8; 32] = data_encoding::HEXLOWER
        .decode(digest.as_bytes())
        .ok()
        .and_then(|d| d.try_into().ok())
        .ok_or_else(|| Error::malformed("veto digest"))?;
    let old = Held::of(None, Some(provider))?
        .asked(
            &mut DeviceInput::stdin(),
            principal,
            format!("Object to decision {digest} of {principal}."),
        )
        .await?;
    let statement = rtk_identity::RecoveryControllerVeto {
        principal,
        change,
        role: old
            .mandate(rtk_identity::RecoveryAction::Object(change), None)
            .await?,
    };
    let veto = Signed {
        signature: old.sign(&statement)?,
        statement,
    };
    print(&serde_json::json!({"proposal":rtk_sdk::proposal_id(&change),"recovery":text(&veto)?}))
}

/// What the person's old code signed, and what the next one says backups are sealed to.
struct Authorized {
    proof: RecoveryProof,
    controllers: Option<Signed<ControllerRecovery>>,
    backup_key: Signed<BackupKeyBinding>,
}

/// Have the person give the code and write down the next one, and sign with the old one what
/// recovers the principal onto the device of `request`. `controllers` are the keys made there that
/// take the place of the principal's controllers.
async fn authorize(
    input: &mut DeviceInput,
    request: &RecoveryRequest,
    controllers: Option<ControllerSet>,
    held: Held,
) -> Result<Authorized> {
    let decides = if controllers.is_some() {
        " In 72 hours, unless a device you had before objects, this device decides for you and the keys of the lost one decide nothing."
    } else {
        ""
    };
    let rendered = format!(
        "Recover principal {} onto the new device {} (key {}).{decides} {RECOVERY_CONSENT}",
        request.principal,
        request.device,
        fingerprint(&request.device_key),
    );
    let old = held.asked(input, request.principal, rendered).await?;
    let next = fresh();
    let at = rtk_env::Clock::now(&rtk_env::SystemClock);
    let certificate = DeviceCertificate {
        device: request.device,
        principal: request.principal,
        device_key: request.device_key,
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(request.principal),
        issued_at: at,
    };
    let backup_key = signer(&next)?
        .bind_backup_key(request.principal)
        .map_err(domain)?;
    written_down(input, request.principal, &next).await?;
    let controllers = controllers
        .map(|set| {
            let named = ControllerRecovery {
                principal: request.principal,
                device: request.device,
                set,
                at,
            };
            Ok::<_, Error>(Signed {
                signature: old.sign(&named)?,
                statement: named,
            })
        })
        .transpose()?;
    let role = old
        .mandate(
            rtk_identity::RecoveryAction::Admit(Box::new(certificate.clone())),
            Some(signer(&next)?.verifying_key()),
        )
        .await?;
    let proof = RecoveryProof {
        certificate: Signed {
            signature: old.sign(&certificate)?,
            statement: certificate,
        },
        rotation: handed_over(&old, request.principal, &next, at, role)?,
    };
    Ok(Authorized {
        proof,
        controllers,
        backup_key,
    })
}

/// What the daemon shows the device that takes the place of the person's lost one (§12.9). All of
/// it is public, and none of it is trusted: the code signs for one principal only, which the person
/// is shown, and what comes back is checked by its own signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Replacement {
    principal: PrincipalId,
    broker: RemoteBrokerProvision,
    log: rtk_sdk::KtTrust,
}

impl Replacement {
    fn comparison(&self) -> Result<String> {
        let digest =
            rtk_proto::tagged_digest("ratatoskr.daemon.replacement", self).map_err(domain)?;
        Ok(crate::ceremony::comparison(&digest))
    }
}

/// What comes back once that device is admitted: its identity, and the principal's identity journal,
/// from which it knows whether anybody objected and which controllers are in force.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Recovered {
    approval: LinkApproval,
    journal: Vec<rtk_broker::wire::IdentityLog>,
}

/// On the daemon: the text to carry to the device that takes the place of the person's lost one.
pub(crate) async fn invite(runtime: &EndpointRuntime) -> Result<(String, String)> {
    offered()?;
    if runtime.endpoint().controller_set().await.is_err() {
        return Err(Error::refused(
            Outcome::NotFound,
            "this principal has no controllers a device could take over",
        ));
    }
    let request = Replacement {
        principal: runtime.principal(),
        broker: runtime.broker_provision().await?,
        log: runtime.endpoint().kt_trust().clone(),
    };
    Ok((text(&request)?, request.comparison()?))
}

/// On the daemon: what to carry back to the device of `approval`, and until when others can object.
pub(crate) async fn admitted(
    runtime: &EndpointRuntime,
    approval: &LinkApproval,
) -> Result<(String, String)> {
    let certificate = &approval.certificate.statement;
    let endpoint = runtime.endpoint();
    let journal = crate::device_handover::journal(runtime, certificate.principal).await?;
    let state = endpoint
        .identity_events(certificate.principal)
        .await
        .map_err(domain)?;
    let mut note = "The recovery is not announced yet: repeat this step.".to_owned();
    for record in &state.recoveries {
        if record.announcement.statement.device != Some(certificate.device) {
            continue;
        }
        note = match &record.state {
            RecoveryState::WindowOpen { until } => format!(
                "Every device you had before can object until {}: `rtk controller object`. Then the new device decides, unless your organization manages your controllers or a change of them is contested.",
                until.rfc3339()
            ),
            RecoveryState::Vetoed => {
                note = "A device you had before objected. The controllers stay as they are, and no other recovery changes them until that is settled: the device that decides removes this one, or `rtk enroll --remove-with-code <device>` removes the one that objected.".into();
                break;
            }
            RecoveryState::Applied { .. } => {
                "Nobody objected in time. `rtkd recovery finish` on the new device shows whether its keys are in force.".into()
            }
            RecoveryState::Refused(_) => continue,
        };
    }
    let recovered = Recovered {
        approval: approval.clone(),
        journal,
    };
    Ok((crate::device_handover::encode(&recovered)?, note))
}

/// On the device that takes the place of the person's lost one: make its keys, take the code that
/// names them, and print the admission to carry to the daemon. Once printed it is printed again,
/// because the code signs no second one after it was used.
pub async fn replace(state: &Path, sealed: Option<&Sealed>, provider: Option<&Path>) -> Result<()> {
    offered()?;
    let mut input = DeviceInput::stdin();
    let shown: Replacement = carried(&mut input, "handover", "replacement request").await?;
    // Confirm before opening a hardware signer or writing either trust anchor.
    let comparison = shown.comparison()?;
    let principal = shown.principal;
    let rendered = format!(
        "Compare {comparison} with the code displayed by `rtk enroll --recover-device` on your daemon for principal {principal}. It covers the organization, broker and key log. Only if they match, type the separate confirmation code below."
    );
    if let Err(error) = crate::org_root::confirmed(&mut input, rendered).await {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Enrollment,
            "replacement settings were not confirmed",
            principal
        );
        return Err(error);
    }
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Enrollment,
        "person confirmed the comparison of replacement settings",
        principal
    );
    let held = Held::of(sealed, provider)?;
    let runtime = second_device::begin(state, &shown.broker, &shown.log).await?;
    let saved = state.join(ADMISSION);
    if saved.try_exists()? {
        let admission: RecoveryAdmission = rtk_codec::from_slice(&std::fs::read(&saved)?)
            .map_err(|_| Error::malformed("recovery admission"))?;
        if admission.certificate.statement.principal != shown.principal {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this device recovered another principal; use a new --state-dir",
            ));
        }
        return print(&serde_json::json!({ "handover": text(&admission)? }));
    }
    let endpoint = runtime.endpoint();
    let keys = second_device::held(&runtime)?;
    let set = ControllerSet::new(1, keys.iter().map(second_device::material).collect(), 1, 2)
        .map_err(domain)?;
    let request = RecoveryRequest {
        principal: shown.principal,
        device: runtime.device(),
        device_key: endpoint.device_key(),
    };
    let Authorized {
        proof,
        controllers,
        backup_key,
    } = authorize(&mut input, &request, Some(set), held).await?;
    let named = controllers.ok_or_else(|| Error::malformed("recovered controllers"))?;
    let host = second_device::host_mark(shown.principal);
    let standing = endpoint
        .standing_for(shown.principal, host, keys)
        .await
        .map_err(domain)?;
    let admission = endpoint
        .prepare_recovery_admission(
            proof.certificate,
            proof.rotation,
            Some(RecoveredControllers { named, standing }),
        )
        .await
        .map_err(domain)?;
    runtime.save_public(ADMISSION, &rtk_codec::to_vec(&admission).map_err(domain)?)?;
    print(&serde_json::json!({ "handover": text(&admission)?, "recovery_key": text(&backup_key)? }))
}

/// On that device: take on its identity and the journal the daemon handed back, and say which of its
/// keys are controllers in force. A later answer of the same step on the daemon brings a later
/// journal.
pub async fn finish(state: &Path) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let what = "recovery approval";
    let line = input.text(crate::device_handover::MAX_TEXT, what).await?;
    let recovered: Recovered = read_field(&line, "handover", what, |encoded| {
        crate::device_handover::decode(encoded, what)
    })?;
    let runtime = second_device::second_device(state).await?;
    let endpoint = runtime.endpoint();
    let principal = recovered.approval.certificate.statement.principal;
    // A run that was cut off after this step finds the identity installed, and goes on.
    let identity = match endpoint.identity().await {
        Ok(identity) if identity.certificate == recovered.approval.certificate => identity,
        _ => crate::identity::install_link(endpoint, recovered.approval).await?,
    };
    runtime.save_bootstrap(identity)?;
    endpoint
        .take_identity_handover(recovered.journal)
        .await
        .map_err(domain)?;
    let set = endpoint.controller_set().await.map_err(domain)?;
    let state = endpoint.identity_events(principal).await.map_err(domain)?;
    let controllers = second_device::held(&runtime)?
        .iter()
        .filter(|key| set.keys().contains(&second_device::material(key)))
        .map(|key| Ok(rtk_api::dto::ControllerKeyId::from(second_device::id(key)?)))
        .collect::<Result<Vec<_>>>()?;
    let until = state.high_risk_withheld_until();
    let note = if !controllers.is_empty() {
        "This device decides for you."
    } else if state.contested_recovery().is_some() {
        "Somebody objected to a recovery. Until that is settled no recovery makes a device decide for you: see `rtk enroll --remove-with-code` on your daemon."
    } else if until.is_some() {
        "This device decides once the time to object is over. Until then no device of yours has a high-risk right."
    } else {
        "This device does not decide: your organization manages your controllers, a change of them is contested, or this device was removed before the time was over."
    };
    print(&serde_json::json!({
        "principal": principal,
        "device": runtime.device(),
        "controllers": controllers,
        "objection_until": until.map(|until| until.rfc3339()),
        "note": format!("{note} {RECOVERY_CONSENT}"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_code_reads_back_and_a_slip_is_found() {
        for seed in 0..32u8 {
            let code: [u8; CODE_BYTES] = rtk_crypto::sha256(&[seed])[..CODE_BYTES]
                .try_into()
                .unwrap();
            let text = written(&code);
            assert_eq!(*typed(&text).unwrap(), code);
            let careless = text.to_lowercase().replace('-', " ").replace('o', "0");
            assert_eq!(*typed(&careless).unwrap(), code);
        }
        let text = written(&[7; CODE_BYTES]);
        let slip = |at: usize| {
            let mut symbols: Vec<char> = text.chars().collect();
            symbols[at] = if symbols[at] == 'A' { 'C' } else { 'A' };
            symbols.into_iter().collect::<String>()
        };
        let found = (0..text.len())
            .filter(|at| text.as_bytes()[*at] != b'-')
            .filter(|at| typed(&slip(*at)).is_err())
            .count();
        // One byte of check misses about one slip in 256.
        assert!(found >= 26, "{found} of 28 slips found");
        assert!(typed("").is_err() && typed(&text[..text.len() - 1]).is_err());
    }
}
