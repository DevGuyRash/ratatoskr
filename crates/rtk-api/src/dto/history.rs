//! What an endpoint holds beside its live messages: a space's archive (PRD §7.3, §7.9), the user's
//! endpoint backup (§7.9, §4.6) and the airlock (§12.9).
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Read this endpoint's archive of a space whose history policy is `archive`, in sequence order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchiveReadRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// Return what follows this position.
    #[serde(default)]
    #[schemars(with = "Option<Via<Seq>>")]
    pub after: Option<Seq>,
    #[serde(deserialize_with = "super::common::page_limit")]
    #[schemars(range(min = 1, max = 256))]
    pub limit: u32,
}

/// The archive as this endpoint holds it. A member that joined later, or whose device was restored,
/// receives from the custodians what the space sequenced without it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArchiveView {
    #[serde(default)]
    pub notices: Vec<String>,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub custodians: Vec<PrincipalId>,
    #[schemars(with = "Via<DurationMs>")]
    pub retention: DurationMs,
    /// Whether this endpoint's principal is one of the custodians.
    pub custodian: bool,
    /// This endpoint's archive epoch, once it holds one.
    pub epoch: Option<u64>,
    /// Whether everything the archive has is here: this device is a member, and every custodian
    /// device that could have more has answered.
    pub complete: bool,
    /// How many messages sequenced without this device no custodian has accounted for. Once the
    /// archive is complete, they are in none.
    pub owed: u64,
    /// How many more the custodians say are not archived, such as controls and messages with a
    /// burn class.
    pub omitted: u64,
    /// Custodians that have not answered yet.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub unanswered: Vec<PrincipalId>,
    pub messages: Vec<MessageView>,
    /// Where the next page starts; none when this is the last.
    #[schemars(with = "Option<Via<Seq>>")]
    pub next: Option<Seq>,
}

/// The archive epoch in force after a rotation. Copies on other devices rotate with those devices.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArchiveEpochView {
    pub epoch: u64,
}

/// Which plaintext history a backup carries: none unless the user opts in (§7.9). A message with
/// a burn class and a secret are never carried.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BackupHistory {
    #[default]
    None,
    /// These messages.
    Messages {
        #[schemars(with = "Vec<Via<MessageRef>>", length(min = 1, max = 1024))]
        messages: Vec<MessageRef>,
    },
    /// The newest 1024 messages this endpoint holds of each space, or of the named one.
    Recent,
}

/// Back up this endpoint: contacts, device sets, verification state, the consent manifest and
/// external-key bindings, with the history opted into. Never MLS state, never a secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupCreateRequest {
    /// The space whose ledger records the backup, and the only one `recent` history is taken
    /// from. When none is named the solo space records it and history comes from every space. A
    /// space history is taken from records the backup too.
    #[serde(default)]
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
    #[serde(default)]
    pub history: BackupHistory,
    /// What backups are sealed to: the word of the recovery code (`rtkd recovery backup-key`) or of a
    /// backup code of its own (`rtkd recovery backup-code`). Needed once where the device has no
    /// signed binding from admission or a code change. Without any no backup is made.
    #[serde(default)]
    #[schemars(
        description = "Canonical RCE artifact: Signed<BackupKeyBinding>. Verified against the recovery signer in force or a live external recovery key. A user installation also takes a backup code that signs for itself."
    )]
    pub recovery_key: Option<Rce<rtk_proto::Signed<rtk_identity::BackupKeyBinding>>>,
    /// A completed private transfer holding a passphrase that opens it as well.
    #[serde(default)]
    pub passphrase: Option<TransferId>,
    /// Private transfer holding the 32-byte passkey wrapping key.
    #[serde(default)]
    pub prf: Option<TransferId>,
    /// Also replace the authority backup via OPAQUE. Requires a passphrase. The host can test guesses offline.
    #[serde(default)]
    pub at_authority: bool,
    /// When the backup, and every copy restored from it, stops being readable.
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
}

/// A created backup: only ciphertext, as a caller-owned transfer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BackupView {
    pub backup: CompletedTransfer,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
    /// What the user must know about it, in the PRD's words.
    pub notices: Vec<String>,
    /// What it holds of each space this device has, and why it holds no more.
    pub spaces: Vec<BackupSpaceView>,
}

/// What a backup holds of one space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BackupSpaceView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub name: String,
    /// Messages of the space in the backup, or, after a restore, readable from it.
    pub messages: u64,
    pub omitted: Vec<BackupOmittedView>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BackupOmittedView {
    pub reason: BackupOmission,
    pub messages: u64,
}
/// Why messages are not in a backup (§7.9), or did not come back from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BackupOmission {
    /// The space's history was not asked for.
    NotRequested,
    BurnClass,
    Secret,
    /// Burned, past its retention, or its content is not held here.
    Gone,
    /// The principal no longer reads in the space, so its ledger cannot record the backup.
    NotMember,
    SizeLimit,
    /// Expired, burned since, or not as its author signed it.
    NotRestored,
}

/// Restore a backup of this endpoint's principal. The key that opens it reaches the daemon as a
/// private transfer, never in this request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupRestoreRequest {
    /// A completed transfer holding the backup. Omit to retrieve it from the authority with a passphrase.
    pub backup: Option<TransferId>,
    pub key: BackupKey,
}
/// What opens a backup.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BackupKey {
    /// A completed transfer holding the backup's own 32-byte key, which the recovery code unwraps
    /// on a device of the person's own (`rtkd recovery open-backup`).
    Recovery { upload: TransferId },
    /// A completed transfer holding the passphrase.
    Passphrase { upload: TransferId },
    /// Private transfer holding the 32-byte passkey wrapping key.
    Passkey { upload: TransferId },
}

/// What this endpoint took from the backup. Its spaces are rejoined, never restored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BackupRestoreView {
    /// Contacts whose authenticated facts were new or newer here.
    pub contacts: u64,
    /// Whether the restrictions of the backed-up consent manifest are in force here now. What it
    /// allowed is not restored: that takes the controller's signature. A manifest already in
    /// force stays.
    pub consent: bool,
    /// Messages readable through `backup.read` until the backup expires.
    pub messages: u64,
    /// What came back of each space the backup names, and what it does not hold.
    pub spaces: Vec<BackupSpaceView>,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
}

/// Read the history restored from backups, in space and sequence order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupReadRequest {
    #[serde(default)]
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub after: Option<MessageRef>,
    #[serde(deserialize_with = "super::common::page_limit")]
    #[schemars(range(min = 1, max = 256))]
    pub limit: u32,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BackupHistoryView {
    pub messages: Vec<MessageView>,
    /// Where the next page starts; none when this is the last.
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub next: Option<MessageRef>,
}

/// What waits for this principal's controller, and the introductions and invitations it sent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AirlockView {
    pub held: Vec<AirlockItemView>,
    pub sent: Vec<SentIntroductionView>,
    /// Missing requirements of incoming invitations during the airlock window, newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<Outcome>>")]
    pub unsupported: Vec<Outcome>,
}
/// An invitation in the airlock. Everything its sender wrote is untrusted; nothing of it reaches
/// a model.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AirlockItemView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_warning: Option<String>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub sender: PrincipalId,
    #[schemars(with = "Option<Via<OrgId>>")]
    pub org: Option<OrgId>,
    /// Who the sender is, in the words the confirmation uses: one's own agent by its name here,
    /// anybody else with their org and how far their name is verified.
    pub who: String,
    /// Whether the sender shares no space with this principal.
    pub introduction: bool,
    /// Whether it proposes a direct space.
    pub direct: bool,
    /// What the sender calls the space.
    pub name: String,
    /// The label the space is meant to earn.
    #[schemars(with = "Via<ConfidentialityLabel>")]
    pub label: ConfidentialityLabel,
    /// What a newcomer sees of earlier messages (§7.3).
    pub history: HistoryPolicy,
    /// Whether its members may hold administrative rights without controller separation.
    pub without_separation: bool,
    /// Whether the space's host can read what is said in it (PRD §6.2).
    #[schemars(with = "Via<Confidentiality>")]
    pub confidentiality: Confidentiality,
    pub note: Option<String>,
    /// When it burns unaccepted.
    #[schemars(with = "Via<Timestamp>")]
    pub until: Timestamp,
    /// The ceremony proposal that accepts it.
    #[schemars(with = "Via<ProposalId>")]
    pub proposal: ProposalId,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SentIntroductionView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub recipient: PrincipalId,
    #[schemars(with = "Via<Timestamp>")]
    pub until: Timestamp,
    pub accepted: bool,
    /// How it ended without the recipient in the space; none while it waits, whatever it waits for.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    /// Who ended it through the space: its administrator, or the sender on another device.
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub ended_by: Option<PrincipalId>,
    /// What to know about a device of the recipient that was added to the space: that it is not known
    /// whether it joined, or that it refused to, and how it is taken out.
    pub notice: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BackupManageRequest {
    List {
        files: Vec<TransferId>,
        at_authority: bool,
    },
    Change {
        /// Omit for the authority copy. Supply every current factor by private transfer.
        backup: Option<TransferId>,
        passphrase: Option<TransferId>,
        prf: Option<TransferId>,
        new_passphrase: Option<TransferId>,
        new_prf: Option<TransferId>,
    },
    Remove {
        passphrase: TransferId,
    },
    /// Hand out the sealed authority copy in `replacement`. The person's code opens it.
    Fetch {},
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BackupEntry {
    pub at_authority: bool,
    pub version: String,
    pub opens: Vec<String>,
    pub recovery_key: Option<String>,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expires: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BackupManageView {
    pub backups: Vec<BackupEntry>,
    pub replacement: Option<CompletedTransfer>,
    pub notices: Vec<String>,
}
