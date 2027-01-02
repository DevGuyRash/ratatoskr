//! The user's endpoint backup (PRD §7.9, §4.6(c)): created here once its disclosure is in the
//! space's ledger, sealed to the key of the person's code and as they like to a passphrase or a
//! passkey as well, and restored here into this endpoint. Without a code none is made: a backup that
//! only a passphrase opens looks safe and may not be. The API carries only ciphertext; what opens a
//! backup, and the passphrase that also seals one, arrive as private transfers. A code itself is
//! typed only into the recovery client ([`crate::recovery`]).
use super::*;
use rtk_api::dto::{
    BackupCreateRequest, BackupEntry, BackupHistory, BackupHistoryView, BackupKey,
    BackupManageRequest, BackupManageView, BackupOmission, BackupOmittedView, BackupReadRequest,
    BackupRestoreRequest, BackupRestoreView, BackupSpaceView, BackupView, CompletedTransfer,
};
use rtk_env::log::{Step, note};
use rtk_sdk::{BackupEnvelope, BackupPlan, SpaceContents};
use rtk_types::SpaceId;
use std::time::Duration;

use crate::{authority_backup::AuthorityBackup, recovery::MAX_BACKUP};
const MAX_PASSPHRASE: u64 = 4096;
/// PRD §7.9 and §8.10, stated with every backup.
const EXPIRY_NOTICE: &str =
    "A backup taken before a burn trigger fires keeps its copy until the backup itself expires.";
const HISTORY_NOTICE: &str =
    "This device's plaintext declaration in the space now includes: user backup.";

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match request {
        Request::BackupCreate(input) => {
            crate::api::completed(operation, create(input, &context).await?)
        }
        Request::BackupRestore(input) => {
            crate::api::completed(operation, restore(input, &context).await?)
        }
        Request::BackupManage(input) => {
            crate::api::completed(operation, manage(input, &context).await?)
        }
        Request::BackupRead(input) => {
            crate::api::completed(operation, read(input, &context).await?)
        }
        _ => Err(Error::malformed("backup operation mismatch")),
    }
}

fn system_install(context: &DispatchContext) -> bool {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    {
        matches!(
            context.custodian,
            Some(crate::custody::CustodianPeer::Service(_))
        )
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        let _ = context;
        false
    }
}

async fn create(input: BackupCreateRequest, context: &DispatchContext) -> Result<BackupView> {
    if input.at_authority {
        if !cfg!(feature = "opaque") {
            return Err(Error::absent("OPAQUE backup retrieval"));
        }
        if input.passphrase.is_none() {
            return Err(Error::malformed(
                "an authority backup requires a passphrase",
            ));
        }
    }
    // Whoever asks names the passphrase or supplies a wrapping key. On a system install that may be an agent of the operator's
    // account, so only the person's own code opens a backup of it (§7.9, §17.5).
    if system_install(context) && (input.passphrase.is_some() || input.prf.is_some()) {
        return Err(Error::absent(
            "a system install seals a backup to your own code alone, because your agents could supply their own passphrase or wrapping key",
        ));
    }
    let endpoint = context.endpoint()?;
    let sdk = endpoint.endpoint();
    #[cfg(feature = "opaque")]
    let previous = if input.at_authority {
        crate::roles::enrollment::backup::control(&endpoint, None)
            .await?
            .generation
    } else {
        0
    };
    let recipient = recipient(&endpoint, input.recovery_key).await?;
    let space = match input.space {
        Some(space) => space,
        None => endpoint.ensure_solo().await?.0,
    };
    let history = match input.history {
        BackupHistory::None => Vec::new(),
        BackupHistory::Messages { messages } => messages,
        BackupHistory::Recent => sdk.backup_history(input.space).await.map_err(domain)?,
    };
    let plan = BackupPlan {
        space,
        history,
        recovery: Some(recipient.key),
        expires: input.expires,
    };
    let others = input.passphrase.is_some() || input.prf.is_some();
    let mut notices = vec![EXPIRY_NOTICE.to_owned(), recipient.said(others)];
    let passphrase = match input.passphrase {
        Some(upload) => Some(passphrase(context, upload).await?),
        None => None,
    };
    if passphrase.is_some() && input.prf.is_some() {
        notices.push("The passphrase also opens the local file.".into());
    }
    notices.extend(
        passphrase
            .as_ref()
            .and_then(|passphrase| passphrase.weakness_warning())
            .map(str::to_owned),
    );
    let client = endpoint.sequencer().await?;
    let prf = if let Some(upload) = input.prf {
        notices.push("The passkey and its credential file open this backup. Keep both.".into());
        Some(passkey(context, upload).await?)
    } else {
        None
    };
    #[cfg(feature = "opaque")]
    let remote = passphrase
        .as_ref()
        .filter(|_| input.at_authority)
        .map(|phrase| rtk_crypto::Passphrase::new(phrase.expose_secret().to_owned()));
    let created = sdk
        .create_portable_backup(plan, passphrase, prf, input.at_authority)
        .await
        .map_err(domain)?;
    // Each space's ledger holds the backup, and its members read that this device's plaintext
    // history is in one, before the backup leaves the daemon (§7.9, §7.10).
    for (_, disclosed) in &created.disclosed {
        client
            .wait_accepted(*disclosed, Duration::from_secs(30))
            .await
            .map_err(domain)?;
    }
    let mut declared = false;
    for held in created.contents.iter().filter(|held| held.messages > 0) {
        declare(&endpoint, held.space, false, input.at_authority).await?;
        declared = true;
    }
    if declared {
        notices.push(HISTORY_NOTICE.into());
    }
    let envelope = created.envelope;
    let bytes = rtk_codec::to_vec(&envelope).map_err(domain)?;
    #[cfg(feature = "opaque")]
    if let Some(phrase) = remote {
        crate::roles::enrollment::backup::store(&endpoint, phrase, &envelope, &bytes, previous)
            .await?;
        notices.push(format!("{}. The authority can test guesses offline. This replaces your previous authority backup.", rtk_authority::OPAQUE_HOST_PATH));
    }
    let size = bytes.len() as u64;
    let upload = super::transfer::stage_bytes(context, &bytes).await?;
    Ok(BackupView {
        backup: CompletedTransfer {
            upload,
            size,
            complete: true,
        },
        expires: input.expires,
        notices,
        spaces: created.contents.into_iter().map(space_view).collect(),
    })
}

/// The code that opens the backups made here.
pub(super) struct Recipient {
    pub key: rtk_crypto::X25519Public,
    kind: CodeKind,
}

enum CodeKind {
    Recovery,
    Backup,
    /// A backup code that no recovery key signed for.
    BackupHere,
}

impl Recipient {
    /// Which code opens a backup, and what is lost with it. `others` says whether a passphrase or a
    /// passkey opens it as well.
    fn said(&self, others: bool) -> String {
        let name = crate::recovery::backup_key_name(&self.key);
        let which = match self.kind {
            CodeKind::Recovery => format!(
                "Your recovery code opens this backup: the one that `rtkd recovery backup-key` names {name}."
            ),
            CodeKind::Backup => format!("Your backup code named {name} opens this backup."),
            CodeKind::BackupHere => format!(
                "Your backup code named {name} opens this backup. Only this computer vouches for that code: if you did not write it down yourself, get a new one with `rtkd recovery backup-code`."
            ),
        };
        let lost = match others {
            true => "only its passphrase or passkey does",
            false => "nothing does",
        };
        format!("{which} If you lose the code, {lost}.")
    }
}

/// What this principal's backups are sealed to (§7.9): the key of the person's code, as `binding`
/// names it now or as it was named before. Refused (`capability-absent`) where this device knows of
/// none that somebody holds.
pub(super) async fn recipient(
    endpoint: &EndpointRuntime,
    binding: Option<rtk_api::dto::Rce<rtk_proto::Signed<rtk_identity::BackupKeyBinding>>>,
) -> Result<Recipient> {
    use rtk_sdk::BackupRecipient;
    let sdk = endpoint.endpoint();
    // Another device of the person may have replaced the code since this one last read the journal.
    if endpoint.is_installed() {
        let client = endpoint.sequencer().await?;
        sdk.sync_identity(&client).await.map_err(|error| Error::refused(error.outcome(),
            "the installed service could not check which recovery code counts. Reconnect to the server and retry the backup"))?;
    } else if let Ok(client) = endpoint.sequencer().await
        && let Err(error) = sdk.sync_identity(&client).await
    {
        note!(
            Warn,
            Step::Journal,
            "the identity journal was not read before a backup; the codes known here count",
            outcome = error.outcome()
        );
    }
    if let Some(binding) = binding {
        let binding = binding
            .decode()
            .map_err(|_| Error::malformed("recovery key"))?;
        sdk.bind_backup_key(binding, !endpoint.is_installed())
            .await
            .map_err(|error| {
                Error::refused(
                    error.outcome(),
                    "that names no code that counts now: type the recovery code you wrote down last into `rtkd recovery backup-key`, or get a new backup code with `rtkd recovery backup-code`. An installed service takes a backup code only if a recovery key signed for it (--signer). While somebody objects to a recovery, no recovery code counts",
                )
            })?;
    }
    let why = match sdk.backup_recipient().await.map_err(domain)? {
        BackupRecipient::Code(key) => {
            return Ok(Recipient {
                key,
                kind: CodeKind::Recovery,
            });
        }
        BackupRecipient::Own(key) => {
            let named = sdk.backup_key_binding().await.map_err(domain)?;
            let here = named
                .and_then(|named| named.statement.code)
                .is_some_and(|code| code.role.is_none());
            return Ok(Recipient {
                key,
                kind: match here {
                    true => CodeKind::BackupHere,
                    false => CodeKind::Backup,
                },
            });
        }
        BackupRecipient::Unwritten => {
            "nobody wrote down this identity's recovery code yet, so it would be lost with this device: link a device of your own, which shows it (`rtk enroll --add-device`)"
        }
        BackupRecipient::Unknown => {
            "this device does not know which code of yours opens it: run `rtkd recovery backup-key` on a device of your own and give the `recovery_key` it prints (--recovery-key)"
        }
    };
    let own = crate::recovery::get_a_backup_code(endpoint.principal(), endpoint.is_installed());
    Err(Error::Explained {
        outcome: Outcome::CapabilityAbsent,
        reason: format!("no backup was made, because no code of yours would open it: {why}. {own}"),
    })
}

async fn restore(
    input: BackupRestoreRequest,
    context: &DispatchContext,
) -> Result<BackupRestoreView> {
    let endpoint = context.endpoint()?;
    let sdk = endpoint.endpoint();
    let (bytes, phrase) = match (input.backup, &input.key) {
        (Some(file), _) => (
            super::transfer::read_completed(context, file, MAX_BACKUP).await?,
            None,
        ),
        (None, BackupKey::Passphrase { upload }) => {
            #[cfg(feature = "opaque")]
            {
                let (bytes, phrase) = crate::roles::enrollment::backup::fetch(
                    &endpoint,
                    passphrase(context, *upload).await?,
                )
                .await?;
                (bytes, Some(phrase))
            }
            #[cfg(not(feature = "opaque"))]
            {
                let _ = upload;
                return Err(Error::absent("OPAQUE backup retrieval"));
            }
        }
        _ => {
            return Err(Error::malformed(
                "an authority backup requires a passphrase. With your code: `rtk backup fetch --output-dir DIR`, `rtkd recovery open-backup --backup DIR --key-file KEY`, and then `rtk backup restore --backup DIR --key-file KEY`",
            ));
        }
    };
    if let Some(copy) = AuthorityBackup::parse(&bytes)? {
        let BackupKey::Recovery { upload } = input.key else {
            return Err(Error::malformed(
                "this file comes from the authority and opens with your code: give the key file that `rtkd recovery open-backup` writes. With the passphrase use --at-authority",
            ));
        };
        let keys = super::transfer::read_completed(context, upload, 64).await?;
        let (outer, inner) = keys
            .split_at_checked(32)
            .ok_or_else(|| Error::malformed("key of a backup from the authority"))?;
        let envelope = parse_backup(&copy.open(outer)?)?;
        let opened = sdk
            .open_backup_with_key(envelope, zeroize::Zeroizing::new(inner.to_vec()))
            .await
            .map_err(domain)?;
        return take_in(opened, &endpoint, context).await;
    }
    let envelope = parse_backup(&bytes)?;
    let opened = match input.key {
        BackupKey::Passkey { upload } => {
            sdk.open_backup_with_prf(envelope, passkey(context, upload).await?)
                .await
        }
        BackupKey::Recovery { upload } => {
            let key = super::transfer::read_completed(context, upload, 32).await?;
            sdk.open_backup_with_key(envelope, key).await
        }
        BackupKey::Passphrase { upload } => {
            let phrase = match phrase {
                Some(value) => value,
                None => passphrase(context, upload).await?,
            };
            sdk.open_backup_with_passphrase(envelope, phrase).await
        }
    }
    .map_err(domain)?;
    take_in(opened, &endpoint, context).await
}

async fn take_in(
    opened: rtk_sdk::RestoredBackup,
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<BackupRestoreView> {
    if opened.metadata.identity.credential.statement.principal_id != endpoint.principal() {
        return Err(Error::denied(
            "this backup belongs to another identity, and nothing was taken from it: it goes back only to the one that made it. If the device of that one is lost, bring the identity back first, with `rtk --start-daemon enroll --recover PRINCIPAL` in a new state directory, and restore the backup there",
        ));
    }
    let restored = endpoint
        .endpoint()
        .restore_backup(opened)
        .await
        .map_err(domain)?;
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    Ok(BackupRestoreView {
        contacts: restored.contacts as u64,
        consent: restored.consent,
        messages: restored.messages as u64,
        spaces: restored.spaces.into_iter().map(space_view).collect(),
        expires: restored.expires,
    })
}

fn space_view(held: SpaceContents) -> BackupSpaceView {
    use rtk_sdk::BackupOmission as Why;
    BackupSpaceView {
        space: held.space,
        name: held.name,
        messages: held.messages,
        omitted: held
            .omitted
            .into_iter()
            .map(|(why, messages)| BackupOmittedView {
                reason: match why {
                    Why::NotRequested => BackupOmission::NotRequested,
                    Why::BurnClass => BackupOmission::BurnClass,
                    Why::Secret => BackupOmission::Secret,
                    Why::Gone => BackupOmission::Gone,
                    Why::NotMember => BackupOmission::NotMember,
                    Why::SizeLimit => BackupOmission::SizeLimit,
                    Why::NotRestored => BackupOmission::NotRestored,
                },
                messages,
            })
            .collect(),
    }
}

async fn read(input: BackupReadRequest, context: &DispatchContext) -> Result<BackupHistoryView> {
    let limit = input.limit as usize;
    let runtime = context.endpoint()?;
    let sdk = runtime.endpoint();
    let mut messages = sdk
        .restored_messages(input.after, limit + 1)
        .await
        .map_err(domain)?;
    let more = messages.len() > limit;
    messages.truncate(limit);
    Ok(BackupHistoryView {
        next: more
            .then(|| messages.last().map(|message| message.message))
            .flatten(),
        messages: super::message::archived(sdk, messages).await?,
    })
}

async fn passkey(
    context: &DispatchContext,
    upload: rtk_api::dto::TransferId,
) -> Result<rtk_crypto::AeadKey> {
    let bytes = super::transfer::read_completed(context, upload, 32).await?;
    let key = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::malformed("backup passkey"))?;
    Ok(rtk_crypto::AeadKey::from_bytes(zeroize::Zeroizing::new(
        key,
    )))
}

async fn passphrase(
    context: &DispatchContext,
    upload: rtk_api::dto::TransferId,
) -> Result<rtk_crypto::Passphrase> {
    let bytes = super::transfer::read_completed(context, upload, MAX_PASSPHRASE).await?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::malformed("passphrase"))?
        .trim_end_matches(['\r', '\n']);
    if text.is_empty() {
        return Err(Error::malformed("passphrase"));
    }
    Ok(rtk_crypto::Passphrase::new(text.to_owned()))
}

/// Publish this device's plaintext declaration in `space` with its backup in it, keeping every
/// other destination and path it declared (§7.5, §7.9): "user backup", and with
/// `custodian_keys` "secret custody backup".
pub(super) async fn declare(
    endpoint: &EndpointRuntime,
    space: SpaceId,
    custodian_keys: bool,
    at_authority: bool,
) -> Result<()> {
    let outbox = endpoint
        .endpoint()
        .declare_backup_paths(space, custodian_keys, at_authority)
        .await
        .map_err(domain)?;
    endpoint
        .sequencer()
        .await?
        .wait_accepted(outbox, Duration::from_secs(30))
        .await
        .map_err(domain)?;
    Ok(())
}

pub(crate) fn parse_backup(bytes: &[u8]) -> Result<BackupEnvelope> {
    let limits = rtk_codec::Limits {
        max_size: bytes.len(),
        max_seq_len: bytes.len(),
        ..rtk_codec::Limits::DEFAULT
    };
    rtk_codec::from_slice_with_limits(bytes, limits)
        .map_err(|_| Error::malformed("endpoint backup"))
}

fn local_entry(envelope: &BackupEnvelope, bytes: &[u8]) -> BackupEntry {
    let mut opens = Vec::new();
    if envelope.recovery_wrap.is_some() {
        opens.push(code_kind(envelope.backup_code).into());
    }
    if envelope.passphrase_wrap.is_some() {
        opens.push("passphrase".into());
    }
    if envelope.prf_wrap.is_some() {
        opens.push("passkey".into());
    }
    BackupEntry {
        at_authority: false,
        version: data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(bytes)),
        opens,
        recovery_key: envelope
            .plan
            .recovery
            .as_ref()
            .map(crate::recovery::backup_key_name),
        expires: Some(envelope.expires()),
    }
}

fn code_kind(backup_code: bool) -> &'static str {
    match backup_code {
        true => "backup-code",
        false => "recovery-code",
    }
}

/// `code` opens it as well, except an earlier copy.
#[cfg(feature = "opaque")]
fn authority_entry(version: u64, code: Option<(rtk_crypto::X25519Public, bool)>) -> BackupEntry {
    let mut opens = Vec::new();
    opens.extend(code.map(|(_, backup_code)| code_kind(backup_code).to_owned()));
    opens.push("opaque-passphrase".into());
    BackupEntry {
        at_authority: true,
        version: version.to_string(),
        opens,
        recovery_key: code.map(|(key, _)| crate::recovery::backup_key_name(&key)),
        expires: None,
    }
}

async fn manage(input: BackupManageRequest, context: &DispatchContext) -> Result<BackupManageView> {
    #[cfg(feature = "opaque")]
    use crate::roles::enrollment::backup as remote;
    let endpoint = context.endpoint()?;
    let mut view = BackupManageView {
        backups: vec![],
        notices: vec![],
        replacement: None,
    };
    if system_install(context)
        && !matches!(
            input,
            BackupManageRequest::List { .. } | BackupManageRequest::Fetch {}
        )
    {
        return Err(Error::denied(
            "only recovery-code backups are managed on a system installation",
        ));
    }
    match input {
        BackupManageRequest::List {
            files,
            at_authority,
        } => {
            if files.len() > 64 || files.is_empty() && !at_authority {
                return Err(Error::malformed(
                    "name up to 64 local backups or use --at-authority",
                ));
            }
            if !files.is_empty() {
                view.notices.push("Files in the order supplied. These headers are unverified until opened. A passkey needs its credential file.".into());
            }
            for file in files {
                let bytes = super::transfer::read_completed(context, file, MAX_BACKUP).await?;
                view.backups
                    .push(local_entry(&parse_backup(&bytes)?, &bytes));
            }
            if at_authority {
                #[cfg(not(feature = "opaque"))]
                return Err(Error::absent("OPAQUE backup retrieval"));
                #[cfg(feature = "opaque")]
                {
                    let status = remote::control(&endpoint, None).await?;
                    if status.present {
                        let start = remote::sealed(&endpoint, false).await?;
                        let code = AuthorityBackup::parse(&start)?.map(|copy| copy.opened_by());
                        if code.is_none() {
                            view.notices.push(
                                "No code opens this copy, only its passphrase. Make a new backup."
                                    .into(),
                            );
                        }
                        view.backups.push(authority_entry(status.generation, code));
                        view.notices.push("Authority copy (15 MiB maximum including encryption). The host can test guesses offline. The expiry is inside the encrypted file.".into());
                    } else {
                        view.notices.push("No backup at the authority.".into());
                    }
                }
            }
        }
        BackupManageRequest::Fetch {} => {
            #[cfg(not(feature = "opaque"))]
            return Err(Error::absent("OPAQUE backup retrieval"));
            #[cfg(feature = "opaque")]
            {
                let bytes = remote::sealed(&endpoint, true).await?;
                let Some(copy) = AuthorityBackup::parse(&bytes)? else {
                    return Err(Error::refused(
                        Outcome::DecryptFailed,
                        "no code opens this copy, only its passphrase: `rtk backup restore --at-authority --passphrase-file FILE`",
                    ));
                };
                let (key, backup_code) = copy.opened_by();
                view.notices.push(format!(
                    "This is the sealed copy, and {} opens it: run `rtkd recovery open-backup --backup DIR --key-file KEY` on a device of your own, and then `rtk backup restore --backup DIR --key-file KEY`.",
                    crate::recovery::code_of_backup(&key, backup_code)
                ));
                view.replacement = Some(CompletedTransfer {
                    upload: super::transfer::stage_bytes(context, &bytes).await?,
                    size: bytes.len() as u64,
                    complete: true,
                });
            }
        }
        BackupManageRequest::Remove { passphrase: upload } => {
            #[cfg(not(feature = "opaque"))]
            {
                let _ = upload;
                return Err(Error::absent("OPAQUE backup retrieval"));
            }
            #[cfg(feature = "opaque")]
            {
                let status = remote::control(&endpoint, None).await?;
                if !status.present {
                    return Err(Error::refused(
                        Outcome::NotFound,
                        "no backup at the authority",
                    ));
                }
                remote::fetch(&endpoint, passphrase(context, upload).await?).await?;
                remote::control(&endpoint, Some(status.generation)).await?;
                view.notices.push("Removed the authority backup and retired its journal key. Existing copies, including older server snapshots with their keys, are unaffected.".into());
            }
        }
        BackupManageRequest::Change {
            backup,
            passphrase: current,
            prf,
            new_passphrase,
            new_prf,
        } => {
            let phrase = match current {
                Some(id) => Some(passphrase(context, id).await?),
                None => None,
            };
            #[cfg(feature = "opaque")]
            let mut previous = 0;
            let (bytes, phrase) = if let Some(file) = backup {
                (
                    super::transfer::read_completed(context, file, MAX_BACKUP).await?,
                    phrase,
                )
            } else {
                #[cfg(not(feature = "opaque"))]
                return Err(Error::absent("OPAQUE backup retrieval"));
                #[cfg(feature = "opaque")]
                {
                    let old = phrase.ok_or(Error::malformed(
                        "the authority backup needs its current passphrase",
                    ))?;
                    let status = remote::control(&endpoint, None).await?;
                    if !status.present {
                        return Err(Error::refused(
                            Outcome::NotFound,
                            "no backup at the authority",
                        ));
                    }
                    previous = status.generation;
                    let (bytes, old) = remote::fetch(&endpoint, old).await?;
                    (bytes, Some(old))
                }
            };
            let envelope = parse_backup(&bytes)?;
            if envelope.prf_wrap.is_some() != prf.is_some()
                || envelope.passphrase_wrap.is_some() != current.is_some()
            {
                return Err(Error::malformed(
                    "supply all current factors: --passphrase-file for a passphrase and --passkey for a passkey",
                ));
            }
            let old_key = match prf {
                Some(id) => Some(passkey(context, id).await?),
                None => None,
            };
            let new_key = match new_prf {
                Some(id) => Some(passkey(context, id).await?),
                None => None,
            };
            let next = match new_passphrase {
                Some(id) => {
                    let value = passphrase(context, id).await?;
                    if let Some(warning) = value.weakness_warning() {
                        view.notices.push(warning.to_owned());
                    }
                    Some(value)
                }
                None => None,
            };
            #[cfg(feature = "opaque")]
            let remote_phrase = next
                .as_ref()
                .or(phrase.as_ref())
                .filter(|_| backup.is_none())
                .map(|p| rtk_crypto::Passphrase::new(p.expose_secret().to_owned()));
            match recipient(&endpoint, None).await {
                Ok(code) => view.notices.push(code.said(true)),
                // The new file keeps the code of the old one.
                Err(_) if envelope.plan.recovery.is_some() => view
                    .notices
                    .push("The code that opened this backup opens the new one too.".into()),
                Err(why) => return Err(why),
            }
            let changed = endpoint
                .endpoint()
                .change_backup(envelope, phrase, old_key, next, new_key)
                .await
                .map_err(|error| match error.outcome() {
                    Outcome::Malformed => Error::malformed(
                        "choose a different value for an existing passphrase or passkey",
                    ),
                    Outcome::DecryptFailed => Error::refused(
                        Outcome::DecryptFailed,
                        "a current passphrase or passkey did not open this backup",
                    ),
                    _ => domain(error),
                })?;
            let bytes = rtk_codec::to_vec(&changed).map_err(domain)?;
            if backup.is_some() {
                let upload = super::transfer::stage_bytes(context, &bytes).await?;
                view.replacement = Some(CompletedTransfer {
                    upload,
                    size: bytes.len() as u64,
                    complete: true,
                });
                view.backups.push(local_entry(&changed, &bytes));
            }
            #[cfg(feature = "opaque")]
            if let Some(phrase) = remote_phrase {
                remote::store(&endpoint, phrase, &changed, &bytes, previous).await?;
                let code = changed.plan.recovery.map(|key| (key, changed.backup_code));
                view.backups
                    .push(authority_entry(previous.saturating_add(1), code));
                view.notices.push(
                    "The authority copy was replaced. The host can test guesses offline.".into(),
                );
            }
            view.notices.push("Other copies still open with their original keys. Keep the new credential file with a changed passkey.".into());
        }
    }
    Ok(view)
}
