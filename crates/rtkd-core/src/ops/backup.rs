//! The user's endpoint backup (PRD §7.9, §4.6(c)): created here once its disclosure is in the
//! space's ledger, sealed to the key the person's recovery code names, to a passphrase or to both,
//! and restored here into this endpoint. The API carries only ciphertext; what opens a backup, and
//! the passphrase that also seals one, arrive as private transfers. The code itself is typed only
//! into the recovery client ([`crate::recovery`]).
use super::*;
use rtk_api::dto::{
    BackupCreateRequest, BackupHistory, BackupHistoryView, BackupKey, BackupOmission,
    BackupOmittedView, BackupReadRequest, BackupRestoreRequest, BackupRestoreView, BackupSpaceView,
    BackupView, CompletedTransfer,
};
use rtk_sdk::{BackupEnvelope, BackupPlan, SpaceContents};
use rtk_types::SpaceId;
use std::time::Duration;

/// A backup's ciphertext holds at most 16 MiB of content; its plan and key wraps add little.
const MAX_BACKUP: u64 = 24 * 1024 * 1024;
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
        Request::BackupRead(input) => {
            crate::api::completed(operation, read(input, &context).await?)
        }
        _ => Err(Error::malformed("backup operation mismatch")),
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
    // account, so only the person's recovery code opens a backup of it (§7.9, §17.5).
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let installed = matches!(
        context.custodian,
        Some(crate::custody::CustodianPeer::Service(_))
    );
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let installed = false;
    if installed && (input.passphrase.is_some() || input.prf.is_some()) {
        return Err(Error::absent(
            "a system install seals a backup to your recovery code alone, because your agents could supply their own passphrase or wrapping key",
        ));
    }
    let endpoint = context.endpoint()?;
    let sdk = endpoint.endpoint();
    let (recovery, opens) = match recipient(&endpoint, input.recovery_key).await? {
        Ok(key) => (
            Some(key),
            format!(
                "The recovery code that `rtkd recovery backup-key` names {} opens this backup.",
                crate::recovery::backup_key_name(&key)
            ),
        ),
        Err(why) => {
            let why = why.context().unwrap_or_default();
            if input.prf.is_some() {
                (
                    None,
                    format!("The recovery code does not open this backup. {why}"),
                )
            } else {
                if input.passphrase.is_none() {
                    let more = match installed {
                        true => "",
                        false => ". Or have a passphrase open the backup: --passphrase-file FILE",
                    };
                    return Err(Error::Explained {
                        outcome: Outcome::CapabilityAbsent,
                        reason: format!("{why}{more}"),
                    });
                }
                (
                    None,
                    format!(
                        "Only the passphrase opens this backup, and your recovery code does not: {why}."
                    ),
                )
            }
        }
    };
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
        recovery,
        expires: input.expires,
    };
    let mut notices = vec![EXPIRY_NOTICE.to_owned(), opens];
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
        crate::roles::enrollment::backup::store(&endpoint, phrase, &bytes).await?;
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

/// What this principal's backups are sealed to (§7.9): the key its recovery code named, in
/// `binding` now or before. The inner error says why the code opens none made here.
pub(super) async fn recipient(
    endpoint: &EndpointRuntime,
    binding: Option<rtk_api::dto::Rce<rtk_proto::Signed<rtk_identity::BackupKeyBinding>>>,
) -> Result<Result<rtk_crypto::X25519Public>> {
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
        tracing::debug!(outcome = %error.outcome(), "the identity journal was not read");
    }
    if let Some(binding) = binding {
        let binding = binding
            .decode()
            .map_err(|_| Error::malformed("recovery key"))?;
        sdk.bind_backup_key(binding).await.map_err(|error| {
            Error::refused(
                error.outcome(),
                "that is not the word of a recovery code that counts now: type the one you wrote down last into `rtkd recovery backup-key`. While somebody objects to a recovery, no code counts",
            )
        })?;
    }
    Ok(match sdk.backup_recipient().await.map_err(domain)? {
        BackupRecipient::Code(key) => Ok(key),
        BackupRecipient::Unwritten => Err(Error::absent(
            "nobody wrote down this identity's recovery code yet, so it would be lost with this device: link a device of your own, which shows it (`rtk enroll --add-device`)",
        )),
        BackupRecipient::Unknown => Err(Error::absent(
            "this device does not know what your recovery code seals to: run `rtkd recovery backup-key` on a device of your own and give the `recovery_key` it prints (--recovery-key). A recovery key that is no code, such as a card, opens no backup",
        )),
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
                "an authority backup requires a passphrase",
            ));
        }
    };
    let limits = rtk_codec::Limits {
        max_size: bytes.len(),
        ..rtk_codec::Limits::DEFAULT
    };
    let envelope: BackupEnvelope = rtk_codec::from_slice_with_limits(&bytes, limits)
        .map_err(|_| Error::malformed("endpoint backup"))?;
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
    if opened.metadata.identity.credential.statement.principal_id != endpoint.principal() {
        return Err(Error::denied(
            "this backup belongs to another identity, and nothing was taken from it: it goes back only to the one that made it. If the device of that one is lost, bring the identity back first, with `rtk --start-daemon enroll --recover PRINCIPAL` in a new state directory, and restore the backup there",
        ));
    }
    let restored = sdk.restore_backup(opened).await.map_err(domain)?;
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
        messages: messages
            .into_iter()
            .map(|held| sdk.archived_view(held.into()).map_err(domain))
            .collect::<Result<_>>()?,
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
