//! The user's endpoint backup (PRD §7.9, §4.6(c)): created here once its disclosure is in the
//! space's ledger, sealed to a passphrase or to a recovery key the caller
//! names, and restored here into this
//! endpoint. The API carries only ciphertext; what opens a backup, and the passphrase
//! that also seals one, arrive as private transfers.
use super::*;
use rtk_api::dto::{
    BackupCreateRequest, BackupHistory, BackupHistoryView, BackupKey, BackupOmission,
    BackupOmittedView, BackupReadRequest, BackupRestoreRequest, BackupRestoreView, BackupSpaceView,
    BackupView, CompletedTransfer,
};
use rtk_sdk::{BackupEnvelope, BackupPlan, SpaceContents};
use rtk_types::{DurationMs, SpaceId};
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
    // Whoever asks names the key that opens the backup. On a system install that may be an agent of
    // the operator's account, and no recovery key is bound to the principal yet (§7.9, §17.5).
    #[cfg(target_os = "linux")]
    if matches!(
        context.custodian,
        Some(crate::custody::CustodianPeer::Service(_))
    ) {
        return Err(Error::absent(
            "a system install exports no backup to a key its caller names",
        ));
    }
    let endpoint = context.endpoint()?;
    let sdk = endpoint.endpoint();
    let recovery = input
        .recovery_key
        .map(|key| {
            data_encoding::HEXLOWER_PERMISSIVE
                .decode(key.as_bytes())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .map(rtk_crypto::X25519Public::from_bytes)
                .ok_or_else(|| Error::malformed("recovery key"))
        })
        .transpose()?;
    if recovery.is_none() && input.passphrase.is_none() {
        return Err(Error::malformed(
            "no command makes a recovery key for a backup yet: give a passphrase",
        ));
    }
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
    let mut notices = vec![EXPIRY_NOTICE.to_owned()];
    let passphrase = match input.passphrase {
        Some(upload) => Some(passphrase(context, upload).await?),
        None => None,
    };
    notices.extend(
        passphrase
            .as_ref()
            .and_then(|passphrase| passphrase.weakness_warning())
            .map(str::to_owned),
    );
    let client = endpoint.sequencer().await?;
    let created = sdk.create_backup(plan, passphrase).await.map_err(domain)?;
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
        declare(&endpoint, held.space, false).await?;
        declared = true;
    }
    if declared {
        notices.push(HISTORY_NOTICE.into());
    }
    let envelope = created.envelope;
    let bytes = rtk_codec::to_vec(&envelope).map_err(domain)?;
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

async fn restore(
    input: BackupRestoreRequest,
    context: &DispatchContext,
) -> Result<BackupRestoreView> {
    let endpoint = context.endpoint()?;
    let sdk = endpoint.endpoint();
    let bytes = super::transfer::read_completed(context, input.backup, MAX_BACKUP).await?;
    let limits = rtk_codec::Limits {
        max_size: bytes.len(),
        ..rtk_codec::Limits::DEFAULT
    };
    let envelope: BackupEnvelope = rtk_codec::from_slice_with_limits(&bytes, limits)
        .map_err(|_| Error::malformed("endpoint backup"))?;
    let opened = match input.key {
        BackupKey::Recovery { upload } => {
            let seed = super::transfer::read_completed(context, upload, 32).await?;
            let seed: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
                seed.as_slice()
                    .try_into()
                    .map_err(|_| Error::malformed("recovery key seed"))?,
            );
            sdk.open_backup(envelope, rtk_custodian::backup::recovery_key(&seed))
                .await
        }
        BackupKey::Passphrase { upload } => {
            sdk.open_backup_with_passphrase(envelope, passphrase(context, upload).await?)
                .await
        }
    }
    .map_err(domain)?;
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
            .map(|held| {
                sdk.archived_view(rtk_sdk::HistoricalMessage {
                    message: held.message,
                    author: held.sender,
                    on_behalf_of: held.on_behalf_of,
                    thread: held.thread,
                    kind: held.kind,
                    at: held.at,
                    host_readable: held.host_readable,
                    body: held.body,
                })
                .map_err(domain)
            })
            .collect::<Result<_>>()?,
    })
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
) -> Result<()> {
    let sdk = endpoint.endpoint();
    let current = sdk
        .space_inventories(space)
        .await
        .map_err(domain)?
        .declarations
        .into_iter()
        .filter(|(_, declaration)| declaration.statement.device == endpoint.device())
        .max_by_key(|(sequence, _)| *sequence)
        .map(|(_, declaration)| declaration.statement);
    let info = sdk.space_info(space).await.map_err(domain)?;
    let mut declaration = current.unwrap_or_else(|| rtk_labels::inventory::EgressDeclaration {
        space,
        member: endpoint.principal(),
        device: endpoint.device(),
        policy_generation: info.policy_generation,
        issued_at: sdk.now(),
        refresh_interval: DurationMs::from_days(1),
        destinations: Vec::new(),
        persists_plaintext_to_disk: false,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    });
    declaration.issued_at = sdk.now();
    declaration.policy_generation = info.policy_generation;
    declaration.user_backup = true;
    declaration.backup_includes_custodian_keys |= custodian_keys;
    let outbox = sdk
        .publish_egress_declaration(declaration, None)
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
