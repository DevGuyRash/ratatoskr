//! An appointed server that replaces its own keys (PRD §7.6, §18.4). Its members appointed it
//! under the key it had then. What it signed for them under that key stays as it was, and what the
//! stores keep under its name moves to the present one before it serves again.

use super::*;

/// The acknowledgment of an appointment, signed with the key that the members appointed.
fn installed_key() -> DedupKey {
    state_key("succession.installed", &[])
}

/// The receipt for the group that members opened with the appointment.
fn receipt_key() -> DedupKey {
    state_key("succession.receipt", &[])
}

pub(super) async fn installed<P: rtk_store::PrimaryStore>(
    primary: &P,
    space: SpaceId,
) -> BrokerResult<Option<Signed<Installed>>> {
    read(primary, space, installed_key()).await
}

pub(super) async fn receipt<P: rtk_store::PrimaryStore>(
    primary: &P,
    space: SpaceId,
) -> BrokerResult<Option<Signed<fresh::Receipt>>> {
    read(primary, space, receipt_key()).await
}

async fn read<P: rtk_store::PrimaryStore, T: Serialize + serde::de::DeserializeOwned>(
    primary: &P,
    space: SpaceId,
    key: DedupKey,
) -> BrokerResult<Option<T>> {
    primary
        .read_register(space, key)
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()
}

/// Before the change, while this server still has the key that it was appointed under: keep its
/// acknowledgments, because members who come later hold them against the votes. The answer names
/// the spaces that the server holds by an appointment.
pub(crate) async fn before_change<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
) -> BrokerResult<Vec<SpaceId>>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let primary = &journals.primary;
    let mut appointed = Vec::new();
    for scope in journals.authority.scopes().await? {
        let Scope::Space(space) = scope else { continue };
        if primary
            .read_register(space, pending_transfer())
            .await?
            .is_some()
        {
            // The installation has to end under the key that the votes name.
            return Err(fenced());
        }
        let cut = switch::held(primary, space).await?;
        let current = journals
            .authority_state(scope, current_key())
            .await?
            .map(|bytes| decode::<Appointment>(&bytes))
            .transpose()?;
        let Some(current) = current else {
            // A group that members opened with an appointment, or a space nobody moved.
            if primary
                .read_register(space, history_key())
                .await?
                .is_some_and(|bytes| {
                    decode::<History>(&bytes)
                        .is_ok_and(|history| history.current.is_some_and(|key| keys.is_own(&key)))
                })
            {
                appointed.push(space);
            }
            continue;
        };
        if !keys.is_own_id(&current.statement.new_broker) {
            continue;
        }
        appointed.push(space);
        if let Some(cut) = &cut
            && !cut.opened(primary).await?
        {
            return Err(fenced());
        }
        if installed(primary, space).await?.is_some() {
            continue;
        }
        let at = tenures(journals, space)
            .await?
            .decided_at
            .ok_or_else(fenced)?;
        let signing = keys.signing().clone();
        let statement = current.statement;
        let (acknowledged, opened) = journals
            .compute()
            .submit(move || -> BrokerResult<_> {
                let acknowledged =
                    Signed::sign(Installed(statement, at, signing.verifying_key()), &signing)?;
                let opened = cut.map(|cut| cut.receipt(at, &signing)).transpose()?;
                Ok((acknowledged, opened))
            })?
            .await??;
        let mut tx = primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        tx.put_sequenced(
            StateTable::Registers,
            installed_key(),
            encode(&acknowledged)?,
        )
        .await?;
        if let Some(opened) = opened {
            tx.put_sequenced(StateTable::Registers, receipt_key(), encode(&opened)?)
                .await?;
        }
        tx.commit().await?;
    }
    Ok(appointed)
}

/// After the change: the old key's word for the new one, for whoever holds only a copy.
pub(crate) async fn after_change<P, J>(
    journals: &Journals<P, J>,
    old: &crate::BrokerKeys,
    new: VerifyingKey,
    appointed: Vec<SpaceId>,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    for space in appointed {
        let generation = journals.primary.generation(space).await?;
        let mut tx = journals
            .primary
            .begin_apply(JournalKind::Authority, Scope::Space(space), None)
            .await?;
        crate::projection::renew(&mut tx, old, space, new, generation).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Before `space` is served: the stores name this server by its present key. An archive has no
/// ordinary lease, so its own moves on here (`cut`).
pub(super) async fn follow<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    space: SpaceId,
    cut: Option<&mut switch::Cut>,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if keys.line().is_empty() {
        return Ok(());
    }
    let present = keys.broker_id();
    let scope = Scope::Space(space);
    let table = StateTable::Registers;
    let mut tx = journals
        .primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    let mut changed = false;
    if let Some(named) = tx
        .get_sequenced(table, rtk_store::designated_broker())
        .await?
        && let Ok(id) = <[u8; 32]>::try_from(named.as_slice())
        && id != *present.as_bytes()
    {
        if !keys.is_own_id(&BrokerId::from_bytes(id)) {
            return Err(fenced());
        }
        tx.put_sequenced(
            table,
            rtk_store::designated_broker(),
            present.as_bytes().to_vec(),
        )
        .await?;
        changed = true;
    }
    changed |= crate::blob::succession::follow_keys(&mut tx, keys).await?;
    let lease = match cut {
        Some(cut) => {
            changed |= cut.renew(&mut tx, keys).await?;
            Some(cut.lease())
        }
        None => None,
    };
    if changed {
        tx.commit().await?;
    } else {
        drop(tx);
    }
    // Also after a start that ended before this. The same lease again changes nothing.
    if let Some(lease) = lease {
        let (generation, holder) = (lease.generation, lease.holder);
        journals
            .primary
            .advance_generation(space, generation, holder)
            .await?;
        journals
            .authority
            .advance_generation(scope, generation, holder)
            .await?;
        journals
            .evidence
            .advance_generation(scope, generation, holder)
            .await?;
    }
    Ok(())
}
