//! An appointed server that replaces its own keys (PRD §7.6, §18.4). Its members appointed it
//! under the key it had then. What it signed for them under that key stays as it was, and what the
//! stores keep under its name moves to the present one before it serves again.
//!
//! A vote can also be older than the change that it meets. It goes on under the key it names
//! ([`BrokerKeys::as_named`]), and what this server signs about it shows how the present one followed.

use super::*;
use crate::BrokerKeys;
use rtk_proto::endpoint_feeds::FeedSnapshot;

/// This server as a decision names it.
pub(crate) struct AsNamed {
    pub key: VerifyingKey,
    /// The changes that led up to `key`.
    pub before: KeyLine,
    /// The changes from `key` to the present one.
    pub since: KeyLine,
}

impl BrokerKeys {
    /// Whether `id` names this server, by its present key or by one that it replaced.
    pub fn answers_to(&self, id: &BrokerId) -> bool {
        self.is_own_id(id)
    }

    pub(crate) fn as_named(&self, id: &BrokerId) -> BrokerResult<AsNamed> {
        let key = self
            .own_line()
            .into_iter()
            .find(|key| BrokerId::from_key(key) == *id)
            .ok_or_else(denied)?;
        let line = self.line();
        let (before, since) = line.parted(&key)?;
        Ok(AsNamed { key, before, since })
    }
}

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
/// the spaces that the server holds by an appointment, with the generation of each.
pub(crate) async fn before_change<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
) -> BrokerResult<Vec<(SpaceId, Generation)>>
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
                appointed.push((space, primary.generation(space).await?));
            }
            continue;
        };
        if !keys.is_own_id(&current.statement.new_broker) {
            continue;
        }
        appointed.push((space, primary.generation(space).await?));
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
        let installed = Installed::by(current.statement, at, keys)?;
        let (acknowledged, opened) = journals
            .compute()
            .submit(move || -> BrokerResult<_> {
                let acknowledged = Signed::sign(installed.clone(), &signing)?;
                let opened = cut
                    .map(|cut| cut.receipt(installed, &signing))
                    .transpose()?;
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

/// Who is in each space that may move, and what its members may do, for the key that comes next to
/// sign. A page admits nobody by itself (`more`) and answers nobody's question.
pub(crate) async fn custody_pages<P, J>(
    journals: &Journals<P, J>,
    appointed: &[(SpaceId, Generation)],
) -> BrokerResult<Vec<FeedSnapshot>>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let primary = &journals.primary;
    let mut pages = Vec::new();
    for scope in journals.authority.scopes().await? {
        let Scope::Space(space) = scope else { continue };
        // An appointed server signs only for the spaces that moved to it.
        if !appointed.is_empty() && !appointed.iter().any(|(own, _)| *own == space) {
            continue;
        }
        let Some(policy) = journals
            .authority_state(scope, policy_key())
            .await?
            .map(|bytes| decode::<SpacePolicy>(&bytes))
            .transpose()?
        else {
            continue;
        };
        let (Some(anchor), Some(_)) = (policy.custody, policy.succession) else {
            continue;
        };
        let Some(roster) = primary
            .read_register(space, crate::space::roster_key())
            .await?
            .map(|bytes| decode::<Roster>(&bytes))
            .transpose()?
        else {
            continue;
        };
        pages.push(FeedSnapshot {
            custody: Some(roster.custody_head(anchor)),
            nonce: [0; 32],
            device: DeviceId::from_bytes([0; 16]),
            spaces: vec![space],
            after: Vec::new(),
            cursors: Vec::new(),
            feeds: None,
            home: None,
            revoked_secrets: Vec::new(),
            burns: Vec::new(),
            logs: Vec::new(),
        });
    }
    Ok(pages)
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
    changed |=
        crate::projection::take_vouched(&mut tx, space, keys, &journals.former.handovers).await?;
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
