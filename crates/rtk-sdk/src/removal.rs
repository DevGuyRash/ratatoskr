//! How this device was taken out of a space (PRD §4.3, §6.11, §12.4), and what a broker that only
//! says so is worth (§7.7).
//!
//! A removal is a commit that a member signs and this device checks like any other, whether it was
//! connected at the time or reads the commit when it is back. A broker can keep that commit from it
//! and answer that it knows of no such member. Nobody signed that, so the space stays as it was here
//! and stands still, as it does where a broker lost its record.

use rtk_types::{DeviceId, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::space::{SpaceRecord, SpaceState};
use crate::store::Tx;
use crate::{Result, contradiction};

/// The last removal of this device that a member signed, by space.
const REMOVAL: &str = "own-removal";
/// The commit that last took another device out of a space, by space and device.
const DEPARTED: &str = "member-departed";

/// Why this device is no member of a space any more, or may not be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// A member signed the commit that took it out.
    Signed(SignedRemoval),
    /// The broker answers that it knows nothing of the space, or not of this device in it. Nothing
    /// a member signed says that, so this device is a member as far as it knows.
    BrokerSays,
}

/// A removal that a member signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRemoval {
    /// Who removed this device, or who ended the space for both by leaving it.
    pub by: PrincipalId,
    /// What it carries out.
    pub cause: RemovalCause,
    /// When it was sequenced. The broker alone dates it.
    pub at: Timestamp,
    /// When this device learned of it.
    pub learned_at: Timestamp,
}

/// What a removal of this device carries out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemovalCause {
    /// This principal asked to leave.
    Left,
    /// Another member removed this device.
    Removed,
    /// Another device of this principal removed this one.
    OwnDevice,
    /// The other side left a direct space, which ends it for both.
    Ended,
}

/// A signed commit sequenced `at` that time takes this device out of `space`.
pub(crate) fn note(
    ctx: &Ctx<'_>,
    space: SpaceId,
    by: PrincipalId,
    cause: RemovalCause,
    at: Timestamp,
) -> Result<()> {
    let removal = SignedRemoval {
        by,
        cause,
        at,
        learned_at: ctx.now,
    };
    ctx.tx.put(REMOVAL, space.as_bytes(), &removal)
}

/// This device is in `space` again, or gave it up by itself: an earlier removal is over.
pub(crate) fn forget(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete(REMOVAL, space.as_bytes())
}

fn departed_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

/// The commit at `seq` takes `device` out of `space`.
pub(crate) fn departed(tx: &Tx<'_>, space: SpaceId, device: DeviceId, seq: Seq) -> Result<()> {
    tx.put(DEPARTED, &departed_key(space, device), &seq)
}

/// Whether this device saw `device` leave `space` after the item at `seq`.
pub(crate) fn left_after(tx: &Tx<'_>, space: SpaceId, device: DeviceId, seq: Seq) -> Result<bool> {
    let left: Option<Seq> = tx.get(DEPARTED, &departed_key(space, device))?;
    Ok(left.is_some_and(|left| seq < left))
}

pub(crate) fn of(tx: &Tx<'_>, record: &SpaceRecord) -> Result<Option<Removal>> {
    Ok(match record.state {
        SpaceState::Removed => tx
            .get(REMOVAL, record.space.as_bytes())?
            .map(Removal::Signed),
        // A record that ends before its first item is one the broker does not show at all.
        SpaceState::Active if contradiction::lost_from(tx, record.space)? == Some(0) => {
            Some(Removal::BrokerSays)
        }
        _ => None,
    })
}

impl crate::Endpoint {
    /// Every space this device was taken out of, or whose broker says so, with its name and what
    /// is known of that. Where it was invited back, the earlier removal is over.
    pub async fn removals(&self) -> Result<Vec<(SpaceId, String, Removal)>> {
        self.run(|ctx| {
            let mut removals = Vec::new();
            for record in crate::space::all(ctx.tx)? {
                if let Some(removal) = of(ctx.tx, &record)? {
                    removals.push((record.space, record.shown_name(), removal));
                }
            }
            Ok(removals)
        })
        .await
    }
}
