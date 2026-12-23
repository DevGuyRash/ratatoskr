//! KeyPackages whose join can no longer complete (§4.3).
//!
//! A KeyPackage stays valid for [`rtk_mls::KEY_PACKAGE_LIFETIME`], because members read the commit
//! that added it long after. Its private half opens the Welcome sealed to it and nothing else, so
//! it goes much earlier: at once when the space was joined with another one or the request it was
//! made for ended, and otherwise when no Welcome for it can arrive any more.

use rtk_proto::KeyPackageRef;
use rtk_types::{DurationMs, SpaceId, Timestamp};

use crate::endpoint::{Ctx, with_mls_read};
use crate::space::PendingJoin;
use crate::store::kind;
use crate::{Endpoint, Result};

/// How long after its join-consent ended a Welcome can still arrive: the 14 days a broker keeps
/// one for a device that is away, and a day for clocks and retries.
const WELCOME_WAITS: DurationMs = DurationMs::from_days(15);

/// How long a join-consent is valid (§4.3).
const CONSENT: DurationMs = DurationMs::from_hours(1);

/// KeyPackages that are to be erased and from when on, by reference.
const ENDED: &str = "key-package-ended";

/// Give up `package`: nothing can be joined with it any more.
pub(crate) fn end(ctx: &Ctx<'_>, package: KeyPackageRef) -> Result<()> {
    ctx.tx.delete(kind::JOIN, &package.0)?;
    ctx.tx.put(ENDED, &package.0, &(package, ctx.now))
}

/// `package` was made for an exchange that is answered by `expires` or not at all.
pub(crate) fn answered_by(ctx: &Ctx<'_>, package: KeyPackageRef, expires: Timestamp) -> Result<()> {
    let last = expires
        .saturating_add(CONSENT)
        .saturating_add(WELCOME_WAITS);
    ctx.tx.put(ENDED, &package.0, &(package, last))
}

/// `space` was joined: what else this device consented to for it is over.
pub(crate) fn joined(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    for (_, pending) in ctx.tx.scan::<PendingJoin>(kind::JOIN, &[])? {
        if pending.consent.statement.space == space {
            end(ctx, pending.consent.statement.key_package_ref)?;
        }
    }
    Ok(())
}

impl Endpoint {
    /// Erase the private half of every KeyPackage whose join can no longer complete. Returns how
    /// many there were.
    pub async fn erase_ended_key_packages(&self) -> Result<usize> {
        self.run(|ctx| {
            for (_, pending) in ctx.tx.scan::<PendingJoin>(kind::JOIN, &[])? {
                let consent = &pending.consent.statement;
                if consent.expiry.saturating_add(WELCOME_WAITS) <= ctx.now {
                    end(ctx, consent.key_package_ref)?;
                }
            }
            let mut erased = 0;
            for (key, (package, from)) in ctx.tx.scan::<(KeyPackageRef, Timestamp)>(ENDED, &[])? {
                if from > ctx.now {
                    continue;
                }
                with_mls_read(ctx, |p, _| Ok(rtk_mls::KeyPackage::erase(p, package)?))?;
                ctx.tx.delete(ENDED, &key)?;
                erased += 1;
            }
            Ok(erased)
        })
        .await
    }
}
