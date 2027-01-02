//! This device's custodian in its principal's KT entry (PRD §4.1, §7.11, §7.6, §25 F2): the
//! custodian key, certified by the device, with its custodian class and the digest of the
//! conformance statement that earns it. The entry is what every sealer, relayer and monitor
//! reads; a class a custodian claims is not earned until the entry carries this digest.

use crate::store::kind;
use crate::{Endpoint, Result};
use rtk_crypto::{VerifyingKey, X25519Public};
use rtk_kt::{KtAttribute, KtEntry};
use rtk_proto::{CustodianKeyCertificate, Signed};
use rtk_types::{CustodianClass, DeviceId};
use serde::{Deserialize, Serialize};

const OWN: &[u8] = b"own-custodian-key";

/// The custodian this device certified last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OwnCustodian {
    certificate: Signed<CustodianKeyCertificate>,
    statement_key: VerifyingKey,
    earlier: Vec<X25519Public>,
    conformance: [u8; 32],
    /// The custodian's word on where its installation's agents are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apart: Option<Signed<rtk_identity::AgentsApart>>,
}

impl OwnCustodian {
    fn attribute(&self) -> KtAttribute {
        KtAttribute::CustodianConformance {
            custodian_key: self.certificate.statement.custodian_key,
            statement_key: self.statement_key,
            earlier: self.earlier.clone(),
            digest: self.conformance,
        }
    }

    /// The custodian `stated` in a principal's identity journal.
    pub(crate) fn stated(stated: &rtk_identity::DeviceCustodian) -> Self {
        Self {
            certificate: stated.certificate.clone(),
            statement_key: stated.statement_key,
            earlier: stated.earlier.clone(),
            conformance: stated.conformance,
            apart: stated.apart.clone(),
        }
    }

    pub(crate) fn statement(
        self,
        principal: rtk_types::PrincipalId,
    ) -> rtk_identity::DeviceCustodian {
        rtk_identity::DeviceCustodian {
            principal,
            certificate: self.certificate,
            statement_key: self.statement_key,
            earlier: self.earlier,
            conformance: self.conformance,
            apart: self.apart,
        }
    }

    fn published_in(&self, entry: &KtEntry) -> bool {
        entry.custodian_keys.contains(&self.certificate.statement)
            && entry.attributes.contains(&self.attribute())
    }
}

pub(crate) fn own(ctx: &crate::endpoint::Ctx<'_>) -> Result<Option<OwnCustodian>> {
    let held = ctx.tx.get::<OwnCustodian>(kind::SINGLETON, OWN)?;
    if let Some(own) = &held
        && retired(ctx, own)?
    {
        return Ok(None);
    }
    Ok(held)
}

fn retired(ctx: &crate::endpoint::Ctx<'_>, own: &OwnCustodian) -> Result<bool> {
    crate::secret_audit::revoked(
        ctx.tx,
        ctx.principal()?,
        own.certificate.statement.custodian_key,
        own.statement_key,
    )
}

/// A custodian whose state was duplicated cannot use even another space's envelopes.
pub(crate) fn require_current(ctx: &crate::endpoint::Ctx<'_>) -> Result<()> {
    if let Some(own) = ctx.tx.get::<OwnCustodian>(kind::SINGLETON, OWN)?
        && retired(ctx, &own)?
    {
        return Err(rtk_types::Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Put this device's certified custodian in `entry`, in place of any earlier one of the same
/// device, and drop the custodian of a device the entry no longer lists: nothing may be sealed
/// to a removed device's custodian (§7.6).
pub(crate) fn publish(entry: &mut KtEntry, device: DeviceId, own: Option<&OwnCustodian>) {
    let keeps = |certificate: &CustodianKeyCertificate| {
        entry
            .devices
            .iter()
            .any(|listed| listed.device == certificate.device)
            && (own.is_none() || certificate.device != device)
    };
    let mut kept: Vec<_> = entry
        .custodian_keys
        .iter()
        .filter(|certificate| keeps(certificate))
        .cloned()
        .collect();
    entry.attributes.retain(|attribute| match attribute {
        KtAttribute::CustodianConformance { custodian_key, .. } => kept
            .iter()
            .any(|certificate| certificate.custodian_key == *custodian_key),
        _ => true,
    });
    if let Some(own) = own
        && entry.devices.iter().any(|listed| listed.device == device)
    {
        kept.push(own.certificate.statement.clone());
        kept.sort_by_key(|certificate| certificate.device);
        entry.attributes.push(own.attribute());
    }
    entry.custodian_keys = kept;
}

impl Endpoint {
    /// Certify `custodian_key` as this device's custodian at `class`, with the key it signs its
    /// statements with, the keys it rotated away from, which policies still name (§4.5), and the
    /// digest of the conformance statement it earns the class with. The
    /// next publication of the principal's KT entry carries it. Certifying what is already
    /// certified changes nothing.
    pub async fn certify_custodian(
        &self,
        custodian_key: X25519Public,
        statement_key: VerifyingKey,
        earlier: Vec<X25519Public>,
        class: CustodianClass,
        conformance: [u8; 32],
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            if crate::secret_audit::revoked(ctx.tx, ctx.principal()?, custodian_key, statement_key)?
            {
                return Err(rtk_types::Outcome::PolicyDenied.into());
            }
            for key in &earlier {
                crate::secret_audit::require_key(ctx, *key)?;
            }
            let last = own(ctx)?;
            if last.as_ref().is_some_and(|held| {
                held.statement_key == statement_key && held.earlier.contains(&custodian_key)
            }) {
                return Err(crate::SdkError::outcome_error(
                    rtk_types::Outcome::PolicyInputStale,
                ));
            }
            if last.is_some_and(|held| {
                held.conformance == conformance
                    && held.statement_key == statement_key
                    && held.earlier == earlier
                    && held.certificate.statement.custodian_key == custodian_key
                    && held.certificate.statement.custodian_class == class
                    // A certificate of a device key that was rotated since proves nothing now.
                    && held
                        .certificate
                        .verify(&ctx.inner.keys().signing().verifying_key())
                        .is_ok()
            }) {
                return Ok(());
            }
            let certificate = Signed::sign(
                CustodianKeyCertificate {
                    device: ctx.inner.device,
                    custodian_key,
                    custodian_class: class,
                    issued_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?;
            ctx.tx.put(
                kind::SINGLETON,
                OWN,
                &OwnCustodian {
                    certificate,
                    statement_key,
                    earlier,
                    conformance,
                    apart: None,
                },
            )
        })
        .await
    }

    /// Take on what this device's certified custodian states of the agents of its installation
    /// (§12.9, §25 B3), or that it states nothing. The next publication carries it.
    pub async fn state_agents_apart(
        &self,
        apart: Option<Signed<rtk_identity::AgentsApart>>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let Some(mut held) = own(ctx)? else {
                return Err(rtk_types::Outcome::PolicyInputStale.into());
            };
            if held.apart == apart {
                return Ok(());
            }
            if let Some(apart) = &apart {
                apart.verify(&held.statement_key)?;
            }
            held.apart = apart;
            ctx.tx.put(kind::SINGLETON, OWN, &held)
        })
        .await
    }

    /// This device's certificates of its custodian's present key and of the `next` one: what a
    /// custodian needs before it rotates to that key (§4.5). They publish nothing.
    pub async fn certify_rotation(
        &self,
        present: X25519Public,
        next: X25519Public,
        class: CustodianClass,
    ) -> Result<[Signed<CustodianKeyCertificate>; 2]> {
        self.run(move |ctx| {
            require_current(ctx)?;
            crate::secret_audit::require_key(ctx, present)?;
            crate::secret_audit::require_key(ctx, next)?;
            let certify = |custodian_key| {
                Signed::sign(
                    CustodianKeyCertificate {
                        device: ctx.inner.device,
                        custodian_key,
                        custodian_class: class,
                        issued_at: ctx.now,
                    },
                    ctx.inner.keys().signing(),
                )
            };
            Ok([certify(present)?, certify(next)?])
        })
        .await
    }

    /// Read back the current entry of this device's principal after certification (§25 F2).
    pub async fn custodian_in_log(&self, client: &crate::BrokerClient) -> Result<bool> {
        use rtk_broker::wire::{KtCurrent, KtRead};
        let principal = self.identity().await?.certificate.statement.principal;
        let current: KtCurrent = client
            .request(&KtRead { principal }, std::time::Duration::from_secs(20))
            .await?;
        match current.entry {
            Some(entry) => self.custodian_published(entry).await,
            None => Ok(false),
        }
    }

    /// Whether `entry`, the principal's current KT entry, publishes the custodian this device
    /// certified last, its class and its conformance digest.
    pub async fn custodian_published(&self, entry: KtEntry) -> Result<bool> {
        self.run(move |ctx| Ok(own(ctx)?.is_some_and(|own| own.published_in(&entry))))
            .await
    }
}
