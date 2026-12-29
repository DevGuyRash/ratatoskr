//! §7.10, §9.2, §13.8. Keep the broker's signed observations apart from
//! the creator's source selection. Never infer decryption from redemption.
use super::{
    BrokerClient, Ctx, DECLARED, Declaration, Declared, IMPORTED, LinkId, Outcome, Result,
    SdkError, Signed, SpaceId, ledger_links, note_ended,
};
use rtk_broker::wire::{LinkDiagnostic, LinkDiagnosticRead};
use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject};
use rtk_types::HasOutcome;
use std::collections::BTreeSet;

const RECEIPTS: &str = "link-redemption-receipt";
const THROUGH: &str = "link-redemption-through";

impl BrokerClient {
    /// Refresh signed receipt history and return the latest page with the broker's counts.
    pub async fn link_observations(&self, space: SpaceId, link: LinkId) -> Result<LinkDiagnostic> {
        let key = [space.as_bytes().as_slice(), link.as_bytes()].concat();
        let mut after = self
            .endpoint
            .run(move |ctx| {
                let through: u32 = ctx.tx.get(THROUGH, &key)?.unwrap_or_default();
                // Include the latest receipt even on a repeated inspection.
                Ok(through.saturating_sub(1))
            })
            .await?;
        let mut end = None;
        loop {
            let page: LinkDiagnostic = self
                .request(
                    &LinkDiagnosticRead { space, link, after },
                    std::time::Duration::from_secs(30),
                )
                .await?;
            let total = u32::try_from(page.redemptions).map_err(|_| Outcome::Malformed)?;
            let target = *end.get_or_insert(total);
            if total < target
                || after > total
                || page.receipts.len() != (total - after).min(128) as usize
            {
                return Err(Outcome::Fenced.into());
            }
            let next = after + page.receipts.len() as u32;
            let page = self.endpoint.run(move |ctx| {
                let d: Declaration = rtk_codec::from_slice(&page.declaration)?;
                if (d.space, d.link) != (space, link) { return Err(Outcome::TargetMismatch.into()); }
                let sequencer = crate::sequencer::key(ctx, space)?;
                let key = [space.as_bytes().as_slice(), link.as_bytes()].concat();
                for (offset, signed) in page.receipts.iter().enumerate() {
                    let receipt = signed.verify(&sequencer)?;
                    if receipt.kind() != ReceiptKind::LinkRedeemed || receipt.issuer() != Issuer::Broker(rtk_proto::BrokerId::from_key(&sequencer))
                        || !matches!(receipt.subject(), ReceiptSubject::Link {link: id, ..} if *id == link) {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                    let number = after + offset as u32 + 1;
                    let index = [key.as_slice(), &number.to_be_bytes()].concat();
                    if let Some(old) = ctx.tx.get::<Signed<Receipt>>(RECEIPTS, &index)? && old != *signed {
                        return Err(Outcome::Fenced.into());
                    }
                    ctx.tx.put(RECEIPTS, &index, signed)?;
                }
                let through: u32 = ctx.tx.get(THROUGH, &key)?.unwrap_or_default();
                if next < through {return Err(Outcome::Fenced.into());}
                ctx.tx.put(THROUGH, &key, &next)?;
                // The broker confirms the ledger binding only. Source membership
                // still requires the authenticated sealed declaration.
                if d.level != rtk_types::LinkLevel::L0 {
                    let binding = [space.as_bytes().as_slice(), d.ledger.as_bytes()].concat();
                    let value = (d.ledger, link);
                    if let Some(old) = ctx.tx.get::<(rtk_proto::LedgerId, LinkId)>(IMPORTED, &binding)? && old != value {
                        return Err(Outcome::Fenced.into());
                    }
                    ctx.tx.put(IMPORTED, &binding, &value)?;
                }
                if page.revoked { note_ended(ctx, space, link)?; }
                Ok(page)
            }).await?;
            if next >= target {
                return Ok(page);
            }
            after = next;
        }
    }

    /// Read current observations even for links no longer in the live inventory.
    pub async fn refresh_disclosure_links(&self, space: SpaceId) -> Result<()> {
        let links = self
            .endpoint
            .run(move |ctx| {
                let mut links: BTreeSet<_> = ledger_links(ctx.tx, space)?
                    .bindings
                    .into_values()
                    .collect();
                for (key, d) in ctx.tx.scan::<Declared>(DECLARED, &[])? {
                    if d.space == space && d.level != rtk_types::LinkLevel::L0 {
                        links.insert(LinkId::from_bytes(
                            key.try_into()
                                .map_err(|_| crate::store::corrupt("declared link"))?,
                        ));
                    }
                }
                Ok(links)
            })
            .await?;
        let mut missing = None;
        for link in links {
            if let Err(error) = self.link_observations(space, link).await {
                missing.get_or_insert(error);
            }
        }
        missing.map_or(Ok(()), Err)
    }
}

pub(crate) fn observe(
    ctx: &Ctx<'_>,
    space: SpaceId,
    ledger: &mut rtk_labels::DisclosureLedger,
) -> Result<()> {
    let rows = ctx.tx.scan::<Signed<Receipt>>(RECEIPTS, space.as_bytes())?;
    if rows.is_empty() {
        return Ok(());
    }
    let key = crate::sequencer::key(ctx, space)?;
    for (_, receipt) in rows {
        match ledger.observe(receipt, &key) {
            Ok(()) => {}
            Err(e) if matches!(e.outcome(), Outcome::NotFound | Outcome::CasConflict) => {}
            Err(e) => return Err(SdkError::from(e.outcome())),
        }
    }
    Ok(())
}
