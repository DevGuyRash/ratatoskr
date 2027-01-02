//! An org's identity authority that goes on from an older copy of its endpoint (PRD §19, §4.1).
//!
//! What the authority decided since the copy was made is in the broker's journals, and it reads a
//! principal's journal before it acts for it. Two things are nowhere but in the lost state. Which
//! invitations were used or cancelled: every one that is still open here ends. And whom it enrolled:
//! the transparency log names them, and each one's own card brings the signed credential and
//! certificates that the authority needs to renew, publish or expel it.
use rtk_env::log::{Step, note};
use std::collections::BTreeMap;

use rtk_types::PrincipalId;

use crate::store::kind;
use crate::{BrokerClient, Endpoint, KtSource, Result};

/// The principals the log lists that this endpoint has not met since it was put back.
pub(crate) const UNMET: &str = "resumed-unmet-principal";

/// Members whose journal may have advanced since the copy or a committed removal.
pub(crate) const UNREAD: &str = "resumed-unread-journal";

impl Endpoint {
    /// Go on from a copy of this endpoint. `logged` maps every principal in the complete
    /// log to whether it still has a device. Return the number of active principals
    /// [`Self::meet_logged`] still needs to learn about.
    pub async fn resume_from_copy(&self, logged: BTreeMap<PrincipalId, bool>) -> Result<usize> {
        self.run_changed(move |ctx| {
            ctx.tx.delete_prefix(kind::ENROLLMENT_TICKET, &[])?;
            ctx.tx.delete_prefix(UNMET, &[])?;
            ctx.tx.delete_prefix(UNREAD, &[])?;
            let authority = ctx.identity()?.authority.key;
            let mut unmet = 0;
            for (principal, active) in &logged {
                // Unlike the list of cards to fetch, this evidence must outlive meeting a member.
                ctx.tx
                    .put(kind::LOGGED_AT_RESTORE, principal.as_bytes(), &true)?;
                if let Some(facts) = crate::facts::load(ctx.tx, *principal)? {
                    if facts.authority.key == authority {
                        ctx.tx.put(UNREAD, principal.as_bytes(), principal)?;
                    }
                } else if *active {
                    ctx.tx.put(UNMET, principal.as_bytes(), principal)?;
                    unmet += 1;
                }
            }
            crate::identity_ticket::resume_reissues(ctx)?;
            Ok(unmet)
        })
        .await
    }

    /// The broker accepted a removal. Even if the member never supplied a card,
    /// we now need its journal instead of waiting forever for that card.
    pub async fn expulsion_committed(&self, principal: PrincipalId) -> Result<()> {
        self.run(move |ctx| {
            ctx.tx.delete(UNMET, principal.as_bytes())?;
            ctx.tx.put(UNREAD, principal.as_bytes(), &principal)
        })
        .await
    }

    /// Journals to retry outside the normal publication round, which only
    /// visits principals with cards.
    pub async fn unread_without_cards(&self) -> Result<Vec<PrincipalId>> {
        self.run(|ctx| {
            let mut pending = Vec::new();
            for (_, principal) in ctx.tx.scan::<PrincipalId>(UNREAD, &[])? {
                if crate::facts::load(ctx.tx, principal)?.is_none() {
                    pending.push(principal);
                }
            }
            Ok(pending)
        })
        .await
    }

    /// Look for the cards of the principals [`Self::resume_from_copy`] did not know. A device leaves
    /// its card anew once it has a session with the broker that was put back, so whoever is still
    /// missing is looked for again at the next call. Returns how many are.
    pub async fn meet_logged(&self, client: &BrokerClient, source: &KtSource) -> Result<usize> {
        let unmet: Vec<PrincipalId> = self
            .run(|ctx| {
                let held = ctx.tx.scan(UNMET, &[])?;
                Ok(held.into_iter().map(|(_, principal)| principal).collect())
            })
            .await?;
        let mut missing = 0;
        for principal in unmet {
            let met = async {
                let proof =
                    crate::transparency::fetch_proof(&source.network, &source.broker, principal)
                        .await?;
                self.learn_principal(
                    client,
                    None,
                    rtk_kt::LookupIdentifier::Principal(principal),
                    proof,
                )
                .await?;
                self.run(move |ctx| {
                    ctx.tx.put(UNREAD, principal.as_bytes(), &principal)?;
                    ctx.tx.delete(UNMET, principal.as_bytes())
                })
                .await
            };
            if let Err(error) = met.await {
                missing += 1;
                note!(
                    Warn,
                    Step::Admission,
                    "a member enrolled after the copy was made is not known yet",
                    principal,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
        Ok(missing)
    }
}
