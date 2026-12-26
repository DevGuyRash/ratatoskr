//! An org's identity authority that goes on from an older copy of its endpoint (PRD §19, §4.1).
//!
//! What the authority decided since the copy was made is in the broker's journals, and it reads a
//! principal's journal before it acts for it. Two things are nowhere but in the lost state. Which
//! invitations were used or cancelled: every one that is still open here ends. And whom it enrolled:
//! the transparency log names them, and each one's own card brings the signed credential and
//! certificates that the authority needs to renew, publish or expel it.
use std::collections::BTreeSet;

use rtk_types::PrincipalId;

use crate::store::kind;
use crate::{BrokerClient, Endpoint, KtSource, Result};

/// The principals the log lists that this endpoint has not met since it was put back.
pub(crate) const UNMET: &str = "resumed-unmet-principal";

impl Endpoint {
    /// Go on from a copy of this endpoint. `logged` are the principals that the org's complete log
    /// lists. Returns how many of them this endpoint does not know yet; [`Self::meet_logged`]
    /// learns of them.
    pub async fn resume_from_copy(&self, logged: BTreeSet<PrincipalId>) -> Result<usize> {
        self.run_changed(move |ctx| {
            for ticket in [
                kind::ENROLLMENT_TICKET,
                kind::REISSUE_TICKET,
                kind::PENDING_REISSUE,
            ] {
                ctx.tx.delete_prefix(ticket, &[])?;
            }
            let mut unmet = 0;
            for principal in &logged {
                if crate::facts::load(ctx.tx, *principal)?.is_none() {
                    ctx.tx.put(UNMET, principal.as_bytes(), principal)?;
                    unmet += 1;
                }
            }
            Ok(unmet)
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
                self.run(move |ctx| ctx.tx.delete(UNMET, principal.as_bytes()))
                    .await
            };
            if let Err(error) = met.await {
                missing += 1;
                tracing::debug!(%principal, outcome = %rtk_types::HasOutcome::outcome(&error), "a member enrolled after the copy was made is not known yet");
            }
        }
        Ok(missing)
    }
}
