//! The recipient's own contact list (PRD §17.6 `sender_alias`): what this person calls the
//! principals they know. It is this endpoint's own configuration. Nothing another principal sent
//! ever writes to it, and it is told to nobody but the platforms its owner opted in to.
use crate::{Endpoint, Result, SdkError, store::kind::CONTACT_ALIAS};
use rtk_types::{HasOutcome, Outcome, PrincipalId};
use std::collections::BTreeMap;

/// Aliases one endpoint keeps.
const MAX_CONTACTS: usize = 4096;

impl Endpoint {
    /// Call `principal` by `alias`, or by nothing any more.
    pub async fn set_contact_alias(
        &self,
        principal: PrincipalId,
        alias: Option<String>,
    ) -> Result<()> {
        if let Some(alias) = &alias {
            rtk_links::notify::check_alias(alias)
                .map_err(|error| SdkError::Outcome(error.outcome()))?;
        }
        self.run_changed(move |ctx| {
            let key = principal.as_bytes();
            let Some(alias) = alias else {
                return ctx.tx.delete(CONTACT_ALIAS, key);
            };
            if !ctx.tx.exists(CONTACT_ALIAS, key)?
                && ctx.tx.scan::<String>(CONTACT_ALIAS, &[])?.len() >= MAX_CONTACTS
            {
                return Err(Outcome::Overloaded.into());
            }
            ctx.tx.put(CONTACT_ALIAS, key, &alias)
        })
        .await
    }

    /// Every principal this endpoint has its own name for.
    pub async fn contact_aliases(&self) -> Result<BTreeMap<PrincipalId, String>> {
        self.run(|ctx| {
            ctx.tx
                .scan::<String>(CONTACT_ALIAS, &[])?
                .into_iter()
                .map(|(key, alias)| {
                    let principal = <[u8; 16]>::try_from(key.as_slice())
                        .map(PrincipalId::from_bytes)
                        .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
                    Ok((principal, alias))
                })
                .collect()
        })
        .await
    }
}
