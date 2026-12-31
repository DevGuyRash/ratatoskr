//! Moderator check of the broker MAC (§9.4). Only signed delivery metadata
//! crosses this boundary, including when the source has already burned.
use crate::{BrokerError, BrokerResult, Caller, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Signed, SignedAnnotation, SignedHeader, Statement};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use serde::{Deserialize, Serialize};

pub const CHECK: &str = "report.tag";

#[derive(Clone, Serialize, Deserialize)]
pub struct Query {
    pub header: SignedHeader,
    pub annotation: SignedAnnotation,
}
impl Statement for Query {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.report.tag.query", KeyClass::Device)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Check {
    pub annotation_digest: [u8; 32],
    pub valid: bool,
}
impl Statement for Check {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.report.tag.checked", KeyClass::Broker)
    }
}

pub(crate) async fn handle<P, J>(
    shared: &Shared<P, J>,
    caller: &Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let signed: Signed<Query> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?;
    if shared.caller_revoked(caller).await?
        || !crate::endpoint_feeds::is_member(shared, query.annotation.statement.space, caller)
            .await?
    {
        return Err(BrokerError::not_found());
    }
    let keys = shared.keys.clone();
    let state = shared.state_directory.clone();
    let annotation = query.annotation.clone();
    let signer = crate::space::run_compute(shared, move || {
        crate::cut::Cut::signer(&state, &keys, &annotation)
    })
    .await?;
    let checked = query.check(&signer, shared.keys.franking())?;
    let checked = Signed::sign(checked, shared.keys.signing())?;
    Ok(Frame {
        body: rtk_codec::to_vec(&checked)?,
        ..frame.clone()
    })
}

impl Query {
    /// Check only a previously authenticated delivery. Never issue a MAC on caller data.
    pub fn check(
        &self,
        signing: &rtk_crypto::VerifyingKey,
        franking: &rtk_crypto::BrokerFrankingKey,
    ) -> BrokerResult<Check> {
        let a = self.annotation.verify(signing)?;
        if a.space != self.header.statement.space || a.header_digest != self.header.digest()? {
            return Err(BrokerError::not_found());
        }
        Ok(Check {
            annotation_digest: rtk_crypto::sha256(&rtk_codec::to_vec(&self.annotation)?),
            valid: rtk_retention::report::check_tag(&self.header, &self.annotation, franking)
                .is_ok(),
        })
    }
}
