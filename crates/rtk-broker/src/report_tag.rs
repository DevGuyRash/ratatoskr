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
    let a = query.annotation.verify(&shared.keys.verifying_key())?;
    if a.space != query.header.statement.space
        || a.header_digest != query.header.digest()?
        || shared.caller_revoked(caller).await?
        || !crate::endpoint_feeds::is_member(shared, a.space, caller).await?
    {
        return Err(BrokerError::not_found());
    }
    let checked = Signed::sign(
        Check {
            annotation_digest: rtk_crypto::sha256(&rtk_codec::to_vec(&query.annotation)?),
            valid: rtk_retention::report::check_tag(
                &query.header,
                &query.annotation,
                shared.keys.franking(),
            )
            .is_ok(),
        },
        shared.keys.signing(),
    )?;
    Ok(Frame {
        body: rtk_codec::to_vec(&checked)?,
        ..frame.clone()
    })
}
