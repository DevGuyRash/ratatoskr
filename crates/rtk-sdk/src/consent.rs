//! The recipient's consent at this endpoint (§12.9): one way to evaluate this principal's
//! manifest (and its operator's F3 policy for an agent) for an action by a sender in a space,
//! with the facts the endpoint holds about both. Consent only narrows: it never adds a right.

use rtk_policy::ConsentResult;
use rtk_proto::{ConsentAction, ConsentManifest, Signed};
use rtk_types::{PrincipalId, ThreadId};

use crate::endpoint::Ctx;
use crate::error::{Result, SdkError};
use crate::facts;
use crate::space::SpaceRecord;
use crate::store::kind;

impl crate::Endpoint {
    /// Return this endpoint's published consent manifest as a device-signed public artifact.
    /// Private local policy is never returned for another principal.
    pub async fn consent_manifest(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<Signed<ConsentManifest>>> {
        self.run(move |ctx| {
            if principal != ctx.principal()? {
                return Err(SdkError::Outcome(rtk_types::Outcome::NotVisible));
            }
            let Some(manifest) = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
            else {
                return Ok(None);
            };
            Ok(Some(Signed::sign(manifest, ctx.inner.keys.signing())?))
        })
        .await
    }
}

/// The world a consent rule is matched against for `sender` acting in `record`'s space.
pub(crate) fn world(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: Option<ThreadId>,
) -> Result<rtk_policy::ConsentWorld> {
    let sender_org = facts::load(ctx.tx, sender)?.map(|f| f.credential.statement.org);
    Ok(rtk_policy::ConsentWorld {
        sender: Some(sender),
        sender_org,
        space: Some(record.space),
        thread,
        shared_space: true,
        sender_rights: record.policy.rights_of(sender),
        space_confidentiality: Some(record.policy.policy.confidentiality),
        ..Default::default()
    })
}

/// Evaluate `action` by `sender` in `record`'s space under this principal's consent.
pub(crate) fn decide(
    ctx: &Ctx<'_>,
    action: ConsentAction,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: Option<ThreadId>,
) -> Result<ConsentResult> {
    let world = world(ctx, record, sender, thread)?;
    evaluate(ctx, action, &world)
}

/// Evaluate `action` in `world` under this principal's consent.
pub(crate) fn evaluate(
    ctx: &Ctx<'_>,
    action: ConsentAction,
    world: &rtk_policy::ConsentWorld,
) -> Result<ConsentResult> {
    let identity = ctx.identity()?;
    let (manifest, policy) = crate::ops::consent_config(ctx.tx)?;
    Ok(rtk_policy::evaluate_private_consent(
        ctx.now,
        manifest.as_ref(),
        action,
        world,
        identity.credential.statement.kind,
        policy.as_ref(),
    ))
}
