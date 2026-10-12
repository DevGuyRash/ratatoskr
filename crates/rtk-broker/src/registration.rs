//! Registration assembly (§17.3, §17.6, §19): declarations are sealed and sequenced by
//! an endpoint publisher; removals go through the independent authority journal.
use crate::{Authority, BrokerError, BrokerResult};
use rtk_proto::{AuthorityEvent, ControlPayload, RegistrationKind};
use rtk_types::{HasOutcome, MessageRef, Outcome, RegistrationId, SpaceId};
use std::future::Future;

/// The endpoint owning the registration publishes the declaration as an MLS control
/// message and waits for durable sequencing. The broker never receives this plaintext.
pub trait DeclarationPublisher: Send + Sync {
    fn publish(
        &self,
        space: SpaceId,
        declaration: &ControlPayload,
    ) -> impl Future<Output = BrokerResult<MessageRef>> + Send;
}

/// A journal whose liveness checks and removals are bound to one authorized registration.
/// The owning bridge/webhook service constructs the declaration payload; this publisher
/// seals it in the bound space without interpreting its service-specific fields. Construct
/// only after that service checks registrant identity, authority, policy and approval.
pub struct RegistrationJournal<P> {
    authority: Authority,
    space: SpaceId,
    registration: RegistrationId,
    kind: RegistrationKind,
    publisher: P,
}
impl<P: DeclarationPublisher> RegistrationJournal<P> {
    pub fn new(
        authority: Authority,
        space: SpaceId,
        registration: RegistrationId,
        kind: RegistrationKind,
        publisher: P,
    ) -> Self {
        Self {
            authority,
            space,
            registration,
            kind,
            publisher,
        }
    }
    pub async fn require_live(&self) -> BrokerResult<()> {
        if self
            .authority
            .registration_removed(self.space, self.registration)
            .await?
            .is_some()
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        Ok(())
    }
}
fn mapped(error: BrokerError) -> rtk_webhooks::Error {
    rtk_webhooks::Error::new(
        error.outcome(),
        "registration publication or authority journal",
    )
}
impl<P: DeclarationPublisher> rtk_webhooks::registration::RegistrationJournal
    for RegistrationJournal<P>
{
    async fn declare(&self, declaration: &ControlPayload) -> rtk_webhooks::Result<()> {
        self.require_live().await.map_err(mapped)?;
        let message = self
            .publisher
            .publish(self.space, declaration)
            .await
            .map_err(mapped)?;
        if message.space != self.space {
            return Err(rtk_webhooks::Error::new(
                Outcome::TargetMismatch,
                "declaration space",
            ));
        }
        self.require_live().await.map_err(mapped)
    }
    async fn remove(&self, event: &AuthorityEvent) -> rtk_webhooks::Result<()> {
        if event
            != &(AuthorityEvent::RegistrationRemoved {
                space: self.space,
                registration: self.registration,
                kind: self.kind,
            })
        {
            return Err(rtk_webhooks::Error::new(
                Outcome::PolicyDenied,
                "registration scope",
            ));
        }
        self.authority
            .remove_registration(self.space, self.registration, self.kind)
            .await
            .map_err(mapped)?;
        Ok(())
    }
}
