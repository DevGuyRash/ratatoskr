//! The bridge endpoint (PRD §17.6: in mirror and relay-sealed modes a bridge is a member
//! endpoint in its own process and a declared plaintext recipient; §25 E3 ingest/mirror).
//!
//! A bridge accepts only an attachment that stands in the space's own state, names this bridge
//! endpoint, was confirmed on the approvers' own devices, and is live in the authority journal. It
//! carries nothing once any of its standing is gone ([`stands`]). On adoption it declares itself in
//! the plaintext inventory before any content crosses, binds its ingest signer to the attachment, and mirrors in both
//! directions under its own authority, never the attacher's and never a platform user's.
use crate::error::mapped;
use crate::identity::Identities;
use crate::platform::Milestones;
use crate::registration::{ATTACHMENT, Attachment, Declaration, Local, Registration};
use crate::store::{BridgeStore, get, key, put};
use crate::{Error, Platform, Result};
use rtk_crypto::SigningKey;
use rtk_env::log::{Step, note};
use rtk_proto::{AuthorityEvent, RegistrationKind};
use rtk_sdk::{BrokerClient, Endpoint, IngestRoute};
use rtk_types::{Outcome, PrincipalId, RegistrationId, Seq, SpaceId, Timestamp};
use rtk_webhooks::workers::Workers;
use std::{sync::Arc, time::Duration};

pub(crate) const WAIT: Duration = Duration::from_secs(30);

/// Everything a bridge process holds besides its endpoint: where it mirrors and with what
/// custody, never a credential value.
pub struct Provision {
    pub platform: Platform,
    pub local: Local,
    /// GitHub mirrors only into private repositories (PRD §17.6, E3): the operator attests
    /// the repository's visibility in its provisioning, and the attachment is refused otherwise.
    pub private_repository: bool,
}

/// The daemon owns the sessions and their maintenance for the life of the endpoint.
pub type PairSessions =
    Arc<tokio::sync::Mutex<std::collections::BTreeMap<SpaceId, Arc<BrokerClient>>>>;

pub struct Bridge<T> {
    pairs: Option<PairSessions>,
    pub(crate) endpoint: Endpoint,
    pub(crate) client: Arc<BrokerClient>,
    pub(crate) store: BridgeStore,
    pub(crate) carrier: SpaceId,
    pub(crate) provision: Provision,
    pub(crate) transport: T,
    pub(crate) workers: Workers,
    pub(crate) clock: Arc<dyn rtk_env::Clock>,
    pub(crate) signer: Arc<SigningKey>,
    pub(crate) milestones: Milestones,
    /// Where a fresh key-transparency lookup of an attacher is read when the one held cannot
    /// decide its relay-sealed key (§4.11, §17.6).
    pub(crate) kt: Option<rtk_sdk::KtSource>,
    /// Where a provider that takes no files fetches them from this bridge.
    pub(crate) media: Option<String>,
    /// What people call the workspace, where that is not its ID.
    pub(crate) workspace: Option<String>,
}

/// What serving one space's admission handoffs did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Handoffs {
    /// Registrations whose invitation this bridge answered with its consent.
    pub answered: Vec<RegistrationId>,
    /// This bridge joined the space.
    pub joined: bool,
}

/// The reasons already said for each invitation or Welcome that waits, by registration and digest.
type Refusals = std::collections::BTreeMap<RegistrationId, ([u8; 32], Vec<String>)>;

/// What an attachment scan decided about one declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Adoption {
    Adopted(RegistrationId),
    /// Refused for good; the declaration will not be reconsidered.
    Rejected(RegistrationId, Outcome),
}

impl<T> Bridge<T> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        endpoint: Endpoint,
        client: Arc<BrokerClient>,
        store: BridgeStore,
        carrier: SpaceId,
        provision: Provision,
        transport: T,
        workers: Workers,
        clock: Arc<dyn rtk_env::Clock>,
        signer: Arc<SigningKey>,
        milestones: Milestones,
    ) -> Self {
        let store = store.for_endpoint(&endpoint);
        Self {
            pairs: None,
            endpoint,
            client,
            store,
            carrier,
            provision,
            transport,
            workers,
            clock,
            signer,
            milestones,
            kt: None,
            media: None,
            workspace: None,
        }
    }
    /// Supply the daemon's space-scoped sessions. Carrier work always stays on home.
    pub fn with_pair_sessions(mut self, pairs: PairSessions) -> Self {
        self.pairs = Some(pairs);
        self
    }

    pub(crate) async fn client_for(&self, space: SpaceId) -> Result<Arc<BrokerClient>> {
        if self
            .endpoint
            .pair_service(space)
            .await
            .map_err(mapped)?
            .is_none()
        {
            return Ok(self.client.clone());
        }
        let pairs = self
            .pairs
            .as_ref()
            .ok_or(Error(Outcome::TargetUnavailable))?;
        // The endpoint just created this space. Its change wakes the daemon
        // that starts the session. Never fall back to sending it over home.
        tokio::time::timeout(WAIT, async {
            loop {
                let active = pairs.lock().await.get(&space).cloned();
                if let Some(client) = active {
                    client.connected(WAIT).await.map_err(mapped)?;
                    return Ok(client);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| Error(Outcome::TargetUnavailable))?
    }
    /// Read attachers' key-transparency lookups from `kt` when the ones held are stale.
    pub fn with_kt(mut self, kt: Option<rtk_sdk::KtSource>) -> Self {
        self.kt = kt;
        self
    }
    /// Name the workspace as people know it, beside its ID.
    pub fn with_workspace_name(mut self, name: Option<String>) -> Self {
        self.workspace = name;
        self
    }
    /// `destination` under the name of the workspace, repository, mailbox or number that content
    /// really reaches (PRD §17.6 "content here reaches Slack workspace ⟨name⟩"). Whoever attaches a
    /// bridge knows its platform alone; the bridge knows the rest.
    fn in_workspace(
        &self,
        mut destination: rtk_labels::inventory::Destination,
    ) -> Result<rtk_labels::inventory::Destination> {
        let id = &self.provision.local.namespace;
        destination.name = match &self.workspace {
            Some(name) if name != id => format!("{name} ({id})"),
            _ => id.clone(),
        };
        destination.id = destination.expected_id().map_err(mapped)?;
        Ok(destination)
    }
    pub fn identities(&self) -> Identities {
        Identities::new(self.store.clone()).at(&self.endpoint)
    }
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    /// The ingest handoff for one adopted attachment.
    pub fn ingest(&self, registration: RegistrationId) -> crate::ingest::Ingest {
        crate::ingest::Ingest {
            store: self.store.clone(),
            identities: self.identities(),
            registration,
            signer: self.signer.clone(),
        }
    }
    pub async fn registration(&self, id: RegistrationId) -> Result<Registration> {
        Ok(Registration::open(self.store.clone(), id)
            .await?
            .for_endpoint(&self.endpoint))
    }
    pub(crate) async fn principal(&self) -> Result<PrincipalId> {
        Ok(self
            .endpoint
            .identity()
            .await
            .map_err(mapped)?
            .certificate
            .statement
            .principal)
    }
    /// Whether the principal an account is linked to has a device of their own to decide on.
    pub(crate) async fn can_decide(&self, link: &crate::identity::LinkedAccount) -> Result<bool> {
        self.endpoint
            .has_confirming_device(link.principal)
            .await
            .map_err(mapped)
    }

    /// Attachments this bridge holds, including ended ones with outstanding deletion watches.
    pub async fn attachments(&self) -> Result<Vec<RegistrationId>> {
        self.store.attachments().await
    }
    pub(crate) async fn remember(&self, id: RegistrationId) -> Result<()> {
        self.store
            .transaction(move |tx| {
                let k = key("bridge-attachments", &())?;
                let mut all: Vec<RegistrationId> = get(tx, &k)?.unwrap_or_default();
                if !all.contains(&id) {
                    all.push(id);
                }
                put(tx, &k, &all)
            })
            .await
    }

    /// Scan every space this bridge belongs to for new attachment declarations. Transient
    /// faults (the broker, a stale authority input) leave the declaration for the next scan;
    /// definitive refusals are recorded and never retried.
    pub async fn adopt(&self) -> Result<Vec<Adoption>> {
        let me = self
            .endpoint
            .identity()
            .await
            .map_err(mapped)?
            .certificate
            .statement
            .principal;
        // An adoption that stopped short is finished before anything new is read: it must
        // never be stranded between its registration and its inventory declaration.
        let mut report = self.resume_pending().await;
        for space in self.endpoint.spaces().await.map_err(mapped)? {
            let cursor_key = key("bridge-scan", &space)?;
            let mut cursor = self
                .store
                .get::<Seq>(cursor_key.clone())
                .await?
                .unwrap_or(Seq(0));
            let records = self
                .endpoint
                .control_records(space, ATTACHMENT.into(), cursor, 32)
                .await
                .map_err(mapped)?;
            for record in records {
                if let Ok(attachment) = rtk_codec::from_slice::<Attachment>(&record.body) {
                    let registration = attachment.declaration.registration;
                    match self.consider(me, space, &record, attachment).await {
                        Ok(Some(verdict)) => report.push(verdict),
                        Ok(None) => {}
                        // Leave the cursor before this declaration: it is retried.
                        Err(error) if transient(&error.0) => {
                            self.report_wait(space, registration, error.0).await?;
                            break;
                        }
                        Err(error) => {
                            note!(
                                Refused,
                                Step::Bridge,
                                "attachment declaration refused and passed over",
                                space,
                                registration,
                                outcome = error.0
                            );
                        }
                    }
                }
                cursor = record.message.seq;
                self.store.put(cursor_key.clone(), cursor).await?;
            }
        }
        Ok(report)
    }

    /// Only the first unfinished announcement in each space can hold up its scan.
    async fn report_wait(
        &self,
        space: SpaceId,
        registration: RegistrationId,
        outcome: Outcome,
    ) -> Result<()> {
        let reason = (registration, outcome.to_string());
        let changed = self
            .store
            .transaction(move |tx| {
                let k = key("bridge-scan-wait", &space)?;
                if get::<(RegistrationId, String)>(tx, &k)?.as_ref() == Some(&reason) {
                    return Ok(false);
                }
                put(tx, &k, &reason)?;
                Ok(true)
            })
            .await?;
        if changed {
            note!(
                Warn,
                Step::Bridge,
                "attachment scan stops at this declaration until it can be read",
                space,
                registration,
                outcome
            );
        }
        Ok(())
    }

    async fn consider(
        &self,
        me: PrincipalId,
        space: SpaceId,
        record: &rtk_sdk::ControlRecord,
        attachment: Attachment,
    ) -> Result<Option<Adoption>> {
        let Attachment {
            declaration,
            bridge: _,
            approved,
        } = attachment;
        let id = declaration.registration;
        // Whether this announcement attached anything, and whether that still stands, every member
        // reads in the space's state. One that attached nothing, or another bridge, is passed over.
        let held = self
            .endpoint
            .bridge_attachments(space)
            .await
            .map_err(mapped)?
            .into_iter()
            .find(|held| {
                held.attachment.registration == id
                    && held.begun == record.message.seq
                    && held.attachment.bridge == me
            });
        let (Some(held), Some(approved)) = (held, approved) else {
            return Ok(None);
        };
        let refuse = |outcome| Ok(Some(Adoption::Rejected(id, outcome)));
        if self.provision.platform.name() != held.attachment.platform {
            return refuse(Outcome::PolicyDenied);
        }
        // Adoption is a resumable transition: a registration this bridge already persisted is
        // remembered if a crash lost that, and its readiness is finished by the pending pass.
        match Registration::open(self.store.clone(), id).await {
            Ok(_) => {
                retry(self.remember(id).await)?;
                return Ok(None);
            }
            Err(Error(Outcome::NotFound)) => {}
            Err(_) => return Err(Outcome::JournalUnavailable.into()),
        }
        let now = self.clock.now();
        let attacher = (held.attachment.attacher, held.device);
        match journal_ended(&self.client, space, id, attacher).await {
            Ok(false) => {}
            Ok(true) | Err(Error(Outcome::NotFound)) => return refuse(Outcome::PolicyDenied),
            Err(error) => return Err(error),
        }
        if matches!(self.provision.platform, Platform::Github) && !self.provision.private_repository
        {
            return refuse(Outcome::PolicyDenied);
        }
        // Leave the scan cursor before the announcement if the journal cannot be read yet.
        self.endpoint
            .sync_bridge_approvers(&self.client, space, &approved.approval)
            .await
            .map_err(|_| Error(Outcome::JournalUnavailable))?;
        // The members agree on who approved this and that it was enough. Whether a human of each
        // approver confirmed it on a device of theirs is judged here, from the approvals: the
        // attacher's word that they did is not enough (PRD §17.6, §6.9).
        match self
            .endpoint
            .verify_bridge_approval(
                space,
                &held.attachment,
                &approved.approval,
                record.delivered_at,
            )
            .await
        {
            Ok(()) => {}
            Err(error) => {
                let outcome = rtk_types::HasOutcome::outcome(&error);
                return if transient(&outcome) {
                    Err(Error(outcome))
                } else {
                    refuse(outcome)
                };
            }
        }
        // One conversation is mirrored into one space at a time.
        for existing in self.attachments().await? {
            let registration = retry(self.registration(existing).await)?;
            if registration.config().space == space
                || retry(registration.is_pair().await)?
                || retry(registration.ended(now).await)?
            {
                continue;
            }
            retry(self.sync(&registration).await)?;
            if !retry(registration.ended(now).await)? {
                note!(
                    Refused,
                    Step::Bridge,
                    "another space still owns this platform conversation; attach again after it ends",
                    space,
                    registration = id
                );
                return refuse(Outcome::PolicyDenied);
            }
        }
        // Relay-sealed mail needs the attacher's certificate; it is checked against the
        // attacher's live binding on every pass, not here.
        if declaration_mode_relay(&declaration) {
            let Some(certificate) = approved.relay_certificate.as_ref() else {
                return refuse(Outcome::PolicyDenied);
            };
            self.store
                .put(key("relay-certificate", &id)?, certificate.clone())
                .await?;
        }
        // The grant is kept before the registration exists, so a registration is never without it.
        self.store
            .put(key("standing-grant", &id)?, approved.reach_bound)
            .await?;
        retry(self.store.put(key("mirror-begun", &id)?, held.begun).await)?;
        self.store.put(key("adopted-at", &id)?, now).await?;
        let registration = match Registration::adopt(
            &declaration,
            self.provision.platform,
            self.provision.local.clone(),
            &self.milestones,
            self.store.clone(),
            now,
        )
        .await
        {
            Ok(registration) => registration,
            Err(error) if transient(&error.0) => return Err(error),
            Err(error) => return refuse(error.0),
        };
        // From here the registration is persisted, so nothing below may drop the declaration:
        // a fault is retried by a later scan or finished by the pending pass.
        retry(boundary("bridge.adopt.registered"))?;
        retry(self.remember(id).await)?;
        retry(boundary("bridge.adopt.remembered"))?;
        match self
            .make_ready(&registration, declaration.destination.clone())
            .await
        {
            Ok(()) => Ok(Some(Adoption::Adopted(id))),
            Err(error) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "attachment adopted but not ready; retried next pass",
                    space,
                    registration = id,
                    outcome = error.0
                );
                Ok(None)
            }
        }
    }

    /// Finish the adoption of every attachment this bridge holds that is not yet ready: route
    /// bound, plaintext destination declared and accepted. A fault in one is logged and never
    /// stops another, the scan or the daemon.
    async fn resume_pending(&self) -> Vec<Adoption> {
        let mut finished = Vec::new();
        let held = match self.attachments().await {
            Ok(held) => held,
            Err(error) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "held attachments not readable; none is finished this pass",
                    outcome = error.0
                );
                return finished;
            }
        };
        let now = self.clock.now();
        for id in held {
            let registration = match Registration::open(self.store.clone(), id).await {
                Ok(registration) => registration,
                Err(error) => {
                    note!(
                        Warn,
                        Step::Bridge,
                        "held attachment cannot be opened",
                        registration = id,
                        outcome = error.0
                    );
                    continue;
                }
            };
            if !registration.is_live(now).await || self.ready(id).await.unwrap_or(true) {
                continue;
            }
            let Ok(destination) = registration.destination() else {
                continue;
            };
            match self.make_ready(&registration, destination).await {
                Ok(()) => finished.push(Adoption::Adopted(id)),
                Err(error) => {
                    note!(
                        Warn,
                        Step::Bridge,
                        "held attachment still not ready; retried next pass",
                        registration = id,
                        outcome = error.0
                    );
                }
            }
        }
        finished
    }

    /// Bind the ingest signer and declare this bridge as a plaintext recipient. Nothing is
    /// mirrored until the declaration is sequenced (PRD §4.3 pre-send rule, §7.5).
    pub(crate) async fn make_ready(
        &self,
        registration: &Registration,
        destination: rtk_labels::inventory::Destination,
    ) -> Result<()> {
        let config = registration.config();
        let destination = self.in_workspace(destination)?;
        let info = self
            .endpoint
            .space_info(config.space)
            .await
            .map_err(mapped)?;
        self.endpoint
            .register_bridge_route(IngestRoute {
                registration: config.id,
                space: config.space,
                thread: info.main_thread,
                verifier: self.signer.verifying_key(),
                source: format!("{}/{}", config.platform.name(), config.namespace),
                host_operated: matches!(
                    config.placement,
                    rtk_labels::inventory::Placement::Service {
                        operator: None,
                        infrastructure: None
                    }
                ),
            })
            .await
            .map_err(mapped)?;
        boundary("bridge.ready.routed")?;
        let outbox = self
            .endpoint
            .publish_bridge_destination(config.space, destination, false)
            .await
            .map_err(mapped)?;
        boundary("bridge.ready.queued")?;
        self.client
            .wait_accepted(outbox, WAIT)
            .await
            .map_err(mapped)?;
        boundary("bridge.ready.accepted")?;
        self.reconcile(registration, true).await.map(|_| ())
    }

    /// Whether this bridge may act for `registration` now: it is live, declared to the space, and
    /// whoever attached it still may attach one. An attachment ends with the right it came from
    /// (PRD §4.7).
    pub async fn serving(&self, registration: &Registration) -> bool {
        let config = registration.config();
        registration.is_live(self.clock.now()).await
            && self.ready(config.id).await.unwrap_or(false)
            && self
                .endpoint
                .authority_view(config.space, config.registrant)
                .await
                .is_ok_and(|view| {
                    view.rights
                        .iter()
                        .any(|right| right.as_str() == "bridge:attach")
                })
    }
    pub(crate) async fn ready(&self, id: RegistrationId) -> Result<bool> {
        Ok(self
            .store
            .get::<bool>(key("bridge-ready", &id)?)
            .await?
            .unwrap_or(false))
    }

    /// Before anything is served: whether the attachment still stands. One that does not is removed
    /// here before any queued post can proceed. The plaintext inventory goes on naming this bridge:
    /// it can read the space until it is out ([`Self::leave_where_ended`]). While that cannot be
    /// decided, the error keeps the pass from serving anything.
    pub async fn sync(&self, registration: &Registration) -> Result<()> {
        if stands(&self.endpoint, &self.client, registration).await? {
            return Ok(());
        }
        let config = registration.config();
        registration
            .apply_authority(&AuthorityEvent::RegistrationRemoved {
                space: config.space,
                registration: config.id,
                kind: RegistrationKind::Bridge,
            })
            .await?;
        Ok(())
    }

    /// Leave `space` once the attachment that let this bridge in ended (PRD §17.6): it has nothing to
    /// do there and still holds the keys. Any member's device then takes it out. Returns whether it is
    /// leaving. An attachment that ended before the space heard of it is known to the authority
    /// journal alone. That is the server's word: one that lies can make a bridge leave before it was
    /// announced, as it can keep it out by not handing it the Welcome.
    pub async fn leave_where_ended(&self, space: SpaceId) -> Result<bool> {
        match self.endpoint.space_info(space).await {
            Ok(info) if info.state == rtk_sdk::SpaceState::Active => {}
            _ => return Ok(false),
        }
        let me = self.endpoint.identity().await.map_err(mapped)?;
        let me = me.certificate.statement.principal;
        let departures = self.endpoint.departures(space).await.map_err(mapped)?;
        let mut over = departures.iter().any(|departure| {
            departure.principal == me
                && departure.reason == rtk_sdk::DepartureReason::AttachmentEnded
        });
        if !over {
            let brought = self.endpoint.let_in_by(space).await.map_err(mapped)?;
            let held = self.endpoint.bridge_attachments(space).await;
            let stands = held.map_err(mapped)?;
            over = match brought {
                Some(id) if !stands.iter().any(|row| row.attachment.bridge == me) => {
                    self.journal_removed(space, id).await?
                }
                _ => false,
            };
        }
        if over {
            let leaving = self.endpoint.request_space_leave(space).await;
            leaving.map_err(mapped)?;
            self.client.flush();
        }
        Ok(over)
    }

    async fn journal_removed(&self, space: SpaceId, id: RegistrationId) -> Result<bool> {
        let read = rtk_broker::wire::BridgeGet {
            space,
            registration: id,
            // Whether the attacher's device was revoked is not asked here.
            device: self.endpoint.device(),
        };
        let status: rtk_broker::wire::BridgeStatus =
            self.client.request(&read, WAIT).await.map_err(mapped)?;
        Ok(status.removed)
    }

    /// Serve the admission handoffs of `space`, a space this bridge's operator serves: answer
    /// each waiting invitation with the bridge's own signed consent (PRD §4.1 join consent,
    /// §4.3), and join the space once the attacher has admitted it. The bridge's manifest
    /// decides; an invitation it declines is left unanswered. An invitation or a Welcome that
    /// fails never holds up the others: a fault that may clear is returned after the pass.
    pub async fn serve_handoffs(&self, served: &crate::service::Served) -> Result<Handoffs> {
        let space = served.id;
        let read = rtk_broker::wire::BridgeHandoffRead { space };
        let handoffs: rtk_broker::wire::BridgeHandoffs =
            match self.client.request(&read, WAIT).await.map_err(mapped) {
                // A nonmember gets this where nothing waits for it, and also while the scan for its
                // invitations is undecided (§13.9).
                Err(crate::Error(Outcome::NotFound)) => {
                    self.nothing_listed(space).await?;
                    return Ok(Handoffs::default());
                }
                handoffs => handoffs?,
            };
        if self
            .store
            .get::<Timestamp>(key(UNLISTED, &space)?)
            .await?
            .is_some()
        {
            self.store.delete(key(UNLISTED, &space)?).await?;
        }
        let mut report = Handoffs::default();
        let mut waits = None;
        let listed = handoffs.invitations.iter().chain(&handoffs.welcomes);
        self.forget_refusals(space, listed.map(|(id, _)| *id).collect())
            .await?;
        // A bridge that is in the space needs no invitation: whoever attaches it finds it there. One that
        // is on its way out answers when it is out.
        let inside = async || {
            let info = self.endpoint.space_info(space).await;
            info.is_ok_and(|info| info.state != rtk_sdk::SpaceState::Removed)
        };
        let invitations = if inside().await {
            Vec::new()
        } else {
            handoffs.invitations
        };
        // A question to the bridge's controller ends with the invitation it is about.
        let waiting = invitations.iter().filter_map(|(_, bytes)| {
            match rtk_codec::from_slice(bytes).ok()? {
                rtk_sdk::JoinHandoff::Invitation(invitation, _) => Some(invitation),
                _ => None,
            }
        });
        self.endpoint
            .keep_named_questions(space, waiting.collect())
            .await
            .map_err(mapped)?;
        for (registration, bytes) in invitations {
            if let Ok(rtk_sdk::JoinHandoff::Invitation(invitation, _)) =
                rtk_codec::from_slice(&bytes)
                && invitation.statement.policy.creator != served.creator
            {
                self.tell_refusal(space, registration, &bytes, Refusal::Creator)
                    .await?;
                continue;
            }
            match self.answer(space, registration, &bytes).await {
                Ok(()) => report.answered.push(registration),
                Err(error) => {
                    self.tell_refusal(space, registration, &bytes, Refusal::Of(&error.0))
                        .await?;
                    if transient(&error.0) {
                        waits.get_or_insert(error);
                    }
                }
            }
        }
        // An attachment that failed while this bridge was off left its Welcome. The bridge was let in
        // again since, so only the last Welcome leads to where the space is.
        let mut last: Option<(RegistrationId, Vec<u8>, rtk_sdk::Welcome)> = None;
        for (registration, bytes) in handoffs.welcomes {
            let Ok(welcome) = rtk_codec::from_slice::<rtk_sdk::Welcome>(&bytes) else {
                self.tell_refusal(
                    space,
                    registration,
                    &bytes,
                    Refusal::Of(&Outcome::Malformed),
                )
                .await?;
                continue;
            };
            let seq = welcome.commit.statement.seq;
            if last
                .as_ref()
                .is_none_or(|(_, _, held)| held.commit.statement.seq < seq)
            {
                last = Some((registration, bytes.into_vec(), welcome));
            }
        }
        let brought: Option<RegistrationId> = self.store.get(key("joined-by", &space)?).await?;
        // A welcome is applied once: a bridge that is already in the space has it, and one that
        // was taken out again waits for the next.
        if let Some((registration, bytes, welcome)) = last
            && brought != Some(registration)
            && !inside().await
        {
            // The invitation it answers may be older than what the operator names now.
            if welcome.invitation.statement.policy.creator != served.creator {
                self.tell_refusal(space, registration, &bytes, Refusal::Creator)
                    .await?;
            } else if let Err(error) = self.accept_welcome(space, welcome).await {
                self.tell_refusal(space, registration, &bytes, Refusal::Of(&error.0))
                    .await?;
                if transient(&error.0) {
                    waits.get_or_insert(error);
                }
            } else {
                report.joined = true;
                let joined_by = key("joined-by", &space)?;
                self.store.put(joined_by, registration).await?;
                let me = self.endpoint.identity().await.map_err(mapped)?;
                let me = me.certificate.statement.principal;
                let noted = self.endpoint.note_let_in(space, registration, me).await;
                noted.map_err(mapped)?;
            }
        }
        waits.map_or(Ok(report), Err)
    }

    /// The broker lists nothing for this bridge in `space`. No scan stays undecided for
    /// [`WITHDRAWN_AFTER`], so by then whoever invited it took that back, and nobody is asked about it.
    async fn nothing_listed(&self, space: SpaceId) -> Result<()> {
        let now = self.clock.now();
        let since = key(UNLISTED, &space)?;
        match self.store.get::<Timestamp>(since.clone()).await? {
            None => self.store.put(since, now).await,
            Some(at) if now < at.saturating_add(WITHDRAWN_AFTER) => Ok(()),
            Some(_) => {
                let withdrawn = self.endpoint.keep_named_questions(space, Vec::new());
                withdrawn.await.map_err(mapped)
            }
        }
    }

    /// Say why this bridge does not join a space it was invited to: to whoever attached it the
    /// attachment looks made. Every round finds the invitation or the Welcome in `handed` again, so
    /// each reason is said once.
    async fn tell_refusal(
        &self,
        space: SpaceId,
        registration: RegistrationId,
        handed: &[u8],
        refusal: Refusal<'_>,
    ) -> Result<()> {
        let digest = rtk_crypto::sha256(handed);
        let (outcome, reason) = match refusal {
            Refusal::Creator => (&Outcome::PolicyDenied, "another creator".to_owned()),
            Refusal::Of(outcome) => (outcome, outcome.to_string()),
        };
        let said = reason.clone();
        let anew = self
            .store
            .transaction(move |tx| {
                let k = key("handoff-refusals", &space)?;
                let mut told: Refusals = get(tx, &k)?.unwrap_or_default();
                let held = told.entry(registration).or_default();
                if held.0 != digest {
                    *held = (digest, Vec::new());
                }
                if held.1.contains(&said) {
                    return Ok(false);
                }
                held.1.push(said);
                put(tx, &k, &told)?;
                Ok(true)
            })
            .await?;
        if anew && matches!(refusal, Refusal::Creator) {
            note!(
                Refused,
                Step::Bridge,
                "this bridge was attached to a space and does not join it: `spaces` in bridge.toml names another creator than the one who signed that space's policy; ask the space's creator for both IDs",
                space,
                registration,
                outcome
            );
        } else if anew && *outcome == Outcome::Malformed {
            note!(
                Refused,
                Step::Bridge,
                "this bridge was attached to a space and has not joined it: what was left for it cannot be read here, as when the daemon of whoever attached it or this service runs an older version; update both, then attach the bridge again",
                space,
                registration,
                outcome
            );
        } else if anew {
            note!(
                Refused,
                Step::Bridge,
                "this bridge was attached to a space and has not joined it",
                space,
                registration,
                outcome
            );
        }
        Ok(())
    }

    /// Forget what was said of attachments that no longer wait in `space`.
    async fn forget_refusals(
        &self,
        space: SpaceId,
        waiting: std::collections::BTreeSet<RegistrationId>,
    ) -> Result<()> {
        self.store
            .transaction(move |tx| {
                let k = key("handoff-refusals", &space)?;
                let Some(mut told) = get::<Refusals>(tx, &k)? else {
                    return Ok(());
                };
                let held = told.len();
                told.retain(|registration, _| waiting.contains(registration));
                if told.len() == held {
                    return Ok(());
                }
                put(tx, &k, &told)
            })
            .await
    }

    /// Prepare what a space is told of this bridge before it is let in (PRD §3.4 path 4): who
    /// operates it, as its own certificate says, and where it posts. A service that says neither
    /// counts as the host's, and a host-confidential space refuses it. Once it is attached, what it
    /// declares is the destination the space approved ([`Self::make_ready`]).
    async fn declare_operator(&self, space: SpaceId) -> Result<()> {
        use rtk_labels::inventory::{
            Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
        };
        let certificate = self
            .endpoint
            .identity()
            .await
            .map_err(mapped)?
            .certificate
            .statement;
        let rtk_types::KeyCustody::OperatedBy(operator) = certificate.key_custody else {
            return Ok(());
        };
        let destination = self.in_workspace(Destination {
            id: DestinationId([0; 16]),
            name: self.provision.platform.display_name().into(),
            kind: DestinationKind::Bridge {
                platform: self.provision.platform.name().into(),
                mode: rtk_proto::BridgeMode::Mirror,
            },
            placement: Placement::Service {
                operator: Some(operator),
                // Not in the bridge's own configuration, so it does not claim to know it.
                infrastructure: None,
            },
        })?;
        self.endpoint
            .prepare_join_egress(EgressDeclaration {
                space,
                member: certificate.principal,
                device: certificate.device,
                // The endpoint signs it for the generation that the invitation names.
                policy_generation: rtk_types::Generation(0),
                issued_at: self.endpoint.now(),
                refresh_interval: rtk_types::DurationMs::from_days(1),
                destinations: vec![destination],
                persists_plaintext_to_disk: true,
                user_backup: false,
                backup_includes_custodian_keys: false,
                unmediated_paths: Vec::new(),
                unknown_paths: Vec::new(),
            })
            .await
            .map_err(mapped)
    }

    /// Answer the invitation to `space` in `bytes` with the signed consent the attacher admits under
    /// (PRD §4.1 join consent), and leave the answer at the broker.
    async fn answer(
        &self,
        space: SpaceId,
        registration: RegistrationId,
        bytes: &[u8],
    ) -> Result<()> {
        self.declare_operator(space).await?;
        let handoff = rtk_codec::from_slice(bytes).map_err(crate::error::malformed)?;
        let kt = self.kt.as_ref();
        let card = self.endpoint.own_card(kt).await.map_err(mapped)?;
        let considered = self.endpoint.consider_handoff(kt, space, handoff).await;
        let offer = match considered.map_err(mapped)? {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            rtk_sdk::JoinDecision::Held { .. } => return Err(Outcome::CeremonyRequired.into()),
            rtk_sdk::JoinDecision::Declined => {
                return Err(Outcome::DeclinedByRecipientPolicy.into());
            }
        };
        let answer = crate::attach::Answer { offer, card };
        let submit = rtk_broker::wire::BridgeHandoffSubmit {
            space,
            registration,
            invitation: None,
            offer: Some(rtk_codec::to_vec(&answer).map_err(crate::error::malformed)?),
            welcome: None,
            recipient: None,
        };
        let _: rtk_broker::wire::Accepted =
            self.client.request(&submit, WAIT).await.map_err(mapped)?;
        Ok(())
    }

    /// Join `space`, a space this bridge's operator serves, by the Welcome its attacher left.
    async fn accept_welcome(&self, space: SpaceId, welcome: rtk_sdk::Welcome) -> Result<SpaceId> {
        self.endpoint
            .meet_members(&welcome, &*self.client, self.kt.as_ref())
            .await
            .map_err(mapped)?;
        self.endpoint
            .accept_handoff(space, welcome)
            .await
            .map_err(mapped)
    }
}

/// When the broker began to list nothing for this bridge in a space.
const UNLISTED: &str = "handoffs-unlisted";
/// How long the broker lists nothing before an invitation counts as withdrawn.
const WITHDRAWN_AFTER: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(1);

/// Why a bridge does not join a space it was attached to.
#[derive(Clone, Copy)]
enum Refusal<'a> {
    /// Another principal signed the space's policy than the operator names.
    Creator,
    Of(&'a Outcome),
}

/// Whether the declaration attaches relay-sealed mail.
fn declaration_mode_relay(declaration: &Declaration) -> bool {
    matches!(
        &declaration.destination.kind,
        rtk_labels::inventory::DestinationKind::Bridge { mode, platform }
            if platform=="email" && *mode == rtk_proto::BridgeMode::RelaySealed
    )
}

/// Only a closed pair or a removal frees the conversation for replacement.
/// A publication interrupted before the initial offer can still be completed.
pub(crate) async fn pair_stands(endpoint: &Endpoint, space: SpaceId) -> Result<bool> {
    use rtk_sdk::SpaceState;
    match endpoint.space_info(space).await.map_err(read_error)?.state {
        SpaceState::Active | SpaceState::PendingPublication => Ok(true),
        SpaceState::Removed | SpaceState::Closed => Ok(false),
        _ => Err(Outcome::PolicyInputStale.into()),
    }
}

/// Whether `registration` may still carry anything, asked on every pass and again right before each
/// post. An attachment stands while the space's state says so, the device that made it is its
/// attacher's, and neither the authority journal nor a revocation has ended it (PRD §4.7, §17.6,
/// §19). `Ok(false)` is a definite no; an error is a check that could not be made.
pub(crate) async fn stands(
    endpoint: &Endpoint,
    client: &BrokerClient,
    registration: &Registration,
) -> Result<bool> {
    let config = registration.config();
    if registration.is_pair().await? {
        // A bridged pair has no administrator to detach it: it ends when the bridge is no longer a
        // live party of the locked space.
        return pair_stands(endpoint, config.space).await;
    }
    if !endpoint
        .attachment_stands(config.space, config.id)
        .await
        .map_err(mapped)?
    {
        return Ok(false);
    }
    let attacher = (config.registrant, config.device);
    journal_ended(client, config.space, config.id, attacher)
        .await
        .map(|ended| !ended)
}

/// Whether the authority journal ended the attachment that `attacher` made on `device`, by its
/// removal or by the revocation of either, whatever the space has been told yet.
pub async fn journal_ended(
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    (attacher, device): (PrincipalId, rtk_types::DeviceId),
) -> Result<bool> {
    let status: rtk_broker::wire::BridgeStatus = client
        .request(
            &rtk_broker::wire::BridgeGet {
                space,
                registration,
                device,
            },
            WAIT,
        )
        .await
        .map_err(mapped)?;
    Ok(status.removed || status.registrant != attacher)
}

/// A local fault says nothing about the item. Preserve a more specific retry
/// outcome when the SDK has one, before losing the SDK error type.
pub(crate) fn read_error(error: rtk_sdk::SdkError) -> Error {
    use rtk_types::HasOutcome;
    let outcome = error.outcome();
    if rtk_sdk::item_error(&error) || transient(&outcome) {
        Error(outcome)
    } else {
        Error(Outcome::TargetUnavailable)
    }
}

/// Faults that say nothing about the declaration or message itself: a later pass retries.
pub fn transient(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::JournalUnavailable
            | Outcome::EpochStale
            | Outcome::VerificationStale
            | Outcome::OfflineStale
            | Outcome::Fenced
            | Outcome::QuoteHiddenSyncRequired
            | Outcome::TargetUnavailable
            | Outcome::DurablyQueued
            | Outcome::TimedOut
            | Outcome::Overloaded
            | Outcome::PolicyInputStale
            | Outcome::PolicyStaleSyncRequired
            | Outcome::OutcomeUnknown { .. }
    )
}

/// A persistence boundary. A configured failpoint stands for the process stopping
/// here; the step is finished by a later pass either way.
pub(crate) fn boundary(name: &'static str) -> Result<()> {
    rtk_env::failpoint!(name).map_err(|_| Error(Outcome::Failed))
}

/// A fault after the registration was persisted: whatever it was, a later pass retries.
fn retry<T>(result: Result<T>) -> Result<T> {
    result.map_err(|_| Error(Outcome::JournalUnavailable))
}
