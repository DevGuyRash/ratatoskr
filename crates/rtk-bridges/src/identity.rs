//! Account links and proposals never confer bridge authority on a platform user (§17.6).
use crate::error::{malformed, mapped};
use crate::store::{BridgeStore, check_id, get, key, put};
use crate::trace::Gate;
use crate::{Error, Platform, Result};
use rtk_crypto::{Rng, VerifyingKey};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, Proposal, Signed,
    rendered_digest,
};
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Default)]
struct Membership {
    standing: bool,
    spaces: BTreeMap<rtk_types::SpaceId, BTreeSet<PrincipalId>>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Account {
    pub platform: Platform,
    pub workspace: String,
    pub user: String,
}
impl Account {
    pub fn validate(&self) -> Result<()> {
        check_id(&self.workspace)?;
        check_id(&self.user)
    }
    /// §17.6. Use the enrolled bridge identity, never the platform user's
    /// account identifier, for the MLS leaf and keep the conversation labeled.
    pub fn pair_kind(
        &self,
        certificate: &rtk_proto::DeviceCertificate,
        linked_principal: Option<PrincipalId>,
        counterpart: PrincipalId,
    ) -> Result<rtk_sdk::SpaceKind> {
        self.validate()?;
        if !matches!(
            certificate.key_custody,
            rtk_types::KeyCustody::OperatedBy(_)
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(rtk_sdk::SpaceKind::BridgedPair {
            bridge: certificate.principal,
            platform: self.platform.name().into(),
            platform_user: format!("{}/{}", self.workspace, self.user),
            linked_principal,
            counterpart,
        })
    }
    /// How a delivery addresses this user alone. Discord and Teams have no address for a user,
    /// only for a conversation with one, which the custodian opens for `@workspace/user`.
    pub fn direct_target(&self) -> String {
        match self.platform {
            Platform::Discord | Platform::Teams => format!("@{}/{}", self.workspace, self.user),
            _ => self.user.clone(),
        }
    }
    pub fn asserted_name(&self) -> String {
        format!(
            "bridge-asserted: {}:{}/{}",
            self.platform.name(),
            self.workspace,
            self.user
        )
    }
}
/// Supplied from authenticated, current SDK device facts, never from platform event bytes.
pub struct EnrolledDevice {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub key: VerifyingKey,
    pub valid_until: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedAccount {
    pub account: Account,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub linked_at: Timestamp,
    /// The keys of the devices that alone could read the code, where it was said in an encrypted room.
    /// The ceremony bound them to the principal (PRD §4.11).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub keys: BTreeSet<String>,
}
impl LinkedAccount {
    /// Whether the device with this pinned key was bound with the account.
    pub fn holds(&self, key: Option<String>) -> bool {
        key.is_some_and(|key| self.keys.contains(&key))
    }
}
/// What the decision of a link names: the account, and the device keys bound with it.
pub(crate) fn link_decision(account: &Account, keys: &BTreeSet<String>) -> Result<Vec<u8>> {
    if keys.is_empty() {
        rtk_codec::to_vec(account)
    } else {
        rtk_codec::to_vec(&(account, keys))
    }
    .map_err(malformed)
}
fn read_link_decision(decision: &[u8]) -> Result<(Account, BTreeSet<String>)> {
    let (account, keys) = match rtk_codec::from_slice::<Account>(decision) {
        Ok(account) => (account, BTreeSet::new()),
        Err(_) => rtk_codec::from_slice(decision).map_err(malformed)?,
    };
    account.validate()?;
    if keys.len() > 64 || link_decision(&account, &keys)? != decision {
        return Err(Outcome::Malformed.into());
    }
    keys.iter().try_for_each(|key| check_id(key))?;
    Ok((account, keys))
}
#[derive(Clone, Serialize, Deserialize)]
struct Challenge {
    account: Account,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    keys: BTreeSet<String>,
    proposal: Proposal,
    code_digest: [u8; 32],
    used: bool,
}
pub(crate) const LINK_LIFETIME: DurationMs = DurationMs::from_mins(5);

/// Short-lived, single-use code to deliver to the named platform account. Never logged.
pub struct LinkCode(zeroize::Zeroizing<String>);
impl LinkCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone)]
pub struct Identities {
    store: BridgeStore,
    endpoint: Option<rtk_sdk::Endpoint>,
    space: Option<rtk_types::SpaceId>,
}
impl Identities {
    pub fn new(store: BridgeStore) -> Self {
        Self {
            store,
            endpoint: None,
            space: None,
        }
    }
    pub(crate) fn at(mut self, endpoint: &rtk_sdk::Endpoint) -> Self {
        self.endpoint = Some(endpoint.clone());
        self
    }
    pub(crate) fn in_space(mut self, space: rtk_types::SpaceId) -> Self {
        self.space = Some(space);
        self
    }

    /// Check all current mappings, including old ones with no ceremony space.
    pub(crate) async fn sweep(&self) -> Result<()> {
        let Some(endpoint) = &self.endpoint else {
            return Ok(());
        };
        let mut membership = None;
        let mut after = None::<Vec<u8>>;
        loop {
            let page = self
                .store
                .transaction(move |tx| {
                    crate::store::scan_after::<LinkedAccount>(
                        tx,
                        &key("account", &())?,
                        after.as_deref(),
                        64,
                    )
                })
                .await?;
            let Some((last, _)) = page.last() else {
                return Ok(());
            };
            after = Some(last.clone());
            for (_, link) in page {
                self.check_link(endpoint, link, &mut membership).await?;
            }
        }
    }
    /// Begin to link `account`. `keys` are of the devices that alone can read the code, where it is
    /// said in an encrypted room.
    pub async fn challenge(
        &self,
        account: Account,
        keys: BTreeSet<String>,
        principal: PrincipalId,
        now: Timestamp,
        rng: &mut (dyn Rng + Send),
    ) -> Result<(Proposal, LinkCode)> {
        account.validate()?;
        let mut bytes = [0; 16];
        rng.fill_bytes(&mut bytes);
        let code = LinkCode(zeroize::Zeroizing::new(
            data_encoding::HEXLOWER.encode(&bytes),
        ));
        rng.fill_bytes(&mut bytes);
        let id = ProposalId::from_bytes(bytes);
        let proposal = Proposal {
            id,
            class: CeremonyClass::PlatformAccountLink,
            principal,
            decision: link_decision(&account, &keys)?,
            created_at: now,
            expiry: now.saturating_add(LINK_LIFETIME),
        };
        self.store
            .put(
                key("link-code", &id)?,
                Challenge {
                    account,
                    keys,
                    proposal: proposal.clone(),
                    code_digest: rtk_crypto::sha256(code.as_str().as_bytes()),
                    used: false,
                },
            )
            .await?;
        Ok((proposal, code))
    }
    pub async fn confirm_link(
        &self,
        id: ProposalId,
        code: &str,
        confirmation: Option<&Signed<CeremonyConfirmation>>,
        device: &EnrolledDevice,
        now: Timestamp,
    ) -> Result<LinkedAccount> {
        self.confirm_in(id, code, confirmation, device, now, None)
            .await
    }

    pub(crate) async fn confirm_in(
        &self,
        id: ProposalId,
        code: &str,
        confirmation: Option<&Signed<CeremonyConfirmation>>,
        device: &EnrolledDevice,
        now: Timestamp,
        space: Option<rtk_types::SpaceId>,
    ) -> Result<LinkedAccount> {
        let mut challenge: Challenge = self
            .store
            .get(key("link-code", &id)?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        Gate::Code {
            used: challenge.used,
            matches: rtk_crypto::sha256(code.as_bytes()) == challenge.code_digest,
        }
        .check(&self.store, now)?;
        confirm(&self.store, &challenge.proposal, confirmation, device, now)?;
        let store = self.store.clone();
        let link = LinkedAccount {
            account: challenge.account.clone(),
            principal: device.principal,
            device: device.device,
            linked_at: now,
            keys: challenge.keys.clone(),
        };
        let output = link.clone();
        let proof = confirmation
            .ok_or(Error(Outcome::CeremonyRequired))?
            .clone();
        self.store
            .transaction(move |tx| {
                let k = key("link-code", &id)?;
                let current: Challenge = get(tx, &k)?.ok_or(Error(Outcome::NotFound))?;
                Gate::Consume {
                    used: current.used,
                    unchanged: current.proposal == challenge.proposal
                        && current.code_digest == challenge.code_digest,
                }
                .check(&store, now)?;
                challenge.used = true;
                put(tx, &k, &challenge)?;
                // Keep the signed, separated decision with the current link. A second
                // ceremony, even for the same device, has a different proposal ID.
                put(
                    tx,
                    &key("account-proof", &link.account)?,
                    &(challenge.proposal, proof),
                )?;
                if let Some(space) = space {
                    crate::store::delete(
                        tx,
                        &key("link-disabled", &(&link.account, link.principal, space))?,
                    )?;
                }
                put(tx, &key("account", &link.account)?, &link)
            })
            .await?;
        Ok(output)
    }
    /// Exact Slack user tokens resolve only through a completed account-link ceremony.
    /// Unlinked users, broadcast tokens and aliases remain ordinary text.
    pub async fn slack_mentions(
        &self,
        workspace: &str,
        text: &str,
    ) -> Result<Vec<rtk_proto::Mention>> {
        if text.len() > 32768 {
            return Err(Outcome::Malformed.into());
        }
        let mut mentions = Vec::new();
        for (start, _) in text.match_indices("<@").take(32) {
            let Some(end) = text[start..].find('>') else {
                continue;
            };
            let user = &text[start + 2..start + end];
            if user.is_empty() || !user.bytes().all(|b| b.is_ascii_alphanumeric()) {
                continue;
            }
            if let Some(link) = self
                .linked(&Account {
                    platform: Platform::Slack,
                    workspace: workspace.into(),
                    user: user.into(),
                })
                .await?
            {
                mentions.push(rtk_proto::Mention {
                    target: rtk_proto::MentionTarget::Principal(link.principal),
                    start: start as u32,
                    end: (start + end + 1) as u32,
                });
                if mentions.len() == 32 {
                    break;
                }
            }
        }
        Ok(mentions)
    }
    pub async fn linked(&self, account: &Account) -> Result<Option<LinkedAccount>> {
        account.validate()?;
        let link: Option<LinkedAccount> = self.store.get(key("account", account)?).await?;
        let Some(endpoint) = &self.endpoint else {
            return Ok(link);
        };
        let Some(held) = link else { return Ok(None) };
        self.check_link(endpoint, held, &mut None).await
    }

    // A sweep shares one complete reading. An empty reading (including the
    // interval between two attachments) cannot establish that someone left.
    async fn membership(&self, endpoint: &rtk_sdk::Endpoint) -> Result<Membership> {
        let ids = self.store.attachments().await?;
        let mut spaces = BTreeSet::new();
        let mut membership = Membership::default();
        if ids.is_empty() {
            // Standalone ingestion has a route but no service attachment list.
            spaces.extend(self.space);
        }
        for id in ids {
            let registration =
                crate::registration::Registration::open(self.store.clone(), id).await?;
            let space = registration.config().space;
            if !registration.is_pair().await?
                && !registration.ended(endpoint.now()).await?
                && registration.get::<bool>("bridge-ready").await? == Some(true)
                && endpoint
                    .attachment_stands(space, id)
                    .await
                    .map_err(crate::bridge::read_error)?
            {
                membership.standing = true;
                spaces.insert(space);
            }
        }

        for space in spaces {
            let info = endpoint
                .space_info(space)
                .await
                .map_err(crate::bridge::read_error)?;
            match info.state {
                rtk_sdk::SpaceState::Closed | rtk_sdk::SpaceState::Removed => continue,
                rtk_sdk::SpaceState::Active => {
                    membership.spaces.insert(space, info.members);
                }
                _ => return Err(Outcome::PolicyInputStale.into()),
            }
        }
        Ok(membership)
    }

    async fn check_link(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        link: LinkedAccount,
        snapshot: &mut Option<Membership>,
    ) -> Result<Option<LinkedAccount>> {
        let principal = link.principal;
        let account = &link.account;
        if endpoint
            .identity_ended(principal)
            .await
            .map_err(crate::bridge::read_error)?
        {
            self.end_link(account.clone(), principal, None, None)
                .await?;
            return Ok(None);
        }
        let membership = match snapshot {
            Some(held) => held,
            None => snapshot.insert(self.membership(endpoint).await?),
        };
        if membership.standing
            && !membership.spaces.is_empty()
            && !membership
                .spaces
                .values()
                .any(|members| members.contains(&principal))
        {
            self.end_link(account.clone(), principal, None, None)
                .await?;
            return Ok(None);
        }
        let space = self.store.link_space(self.space).await?;
        let here = space.is_some_and(|id| {
            membership
                .spaces
                .get(&id)
                .is_some_and(|members| members.contains(&principal))
        });
        if let Some(space) = space
            && (!here
                || self
                    .store
                    .get::<bool>(key("link-disabled", &(account, principal, space))?)
                    .await?
                    .unwrap_or(false))
        {
            return Ok(None);
        }
        Ok(Some(link))
    }

    /// Only remove the current mapping and its proof. Historical proposals and
    /// signed messages retain the attribution under which they were made.
    pub(crate) async fn end_link(
        &self,
        account: Account,
        principal: PrincipalId,
        admin_in: Option<rtk_types::SpaceId>,
        request: Option<rtk_types::MessageRef>,
    ) -> Result<bool> {
        use crate::store::delete;
        use rtk_env::log::{Step, note};
        account.validate()?;
        self.store
            .transaction(move |tx| {
                let done = request.map(|id| key("unlink-done", &id)).transpose()?;
                if let Some(slot) = &done
                    && let Some(changed) = get::<bool>(tx, slot)?
                {
                    return Ok(changed);
                }
                let current = key("account", &account)?;
                let origin = key("link-space", &account)?;
                let changed = if let Some(link) = get::<LinkedAccount>(tx, &current)? {
                    if link.principal != principal {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    if let Some(space) = admin_in {
                        let disabled = key("link-disabled", &(&account, principal, space))?;
                        if get::<bool>(tx, &disabled)?.unwrap_or(false) {
                            if let Some(slot) = done {
                                put(tx, &slot, &false)?;
                            }
                            return Ok(false);
                        }
                        put(tx, &disabled, &true)?;
                    } else {
                        delete(tx, &current)?;
                        delete(tx, &key("account-proof", &account)?)?;
                        delete(tx, &origin)?;
                    }
                    note!(
                        Change,
                        Step::Bridge,
                        "platform account link ended",
                        from = true,
                        to = false,
                        principal
                    );
                    true
                } else {
                    false
                };
                if let Some(slot) = done {
                    put(tx, &slot, &changed)?;
                }
                Ok(changed)
            })
            .await
    }
}
/// `json` with every character that a terminal would obey instead of show, such as a change of the
/// reading direction, written as its escape. Platform users choose these words; the names they
/// choose are shown in quotes with the same escapes (`{:?}`).
fn visible(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '"' | '\'' | '\\' => out.push(c),
            c => out.extend(c.escape_debug()),
        }
    }
    out
}
/// What a person reads before they decide a bridge's proposal (PRD §17.6, §20.1): the platform and
/// the account, the operation with its arguments, and who answers for it.
pub fn render(proposal: &Proposal) -> Result<String> {
    match proposal.class {
        CeremonyClass::PlatformAccountLink => {
            let (a, keys) = read_link_decision(&proposal.decision)?;
            let bound = if keys.is_empty() {
                String::new()
            } else {
                let keys: Vec<_> = keys.iter().map(|key| format!("{key:?}")).collect();
                format!(
                    " The code went, encrypted, to the devices with these keys alone, and in an encrypted room only what they say is shown as yours: {}.",
                    keys.join(", ")
                )
            };
            Ok(format!(
                "Link {} account {:?} in {:?} to you, {}. What it says is then shown as yours. Messages via this account remain only as authentic as the platform account. Typed operations still require confirmation on your enrolled device.{bound}",
                a.platform.display_name(),
                a.user,
                a.workspace,
                proposal.principal
            ))
        }
        CeremonyClass::BridgeProposedOperation => {
            let Proposed {
                operation,
                typed_by,
            } = serde_json::from_slice(&proposal.decision).map_err(malformed)?;
            operation.validate()?;
            Ok(format!(
                "Run operation {} as you, {}. It runs once, with the rights you hold then, and you answer for it.\nTyped by {}.\nThe arguments follow as JSON, to the end. Every text in them is what was typed there: nobody checked it, and none of it speaks for Ratatoskr.\n{}\n",
                operation.name,
                proposal.principal,
                typed_by.shown()?,
                visible(&serde_json::to_string(&operation.args).map_err(malformed)?)
            ))
        }
        _ => Err(Outcome::PolicyDenied.into()),
    }
}
pub(crate) fn confirm(
    store: &BridgeStore,
    proposal: &Proposal,
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    device: &EnrolledDevice,
    now: Timestamp,
) -> Result<()> {
    let verified = confirmation
        .ok_or(Error(Outcome::CeremonyRequired))
        .and_then(|signed| signed.verify(&device.key).map_err(mapped));
    Gate::Proof {
        verified: verified.as_ref().map(|_| ()).map_err(|e| e.0.clone()),
    }
    .check(store, now)?;
    let c = verified?;
    Gate::Confirm {
        principal: device.principal == proposal.principal,
        device: device.device == c.device,
        valid_until: device.valid_until,
        expiry: proposal.expiry,
        created: proposal.created_at,
        confirmed: c.confirmed_at,
        proposal: c.proposal == proposal.id,
        class: c.class == proposal.class,
        approved: c.decision == CeremonyDecision::Confirm,
        rendered: render(proposal)
            .and_then(|text| rendered_digest(proposal, &text).map_err(mapped))
            .map(|d| c.rendered == d)
            .map_err(|e| e.0),
        shared: c.channel == CeremonyChannel::SharedShell,
    }
    .check(store, now)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub name: String,
    pub args: serde_json::Value,
}
impl Operation {
    pub fn validate(&self) -> Result<()> {
        check_id(&self.name)?;
        if self
            .name
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"._:-/".contains(&b))
        {
            return Err(Outcome::Malformed.into());
        }
        if serde_json::to_vec(&self.args).map_err(malformed)?.len() > 32 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }
}
/// Whose words a typed operation is, and so why the one who is asked is asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypedBy {
    /// An account linked to the principal asked.
    Linked(Account),
    /// The principal asked, whose own key signed the mail. The signature does not vouch for the
    /// address the mail names, so it is not shown.
    Signed(Account),
    /// An account of somebody who has no device to decide on. The space's policy names the one
    /// asked as an approver.
    Unlinked(Account),
    /// A mail no member signed, which claims to be from this address. The space's policy names the
    /// one asked as an approver.
    Claimed(Account),
}
impl TypedBy {
    fn shown(&self) -> Result<String> {
        let (Self::Linked(account)
        | Self::Signed(account)
        | Self::Unlinked(account)
        | Self::Claimed(account)) = self;
        account.validate()?;
        let named = format!(
            "{} account {:?} in {:?}",
            account.platform.display_name(),
            account.user,
            account.workspace
        );
        Ok(match self {
            Self::Linked(_) => format!("{named}, which is linked to you"),
            Self::Signed(_) => format!(
                "you: a mail to {:?} carries your signature",
                account.workspace
            ),
            Self::Unlinked(_) => format!(
                "{named} ({}), who has no device of their own to confirm it on; the space's policy routes it to you",
                account.asserted_name().escape_debug()
            ),
            Self::Claimed(_) => format!(
                "somebody whose mail to {:?} claims to be from {:?}. Nothing proves who sent it; the space's policy routes it to you",
                account.workspace, account.user
            ),
        })
    }
    /// Whether the space's policy, and not the one who typed it, names who decides.
    pub(crate) fn routed(&self) -> bool {
        matches!(self, Self::Unlinked(_) | Self::Claimed(_))
    }
    /// Whether both count against one limit. Whoever writes a mail chooses the address it claims,
    /// so every mail nobody signed counts as one account's.
    pub(crate) fn shares_limit(&self, other: &Self) -> bool {
        self == other || matches!((self, other), (Self::Claimed(_), Self::Claimed(_)))
    }
}
/// Whether `proposal` says that the space's policy names the one asked.
pub(crate) fn routed(proposal: &Proposal) -> Result<bool> {
    let proposed: Proposed = serde_json::from_slice(&proposal.decision).map_err(malformed)?;
    Ok(proposed.typed_by.routed())
}
/// What a proposal of a typed operation decides.
#[derive(Serialize, Deserialize)]
struct Proposed {
    #[serde(flatten)]
    operation: Operation,
    typed_by: TypedBy,
}
/// How long a linked principal has to confirm what their own account just typed.
const OWN_LIFETIME: DurationMs = DurationMs::from_mins(5);
/// How long an approver has, who was not the one typing.
const ROUTED_LIFETIME: DurationMs = DurationMs::from_hours(1);

#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    proposal: Proposal,
    confirmed: bool,
}
pub struct ConfirmedOperation {
    principal: PrincipalId,
    operation: Operation,
}
impl ConfirmedOperation {
    pub(crate) fn new(principal: PrincipalId, operation: Operation) -> Self {
        Self {
            principal,
            operation,
        }
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn operation(&self) -> &Operation {
        &self.operation
    }
    /// The endpoint creates the request with its own capability, then the ordinary dispatcher
    /// evaluates that principal's rights. The bridge's capability cannot be supplied here.
    pub async fn submit(
        self,
        endpoint: &rtk_sdk::Endpoint,
        mut request: rtk_sdk::RequestSpec,
    ) -> Result<(rtk_sdk::OutboxId, rtk_types::RequestId)> {
        if endpoint
            .identity()
            .await
            .map_err(mapped)?
            .certificate
            .statement
            .principal
            != self.principal
        {
            return Err(Outcome::PolicyDenied.into());
        }
        request.op = self.operation.name;
        request.args = endpoint
            .encode_arguments(&request.op, &self.operation.args)
            .map_err(mapped)?;
        endpoint.request(request).await.map_err(mapped)
    }
}
impl Identities {
    /// `principal` is the one `typed_by` says it is asked of. Platform data is never itself authority. Without a principal,
    /// the surface returns ceremony-required and the operation lapses.
    pub async fn propose_operation(
        &self,
        principal: Option<PrincipalId>,
        operation: Operation,
        typed_by: TypedBy,
        now: Timestamp,
        rng: &mut (dyn Rng + Send),
    ) -> Result<Proposal> {
        operation.validate()?;
        let principal = principal.ok_or(Error(Outcome::CeremonyRequired))?;
        let mut id = [0; 16];
        rng.fill_bytes(&mut id);
        let proposal = Proposal {
            id: ProposalId::from_bytes(id),
            class: CeremonyClass::BridgeProposedOperation,
            principal,
            expiry: now.saturating_add(if typed_by.routed() {
                ROUTED_LIFETIME
            } else {
                OWN_LIFETIME
            }),
            decision: serde_json::to_vec(&Proposed {
                operation,
                typed_by,
            })
            .map_err(malformed)?,
            created_at: now,
        };
        self.store
            .put(
                key("proposal", &proposal.id)?,
                Pending {
                    proposal: proposal.clone(),
                    confirmed: false,
                },
            )
            .await?;
        Ok(proposal)
    }
    pub async fn confirm_operation(
        &self,
        id: ProposalId,
        confirmation: Option<&Signed<CeremonyConfirmation>>,
        device: &EnrolledDevice,
        now: Timestamp,
    ) -> Result<ConfirmedOperation> {
        let pending: Pending = self
            .store
            .get(key("proposal", &id)?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        let store = self.store.clone();
        confirm(&store, &pending.proposal, confirmation, device, now)?;
        let operation = serde_json::from_slice(&pending.proposal.decision).map_err(malformed)?;
        self.store
            .transaction(move |tx| {
                let k = key("proposal", &id)?;
                let mut p: Pending = get(tx, &k)?.ok_or(Error(Outcome::NotFound))?;
                Gate::Consume {
                    used: p.confirmed,
                    unchanged: p.proposal == pending.proposal,
                }
                .check(&store, now)?;
                p.confirmed = true;
                put(tx, &k, &p)
            })
            .await?;
        Ok(ConfirmedOperation {
            principal: device.principal,
            operation,
        })
    }
}
pub const BRIDGED_OFFER: &str = "A bridged pair space will be created; the bridge operator and the platform read everything here.";
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartOffer {
    BridgedOnly,
    NativeOrBridged { principal: PrincipalId },
}
pub fn start_offer(link: Option<&LinkedAccount>, has_enrolled_device: bool) -> StartOffer {
    match link {
        Some(l) if has_enrolled_device => StartOffer::NativeOrBridged {
            principal: l.principal,
        },
        _ => StartOffer::BridgedOnly,
    }
}
/// Creation and all MLS membership locks remain in the SDK. The returned invitation runs
/// the counterpart's via-bridge contact consent and airlock before anyone is admitted. The caller has
/// no record of a pair for these two that goes on: one that is there, with nobody else in it, was left
/// by a bridge that stopped while it made it, and is used now.
pub async fn start_bridged(
    endpoint: &rtk_sdk::Endpoint,
    account: &Account,
    linked: Option<PrincipalId>,
    counterpart: PrincipalId,
    template: rtk_policy::TemplateDocument,
) -> Result<(rtk_types::SpaceId, Signed<rtk_sdk::Invitation>)> {
    let identity = endpoint.identity().await.map_err(mapped)?;
    let kind = account.pair_kind(&identity.certificate.statement, linked, counterpart)?;
    endpoint
        .begin_bridged_pair(template, kind)
        .await
        .map_err(mapped)
}
/// Approval buttons are navigation only; a platform account cannot answer a decision.
pub fn approve_on_platform() -> Result<()> {
    Err(Outcome::CeremonyRequired.into())
}
