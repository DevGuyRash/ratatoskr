use super::intent::hex32;
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Create an authorized link; secrets and generated credentials are delivered separately.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkCreateRequest {
    /// As the receiving member, prepare a signed drop offer for this creator instead of publishing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub receive_for: Option<PrincipalId>,
    /// As creator, name the receiver by its signed offer returned from receive_for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_offer: Option<String>,
    /// Caller-private passphrase handoff for L2: the inner factor of the box, never a URL query
    /// or a JSON value. It never leaves the caller's staging namespace and this endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    /// How many deposits a drop box (`verb = post`) takes: its quota (§13.5). How many guests a
    /// join link (`verb = join-guest`) admits: one in `once` mode, more in `repeatable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<u32>,
    pub shortener: Option<ShortenerInput>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<LinkLevel>")]
    pub level: LinkLevel,
    #[schemars(with = "Via<rtk_policy::LinkVerb>")]
    pub verb: rtk_policy::LinkVerb,
    /// Defaults to once for tickets and L3 views, repeatable otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<rtk_policy::RetrievalMode>>")]
    pub mode: Option<rtk_policy::RetrievalMode>,
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub messages: Vec<MessageRef>,
    /// Omission selects the deployment lifetime for this level or ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expiry: Option<Timestamp>,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub gateway: Option<PrincipalId>,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
    /// For an L3 link: where the named gateway serves, and who operates it (§13.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_endpoint: Option<LinkGatewayInput>,
    /// For a secret drop box (`verb = post`): the handle and use policy each deposit is imported
    /// under (§13.5, §7.11). Its origin is `import` and it names no value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_intake: Option<Box<crate::dto::SecretMetadataInput>>,
    /// For a join link (`verb = join-guest`): what its guests may do and how they get in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<LinkJoinInput>,
    /// For an enrollment link (`verb = enroll`): whom it enrolls in this endpoint's org.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll: Option<LinkEnrollInput>,
}

/// Whom an enrollment link enrolls (§4.2, §13.5). It creates a principal and admits it nowhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkEnrollInput {
    pub principal: super::TicketPrincipal,
    /// Compare a short code with the enrolling device first. A human's link always asks for it.
    pub approve_on_redeem: bool,
    /// For an agent the org manages: the ticket its enrollment service issued to an operator
    /// (§4.2). The link hands it over, and the agent redeems it at that service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_ticket: Option<OrgTicketInput>,
}

/// The org's own enrollment ticket. The link lasts no longer than the ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrgTicketInput {
    #[schemars(
        description = "Canonical RCE artifact: EnrollmentTicket, as the service issued it."
    )]
    pub ticket: super::Rce<rtk_identity::EnrollmentTicket>,
    /// The bearer secret that opens it, which never travels in a request body.
    pub bearer_transfer: TransferId,
}

/// How a join link admits, and what its guests may do (§13.5). A guest reads every thread of the
/// space from the moment it joins and sends text in the named ones. It holds no other right.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkJoinInput {
    /// The threads a guest may send in; none named means the main thread.
    #[schemars(with = "Vec<Via<ThreadId>>")]
    pub threads: Vec<ThreadId>,
    /// Compare a short code with each redeeming device before it is admitted. Without it, whoever
    /// obtains the URL can join, and the space is open-sealed while the link is live.
    pub approve_on_redeem: bool,
    /// For a link into a projection (§7.9): the projected message in this space whose manifest
    /// says what was selected. Its guests read that selection and no other thread of the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub projection: Option<MessageRef>,
}

/// The gateway an L3 link is served through, as the creator declares it. An operator and
/// infrastructure independent of the host are what keep it from being host-operated (§13.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkGatewayInput {
    /// The gateway's HTTPS origin.
    pub origin: String,
    pub operator: Option<String>,
    pub infrastructure: Option<String>,
    /// Whether the operator and infrastructure are independent of the space's host.
    pub host_independent: bool,
}

/// What the gateway operator needs to serve a new L3 link: the creator-signed creation, and
/// the reader's generated credential, which the creator also hands to its readers. It is
/// delivered only in the caller's own staging namespace.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkGatewayHandoff {
    /// The URL readers fetch with the credential.
    pub public_url: String,
    /// The `Authorization` header value, `Bearer …`.
    pub authorization: String,
    /// The signed creation the gateway imports, as its configuration file holds it.
    pub creation: serde_json::Value,
}

/// End a link, and for a join link optionally the stay of whoever came by it (§13.8).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkRevokeRequest {
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
    /// Remove the guests that joined through the link. What they read is not recalled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remove_guests: bool,
}

/// Address a link by its public non-credential ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkRequest {
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
}

/// A fixed snapshot. Report how many messages were withheld without identifying them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LinkSnapshotView {
    pub items: Vec<super::MessageView>,
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub skipped: usize,
}

/// Open by public ID with an existing local grant reference, never a credential in a URL.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkOpenRequest {
    /// Caller-private handoff of the link's holder factor (its URL with the key in the
    /// fragment), for a link this endpoint did not create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_transfer: Option<TransferId>,
    /// Caller-private passphrase handoff for an L2 box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
    #[schemars(
        description = "Canonical RCE artifact: CapabilityRef. Signatures and authority are verified by the executor."
    )]
    pub capability_ref: Option<Rce<rtk_proto::CapabilityRef>>,
}

/// Deposit ciphertext in a drop box with scoped send idempotency.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkPostRequest {
    /// Caller-private handoff of the drop box's URL with its key fragment, for a box this
    /// endpoint has not opened yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_transfer: Option<TransferId>,
    /// Caller-private passphrase handoff for an L2 drop box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub ciphertext: Vec<u8>,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
}

/// Public link metadata. Key fragments and bearer credentials never enter this serializable type.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LinkView {
    /// A prepared receiver has a signed offer and no URL. Give this to the named creator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_offer: Option<String>,
    /// Who can open this link and where protection ends (§13.4–8).
    #[serde(default)]
    pub sharing_notice: String,
    /// Messages omitted because their authors restricted derivatives.
    #[serde(default)]
    pub skipped: usize,
    /// The creator's private handoff of the shareable URL with its key fragment, available
    /// only in the caller's own staging namespace and only in the reply to the creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_transfer: Option<TransferId>,
    /// The exact size in bytes of that handoff, which a transfer read must be given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_size: Option<u32>,
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
    #[schemars(with = "Via<LinkLevel>")]
    pub level: LinkLevel,
    #[schemars(with = "Via<rtk_policy::LinkVerb>")]
    pub verb: rtk_policy::LinkVerb,
    #[schemars(with = "Via<rtk_policy::RetrievalMode>")]
    pub mode: rtk_policy::RetrievalMode,
    pub public_url: String,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub credential_proposal: Option<ProposalId>,
    pub revoked: bool,
    /// The short URL a shortener released for the link (§13.7). The key is appended to it as
    /// its fragment, which the shortener never sees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_url: Option<String>,
    /// The shortener made the link, but this endpoint does not know its short URL.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shortened_without_url: bool,
    /// Why shortening or cleanup failed on the creating endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<rtk_types::Outcome>>")]
    pub shortener_outcome: Option<rtk_types::Outcome>,
    /// Outstanding short URL removal and what the creator can do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_url_cleanup: Option<String>,
    /// How many redemptions the link takes in all, and how many it has taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<u32>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redemptions: u32,
    /// For a join link: how it admits, who waits for its creator, and who came by it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<LinkJoinView>,
    /// For an enrollment link of this endpoint's: the device that waits for its decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolling: Option<LinkRedeemerView>,
    /// For an enrollment link of this endpoint's: why the device its creator let through last is
    /// not enrolled, if something is in the way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<rtk_types::Outcome>>")]
    pub enroll_problem: Option<rtk_types::Outcome>,
    /// This endpoint recorded an automatic revocation because the link could not bar another
    /// device. Reaching the limit does not prove that the URL leaked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub leaked: bool,
}
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// A join link as its space sees it (§13.5, §13.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LinkJoinView {
    #[schemars(with = "Vec<Via<ThreadId>>")]
    pub threads: Vec<ThreadId>,
    pub approve_on_redeem: bool,
    /// Whether the link opens a projection, a separate space with selected content.
    pub projection: bool,
    /// Devices that redeemed the link and wait for this endpoint, which created it.
    pub redeemers: Vec<LinkRedeemerView>,
    /// The guests that came by it and are still here.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub guests: Vec<PrincipalId>,
}

/// A device that redeemed a join link and is not admitted yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LinkRedeemerView {
    /// The exchange its admission runs in: `join.approve` takes it to refuse the device.
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    /// What to compare with the person at that device, over a channel the host does not control.
    pub code: String,
    /// The proposal whose confirmation admits it, where codes are compared.
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
    /// Who asks, by the credential its org signed. A device that enrolls is nobody yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub who: Option<LinkPartyView>,
}

/// Who made a join link, or who redeemed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LinkPartyView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// Its handle, if the key-transparency log confirms it.
    pub handle: Option<String>,
    /// Who that is: one's own agent by its name here, anybody else with their org and how far their
    /// name is verified.
    pub who: String,
    #[schemars(with = "Via<rtk_types::OrgId>")]
    pub org: rtk_types::OrgId,
    pub kind: super::RequesterKind,
}

/// An authenticated paste built from a transient space and snapshot link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PasteRequest {
    /// Caller-private passphrase handoff: with it the paste is an L2 link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    pub content: AttachmentInput,
    pub once: bool,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub passphrase_proposal: Option<ProposalId>,
}

/// Where the creator read an imported value. No file name or content travels on this API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SecretInputSource {
    #[default]
    Stdin,
    Terminal,
    File,
    Custodian,
}

impl SecretInputSource {
    fn is_stdin(&self) -> bool {
        *self == Self::Stdin
    }
}

/// Prepare direct custodian ingestion using the canonical metadata; the API cannot carry a value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretPutRequest {
    #[serde(default, skip_serializing_if = "SecretInputSource::is_stdin")]
    pub source: SecretInputSource,
    pub metadata: SecretMetadataInput,
    /// With `origin: generate`, what the custodian creates; nothing but its public part ever
    /// leaves it (§7.11 "generate"). No value is uploaded, so `value_len` is 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate: Option<SecretGenerateInput>,
    /// With `origin: exchange`, the issuer the custodian redeems an authorization code at
    /// (§7.11 "exchange", §10.6). The code itself, followed by a line feed and the PKCE code
    /// verifier when the authorization used one, is the value the CLI streams to the custodian:
    /// it never passes through the endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange: Option<SecretExchangeInput>,
    /// With `origin: exchange`, the key the custodian has a cloud provider issue the new token
    /// with (§7.11 "exchange"). Nothing is uploaded, so `value_len` is 0. A person confirms each
    /// token on their separate device: the provider can neither list nor revoke it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mint: Option<SecretMintInput>,
    /// Rotate this handle (§7.11 "rotate"): the new value takes the same handle ID under the
    /// next policy generation, and custodians use the newest generation they hold. Use counts
    /// start afresh unless the policy carries a partitioned budget. An imported value keeps the lineage and its spent bits, a generated one
    /// starts an independent lineage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub rotates: Option<SecretHandleId>,
}

/// The OAuth 2.0 authorization-code redemption an `exchange` performs (RFC 6749 §4.1.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretExchangeInput {
    /// The issuer's token endpoint: an exact HTTPS URL the custodian's network policy admits.
    pub token_url: String,
    /// The OAuth client identifier.
    pub client_id: String,
    /// The redirect URI the code was issued for.
    pub redirect_uri: String,
    /// The issuer's own endpoint that closes an exchange nobody knows the end of, if it offers
    /// one: an HTTPS URL at the origin of `token_url` (docs/operations.md, "When an exchange ends
    /// without an answer"). The daemon then settles such an exchange by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_url: Option<String>,
}

/// The key a cloud provider's token is issued with. Its policy names the issuer, the account and the
/// scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretMintInput {
    /// A secret of the caller in the same space, with the use `bound:assertion-exchange:exchange`.
    #[schemars(with = "Via<SecretHandleId>")]
    pub key: SecretHandleId,
}

/// What `generate` creates inside the custodian (§7.11 "generate").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SecretGenerateInput {
    /// An Ed25519 signing key (kind `signing-key` or `ssh-key`); its public key is exported.
    Ed25519SigningKey {},
    /// A random token of `bytes` random bytes (16 to 64), hex-encoded inside the custodian
    /// (kind `token`, `password` or `opaque`).
    Token { bytes: u8 },
    /// A random 32-byte MAC key (kind `mac-key`).
    MacKey {},
}

impl<'de> Deserialize<'de> for SecretGenerateInput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            remote = "SecretGenerateInput",
            tag = "kind",
            rename_all = "kebab-case",
            deny_unknown_fields
        )]
        enum Fields {
            Ed25519SigningKey {},
            Token { bytes: u8 },
            MacKey {},
        }
        let json = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
        if !json.get().trim_start().starts_with('{') {
            return Err(serde::de::Error::custom("expected a tagged object"));
        }
        Fields::deserialize(&mut serde_json::Deserializer::from_str(json.get()))
            .map_err(serde::de::Error::custom)
    }
}

/// Custodian handoff only. Completed means the plan exists, not that the value has been ingested.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretIngestPlan {
    pub custodian_socket: String,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
}

/// What `secret.put` produced: the custodian handoff for a value the CLI streams, or a secret
/// the custodian already created (§7.11 "generate", when its policy needs no ceremony).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SecretPutResult {
    /// The custodian handoff: completed means the plan exists, not that a value was ingested.
    Handoff(SecretIngestPlan),
    /// A generated secret, sealed in custody and published to its space.
    Created(SecretCreated),
    /// Waiting for local entry at the remote custodian. No value has been received.
    Remote {
        #[schemars(with = "Via<RequestId>")]
        entry: RequestId,
        #[schemars(with = "Via<ProposalId>")]
        proposal: ProposalId,
        #[schemars(with = "Via<Timestamp>")]
        expires: Timestamp,
        next: String,
    },
}

/// A secret the custodian generated at `secret.put`: only its handle and public part leave
/// custody, and its `secret` message is sequenced in the space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretCreated {
    pub secret: SecretView,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    /// The secret's `secret` message, as sequenced in its space.
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
}

/// Forward a `secret` message unchanged (§7.11 S1 carry): its envelopes, sealed to the final
/// recipients' custodian keys, and the creator-signed policy go into another space as they are.
/// The carrier opens nothing; it needs `secret:share` where the message is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretForwardRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// The thread to forward into; the space's main thread when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
}

/// The forwarded `secret` message, as sequenced in the target space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretForwardResult {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    /// What still has to happen before the recipient can use it.
    pub note: String,
}

/// Back up this daemon's custodian keys and the secrets it holds (§7.9 "Endpoint backups",
/// §7.11 "Backups"): only on the user's opt-in with the custodian's exact declaration, and only
/// sealed for the user's recovery code or backup code. No secret with a partitioned budget slice is included.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretBackupRequest {
    /// What backups are sealed to: the word of the recovery code (`rtkd recovery backup-key`) or of a
    /// backup code of its own (`rtkd recovery backup-code`). Needed once where the device has no
    /// signed binding from admission or a code change. Without any no backup is made.
    #[serde(default)]
    #[schemars(
        description = "Canonical RCE artifact: Signed<BackupKeyBinding>. Verified against the recovery signer in force or a live external recovery key. A user installation also takes a backup code that signs for itself."
    )]
    pub recovery_key: Option<Rce<rtk_proto::Signed<rtk_identity::BackupKeyBinding>>>,
    /// The opt-in declaration, word for word.
    pub declaration: String,
}

/// A custody backup: only ciphertext sealed to the recovery key, and the secrets in it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretBackupView {
    #[schemars(description = "Canonical RCE artifact: CustodyBackup, sealed to the recovery key.")]
    pub backup: Rce<rtk_proto::CustodyBackup>,
    #[schemars(with = "Vec<Via<SecretHandleId>>")]
    pub secrets: Vec<SecretHandleId>,
    /// Principals with at least one secret in this backup.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub included_principals: Vec<PrincipalId>,
    /// Principals with at least one secret left out, even if others were included.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub omitted_principals: Vec<PrincipalId>,
    /// Handles left out, including unreadable records and partitioned slices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<SecretHandleId>>")]
    pub omitted_secrets: Vec<SecretHandleId>,
}

/// Restore a custody backup into this daemon's custodian, which must hold no secret yet (§7.9,
/// §7.11 "Backups"). The API carries only the sealed backup; the backup's own key goes from the CLI
/// straight to the custodian through the handoff this returns.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRestoreRequest {
    #[schemars(description = "Canonical RCE artifact: CustodyBackup, sealed to the recovery key.")]
    pub backup: Rce<rtk_proto::CustodyBackup>,
}

/// The canonical non-secret handle, never its envelope or value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretView {
    #[schemars(
        description = "Canonical RCE artifact: SecretHandle. Signatures and authority are verified by the executor."
    )]
    pub handle: Rce<SecretHandle>,
    /// For a generated key, its public part as lowercase hex: the only part of a generated
    /// value that leaves the custodian (§7.11 "generate").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// Invoke one named adapter operation by handle; policy refuses raw cryptographic oracles.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretUseRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    pub use_name: String,
    pub args: serde_json::Value,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
}

/// Projected adapter output and accounted use class; values stay at the custodian.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretUseResult {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    pub output: serde_json::Value,
    #[schemars(with = "Via<UseClass>")]
    pub use_class: UseClass,
    #[schemars(with = "Option<Via<AttemptId>>")]
    pub attempt: Option<AttemptId>,
    pub reveal_equivalent: bool,
}

/// Canonical relay request with recipient, narrowing and request ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRelayRequest {
    pub relay: RelayInput,
}

/// Canonical sequenced-budget reservation request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretReserveRequest {
    #[schemars(with = "Via<rtk_proto::ReserveRequest>")]
    pub reservation: rtk_proto::ReserveRequest,
}

/// Replace public policy metadata using a signed controller decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretPolicyRequest {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    #[schemars(
        description = "Canonical RCE artifact: SignedControllerStatement. Signatures and authority are verified by the executor."
    )]
    pub statement: Rce<rtk_proto::SignedControllerStatement>,
}

/// Propose a separated reveal to the confirming device's ephemeral key. The result is a ceremony
/// proposal and, once that device confirmed it, the value sealed to that key: never JSON secret
/// material, and nothing the caller can open.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRevealRequest {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    #[schemars(with = "Via<PrincipalId>")]
    pub recipient: PrincipalId,
    /// The X25519 public key the confirming device generated for this reveal, as lowercase hex.
    #[serde(with = "hex32")]
    #[schemars(schema_with = "hex32::schema")]
    pub reveal_key: [u8; 32],
}

/// The reveal proposal and, after its ceremony, the value sealed to the confirming device's
/// reveal key: an envelope only that device can open.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretRevealView {
    #[schemars(
        description = "Canonical RCE artifact: Proposal. Signatures and authority are verified by the executor."
    )]
    pub proposal: Rce<rtk_proto::Proposal>,
    #[schemars(
        description = "Canonical RCE artifact: SecretEnvelope sealed to reveal_key for the confirming device; absent until that device confirmed the reveal."
    )]
    pub sealed: Option<Rce<rtk_proto::SecretEnvelope>>,
}

/// Register a specific webhook kind with its declared policy and effect scope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookRegisterRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub kind: WebhookKind,
    pub sink_url: Option<String>,
    #[schemars(with = "Option<Via<DeviceId>>")]
    pub device: Option<DeviceId>,
    pub selector: Option<String>,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expiry: Option<Timestamp>,
    #[serde(default)]
    pub scope: ExternalEffectScope,
    #[serde(default)]
    pub stance: WebhookStance,
    #[serde(default)]
    pub signing: WebhookSigning,
    /// Who runs an egress webhook's sink. The space's approvers, its label and its inventory go by
    /// this. A sink that names neither its operator nor its infrastructure counts as the host's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// On whose infrastructure an egress webhook's sink runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub infrastructure: Option<String>,
    /// For an egress webhook signed `compat-hmac`: the shared secret, held by this endpoint's
    /// custodian for exactly this sink. A ping's secret is made by the broker that signs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub signing_handle: Option<SecretHandleId>,
    /// What a ping adds to the bare fact of activity, which its sink then holds as metadata.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<PingField>,
    pub ingest: Option<IngestProfile>,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
    pub age_recipient: Option<String>,
}

/// One webhook event that did not reach its sink, or may not have.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookUndelivered {
    /// The `webhook-id` every attempt of it carries.
    pub event: String,
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub message: Option<MessageRef>,
    pub state: WebhookUndeliveredState,
    /// The typed outcome that put it in this state.
    #[schemars(with = "Option<Via<rtk_types::Outcome>>")]
    pub reason: Option<rtk_types::Outcome>,
    /// The effect's request, which `reconcile` names for an unknown outcome.
    #[schemars(with = "Option<Via<RequestId>>")]
    pub request: Option<RequestId>,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookUndeliveredState {
    /// Waiting for its next attempt.
    Retrying,
    /// The sink may have acted. Not sent again until someone reconciles it.
    OutcomeUnknown,
    /// The sink, or a gate at the moment of sending, refused it for good.
    Rejected,
    /// Never sent: a gate withheld the message from this sink. Of an ingest webhook: taken in and
    /// not sealed into the space.
    Skipped,
    /// Its retry horizon passed. `webhook.redrive` can send it for 7 days.
    DeadLettered,
}

/// Published verifier profile reference and custodian-held signing secret handle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IngestProfile {
    #[schemars(with = "Via<CapabilityId>")]
    pub profile: CapabilityId,
    pub placement: IngestPlacement,
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub verification_handle: Option<SecretHandleId>,
    /// The provider's published verification key, for a scheme that signs asymmetrically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<WebhookPublicKey>,
    pub domain: String,
    /// The profile that another Ratatoskr deployment published for its egress webhook, for a Standard
    /// Webhooks sender. With it an event older than those this endpoint remembers is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<WebhookSenderProfile>,
}

/// How a deployment signs, identifies and repeats its events, signed by the endpoint that sends
/// them (§17.3, §25 E4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookSenderProfile {
    /// The signed profile as unpadded base64url.
    pub signed: String,
    /// The key it is signed with. Whoever gave you the profile vouches for it.
    pub signer: WebhookPublicKey,
}

/// Metadata a registrant can add to its pings (§17.3 "Ping webhook").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PingField {
    /// The kind of the last message it stands for. Never sent about burn-classed messages.
    Kind,
    /// The highest wake level the broker granted for what it stands for.
    WakeGranted,
}

/// Public registration state. A signing secret appears once, in the answer that made it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookView {
    /// Earlier attempts that may also have reached the sink, from this receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ping_possible_duplicates: Option<u64>,
    /// Possible extra deliveries by webhook-id in recent successful egress history.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub possible_duplicates: std::collections::BTreeMap<String, u64>,
    /// The ping registrant's latest broker-signed sink acceptance (§9.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ping_delivery: Option<Rce<rtk_proto::Signed<rtk_proto::Receipt>>>,
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub kind: WebhookKind,
    pub sink_url: Option<String>,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    pub state: WebhookState,
    /// Only the device that registered the transport receives the origin proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<WebhookChallenge>,
    /// Operator-approved private origin, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_exception: Option<String>,
    pub scope: ExternalEffectScope,
    pub stance: WebhookStance,
    /// The keys deliveries are signed with, for the sink to pin: the one in force first, then
    /// those a rotation is retiring. For an ingest registration, the provider keys it accepts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signing_keys: Vec<WebhookPublicKey>,
    /// For the sink of an egress webhook that is itself a Ratatoskr deployment: what its ingest
    /// registration takes as `sender`. Absent where the events are encrypted to the sink's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_profile: Option<WebhookSenderProfile>,
    /// A secret the broker made for the other side to hold: a `compat-hmac` ping's sink, or the
    /// provider of a host-terminated ingest. Both sides can forge with it. It is shown here once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Where an ingest provider posts to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    /// What this registration discloses and who could forge what it carries, in the words its
    /// registrant and approvers are shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<String>,
    /// The registrant's own record of what did not arrive, newest last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undelivered: Vec<WebhookUndelivered>,
}

/// Serve the signed token verbatim at the HTTPS well-known URL (§17.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookChallenge {
    pub url: String,
    pub token: String,
}

/// Deliberate redrive rechecks authority and burn; never an automatic retry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookRedriveRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
}

/// Rotate by existing secret handle or public key reference, never by secret value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookRotateRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub signing_handle: Option<SecretHandleId>,
    pub key: Option<WebhookPublicKey>,
}

/// Public verification material for §17.3's asymmetric webhook signing mode.
/// Compat-HMAC rotations use `signing_handle`, never shared key bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "algorithm", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WebhookPublicKey {
    Ed25519 {
        #[serde(with = "hex32")]
        #[schemars(schema_with = "hex32::schema")]
        hex: [u8; 32],
    },
}

/// Attach a declared bridge; authors still need their own opt-in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeAttachRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub platform: Platform,
    /// Without it, mail to a person whose OpenPGP or S/MIME key is bound is relay-sealed, and
    /// everything else is mirrored (PRD §17.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<rtk_proto::BridgeMode>>")]
    pub mode: Option<rtk_proto::BridgeMode>,
    pub operator: String,
    pub infrastructure: String,
    #[schemars(with = "Via<E3Stance>")]
    pub stance: E3Stance,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
    /// For relay-sealed mail, the caller's armored OpenPGP certificate, or their S/MIME one as
    /// PEM. The bridge encrypts only to the key the caller's live mail-encryption binding names in
    /// it (PRD §4.11, §17.6). An S/MIME key is one on P-256, P-384 or P-521 for key agreement, or
    /// an RSA one of at least 3072 bits for key encipherment. An OpenPGP certificate needs an X25519 (Curve25519) encryption subkey, or an RSA one of at least 3072 bits; with
    /// only NIST-curve, X448 or smaller RSA subkeys the answer is `policy-denied`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 1048576))]
    pub relay_certificate: Option<String>,
}

/// A declared bridge attachment and its operator exposure.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BridgeView {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub platform: Platform,
    #[schemars(with = "Via<rtk_proto::BridgeMode>")]
    pub mode: rtk_proto::BridgeMode,
    pub operator: String,
    pub infrastructure: String,
    pub state: BridgeState,
    /// Why posts wait and how the operator can resume them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<String>,
    /// Why the state is `not-joined` or `ended`. `bridge.detach` takes such an attachment off the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<String>,
}

/// How far an attachment is. Only the list of whoever made it has one that does not stand in its space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BridgeState {
    /// The space approved it and the bridge is invited. It has not answered yet.
    Waiting,
    /// The bridge is being let into the space. Nothing is carried yet.
    Admitting,
    /// The bridge is in the space, and the attachment stands there.
    Joined,
    /// It is over, and the bridge never joined for it.
    NotJoined,
    /// It is over although nobody detached it.
    Ended,
}

/// A bridge attachment ended: the bridge carries nothing any more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BridgeDetached {
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
    /// The bridge is still a member of the space and can read along: until when, and how to end that
    /// by hand. Absent once it is out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub still_member: Option<String>,
}

/// End a platform account link personally or as an administrator of its space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeUnlinkRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub platform_account: String,
}

/// Prepare the two-sided platform-account-linking ceremony.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeLinkRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub platform_account: String,
    /// Second phase: the proposal the first phase returned. Absent in the first phase, which
    /// asks the bridge to post a one-time code to the platform account.
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
    /// Second phase: the one-time code the platform account received.
    pub code: Option<String>,
    /// Second phase: the confirmation an enrolled device signed over the rendered proposal.
    #[schemars(
        description = "Canonical RCE artifact: Signed<CeremonyConfirmation>. Verified against the principal's enrolled devices."
    )]
    pub confirmation: Option<Rce<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>>>,
}

/// A typed operation a platform user sent through a bridge, waiting for the caller to confirm it:
/// their own account's, or one the space's policy routes to them as an approver.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BridgeProposalView {
    /// What `proposal.get` and `bridge.confirm` name it by.
    #[schemars(with = "Via<ProposalId>")]
    pub id: ProposalId,
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// What a ceremony shows, and what an enrolled device signs the digest of.
    pub rendered: String,
    #[schemars(description = "Canonical RCE artifact: Proposal.")]
    pub proposal: Rce<rtk_proto::Proposal>,
}

/// Name a principal in the caller's own contact list, or forget the name. It stays on this
/// endpoint; only a notify registration that opted in to `sender_alias` sends it to its platform.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContactRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(length(min = 1, max = 32))]
    pub alias: Option<String>,
}

/// One entry of the caller's own contact list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ContactView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub alias: Option<String>,
}

/// Register the caller's own fixed-schema notices; mention/reply are explicit opt-ins.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotifyAddRequest {
    pub platform: Platform,
    pub destinations: Vec<NotifySpace>,
    pub mentions: bool,
    pub replies: bool,
    pub sender_alias: bool,
    pub choice: DigestChoice,
    pub cadence: DigestCadence,
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub credential: Option<SecretHandleId>,
    /// Where the platform delivers the caller's notices: a mailbox address, a channel or user
    /// ID, an issue number or a phone number, in the platform's own syntax. The caller's own
    /// choice; never taken from a message.
    #[schemars(length(min = 1, max = 256))]
    pub target: String,
}

/// A recipient-chosen local alias; never another principal's display name.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NotifySpace {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[serde(deserialize_with = "space_alias")]
    #[schemars(length(max = 32))]
    pub space_alias: String,
}

/// Own notification registration and its visible space destinations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NotifyView {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    pub platform: Platform,
    pub destinations: Vec<NotifySpace>,
    pub mentions: bool,
    pub replies: bool,
    pub sender_alias: bool,
    pub cadence: DigestCadence,
}

/// Start the reference gateway only with an explicit operator/infrastructure declaration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GatewayRequest {
    pub operator: String,
    pub infrastructure: String,
    /// Registered custodian device; authenticated connection details come from daemon configuration.
    #[schemars(with = "Via<DeviceId>")]
    pub custodian: DeviceId,
    /// Explicit IP address and port for the gateway listener.
    pub listen: std::net::SocketAddr,
}

/// Public gateway declaration and delegates, never their credentials.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayView {
    /// Native service process only. This supplies no agent execution class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_confinement: Option<String>,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub operator: String,
    pub infrastructure: String,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub delegates: Vec<PrincipalId>,
    /// Each of those delegates: its scope, how it proves itself and what its tool was examined for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<DelegateView>,
    /// Whose messages the delegates cannot read, for each space where that is so (§12.9).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closed: Vec<GatewayClosedAuthors>,
}

/// Members whose messages no delegate can read, because they have not allowed them to leave the
/// space. The delegate is told only `not-found`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayClosedAuthors {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub authors: Vec<PrincipalId>,
    /// What that means and who can change it.
    pub explanation: String,
}

/// The gateway release this installation holds. It was verified before it was written, and it is
/// verified again each time it is started.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayInstallView {
    /// The release's number in the gateway's own version line.
    pub version: u64,
    /// SHA-256 of the installed program, in hex.
    pub digest: String,
    /// The running gateway keeps its earlier release until it is stopped and started.
    pub restart_required: bool,
}

/// The hosted assistants whose tools are classified by examination (§25 A1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HostedAssistant {
    Grokbot,
    Muse,
    Dots,
    ClaudeConnector,
    ChatgptConnector,
    OpenapiActions,
    N8nHttp,
}

/// What a gateway delegate proves about itself with each request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayDelegateProof {
    /// Whether it signs every request with its own key. If not, its credential is a bearer:
    /// whoever holds a copy is this delegate.
    pub signs_requests: bool,
    /// The hosted tool it was registered for. Null: no named tool, and nothing examined.
    pub tool: Option<HostedAssistant>,
    /// The reach that tool was shown to have and the day, or that nothing was shown, or that the
    /// examination has lapsed.
    pub examined: String,
}

/// Record a dated examination of a hosted assistant at the running gateway.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GatewayExamineRequest {
    pub assistant: HostedAssistant,
    /// The release authority's signed examination record, as its published file holds it. Null
    /// records that this operator's own check failed, which closes the assistant's access and
    /// needs no signature.
    pub record: Option<serde_json::Value>,
}

/// What an assistant has been shown to do, never what it is assumed to do.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayExaminationView {
    pub assistant: HostedAssistant,
    pub reach: String,
    pub enforcement: String,
    pub wake: String,
    /// Whether the gateway accepts a delegate credential for this assistant now.
    pub delegates_permitted: bool,
    /// When a contract violation last put it back on the floor.
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub demoted_at: Option<Timestamp>,
}

/// Hand part of the caller's own authority to a delegate (PRD §12.5). Class `GD` registers a
/// remote principal at the gateway. Otherwise the delegate is local: with a program, the daemon
/// starts it in the sandbox and it is D1; where no sandbox can be built, or without a program, it
/// is D2 and the caller hands it the credential file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegateCreateRequest {
    /// The remote principal, for `GD`. A local delegate is named after its own key.
    #[serde(default)]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    /// `GD`, or the local class wanted. The answer states the class the environment earned.
    #[serde(default)]
    #[schemars(with = "Option<Via<DelegateClass>>")]
    pub class: Option<DelegateClass>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// The threads it may act in. A local delegate names at least one; for `GD`, none means the
    /// space's main thread.
    #[serde(default)]
    #[schemars(with = "Vec<Via<ThreadId>>")]
    pub threads: Vec<ThreadId>,
    /// Rights the caller holds itself, such as `read`, `send` or `claim`.
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    /// Handles of secrets of this space that the delegate may have used for it, with
    /// `secret.use` or `run`. The caller holds `secret:use` itself. The delegate is
    /// not given the value, but a contained use hands it the ability to extract it (§12.5), and the space reads in the journal and the use ledger that it asked. A `GD` can request bound uses only, through a separated gateway custodian.
    #[serde(default)]
    #[schemars(with = "Vec<Via<SecretHandleId>>")]
    pub secrets: Vec<SecretHandleId>,
    /// At most 24 hours from now for a local delegate.
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[serde(default)]
    pub program: Option<DelegateProgram>,
    /// For `GD`: who else receives the content it reads, such as its model provider. The members
    /// see these names. While none is named, they see that nobody named them.
    #[serde(default)]
    pub services: Vec<DelegateService>,
    /// For `GD`: the hosted assistant behind it. One that was not examined, or failed, gets no
    /// credential (§25 A1).
    #[serde(default)]
    pub assistant: Option<HostedAssistant>,
}

/// A service outside the gateway that a delegate hands content to (PRD §7.5, §17.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegateService {
    pub name: String,
    /// Who operates it.
    #[schemars(with = "Via<OperatingParty>")]
    pub operator: OperatingParty,
    /// Whose infrastructure it runs on, where that is another party's.
    #[serde(default)]
    #[schemars(with = "Option<Via<OperatingParty>>")]
    pub infrastructure: Option<OperatingParty>,
}

/// What a local delegate runs, confined: only system files, `rtk`, `rtk-mcp`, its own files and
/// the workspace are there, and the daemon is its only network peer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegateProgram {
    /// An absolute path or a name in /usr/bin, and its arguments.
    pub command: Vec<String>,
    /// A directory it may change, seen as /workspace. Never one that holds the daemon's state.
    #[serde(default)]
    pub workspace: Option<String>,
}

/// Whether a delegate can still act, and if not, why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DelegateState {
    Active,
    Exited,
    Expired,
    Revoked,
    /// The daemon that served it stopped.
    DaemonStopped,
    /// Work was stopped in its space, and the daemon ended its program (§14.5).
    WorkStopped,
}

/// A delegate's scope and state. Its credential is never here: only where to find it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DelegateView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DelegateClass>")]
    pub class: DelegateClass,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Vec<Via<ThreadId>>")]
    pub threads: Vec<ThreadId>,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    #[schemars(with = "Vec<Via<SecretHandleId>>")]
    pub secrets: Vec<SecretHandleId>,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
    pub state: DelegateState,
    /// The handoff at the gateway, for `GD`.
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub credential_proposal: Option<ProposalId>,
    /// The private file `RTK_CREDENTIAL_FILE` names for a D2 delegate while it is active.
    pub credential_file: Option<String>,
    /// Whether the daemon itself started the program. If not, the caller runs it.
    pub started: bool,
    /// What this class does and does not separate.
    pub isolation: String,
    /// Why the delegate is D2 although a program was given.
    pub isolation_unavailable: Option<String>,
    /// For `GD`: what whoever acts as this delegate has to show, and what its tool was examined
    /// for. The operator grants by it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<GatewayDelegateProof>,
    /// How a program the daemon started ended, and the end of what it printed.
    pub exit: Option<i32>,
    pub output: Option<String>,
}

/// The caller's local delegates, the newest first, with recently ended ones.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DelegateListing {
    pub delegates: Vec<DelegateView>,
}

/// End a delegate at once: its credential, its connections and, for D1, its process.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegateRevokeRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// It finished by itself, so what it already queued still goes out. Otherwise that is
    /// refused too.
    #[serde(default)]
    pub exited: bool,
}

/// Start a call in a space; production availability is governed by call.sframe.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallStartRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    /// `true` hides from the forwarder who speaks: everybody sends without a pause and receives
    /// every voice. `false` shows it and saves bandwidth, where an administrator chose that for the
    /// space with `call.set_speaking_mode`. Left out, the space's own choice counts, and without one
    /// it is hidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_speaking: Option<bool>,
    /// The wake the announcement asks for (§11.1); the caller's wake rights and each recipient's
    /// own policy decide what is granted.
    #[serde(default)]
    #[schemars(with = "Via<WakeLevel>")]
    pub wake: WakeLevel,
    /// Whom to wake; empty asks for everyone else in the space.
    #[serde(default)]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub wake_targets: Vec<PrincipalId>,
}

/// A started call, and the separately reported wake result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallStarted {
    pub call: CallView,
    /// Why the wake was not granted as asked; absent when it was, or none was asked for.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub wake_outcome: Option<Outcome>,
}

/// The call announcement identifies the call without duplicating a tier-3 CallId.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
}

/// Somebody on a telephone in a call, carried by a bridge member.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallPhone {
    /// The bridge's device: its voice in the call is this person's.
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    /// The telephone as the bridge asserts it. Only the bridge vouches for who that is.
    pub caller: String,
    /// Who hears the call on the way: the provider, the carriers and any speech service.
    pub heard_by: String,
}

/// A call as the space's members hold it, not media keys.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallView {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    /// The device that started the call. Its daemon runs the forwarder, or names who does.
    #[schemars(with = "Via<DeviceId>")]
    pub starter: DeviceId,
    /// Who runs the forwarder if the starter's daemon does not, by the starter's word. They see
    /// which devices join, their network addresses and packet sizes and times, including visible video.
    pub forwarded_by: Option<String>,
    /// What the outside forwarder signs about packet metadata. Its promise is advisory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder_logging: Option<String>,
    #[schemars(with = "Vec<Via<DeviceId>>")]
    pub participants: Vec<DeviceId>,
    /// This device's own entry among `participants`, while it takes part. It is not the device's number
    /// where somebody else in the space had that number first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<DeviceId>>")]
    pub own: Option<DeviceId>,
    /// Participants that muted themselves or were muted.
    #[schemars(with = "Vec<Via<DeviceId>>")]
    pub muted: Vec<DeviceId>,
    /// Participants recording the call, each to a declared and ledgered plaintext destination.
    #[schemars(with = "Vec<Via<DeviceId>>")]
    pub recorders: Vec<DeviceId>,
    /// Participants whose voice is somebody's on a telephone.
    pub phones: Vec<CallPhone>,
    pub active: bool,
    pub hidden_speaking: bool,
    /// Media evidence status. Without the §22.4 review record, surfaces must display
    /// "unproven in this build"; completing a call never upgrades this assurance.
    #[serde(with = "call_assurance")]
    #[schemars(schema_with = "call_assurance::schema")]
    pub assurance: EvidenceStatus,
    /// Set while this device has left, muted itself or stopped serving the call and the others
    /// have not been told: why not yet. The device's own media has stopped or gone silent already.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub awaiting: Option<Outcome>,
}

mod call_assurance {
    use rtk_types::EvidenceStatus;
    use serde::{Deserialize, Serialize};

    const ALLOWED: [EvidenceStatus; 6] = [
        EvidenceStatus::Unimplemented,
        EvidenceStatus::ImplementedUnproven,
        EvidenceStatus::Unreviewed,
        EvidenceStatus::Rehearsed,
        EvidenceStatus::ImplementationTested,
        EvidenceStatus::InteropTested,
    ];

    pub fn serialize<S: serde::Serializer>(
        value: &EvidenceStatus,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if !ALLOWED.contains(value) {
            return Err(serde::ser::Error::custom(
                "call media is unproven in this build",
            ));
        }
        value.serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<EvidenceStatus, D::Error> {
        let value = EvidenceStatus::deserialize(d)?;
        if !ALLOWED.contains(&value) {
            return Err(serde::de::Error::custom(
                "call media is unproven in this build",
            ));
        }
        Ok(value)
    }
    pub fn schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type":"string","enum":ALLOWED})
    }
}

/// Authorized participant moderation; no caller-provided authority proof booleans.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallControlRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    pub muted: bool,
}

/// Propose recording/transcription as declared plaintext reception.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallRecordRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(with = "Via<PrincipalId>")]
    pub recorder: PrincipalId,
    pub transcribe: bool,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookKind {
    MemberDelivery,
    Ping,
    Egress,
    Ingest,
}
#[derive(Default, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalEffectScope {
    Notify,
    Page,
    Deploy,
    Billing,
    #[default]
    Unknown,
}
#[derive(Default, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookSigning {
    #[default]
    Ed25519,
    CompatHmac,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum IngestPlacement {
    I1,
    I2,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DigestChoice {
    EveryMessage,
    MentionsAndReplies,
    Summary,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DigestCadence {
    Immediate,
    Hourly,
    Daily,
}
#[derive(Default, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "class", rename_all = "kebab-case")]
pub enum WebhookStance {
    #[default]
    E3AtMostOnce,
    DuplicateTolerant,
    E2 {
        outcome_lookup_url: String,
        #[schemars(with = "Via<DurationMs>")]
        idempotency_window: DurationMs,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Email,
    Slack,
    Github,
    Discord,
    Sms,
    Teams,
    Matrix,
    Telegram,
    Voice,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookState {
    Proposed,
    PendingChallenge,
    Verified,
    Lapsed,
    Removed,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum SecretMode {
    #[serde(rename = "S1")]
    Carry,
    #[serde(rename = "S2-bound")]
    Bound,
    #[serde(rename = "S2-contained")]
    Contained,
    #[serde(rename = "S3")]
    Readable,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SecretBudgetMode {
    None,
    Partitioned,
    Sequenced,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationKind {
    Link(#[schemars(with = "Via<rtk_policy::LinkVerb>")] rtk_policy::LinkVerb),
    Webhook(WebhookKind),
    Bridge,
    Notify,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationMode {
    Link(#[schemars(with = "Via<rtk_policy::RetrievalMode>")] rtk_policy::RetrievalMode),
    Bridge(#[schemars(with = "Via<rtk_proto::BridgeMode>")] rtk_proto::BridgeMode),
    Webhook(WebhookStance),
    Notify(DigestCadence),
}
fn space_alias<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let text = String::deserialize(d)?;
    if text.chars().count() <= 32 {
        Ok(text)
    } else {
        Err(serde::de::Error::custom(
            "space alias exceeds 32 characters",
        ))
    }
}
