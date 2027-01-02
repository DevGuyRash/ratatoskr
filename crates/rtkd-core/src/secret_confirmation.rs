//! Separate-device ceremonies (§20.1; §7.11 CI-3′ and `reveal` for secrets). This role runs on an
//! already enrolled confirming device. It renders first, waits for the person to type
//! back the code it shows under the decision, a decision on that device's private channel, then returns signed metadata only. A reveal
//! also generates the key the value is sealed to, and shows the value only here.
//!
//! It is the ceremony client for every proposal a daemon makes ([`render`]): each is shown in the
//! words of the library that checks the confirmation, so what is confirmed is what is carried out.
use crate::{Error, Result};
use rtk_crypto::{KeyStore, SigningKey};
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Signed};
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind, Destination, Reveal};
use rtk_types::{HasOutcome, Outcome};
use std::{
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

/// The longest this device waits for its peer to hand it a proposal or a sealed value.
const PROTOCOL_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// The confirming device's input, read on its own thread so every wait has a deadline (§10.1):
/// a peer that keeps the input open and silent cannot hold this device, or the reveal key it
/// holds, past the deadline. The human's decision waits until the proposal's own expiry and no
/// shorter (§20.1 condition 4).
pub(crate) struct DeviceInput {
    chunks: tokio::sync::mpsc::Receiver<std::io::Result<Zeroizing<Vec<u8>>>>,
    // A recovery code may be typed here.
    buffered: Zeroizing<Vec<u8>>,
}
impl DeviceInput {
    pub(crate) fn stdin() -> Self {
        let (send, chunks) = tokio::sync::mpsc::channel(16);
        std::thread::spawn(move || {
            let mut input = std::io::stdin();
            let mut buffer = Zeroizing::new([0u8; 8192]);
            loop {
                let chunk = match input.read(buffer.as_mut()) {
                    Ok(0) => break,
                    Ok(count) => Ok(Zeroizing::new(buffer[..count].to_vec())),
                    Err(error) => Err(error),
                };
                let failed = chunk.is_err();
                if send.blocking_send(chunk).is_err() || failed {
                    break;
                }
            }
        });
        Self {
            chunks,
            buffered: Zeroizing::default(),
        }
    }
    /// Buffer at least `wanted` bytes before `deadline`.
    async fn fill(
        &mut self,
        wanted: usize,
        deadline: tokio::time::Instant,
        what: &'static str,
    ) -> Result<()> {
        while self.buffered.len() < wanted {
            match tokio::time::timeout_at(deadline, self.chunks.recv()).await {
                Err(_) => return Err(Error::refused(Outcome::TimedOut, what)),
                Ok(None) => return Err(Error::malformed(what)),
                Ok(Some(chunk)) => self.buffered.extend_from_slice(&chunk?),
            }
        }
        Ok(())
    }
    /// One length-prefixed RCE record, at most 1 MiB.
    async fn record<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(
        &mut self,
        deadline: tokio::time::Instant,
        what: &'static str,
    ) -> Result<T> {
        self.fill(4, deadline, what).await?;
        let size = u32::from_be_bytes([
            self.buffered[0],
            self.buffered[1],
            self.buffered[2],
            self.buffered[3],
        ]) as usize;
        if size > 1024 * 1024 {
            return Err(Error::malformed(what));
        }
        self.fill(4 + size, deadline, what).await?;
        let record = rtk_codec::from_slice(&self.buffered[4..4 + size])
            .map_err(|_| Error::malformed(what))?;
        self.buffered.drain(..4 + size);
        Ok(record)
    }
    /// One line of at most `max` bytes, or the whole input when it ends without one: text a person
    /// pasted, or a command's output.
    pub(crate) async fn text(
        &mut self,
        max: usize,
        what: &'static str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.text_within(max, what, PROTOCOL_WAIT).await
    }
    /// The same, within `wait`.
    pub(crate) async fn text_within(
        &mut self,
        max: usize,
        what: &'static str,
        wait: std::time::Duration,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut scanned = 0;
        loop {
            if let Some(offset) = self.buffered[scanned..]
                .iter()
                .position(|byte| *byte == b'\n')
            {
                let end = scanned + offset;
                if end > max {
                    return Err(Error::malformed(what));
                }
                let line = Zeroizing::new(self.buffered[..=end].to_vec());
                self.buffered.drain(..=end);
                return Ok(line);
            }
            scanned = self.buffered.len();
            if scanned > max {
                return Err(Error::malformed(what));
            }
            match tokio::time::timeout_at(deadline, self.chunks.recv()).await {
                Err(_) => return Err(Error::refused(Outcome::TimedOut, what)),
                Ok(None) if self.buffered.is_empty() => return Err(Error::malformed(what)),
                Ok(None) => return Ok(std::mem::take(&mut self.buffered)),
                Ok(Some(chunk)) => self.buffered.extend_from_slice(&chunk?),
            }
        }
    }
    /// An artifact of the daemon's: a length-prefixed RCE record, or the JSON line in which `rtk`
    /// printed it as `field` on the daemon's machine.
    pub(crate) async fn artifact<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(
        &mut self,
        field: &str,
        what: &'static str,
    ) -> Result<T> {
        let deadline = tokio::time::Instant::now() + PROTOCOL_WAIT;
        self.fill(1, deadline, what).await?;
        // No record is long enough for its size to begin with this byte.
        if self.buffered[0] != b'{' {
            return self.record(deadline, what).await;
        }
        let line = self.text(1024 * 1024, what).await?;
        let value: serde_json::Value =
            serde_json::from_slice(&line).map_err(|_| Error::malformed(what))?;
        printed(&value, field, what)
    }
    pub(crate) async fn line(&mut self, deadline: tokio::time::Instant) -> Result<Vec<u8>> {
        const WHAT: &str = "separate device input";
        loop {
            if let Some(end) = self.buffered.iter().position(|byte| *byte == b'\n') {
                if end >= 128 {
                    return Err(Error::refused(Outcome::CeremonyRequired, WHAT));
                }
                return Ok(self.buffered.drain(..=end).collect());
            }
            if self.buffered.len() >= 128 {
                return Err(Error::refused(Outcome::CeremonyRequired, WHAT));
            }
            self.fill(self.buffered.len() + 1, deadline, WHAT).await?;
        }
    }
    /// Show the person a decision with `show`, and wait until they type back the code that goes
    /// with it; anything else declines. The code is made here and now: whoever wrote what was
    /// carried to this device cannot know it, and whatever came in before it is shown is dropped,
    /// so only somebody who reads this device's display answers (§20.1 conditions 1 and 3). The
    /// deadline is when the decision itself lapses; one that never does has none (condition 4).
    pub(crate) async fn confirmed_by_human(
        &mut self,
        deadline: impl Into<Option<tokio::time::Instant>>,
        show: impl FnOnce(&str) -> Result<()>,
    ) -> Result<()> {
        // tokio's clock has no last instant. A year is longer than anybody leaves this open.
        const OPEN: std::time::Duration = std::time::Duration::from_secs(365 * 24 * 60 * 60);
        let deadline = deadline
            .into()
            .unwrap_or_else(|| tokio::time::Instant::now() + OPEN);
        const WHAT: &str = "that was not the code shown under the decision, so nothing was signed: run the command again and type the new code it shows";
        let mut random = [0u8; 5];
        rand_core::RngCore::try_fill_bytes(&mut rtk_crypto::OsRng, &mut random)
            .map_err(|_| Error::refused(Outcome::Failed, "confirmation code entropy"))?;
        let code = crate::ceremony::code(&random);
        self.buffered.clear();
        while self.chunks.try_recv().is_ok() {}
        show(&code)?;
        let line = self.line(deadline).await?;
        // The code alone says it: it was made after everything typed before was dropped.
        let line = String::from_utf8_lossy(&line);
        let typed = line.trim();
        let typed = typed.strip_prefix("CONFIRM ").unwrap_or(typed);
        if !typed.eq_ignore_ascii_case(&code) {
            return Err(Error::refused(Outcome::CeremonyRequired, WHAT));
        }
        Ok(())
    }
}

/// The artifact `rtk` printed as `field` in the answer `value`.
fn printed<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(
    value: &serde_json::Value,
    field: &str,
    what: &'static str,
) -> Result<T> {
    let artifact = value
        .pointer("/reply/result")
        .unwrap_or(value)
        .get(field)
        .ok_or_else(|| Error::malformed(what))?;
    serde_json::from_value::<rtk_api::dto::Rce<T>>(artifact.clone())
        .ok()
        .and_then(|artifact| artifact.decode().ok())
        .ok_or_else(|| Error::malformed(what))
}

/// When the human's decision on `proposal` lapses, as a deadline on this device's clock.
pub(crate) fn decision_deadline(
    endpoint: &crate::endpoint::EndpointRuntime,
    proposal: &rtk_proto::Proposal,
) -> tokio::time::Instant {
    let remaining = proposal.expiry.saturating_since(endpoint.endpoint().now());
    tokio::time::Instant::now() + std::time::Duration::from_millis(remaining.as_millis())
}

/// The controller keys this device holds that are in the principal's current controller set:
/// it signs a grant with each, so a set whose use threshold needs several keys can be met on
/// the device the human confirms on (§12.9).
async fn controller_keys(
    endpoint: &crate::endpoint::EndpointRuntime,
    keys: &dyn KeyStore,
) -> Result<Vec<SigningKey>> {
    let controllers = endpoint
        .endpoint()
        .controller_set()
        .await
        .map_err(super::custody::domain)?;
    let mut held = Vec::new();
    for name in crate::second_device::CONTROLLER_KEYS {
        let Some(controller) = keys.signing_key(name).map_err(super::custody::domain)? else {
            continue;
        };
        if controllers.keys().iter().any(|material| {
            matches!(material, rtk_proto::KeyMaterial::Ed25519(key) if *key == controller.verifying_key())
        }) {
            held.push(controller);
        }
    }
    if held.is_empty() {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "no confirming controller key in the current set",
        ));
    }
    Ok(held)
}

/// An enrolled device a person confirms decisions on, with the key it confirms with.
pub(crate) struct ConfirmingDevice {
    pub(crate) endpoint: crate::endpoint::EndpointRuntime,
    keys: std::sync::Arc<rtk_crypto::FileKeyStore>,
    key: SigningKey,
}

impl ConfirmingDevice {
    pub(crate) async fn open(state: &Path) -> Result<Self> {
        if !state.join("endpoint-bootstrap.rce").is_file() {
            return Err(Error::refused(
                Outcome::NotAdmitted,
                "confirming device must already be enrolled",
            ));
        }
        let endpoint = crate::endpoint::EndpointRuntime::open(state).await?;
        let keys = endpoint.identity_keys()?;
        let key = keys
            .signing_key("rtk-sdk.device")
            .map_err(super::custody::domain)?
            .ok_or_else(|| Error::refused(Outcome::NotAdmitted, "confirming device key"))?;
        if key.verifying_key() != endpoint.endpoint().device_key() {
            return Err(Error::refused(
                Outcome::SignatureInvalid,
                "confirming device key",
            ));
        }
        Ok(Self {
            endpoint,
            keys,
            key,
        })
    }

    /// Refuse a proposal of another principal, or one that has lapsed.
    fn admits(&self, proposal: &rtk_proto::Proposal) -> Result<()> {
        let now = self.endpoint.endpoint().now();
        if (now < proposal.created_at || now >= proposal.expiry)
            && matches!(
                rtk_sdk::proposal_decision(proposal),
                Ok(rtk_sdk::TypedDecision::Identity(
                    rtk_sdk::identity_ops::IdentityDecision::LinkDevice { .. }
                ))
            )
        {
            return Err(Error::denied(
                "The link proposal has expired or has not begun. Check both clocks. If the 15 minutes expired, start a new invitation with rtk computer add.",
            ));
        }
        if proposal.principal != self.endpoint.principal() || now >= proposal.expiry {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "confirming principal or expiry",
            ));
        }
        Ok(())
    }

    /// Show `proposal` in the wording both sides render it with, wait for the person to type its
    /// code back, and sign the confirmation.
    pub(crate) async fn confirm(
        &self,
        input: &mut DeviceInput,
        proposal: &rtk_proto::Proposal,
    ) -> Result<Signed<CeremonyConfirmation>> {
        self.admits(proposal)?;
        let (text, digest) = render(proposal)?;
        confirmed(&self.endpoint, &self.key, input, proposal, &text, digest).await
    }
}

/// The proposal in what `rtk` or an organization's authority printed, as `rtkd device confirm` takes it.
pub fn printed_proposal(bytes: &[u8]) -> Result<rtk_api::dto::Rce<rtk_proto::Proposal>> {
    const WHAT: &str = "confirmation proposal";
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| Error::malformed(WHAT))?;
    let proposal: rtk_proto::Proposal = printed(&value, "proposal", WHAT)?;
    rtk_api::dto::Rce::new(&proposal).map_err(|_| Error::malformed(WHAT))
}

pub async fn confirm_device(state: &Path, reveal: bool) -> Result<()> {
    let device = ConfirmingDevice::open(state).await?;
    let ConfirmingDevice {
        endpoint,
        keys,
        key,
    } = &device;
    if reveal {
        return confirm_reveal(endpoint, keys.as_ref(), key).await;
    }
    let mut input = DeviceInput::stdin();
    let proposal: rtk_proto::Proposal = input.artifact("proposal", "confirmation proposal").await?;
    device.admits(&proposal)?;
    if proposal.class != rtk_proto::CeremonyClass::SecretActivation {
        let confirmation = device.confirm(&mut input, &proposal).await?;
        return print_confirmation(&proposal, &confirmation, &[]);
    }
    let (policy, created) = crate::ops::secret::activation_decision(&proposal.decision)?;
    // The grants are rendered and covered by the confirmed digest; they leave this device
    // only together with the human's confirmation of exactly this rendering.
    let mut grants = Vec::new();
    let granted: Vec<_> = policy
        .uses
        .iter()
        .filter_map(|clause| Some((clause, policy.needed_grant(clause)?)))
        .collect();
    if !granted.is_empty() {
        let controllers = controller_keys(endpoint, keys.as_ref()).await?;
        let recipients = crate::ops::secret::grantees(&policy);
        for ((clause, kind), recipient) in granted.into_iter().flat_map(|granted| {
            recipients
                .iter()
                .map(move |recipient| (granted.clone(), *recipient))
        }) {
            for controller in &controllers {
                grants.push(
                    Signed::sign(
                        ControllerGrant {
                            acknowledgment: kind.acknowledgment().into(),
                            kind: kind.clone(),
                            creator: policy.creator,
                            handle: policy.handle,
                            generation: policy.generation,
                            recipient,
                            destination: clause.destination.clone(),
                            use_name: clause.name.clone(),
                            expires: policy.expires,
                        },
                        controller,
                    )
                    .map_err(super::custody::domain)?,
                );
            }
        }
    }
    if let Some(crate::ops::secret::Creation::Mint(target)) =
        created.as_ref().map(|created| &created.creation)
    {
        for controller in &controller_keys(endpoint, keys.as_ref()).await? {
            grants.push(
                Signed::sign(target.grant(policy.creator, proposal.expiry), controller)
                    .map_err(super::custody::domain)?,
            );
        }
    }
    // With two of the owner's controllers here, nobody else has to sign.
    if let Some(top_up) = ControllerGrant::top_up(&policy) {
        for controller in &controller_keys(endpoint, keys.as_ref()).await? {
            grants.push(Signed::sign(top_up.clone(), controller).map_err(super::custody::domain)?);
        }
    }
    let (mut text, digest) = crate::ops::secret::render_activation(&proposal, &grants)?;
    // Only the deciding device supplies names. Keep each signed ID visible
    // even when the local credential has a familiar handle.
    for target in policy.relay.iter().flat_map(|r| &r.targets) {
        if let rtk_proto::RelayTarget::Principal(id) = target
            && let Ok(facts) = endpoint.endpoint().identity_facts(*id).await
            && let Some(name) = facts.credential.statement.handle
        {
            text.push_str(&format!("{} is principal {id}.\n", name.escape_default()));
        }
    }
    let confirmation = confirmed(endpoint, key, &mut input, &proposal, &text, digest).await?;
    print_confirmation(&proposal, &confirmation, &grants)
}

/// The words and digest of a decision that is confirmed as it stands, from the library that will
/// check the confirmation. An activation's also cover the grants the confirming device signs
/// ([`crate::ops::secret::render_activation`]), and a reveal's the key it generates
/// ([`crate::ops::secret::render_reveal`]).
pub fn render(proposal: &rtk_proto::Proposal) -> Result<(String, rtk_proto::RenderedDigest)> {
    use rtk_proto::CeremonyClass;
    // Everything the endpoint itself asks a person is one of its typed decisions.
    let unknown = match rtk_sdk::render_proposal(proposal) {
        Ok(_)
            if matches!(
                rtk_sdk::proposal_decision(proposal),
                Ok(rtk_sdk::TypedDecision::ControllerStatement(_))
            ) =>
        {
            return Err(Error::malformed(crate::ceremony::CONTROLLERS_SIGN));
        }
        Ok(rendered) => return Ok((rendered.text, rendered.digest)),
        Err(error) => super::custody::domain(error),
    };
    if unknown.outcome() != Outcome::Malformed {
        return Err(unknown);
    }
    let bytes = proposal.decision.as_slice();
    let text = match proposal.class {
        // An organization's manifest review and approvals (§12.9, §25 F1).
        CeremonyClass::ConsentLoosening => {
            rtk_codec::from_slice::<rtk_authority::ReviewedManifest>(bytes)
                .ok()
                .filter(|review| review.proposal().is_ok_and(|own| own.id == proposal.id))
                .and_then(|review| review.render().ok())
        }
        CeremonyClass::HumanApproval => {
            rtk_codec::from_slice::<rtk_proto::ControllerStatement>(bytes)
                .ok()
                .filter(|statement| {
                    rtk_authority::approval_proposal(statement, proposal.principal)
                        .is_ok_and(|own| own.id == proposal.id)
                })
                .and_then(|statement| rtk_authority::render_approval(&statement).ok())
        }
        // Someone who asks to join, or redeems a link: both sides compare the code it shows.
        CeremonyClass::HostConfidentialJoin | CeremonyClass::ApproveOnRedeem => {
            rtk_codec::from_slice::<rtk_links::admission::AdmissionContext>(bytes)
                .ok()
                .and_then(|context| rtk_links::admission::render_ceremony(&context).ok())
        }
        #[cfg(feature = "notify")]
        CeremonyClass::PlatformAccountLink | CeremonyClass::BridgeProposedOperation => {
            rtk_bridges::identity::render(proposal).ok()
        }
        CeremonyClass::SecretReveal => {
            return Err(Error::malformed(
                "a reveal is made for a key this device generates: use `rtkd device reveal`",
            ));
        }
        _ => None,
    }
    .ok_or(unknown)?;
    let digest = rtk_proto::rendered_digest(proposal, &text).map_err(super::custody::domain)?;
    Ok((text, digest))
}

/// Show the decision and its code, wait for the person to type the code back, and sign the
/// confirmation.
async fn confirmed(
    endpoint: &crate::endpoint::EndpointRuntime,
    key: &SigningKey,
    input: &mut DeviceInput,
    proposal: &rtk_proto::Proposal,
    text: &str,
    digest: rtk_proto::RenderedDigest,
) -> Result<Signed<CeremonyConfirmation>> {
    let digest_text = data_encoding::HEXLOWER.encode(&digest.0);
    let mut output = std::io::stdout().lock();
    input
        .confirmed_by_human(decision_deadline(endpoint, proposal), |code| {
            writeln!(
                output,
                "{}",
                serde_json::json!({ "rendered": text, "digest": digest_text, "comparison_code": crate::ceremony::short_code(&digest.0), "code": code, "device": endpoint.device() })
            )?;
            Ok(output.flush()?)
        })
        .await?;
    Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: digest,
            channel: CeremonyChannel::SeparateDevice,
            device: endpoint.device(),
            confirmed_at: endpoint.endpoint().now(),
        },
        key,
    )
    .map_err(super::custody::domain)
}

/// Print the signed confirmation for `rtk confirm`.
fn print_confirmation(
    proposal: &rtk_proto::Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
    grants: &[Signed<ControllerGrant>],
) -> Result<()> {
    let grants = grants
        .iter()
        .map(|grant| {
            rtk_api::dto::Rce::new(grant).map_err(|_| Error::malformed("controller grant"))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut output = std::io::stdout().lock();
    let request = rtk_api::dto::ConfirmRequest {
        proposal: proposal.id,
        confirmation: Some(
            rtk_api::dto::Rce::new(confirmation)
                .map_err(|_| Error::malformed("secret confirmation"))?,
        ),
        secret_grants: grants,
    };
    writeln!(
        output,
        "{}",
        serde_json::to_string(&request)
            .map_err(|_| Error::malformed("secret confirmation reply"))?
    )?;
    output.flush()?;
    Ok(())
}

/// A reveal (§7.11 `reveal`, §20.1): this device generates the key the value will be sealed
/// to and hands out its public half, renders the proposal made for exactly that key, signs the
/// controller's reveal grant where the policy needs one, and after the human confirms the
/// rendered code, returns the confirmation. When the caller brings back the value sealed to
/// this device's key, it is opened and shown here, and nowhere else. With too few controller keys to
/// reveal at once (§12.9), it also signs the statement the principal's devices can object to, keeps
/// the key in its key store and ends: [`finish_reveal`] shows the value.
async fn confirm_reveal(
    endpoint: &crate::endpoint::EndpointRuntime,
    keys: &dyn KeyStore,
    key: &SigningKey,
) -> Result<()> {
    let reveal_key = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng);
    let mut output = std::io::stdout().lock();
    writeln!(
        output,
        "{}",
        serde_json::json!({
            "reveal_key": data_encoding::HEXLOWER.encode(&reveal_key.public_key().to_bytes()),
            "device": endpoint.device(),
        })
    )?;
    output.flush()?;
    let mut input = DeviceInput::stdin();
    let proposal: rtk_proto::Proposal =
        input.artifact("proposal", "secret reveal proposal").await?;
    let decision: crate::ops::secret::RevealDecision = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("secret reveal decision"))?;
    // A proposal for any other key would let whoever relayed it read the value.
    if proposal.principal != endpoint.principal()
        || endpoint.endpoint().now() >= proposal.expiry
        || decision.reveal_key != reveal_key.public_key()
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "reveal principal, expiry or key",
        ));
    }
    let policy = &decision.policy;
    let mut grants = Vec::new();
    let mut controllers = Vec::new();
    if policy.reveal == Reveal::Controller {
        // One statement, signed by every controller key of the current set this device holds.
        let grant = ControllerGrant {
            kind: ControllerGrantKind::Reveal,
            creator: policy.creator,
            handle: policy.handle,
            generation: policy.generation,
            recipient: decision.recipient,
            // A reveal has no use destination: the confirmed digest binds the device and its
            // reveal key instead.
            destination: Destination::Executable {
                digest: [0; 32],
                arguments: Vec::new(),
            },
            use_name: "reveal".into(),
            expires: proposal.expiry,
            acknowledgment: "reveal".into(),
        };
        controllers = controller_keys(endpoint, keys).await?;
        for controller in &controllers {
            grants.push(Signed::sign(grant.clone(), controller).map_err(super::custody::domain)?);
        }
    }
    let (mut text, digest) =
        crate::ops::secret::render_reveal(&proposal, endpoint.device(), &grants)?;
    let allow = rtk_proto::ControllerStatementBody::RevealAllow {
        secret: policy.handle,
        decision: digest.0,
    };
    let waits = policy.reveal == Reveal::Controller && {
        let set = endpoint.endpoint().controller_set().await;
        let set = set.map_err(super::custody::domain)?;
        !rtk_identity::effective_without_window(&set, &allow, controllers.len())
    };
    if waits {
        text.push_str("This device holds too few controller keys to show the value at once. It prints a confirmation and then a statement. From when you hand in the statement with `rtk consent answer`, every device of yours can object for 72 hours. If none does, hand in the confirmation with `rtk confirm` within two days after that, and show the value here with `rtkd device reveal --finish`. This device keeps the key for it until then.\n");
    }
    let digest_text = data_encoding::HEXLOWER.encode(&digest.0);
    input
        .confirmed_by_human(decision_deadline(endpoint, &proposal), |code| {
            writeln!(
                output,
                "{}",
                serde_json::json!({ "rendered": text, "digest": digest_text, "code": code, "device": endpoint.device() })
            )?;
            Ok(output.flush()?)
        })
        .await?;
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: digest,
            channel: CeremonyChannel::SeparateDevice,
            device: endpoint.device(),
            confirmed_at: endpoint.endpoint().now(),
        },
        key,
    )
    .map_err(super::custody::domain)?;
    let request = rtk_api::dto::ConfirmRequest {
        proposal: proposal.id,
        confirmation: Some(
            rtk_api::dto::Rce::new(&confirmation)
                .map_err(|_| Error::malformed("secret reveal confirmation"))?,
        ),
        secret_grants: grants
            .iter()
            .map(|grant| {
                rtk_api::dto::Rce::new(grant).map_err(|_| Error::malformed("controller grant"))
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let request =
        serde_json::to_string(&request).map_err(|_| Error::malformed("secret reveal reply"))?;
    if waits {
        let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal: endpoint.principal(),
                body: allow,
                signed_at: endpoint.endpoint().now(),
            },
            &controllers.iter().collect::<Vec<_>>(),
        )
        .map_err(super::custody::domain)?;
        keys.put_agreement_key(&waiting_key(policy.handle), &reveal_key)
            .map_err(super::custody::domain)?;
        let statement = rtk_api::dto::Rce::new(&statement).map_err(super::custody::domain)?;
        let statement = serde_json::json!({ "statement": statement });
        writeln!(output, "{request}\n{statement}")?;
        return Ok(output.flush()?);
    }
    writeln!(output, "{request}")?;
    output.flush()?;
    let sealed: rtk_proto::SecretEnvelope = input.artifact("sealed", "sealed reveal").await?;
    show(endpoint, &reveal_key, &decision, &sealed)
}

/// Where this device keeps the key of a reveal of `secret` that waits for objections. A later reveal
/// of the same secret takes its place.
fn waiting_key(secret: rtk_types::SecretHandleId) -> String {
    format!("daemon-reveal-{}", secret.to_bare_string())
}

/// Show the value of a reveal this device confirmed before its objection window (§12.9), from what
/// `rtk secret reveal` prints once the daemon confirmed it. The key it was sealed to is destroyed.
pub async fn finish_reveal(state: &Path) -> Result<()> {
    const WHAT: &str = "sealed reveal";
    let device = ConfirmingDevice::open(state).await?;
    let line = DeviceInput::stdin().text(1024 * 1024, WHAT).await?;
    let answer: serde_json::Value =
        serde_json::from_slice(&line).map_err(|_| Error::malformed(WHAT))?;
    let proposal: rtk_proto::Proposal = printed(&answer, "proposal", WHAT)?;
    let decision: crate::ops::secret::RevealDecision = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("secret reveal decision"))?;
    let name = waiting_key(decision.policy.handle);
    let key = device
        .keys
        .agreement_key(&name)
        .map_err(super::custody::domain)?
        .ok_or_else(|| {
            Error::refused(
                Outcome::NotFound,
                "no reveal of this secret waits on this device",
            )
        })?;
    let sealed = printed(&answer, "sealed", WHAT).map_err(|_| {
        Error::refused(
            Outcome::CeremonyRequired,
            "the value is not sealed yet: run `rtk confirm` with what this device printed, then `rtk secret reveal` again",
        )
    })?;
    show(&device.endpoint, &key, &decision, &sealed)?;
    device.keys.remove(&name).map_err(super::custody::domain)?;
    Ok(())
}

/// Open the value sealed to `reveal_key`, a key of this device, and show it here.
fn show(
    endpoint: &crate::endpoint::EndpointRuntime,
    reveal_key: &rtk_crypto::X25519Secret,
    decision: &crate::ops::secret::RevealDecision,
    sealed: &rtk_proto::SecretEnvelope,
) -> Result<()> {
    let mut output = std::io::stdout().lock();
    if sealed.device != endpoint.device() || sealed.custodian_key != reveal_key.public_key() {
        return Err(Error::refused(
            Outcome::DecryptFailed,
            "sealed for another device or key",
        ));
    }
    let value = rtk_crypto::hpke_open(
        reveal_key,
        rtk_custodian::reveal::REVEAL_INFO,
        &rtk_custodian::reveal::reveal_aad(&decision.policy, decision.recipient, endpoint.device()),
        &sealed.envelope,
    )
    .map_err(|_| Error::refused(Outcome::DecryptFailed, "sealed reveal"))?;
    // Shown on this device's private channel: text as text, anything else as base64.
    match std::str::from_utf8(&value) {
        Ok(text) => {
            output.write_all(b"{\"value\":")?;
            serde_json::to_writer(&mut output, text)
                .map_err(|_| Error::malformed("revealed value"))?;
            output.write_all(b"}\n")?;
        }
        Err(_) => {
            let encoded = zeroize::Zeroizing::new(data_encoding::BASE64.encode(&value));
            writeln!(output, "{{\"value_base64\":\"{}\"}}", encoded.as_str())?;
        }
    }
    output.flush()?;
    Ok(())
}
