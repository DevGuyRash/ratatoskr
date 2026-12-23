//! Separate-device ceremonies (§20.1; §7.11 CI-3′ and `reveal` for secrets). This role runs on an
//! already enrolled confirming device. It renders first, waits for an explicit digest-matching
//! human decision on that device's private channel, then returns signed metadata only. A reveal
//! also generates the key the value is sealed to, and shows the value only here.
use crate::{Error, Result};
use rtk_crypto::{KeyStore, SigningKey};
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Signed};
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind, Destination, Reveal};
use rtk_types::{MraClass, Outcome, UseClass};
use std::{
    io::{Read, Write},
    path::Path,
};

/// The longest this device waits for its peer to hand it a proposal or a sealed value.
const PROTOCOL_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// The confirming device's input, read on its own thread so every wait has a deadline (§10.1):
/// a peer that keeps the input open and silent cannot hold this device, or the reveal key it
/// holds, past the deadline. The human's decision waits until the proposal's own expiry and no
/// shorter (§20.1 condition 4).
pub(crate) struct DeviceInput {
    chunks: tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    buffered: Vec<u8>,
}
impl DeviceInput {
    pub(crate) fn stdin() -> Self {
        let (send, chunks) = tokio::sync::mpsc::channel(16);
        std::thread::spawn(move || {
            let mut input = std::io::stdin();
            let mut buffer = [0u8; 8192];
            loop {
                let chunk = match input.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => Ok(buffer[..count].to_vec()),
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
            buffered: Vec::new(),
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
    pub(crate) async fn text(&mut self, max: usize, what: &'static str) -> Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + PROTOCOL_WAIT;
        loop {
            if let Some(end) = self.buffered.iter().position(|byte| *byte == b'\n') {
                return Ok(self.buffered.drain(..=end).collect());
            }
            if self.buffered.len() > max {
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
    /// The proposal to confirm: a length-prefixed RCE record, or the JSON line `rtk proposal get`
    /// printed on the daemon's machine.
    async fn proposal(&mut self, what: &'static str) -> Result<rtk_proto::Proposal> {
        let deadline = tokio::time::Instant::now() + PROTOCOL_WAIT;
        self.fill(1, deadline, what).await?;
        // No record is long enough for its size to begin with this byte.
        if self.buffered[0] != b'{' {
            return self.record(deadline, what).await;
        }
        let line = self.text(1024 * 1024, what).await?;
        let value: serde_json::Value =
            serde_json::from_slice(&line).map_err(|_| Error::malformed(what))?;
        let proposal = value
            .pointer("/reply/result/proposal")
            .or_else(|| value.get("proposal"))
            .ok_or_else(|| Error::malformed(what))?;
        serde_json::from_value::<rtk_api::dto::Rce<rtk_proto::Proposal>>(proposal.clone())
            .ok()
            .and_then(|proposal| proposal.decode().ok())
            .ok_or_else(|| Error::malformed(what))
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
    /// The human types back the code this device rendered; anything else declines.
    pub(crate) async fn confirmed_by_human(
        &mut self,
        digest: &str,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        const WHAT: &str = "confirm the rendered digest on this device";
        let line = self.line(deadline).await?;
        if String::from_utf8_lossy(&line).trim_end() != format!("CONFIRM {digest}") {
            return Err(Error::refused(Outcome::CeremonyRequired, WHAT));
        }
        Ok(())
    }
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

pub async fn confirm_device(state: &Path, reveal: bool) -> Result<()> {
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
    if reveal {
        return confirm_reveal(&endpoint, keys.as_ref(), &key).await;
    }
    let mut input = DeviceInput::stdin();
    let proposal = input.proposal("confirmation proposal").await?;
    if proposal.principal != endpoint.principal() || endpoint.endpoint().now() >= proposal.expiry {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "confirming principal or expiry",
        ));
    }
    if proposal.class != rtk_proto::CeremonyClass::SecretActivation {
        // Every other decision has one owner of its wording, the library both sides render with.
        let rendered = rtk_sdk::render_proposal(&proposal).map_err(super::custody::domain)?;
        return confirm(
            &endpoint,
            &key,
            &mut input,
            &proposal,
            &rendered.text,
            rendered.digest,
            &[],
        )
        .await;
    }
    let (policy, _) = crate::ops::secret::activation_decision(&proposal.decision)?;
    // The grants are rendered and covered by the confirmed digest; they leave this device
    // only together with the human's confirmation of exactly this rendering.
    let mut grants = Vec::new();
    let pass_through: Vec<_> = policy
        .uses
        .iter()
        .filter(|clause| clause.class == UseClass::Mediated(MraClass::Mra4))
        .collect();
    if !pass_through.is_empty() {
        let controllers = controller_keys(&endpoint, keys.as_ref()).await?;
        let recipients = crate::ops::secret::pass_through_grantees(&policy);
        for (clause, recipient) in pass_through
            .into_iter()
            .flat_map(|clause| recipients.iter().map(move |recipient| (clause, *recipient)))
        {
            for controller in &controllers {
                grants.push(
                    Signed::sign(
                        ControllerGrant {
                            kind: ControllerGrantKind::PassThrough,
                            creator: policy.creator,
                            handle: policy.handle,
                            generation: policy.generation,
                            recipient,
                            destination: clause.destination.clone(),
                            use_name: clause.name.clone(),
                            expires: policy.expires,
                            acknowledgment: "acknowledged: reveal-equivalent".into(),
                        },
                        controller,
                    )
                    .map_err(super::custody::domain)?,
                );
            }
        }
    }
    let (text, digest) = crate::ops::secret::render_activation(&proposal, &grants)?;
    confirm(
        &endpoint, &key, &mut input, &proposal, &text, digest, &grants,
    )
    .await
}

/// Show the decision and its code, wait for the person to type the code back, and print the signed
/// confirmation for `rtk confirm`.
async fn confirm(
    endpoint: &crate::endpoint::EndpointRuntime,
    key: &SigningKey,
    input: &mut DeviceInput,
    proposal: &rtk_proto::Proposal,
    text: &str,
    digest: rtk_proto::RenderedDigest,
    grants: &[Signed<ControllerGrant>],
) -> Result<()> {
    let digest_text = data_encoding::HEXLOWER.encode(&digest.0);
    let mut output = std::io::stdout().lock();
    writeln!(
        output,
        "{}",
        serde_json::json!({ "rendered": text, "digest": digest_text, "device": endpoint.device() })
    )?;
    output.flush()?;
    input
        .confirmed_by_human(&digest_text, decision_deadline(endpoint, proposal))
        .await?;
    let grants = grants
        .iter()
        .map(|grant| {
            rtk_api::dto::Rce::new(grant).map_err(|_| Error::malformed("controller grant"))
        })
        .collect::<Result<Vec<_>>>()?;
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
/// this device's key, it is opened and shown here, and nowhere else.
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
    let proposal: rtk_proto::Proposal = input
        .record(
            tokio::time::Instant::now() + PROTOCOL_WAIT,
            "secret reveal proposal",
        )
        .await?;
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
        for controller in controller_keys(endpoint, keys).await? {
            grants.push(Signed::sign(grant.clone(), &controller).map_err(super::custody::domain)?);
        }
    }
    let (text, digest) = crate::ops::secret::render_reveal(&proposal, endpoint.device(), &grants)?;
    let digest_text = data_encoding::HEXLOWER.encode(&digest.0);
    writeln!(
        output,
        "{}",
        serde_json::json!({ "rendered": text, "digest": digest_text, "device": endpoint.device() })
    )?;
    output.flush()?;
    input
        .confirmed_by_human(&digest_text, decision_deadline(endpoint, &proposal))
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
    writeln!(
        output,
        "{}",
        serde_json::to_string(&request).map_err(|_| Error::malformed("secret reveal reply"))?
    )?;
    output.flush()?;
    let sealed: rtk_proto::SecretEnvelope = input
        .record(tokio::time::Instant::now() + PROTOCOL_WAIT, "sealed reveal")
        .await?;
    if sealed.device != endpoint.device() || sealed.custodian_key != reveal_key.public_key() {
        return Err(Error::refused(
            Outcome::DecryptFailed,
            "sealed for another device or key",
        ));
    }
    let value = rtk_crypto::hpke_open(
        &reveal_key,
        rtk_custodian::reveal::REVEAL_INFO,
        &rtk_custodian::reveal::reveal_aad(policy, decision.recipient, endpoint.device()),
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
