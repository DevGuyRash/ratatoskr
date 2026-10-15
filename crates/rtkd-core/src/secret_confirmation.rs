//! Separate-device import confirmation (§7.11 CI-3′, §20.1). This role runs on an already
//! enrolled confirming device. It renders first, waits for an explicit digest-matching human
//! decision on that device's private channel, then returns signed metadata only.
use crate::{Error, Result};
use rtk_crypto::KeyStore;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Signed};
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind, UsePolicy};
use rtk_types::{MraClass, Outcome, UseClass};
use std::{
    io::{BufRead, Read, Write},
    path::Path,
};

pub async fn confirm_device(state: &Path) -> Result<()> {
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
    let mut input = std::io::stdin().lock();
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > 1024 * 1024 {
        return Err(Error::malformed("secret confirmation proposal bounds"));
    }
    let mut bytes = vec![0; size];
    input.read_exact(&mut bytes)?;
    let proposal: rtk_proto::Proposal = rtk_codec::from_slice(&bytes)
        .map_err(|_| Error::malformed("secret confirmation proposal"))?;
    if proposal.principal != endpoint.principal() || endpoint.endpoint().now() >= proposal.expiry {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "confirming principal or expiry",
        ));
    }
    let policy: UsePolicy = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("secret confirmation policy"))?;
    // The grants are rendered and covered by the confirmed digest; they leave this device
    // only together with the human's confirmation of exactly this rendering.
    let mut grants = Vec::new();
    let pass_through: Vec<_> = policy
        .uses
        .iter()
        .filter(|clause| clause.class == UseClass::Mediated(MraClass::Mra4))
        .collect();
    if !pass_through.is_empty() {
        let controller = keys
            .signing_key("daemon-working-controller")
            .map_err(super::custody::domain)?
            .ok_or_else(|| {
                Error::refused(Outcome::CeremonyRequired, "confirming controller key")
            })?;
        let controllers = endpoint
            .endpoint()
            .controller_set()
            .await
            .map_err(super::custody::domain)?;
        if !controllers.keys().iter().any(|material| {
            matches!(material, rtk_proto::KeyMaterial::Ed25519(key) if *key == controller.verifying_key())
        }) {
            return Err(Error::refused(
                Outcome::SignatureInvalid,
                "confirming controller is not in the current set",
            ));
        }
        for clause in pass_through {
            grants.push(
                Signed::sign(
                    ControllerGrant {
                        kind: ControllerGrantKind::PassThrough,
                        creator: policy.creator,
                        handle: policy.handle,
                        generation: policy.generation,
                        recipient: endpoint.principal(),
                        destination: clause.destination.clone(),
                        use_name: clause.name.clone(),
                        expires: policy.expires,
                        acknowledgment: "acknowledged: reveal-equivalent".into(),
                    },
                    &controller,
                )
                .map_err(super::custody::domain)?,
            );
        }
    }
    let (text, digest) = crate::ops::secret::render_activation(&proposal, &grants)?;
    let digest_text = data_encoding::HEXLOWER.encode(&digest.0);
    let mut output = std::io::stdout().lock();
    writeln!(
        output,
        "{}",
        serde_json::json!({ "rendered": text, "digest": digest_text, "device": endpoint.device() })
    )?;
    output.flush()?;
    let mut answer = String::new();
    input.by_ref().take(128).read_line(&mut answer)?;
    if answer.trim_end() != format!("CONFIRM {digest_text}") {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "confirm the rendered digest on this device",
        ));
    }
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
        &key,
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
