//! The native client of a person's recovery code (PRD §4.6, §4.2, §20.1): the only place a code is
//! shown, and the only place it is typed.
//!
//! - [`save`], on the person's second device: the daemon releases the code its device made at
//!   enrollment, sealed to a key made here, once the person confirmed that here.
//! - [`spend`], on any device of the person that hosts no agent, when every device of the principal
//!   is lost: the new device's request and the code go in; a certificate for that device and the
//!   change to a fresh code come out. The person has the fresh code before anything signed with the
//!   old one leaves this process, so an interruption never costs both.
//!
//! No code, and nothing it is derived from, is written to a file, an argument or a daemon.

use crate::{Error, Result, ops::domain, secret_confirmation::DeviceInput};
use rtk_crypto::{HpkeEnvelope, OsRng, VerifyingKey, X25519Secret};
use rtk_identity::{RecoveryCode, RecoveryKeyRotation, RecoveryProof, RecoveryRequest};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_sdk::{RecoverySetupDecision, TypedDecision};
use rtk_types::{ClientClass, KeyCustody, Outcome, PrincipalId};
use serde::{Serialize, de::DeserializeOwned};
use std::{path::Path, time::Duration};
use zeroize::Zeroizing;

const MAX_TEXT: usize = 256 * 1024;
const CODE_BYTES: usize = 16;
/// How long a person has to find and type a code.
const PERSON: Duration = Duration::from_secs(15 * 60);

/// The code as a person writes it down: its 128 bits and a check byte, in groups of four.
pub fn written(code: &[u8; CODE_BYTES]) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0; CODE_BYTES + 1]);
    bytes[..CODE_BYTES].copy_from_slice(code);
    bytes[CODE_BYTES] = rtk_crypto::sha256(code)[0];
    let text = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(bytes.as_ref()));
    let mut grouped = Zeroizing::new(String::with_capacity(text.len() * 2));
    for (index, symbol) in text.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(symbol);
    }
    grouped
}

/// The code a person typed. A slip in one symbol is found here, before anything is signed.
pub fn typed(text: &str) -> Result<Zeroizing<[u8; CODE_BYTES]>> {
    let wrong = || Error::malformed("recovery code: compare it with what you wrote down");
    // Base32 has no 0, 1 or 8: what looks like them is O, I or B.
    let text: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-')
            .map(|symbol| match symbol.to_ascii_uppercase() {
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                symbol => symbol,
            })
            .collect(),
    );
    let bytes = Zeroizing::new(
        data_encoding::BASE32_NOPAD
            .decode(text.as_bytes())
            .map_err(|_| wrong())?,
    );
    let (code, check) = bytes.split_first_chunk::<CODE_BYTES>().ok_or_else(wrong)?;
    if check != &rtk_crypto::sha256(code)[..1] {
        return Err(wrong());
    }
    Ok(Zeroizing::new(*code))
}

/// Print one line for the person or the next step.
fn print(value: &serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}")?;
    output.flush()?;
    Ok(())
}

/// One record a daemon printed: its text, or the CLI's reply that holds it at `result/field`.
async fn carried<T: DeserializeOwned + Serialize>(
    input: &mut DeviceInput,
    field: &str,
    what: &'static str,
) -> Result<T> {
    let line = input.text(MAX_TEXT, what).await?;
    let line = std::str::from_utf8(&line)
        .map_err(|_| Error::malformed(what))?
        .trim();
    let reply = serde_json::from_str::<serde_json::Value>(line).ok();
    let encoded = match &reply {
        Some(reply) => reply
            .pointer(&format!("/reply/result/{field}"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::malformed(what))?,
        None => line,
    };
    let bytes = data_encoding::BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| Error::malformed(what))?;
    rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed(what))
}

fn text<T: Serialize>(value: &T) -> Result<String> {
    Ok(data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}

/// What the person keeps. Whoever holds it can take over the identity, and it says so (§4.6).
fn sheet(principal: PrincipalId, code: &[u8; CODE_BYTES]) -> serde_json::Value {
    serde_json::json!({
        "principal": principal,
        "code": written(code).as_str(),
        "note": "Write down the principal and the code and keep them apart from your devices. Anyone who holds the code can recover as you; type it only into `rtkd recovery use` on a device of your own.",
    })
}

/// On the person's second device: receive the recovery code of its principal, once.
pub async fn save(state: &Path) -> Result<()> {
    let device = crate::secret_confirmation::ConfirmingDevice::open(state).await?;
    let mut input = DeviceInput::stdin();
    // No proposal can name this key before now, and it is gone when this process ends.
    let recipient = X25519Secret::generate(&mut OsRng);
    print(&serde_json::json!({
        "recipient": data_encoding::HEXLOWER.encode(&recipient.public_key().to_bytes()),
        "device": device.endpoint.device(),
    }))?;
    let proposal = input
        .artifact::<rtk_proto::Proposal>("proposal", "recovery proposal")
        .await?;
    let TypedDecision::RecoverySetup(RecoverySetupDecision {
        key,
        recipient: Some(named),
    }) = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("recovery proposal"))?
    else {
        return Err(Error::malformed("recovery proposal"));
    };
    // One that names another key would release the code to whoever holds that one.
    if named != recipient.public_key() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the proposal releases the code to another client",
        ));
    }
    let confirmation = device.confirm(&mut input, &proposal).await?;
    print(&serde_json::json!({ "confirmation": text(&confirmation)? }))?;
    let sealed: HpkeEnvelope = carried(&mut input, "recovery_code", "sealed recovery code").await?;
    let code = rtk_crypto::hpke_open(
        &recipient,
        rtk_sdk::RECOVERY_CODE_CONTEXT,
        proposal.id.as_bytes(),
        &sealed,
    )
    .map_err(|_| Error::refused(Outcome::DecryptFailed, "sealed recovery code"))?;
    let code: Zeroizing<[u8; CODE_BYTES]> = Zeroizing::new(
        code.as_slice()
            .try_into()
            .map_err(|_| Error::malformed("recovery code"))?,
    );
    if signer(&code)?.verifying_key() != key {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is not the code the principal's devices know",
        ));
    }
    print(&sheet(proposal.principal, &code))
}

fn signer(code: &[u8; CODE_BYTES]) -> Result<RecoveryCode> {
    RecoveryCode::from_bytes(code).map_err(domain)
}

fn fingerprint(key: &VerifyingKey) -> String {
    data_encoding::HEXLOWER.encode(&key.to_bytes()[..8])
}

/// Recover onto the device whose request comes first on the input, with the code typed after it.
pub async fn spend() -> Result<()> {
    let mut input = DeviceInput::stdin();
    let request: RecoveryRequest = carried(&mut input, "handover", "recovery request").await?;
    print(&serde_json::json!({
        "rendered": format!(
            "Recover principal {} onto the new device {} (key {}). Type the recovery code.",
            request.principal,
            request.device,
            fingerprint(&request.device_key),
        ),
    }))?;
    let line = input.text_within(256, "recovery code", PERSON).await?;
    let code = typed(std::str::from_utf8(&line).map_err(|_| Error::malformed("recovery code"))?)?;
    let old = signer(&code)?;
    let mut next = Zeroizing::new([0; CODE_BYTES]);
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, next.as_mut());
    let at = rtk_env::Clock::now(&rtk_env::SystemClock);
    let certificate = DeviceCertificate {
        device: request.device,
        principal: request.principal,
        device_key: request.device_key,
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(request.principal),
        issued_at: at,
    };
    let rotation = RecoveryKeyRotation {
        principal: request.principal,
        new_key: signer(&next)?.verifying_key(),
        rotated_at: at,
    };
    print(&sheet(request.principal, &next))?;
    let digest = data_encoding::HEXLOWER.encode(
        &rtk_proto::tagged_digest("ratatoskr.daemon.recovery", &(&certificate, &rotation))
            .map_err(domain)?[..8],
    );
    print(&serde_json::json!({
        "rendered": "This uses the old code up. Confirm once you have written down the new one: without it the next loss of every device is final.",
        "digest": digest,
    }))?;
    input
        .confirmed_by_human(&digest, tokio::time::Instant::now() + PERSON)
        .await?;
    let proof = RecoveryProof {
        certificate: Signed {
            signature: old.sign(&certificate).map_err(domain)?,
            statement: certificate,
        },
        rotation: Signed {
            signature: old.sign(&rotation).map_err(domain)?,
            statement: rotation,
        },
    };
    print(&serde_json::json!({ "handover": text(&proof)? }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_code_reads_back_and_a_slip_is_found() {
        for seed in 0..32u8 {
            let code: [u8; CODE_BYTES] = rtk_crypto::sha256(&[seed])[..CODE_BYTES]
                .try_into()
                .unwrap();
            let text = written(&code);
            assert_eq!(*typed(&text).unwrap(), code);
            let careless = text.to_lowercase().replace('-', " ").replace('o', "0");
            assert_eq!(*typed(&careless).unwrap(), code);
        }
        let text = written(&[7; CODE_BYTES]);
        let slip = |at: usize| {
            let mut symbols: Vec<char> = text.chars().collect();
            symbols[at] = if symbols[at] == 'A' { 'C' } else { 'A' };
            symbols.into_iter().collect::<String>()
        };
        let found = (0..text.len())
            .filter(|at| text.as_bytes()[*at] != b'-')
            .filter(|at| typed(&slip(*at)).is_err())
            .count();
        // One byte of check misses about one slip in 256.
        assert!(found >= 26, "{found} of 28 slips found");
        assert!(typed("").is_err() && typed(&text[..text.len() - 1]).is_err());
    }
}
