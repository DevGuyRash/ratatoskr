//! A person decides on this computer with a FIDO2 security key (PRD §12.9 CC-2, §20.1, §25 B3).
//!
//! The key is a controller of the principal, and signs over the digest of exactly the decision that
//! was shown. No program gets that signature without the key's PIN and somebody's touch. It does not
//! show what they read: an agent that reaches their session can put another decision on the screen.
//! `rtk-identity` judges what a touch is worth, from what the installation's custodian states of its
//! agents.
//!
//! This part runs in `rtk`, in the person's session, where the key is plugged in and its PIN is asked
//! for on the terminal by libfido2's own programs. The daemon's part says what is to be signed and
//! carries it out.

use crate::{
    Error, Result,
    recovery_key::{ask, plugged, random, text, value},
};
use rtk_api::dto::Rce;
use rtk_identity::{SECURITY_KEY_ORIGIN, SECURITY_KEY_PARTY};
use rtk_proto::{ControllerKeyId, ControllerSignature, KeyMaterial};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

fn domain(error: impl rtk_types::HasOutcome) -> Error {
    crate::ops::domain(error)
}

fn unusable() -> Error {
    Error::refused(
        Outcome::CapabilityAbsent,
        "the security key gave an answer that does not verify. It needs FIDO2 with ES256 and a PIN",
    )
}

/// One signature that a security key is asked for.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Touch {
    /// The security key that signs.
    pub key: Rce<KeyMaterial>,
    /// What the signature is for, in words.
    pub what: String,
    /// The exact bytes it covers.
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

/// A step of making security keys the controllers of the principal (`rtk enroll --security-key`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum KeyStep {
    /// Select the pending admission again on confirmation. Only the
    /// authority supplies the certificate this device will sign.
    DeviceCode {
        ticket: String,
        selection: serde_json::Value,
        digest: [u8; 32],
        touch: Option<Touched>,
    },
    /// Which security keys are controllers already.
    Held,
    /// What has to be signed so that `keys` are the controllers.
    Plan {
        keys: Vec<Rce<KeyMaterial>>,
        /// A controller that was lost, whose place the first new key takes.
        #[serde(default)]
        replaces: Option<ControllerKeyId>,
    },
    /// The plan as it was given, and the keys' signatures in the order of its touches.
    Carry {
        plan: Rce<enroll::Plan>,
        signatures: Vec<Rce<ControllerSignature>>,
    },
}

/// What the daemon answers to a [`KeyStep`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAnswer {
    Held(Vec<Rce<KeyMaterial>>),
    Plan {
        plan: Rce<enroll::Plan>,
        touches: Vec<Touch>,
    },
}

/// A decision as the daemon hands it to the person's session, to be shown and signed there.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Shown {
    pub proposal: Rce<rtk_proto::Proposal>,
    /// Who the people it names are. Hints of this installation, which the signature does not cover.
    pub who: String,
    /// What a touch is worth here.
    pub worth: String,
    pub device: rtk_types::DeviceId,
    pub at: rtk_types::Timestamp,
    /// The security keys that may answer.
    pub keys: Vec<Rce<KeyMaterial>>,
}

/// What a person decided about a proposal by touching a security key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Touched {
    pub presence: Rce<rtk_proto::Presence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_grants: Vec<Rce<rtk_secrets::policy::SignedGrant>>,
    pub confirmed_at: rtk_types::Timestamp,
}

/// The bytes that libfido2 prints as a CBOR byte string.
fn unwrapped(said: &[u8]) -> Result<Vec<u8>> {
    let (length, rest) = match said {
        [head @ 0x40..=0x57, rest @ ..] => (usize::from(head - 0x40), rest),
        [0x58, length, rest @ ..] => (usize::from(*length), rest),
        [0x59, high, low, rest @ ..] => (usize::from(u16::from_be_bytes([*high, *low])), rest),
        _ => return Err(unusable()),
    };
    (rest.len() == length)
        .then(|| rest.to_vec())
        .ok_or_else(unusable)
}

fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{SECURITY_KEY_ORIGIN}","crossOrigin":false}}"#
    )
    .into_bytes()
}

/// The security keys a person means: the ones they named, or every one that is plugged in.
pub fn devices(named: &[String]) -> Result<Vec<String>> {
    let found = if named.is_empty() {
        plugged()?
    } else {
        named.to_vec()
    };
    if found.is_empty() {
        return Err(Error::refused(
            Outcome::NotFound,
            "no security key is plugged in",
        ));
    }
    Ok(found)
}

/// Make a credential for Ratatoskr's decisions on the security key at `device`.
fn made(device: &str) -> Result<KeyMaterial> {
    eprintln!(
        "rtk: type the PIN of the security key {device} when it is asked for, and touch the key when it blinks. It makes a new credential"
    );
    let party = rtk_identity::security_key_party().map_err(domain)?;
    let user = random::<16>();
    let (options, state) = party.start_registration(&user, "controller");
    let options = serde_json::to_value(&options).map_err(|_| unusable())?;
    let challenge = options
        .pointer("/challenge")
        .or_else(|| options.pointer("/publicKey/challenge"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(unusable)?;
    let client = client_data("webauthn.create", challenge);
    let said = ask(
        "fido2-cred",
        &["-M", "-v", device],
        &[
            text(&rtk_crypto::sha256(&client)),
            SECURITY_KEY_PARTY.to_owned(),
            "controller".to_owned(),
            text(&user),
        ],
    )?;
    // The authenticator data comes as a CBOR byte string, which is how the object holds it. Who made
    // the key is not asked (§4.11), so its own statement about that is left out.
    let data = value(&said, 3)?;
    let id = value(&said, 4)?;
    let object = [
        &b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData"[..],
        &data,
    ]
    .concat();
    let encode = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
    let (credential_id, cose_key) = party
        .finish_registration(&state, &encode(&id), &encode(&object), &encode(&client))
        .map_err(|_| unusable())?;
    Ok(KeyMaterial::Passkey {
        credential_id,
        cose_key,
    })
}

/// Whether the security key at `device` holds `credential`. It answers without a PIN or a touch.
fn holds(device: &str, credential: &[u8]) -> bool {
    ask(
        "fido2-assert",
        &["-G", "-t", "up=false", device],
        &[
            text(&random::<32>()),
            SECURITY_KEY_PARTY.to_owned(),
            text(credential),
        ],
    )
    .is_ok()
}

/// Which of `keys` one of the security keys at `devices` holds, each with its device.
fn present<'a>(devices: &[String], keys: &'a [KeyMaterial]) -> Vec<(String, &'a KeyMaterial)> {
    keys.iter()
        .filter_map(|key| {
            let KeyMaterial::Passkey { credential_id, .. } = key else {
                return None;
            };
            let device = devices.iter().find(|device| holds(device, credential_id))?;
            Some((device.clone(), key))
        })
        .collect()
}

/// The signature of the security key at `device` over `bytes`, given for its PIN and a touch.
fn signed(device: &str, key: &KeyMaterial, bytes: &[u8]) -> Result<ControllerSignature> {
    let KeyMaterial::Passkey {
        credential_id,
        cose_key,
    } = key
    else {
        return Err(Error::malformed("security key"));
    };
    let challenge = rtk_crypto::sha256(bytes);
    let client_data_json = client_data(
        "webauthn.get",
        &data_encoding::BASE64URL_NOPAD.encode(&challenge),
    );
    let said = ask(
        "fido2-assert",
        &["-G", "-v", device],
        &[
            text(&rtk_crypto::sha256(&client_data_json)),
            SECURITY_KEY_PARTY.to_owned(),
            text(credential_id),
        ],
    )?;
    let authenticator_data = unwrapped(&value(&said, 2)?)?;
    let signature = value(&said, 3)?.to_vec();
    // The key's own answer is checked here, before anything is asked to act on it.
    rtk_identity::security_key_party()
        .map_err(domain)?
        .verify_assertion(
            credential_id,
            cose_key,
            &challenge,
            &authenticator_data,
            &client_data_json,
            &signature,
        )
        .map_err(|_| unusable())?;
    Ok(ControllerSignature::WebAuthn {
        authenticator_data,
        client_data_json,
        signature,
    })
}

/// What a person did with a decision that was shown to them.
pub enum Answered {
    /// They decided it.
    Decided(Touched),
    /// It is a statement of the controllers, and this is the signed one.
    Statement(Box<rtk_proto::SignedControllerStatement>),
}

/// The words and digest of what a security key answers, from the library that checks the answer. What
/// only a separate device can confirm says so here, with what to do.
pub(crate) fn rendered(
    proposal: &rtk_proto::Proposal,
    grants: &[rtk_secrets::policy::SignedGrant],
) -> Result<(String, rtk_proto::RenderedDigest)> {
    use rtk_proto::CeremonyClass;
    if !grants.is_empty() && proposal.class != CeremonyClass::SecretActivation {
        return Err(Error::malformed("unexpected secret grants"));
    }
    let elsewhere = |what: &str| {
        Err(Error::Explained {
            outcome: Outcome::SeparationRequired,
            reason: format!("{what} {}", crate::ceremony::SECOND_DEVICE),
        })
    };
    if proposal.class == CeremonyClass::ApproveOnRedeem
        && let Ok(decision) =
            rtk_codec::from_slice::<rtk_authority::DeviceCodeDecision>(&proposal.decision)
    {
        let text = decision.render().map_err(domain)?;
        let digest = rtk_proto::rendered_digest(proposal, &text).map_err(domain)?;
        return Ok((text, digest));
    }
    match proposal.class {
        // What this screen shows, every program of this computer could read (§25 F1).
        CeremonyClass::SecretReveal => elsewhere(
            "a secret's value is shown only on another device of yours, where no agent runs, and never on this computer: `rtkd device reveal` there shows it.",
        ),
        CeremonyClass::SecretActivation => crate::ops::secret::render_activation(proposal, grants),
        _ => crate::secret_confirmation::render(proposal),
    }
}

/// Show `shown` to the person at this terminal and ask one of their security keys to sign what they
/// decide about it (§20.1). The text is rendered here from the typed decision.
pub fn answer(shown: &Shown, named: &[String], decline: bool) -> Result<Answered> {
    let wrong = |_| Error::malformed("decision");
    let proposal = shown.proposal.decode().map_err(wrong)?;
    let keys = shown
        .keys
        .iter()
        .map(|key| key.decode().map_err(wrong))
        .collect::<Result<Vec<_>>>()?;
    let found = present(&devices(named)?, &keys);
    let (device, key) = found.first().ok_or_else(|| {
        Error::refused(
            Outcome::NotAdmitted,
            "none of your controllers is on this security key: `rtk enroll --security-key` makes it one",
        )
    })?;
    let id = key.id().map_err(domain)?;
    if !shown.who.is_empty() {
        eprintln!(
            "Hints of this installation, which your key does not sign:\n{}",
            shown.who
        );
    }
    if let Ok(rtk_sdk::TypedDecision::ControllerStatement(body)) =
        rtk_sdk::proposal_decision(&proposal)
    {
        if decline {
            return Err(Error::refused(
                Outcome::CapabilityAbsent,
                "nothing happens while nobody signs this: to decline it, leave it",
            ));
        }
        let statement = rtk_proto::ControllerStatement {
            principal: proposal.principal,
            body: body.sealed(&mut rand_core::OsRng).map_err(domain)?,
            signed_at: shown.at,
        };
        eprintln!(
            "{}\n\nEach security key of yours that is plugged in signs exactly this statement. Touch them only if you want it.",
            rtk_policy::render_statement(&statement).map_err(domain)?
        );
        let bytes = rtk_crypto::signed_bytes(
            rtk_proto::Statement::statement_class(&statement),
            &*statement.closed(),
        )
        .map_err(domain)?;
        // Two keys can carry at once what one alone leaves to an objection window.
        let signatures = found
            .iter()
            .map(|(device, key)| Ok((key.id().map_err(domain)?, signed(device, key, &bytes)?)))
            .collect::<Result<_>>()?;
        return Ok(Answered::Statement(Box::new(
            rtk_proto::SignedControllerStatement {
                statement,
                signatures,
            },
        )));
    }
    let mut grants = Vec::new();
    if !decline && proposal.class == rtk_proto::CeremonyClass::SecretActivation {
        let statements = crate::secret_confirmation::activation_grants(&proposal)?;
        if statements.len().saturating_mul(found.len()) > crate::ops::secret::MAX_GRANTS {
            return Err(Error::malformed("secret controller grant bounds"));
        }
        if !statements.is_empty() {
            let (text, _) = rendered(&proposal, &[])?;
            let (policy, _) = crate::ops::secret::activation_decision(&proposal.decision)?;
            let digest = policy.digest().map_err(domain)?;
            eprintln!(
                "{text}\n{}\nEach key signs each grant separately, with all the limits above. Press Ctrl-C to stop.",
                shown.worth
            );
            for statement in statements {
                use rtk_secrets::policy::SignedGrant;
                eprintln!(
                    "Touch each key for this grant.\n{}",
                    serde_json::to_string_pretty(&statement)
                        .map_err(|_| Error::malformed("controller grant"))?
                );
                for (device, key) in &found {
                    let bytes =
                        SignedGrant::for_touch(&statement, digest, key.id().map_err(domain)?)
                            .map_err(domain)?;
                    grants.push(SignedGrant::touched(
                        statement.clone(),
                        digest,
                        signed(device, key, &bytes)?,
                    ));
                }
            }
        }
    }
    let (text, digest) = rendered(&proposal, &grants)?;
    let statement = rtk_proto::PresenceStatement {
        proposal: proposal.id,
        class: proposal.class,
        decision: if decline {
            rtk_proto::CeremonyDecision::Decline
        } else {
            rtk_proto::CeremonyDecision::Confirm
        },
        rendered: digest,
        device: shown.device,
        confirmed_at: shown.at,
    };
    eprintln!(
        "{text}\n\n{}\n\nTouch the key to {} exactly this. To leave it open, press Ctrl-C.",
        shown.worth,
        if decline { "DECLINE" } else { "CONFIRM" },
    );
    let bytes = rtk_crypto::signed_bytes(rtk_proto::sign::classes::CEREMONY_PRESENCE, &statement)
        .map_err(domain)?;
    Ok(Answered::Decided(Touched {
        secret_grants: grants
            .iter()
            .map(Rce::new)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| Error::malformed("secret controller grant"))?,
        presence: Rce::new(&rtk_proto::Presence {
            key: id,
            signature: signed(device, key, &bytes)?,
        })
        .map_err(|_| Error::malformed("presence"))?,
        confirmed_at: shown.at,
    }))
}

/// The credentials on the security keys at `named` that are among `held`, and a new one on each key
/// that has none.
pub fn credentials(named: &[String], held: &[Rce<KeyMaterial>]) -> Result<Vec<Rce<KeyMaterial>>> {
    let wrong = || Error::malformed("security key");
    let held = held
        .iter()
        .map(|key| key.decode().map_err(|_| wrong()))
        .collect::<Result<Vec<_>>>()?;
    let devices = devices(named)?;
    if devices.len() > enroll::MOST {
        return Err(Error::refused(
            Outcome::Malformed,
            "at most two security keys are enrolled at once: unplug the others, or name yours with --key-device",
        ));
    }
    let known = present(&devices, &held);
    devices
        .iter()
        .map(|device| {
            let key = match known.iter().find(|(on, _)| on == device) {
                Some((_, key)) => (*key).clone(),
                None => made(device)?,
            };
            Rce::new(&key).map_err(|_| wrong())
        })
        .collect()
}

/// The signatures that `touches` asks for, in their order.
pub fn touched(named: &[String], touches: &[Touch]) -> Result<Vec<Rce<ControllerSignature>>> {
    let wrong = || Error::malformed("security key");
    let devices = devices(named)?;
    let count = touches.len();
    touches
        .iter()
        .enumerate()
        .map(|(index, touch)| {
            let key = touch.key.decode().map_err(|_| wrong())?;
            let found = present(&devices, std::slice::from_ref(&key));
            let (device, key) = found.first().ok_or_else(|| {
                Error::refused(
                    Outcome::NotFound,
                    "a security key that has to sign is not plugged in",
                )
            })?;
            eprintln!(
                "rtk: signature {} of {count}, by the security key {device}: {}",
                index + 1,
                touch.what
            );
            Rce::new(&signed(device, key, &touch.bytes)?).map_err(|_| wrong())
        })
        .collect()
}

#[path = "security_key/enroll.rs"]
pub mod enroll;
