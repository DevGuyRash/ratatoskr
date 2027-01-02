//! §7.11 "Local-device adapters": the custodian presents a held PIN to a smartcard or an HSM beside
//! it, whose own retry counter bounds guessing. What comes back is an OpenSSH file signature that
//! verified under the public key the policy names, so nothing of the PIN is in it.
#[cfg(target_os = "linux")]
use super::schema::ProjectedValue;
use super::schema::{AdapterManifest, Projection, fixed_error, outside, pkcs11};
use super::{BoundAdapter, Finish, Plan, PlanInput, StepResult};
use crate::{Error, Result, value::SecretValue};
use rtk_secrets::policy::Destination;
use ssh_key::{HashAlg, PublicKey, SshSig, public::KeyData};

#[derive(Clone)]
pub struct DevicePlan {
    token: String,
    key_id: String,
    public_key: PublicKey,
    namespace: String,
    document: Vec<u8>,
}

pub(crate) struct Adapter;
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &pkcs11::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let pkcs11::Operation::Sign(p) =
            pkcs11::Operation::parse(input.operation.name, input.params)?;
        let public_key = PublicKey::from_openssh(&p.public_key).map_err(|_| outside())?;
        if !p.key_id.len().is_multiple_of(2)
            || !p.key_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || p.token.starts_with('-')
            || p.namespace.is_empty()
            || scheme(&public_key).is_none()
        {
            return Err(outside());
        }
        Ok(Plan::Device(Box::new(DevicePlan {
            token: p.token,
            key_id: p.key_id,
            public_key,
            namespace: p.namespace,
            document: input.content.ok_or_else(outside)?.to_vec(),
        })))
    }
    fn finish(&self, _input: &PlanInput<'_>, _result: StepResult<'_>) -> Result<Finish> {
        Err(fixed_error())
    }
}

/// The device's mechanism for a key, and whether the gate hashes what the device signs. Smartcards
/// commonly sign a hash with P-256 and hash nothing themselves.
fn scheme(key: &PublicKey) -> Option<(&'static str, bool)> {
    match key.key_data() {
        KeyData::Ecdsa(ssh_key::public::EcdsaPublicKey::NistP256(_)) => Some(("ECDSA", true)),
        KeyData::Ed25519(_) => Some(("EDDSA", false)),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
impl DevicePlan {
    /// The armored signature over the document, once `raw` verifies under the policy's key.
    fn signature(&self, signed: &[u8], raw: &[u8; 64]) -> Result<String> {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
        let (verified, data) = match self.public_key.key_data() {
            KeyData::Ecdsa(ssh_key::public::EcdsaPublicKey::NistP256(point)) => {
                let mut data = Vec::with_capacity(74);
                for half in raw.chunks(32) {
                    integer(&mut data, half);
                }
                (
                    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point.as_bytes())
                        .verify(signed, raw),
                    data,
                )
            }
            KeyData::Ed25519(point) => (
                UnparsedPublicKey::new(&ED25519, &point.0).verify(signed, raw),
                raw.to_vec(),
            ),
            _ => return Err(outside()),
        };
        let other = || Error::policy("the device's key is not the one the policy names");
        verified.map_err(|_| other())?;
        let signature =
            ssh_key::Signature::new(self.public_key.algorithm(), data).map_err(|_| other())?;
        SshSig::new(
            self.public_key.key_data().clone(),
            self.namespace.clone(),
            HashAlg::Sha512,
            signature,
        )
        .and_then(|signature| signature.to_pem(ssh_key::LineEnding::LF))
        .map_err(|_| other())
    }
}

/// Append a positive number the way SSH writes one: without leading zeros, and with one zero byte
/// where its first bit would read as a sign.
#[cfg(target_os = "linux")]
fn integer(out: &mut Vec<u8>, number: &[u8]) {
    let first = number.iter().position(|byte| *byte != 0);
    let digits = first.map_or(&[][..], |first| &number[first..]);
    let sign = digits.first().is_some_and(|byte| byte & 0x80 != 0);
    out.extend_from_slice(&(digits.len() as u32 + u32::from(sign)).to_be_bytes());
    if sign {
        out.push(0);
    }
    out.extend_from_slice(digits);
}

impl crate::Custodian {
    /// Present the PIN to the device and release its verified signature. A PIN the device refused
    /// is not presented again: a card locks after a few of them.
    pub(crate) async fn execute_device(
        &self,
        plan: &DevicePlan,
        destination: &Destination,
        version: (rtk_types::SecretHandleId, rtk_types::Generation),
        value: &SecretValue,
    ) -> Result<Projection> {
        let Destination::Executable { digest, arguments } = destination else {
            return Err(outside());
        };
        if !arguments.is_empty() {
            return Err(outside());
        }
        let signed = SshSig::signed_data(&plan.namespace, HashAlg::Sha512, &plan.document)
            .map_err(|_| outside())?;
        let (mechanism, hashed) = scheme(&plan.public_key).ok_or_else(outside)?;
        let input = if hashed {
            rtk_crypto::sha256(&signed).to_vec()
        } else {
            signed.clone()
        };
        #[cfg(target_os = "linux")]
        {
            let mut raw = [0; 64];
            // One login at a time: a card counts refusals, and none may be under way beside one.
            let mut refused = self.inner.refused_pins.lock().await;
            let kept = self
                .read(|state, _| {
                    let record = state.handles.get(&version.0);
                    Ok(record.is_some_and(|record| record.refused_pin == Some(version.1)))
                })
                .await?;
            if kept || refused.contains(&version) {
                return Err(Error::denied("the device refused this PIN: put a new one"));
            }
            let module = self.inner.designations.device(digest)?;
            let done = crate::device::sign(
                &std::env::temp_dir(),
                crate::device::Key {
                    module,
                    token: &plan.token,
                    id: &plan.key_id,
                },
                mechanism,
                &input,
                crate::device::pin(value.expose())?,
                &mut raw,
            )
            .await;
            if let Err(error) = done {
                if error.reason == crate::device::PIN_REFUSED {
                    refused.insert(version);
                    self.transact(|txn, _| {
                        if let Some(record) = txn.handle_mut(&version.0) {
                            record.refused_pin = Some(version.1);
                        }
                        Ok(())
                    })
                    .await?;
                }
                return Err(error);
            }
            Ok(Projection::new(
                "sign",
                vec![(
                    "signature",
                    ProjectedValue::Text(plan.signature(&signed, &raw)?),
                )],
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (digest, mechanism, input, value, version);
            let _ = (&plan.token, &plan.key_id);
            Err(Error::new(
                rtk_types::Outcome::CapabilityAbsent,
                "a PKCS#11 device needs Linux on the custodian's machine",
            ))
        }
    }
}
