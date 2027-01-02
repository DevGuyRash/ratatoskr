//! PostgreSQL SCRAM-SHA-256 (DEC-E1-7). The network constructor requires TLS before
//! startup. This adapter accepts only SCRAM, verifies the server proof in constant time,
//! and returns only an authentication verdict. No plaintext/MD5/trust fallback, password,
//! SASL proof, backend cancellation key or diagnostic body is exposed to the caller.
use super::schema::{AdapterManifest, fixed_error, outside, postgres};
use super::{BoundAdapter, Finish, Plan, PlanInput, Projection, StepResult};
use crate::value::SecretValue;
use crate::{Custodian, Error, Result};
use rtk_secrets::policy::Destination;
use rtk_types::Outcome;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct PostgresPlan {
    username: String,
    database: String,
}
pub(crate) struct Adapter;
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &postgres::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let postgres::Operation::Connect(p) =
            postgres::Operation::parse(input.operation.name, input.params)?;
        let Destination::Origin { origin, .. } = &input.clause.destination else {
            return Err(outside());
        };
        if rtk_net::Destination::parse(origin)?.protocol() != rtk_net::Protocol::Postgres {
            return Err(outside());
        }
        Ok(Plan::Postgres(PostgresPlan {
            username: p.username,
            database: p.database,
        }))
    }
    fn finish(&self, _input: &PlanInput<'_>, _result: StepResult<'_>) -> Result<Finish> {
        Err(fixed_error())
    }
}

/// Public server challenge, not credential material. The parser bounds the PBKDF2 cost
/// before it can reach ComputePool (PostgreSQL defaults to 4096; maximum is 100000).
pub struct Challenge {
    nonce: String,
    salt: Vec<u8>,
    iterations: u32,
}
impl Challenge {
    pub fn parse(message: &[u8], client_nonce: &str) -> Result<Self> {
        if message.len() > 4096 || client_nonce.is_empty() || client_nonce.len() > 256 {
            return Err(auth_error());
        }
        let message = std::str::from_utf8(message).map_err(|_| auth_error())?;
        let mut attrs = std::collections::BTreeMap::new();
        for field in message.split(',') {
            let (key, value) = field.split_once('=').ok_or_else(auth_error)?;
            if !matches!(key, "r" | "s" | "i") || attrs.insert(key, value).is_some() {
                return Err(auth_error());
            }
        }
        if attrs.len() != 3 {
            return Err(auth_error());
        }
        let nonce = attrs.get("r").ok_or_else(auth_error)?;
        if !nonce.starts_with(client_nonce)
            || nonce.len() <= client_nonce.len()
            || nonce.len() > 512
            || !nonce.bytes().all(|b| b.is_ascii_graphic() && b != b',')
        {
            return Err(auth_error());
        }
        let salt = data_encoding::BASE64
            .decode(attrs.get("s").ok_or_else(auth_error)?.as_bytes())
            .map_err(|_| auth_error())?;
        let iterations = attrs
            .get("i")
            .ok_or_else(auth_error)?
            .parse::<u32>()
            .map_err(|_| auth_error())?;
        if !(8..=64).contains(&salt.len()) || !(4096..=100000).contains(&iterations) {
            return Err(auth_error());
        }
        Ok(Self {
            nonce: (*nonce).into(),
            salt,
            iterations,
        })
    }
}
fn auth_error() -> Error {
    Error::denied("PostgreSQL authentication refused")
}

type SaslProof = (Zeroizing<Vec<u8>>, Zeroizing<[u8; 32]>);

fn proof(
    value: SecretValue,
    challenge: Challenge,
    first: String,
    server: Vec<u8>,
) -> Result<SaslProof> {
    let normalized = Zeroizing::new(match std::str::from_utf8(value.expose()) {
        Ok(text) => stringprep::saslprep(text)
            .map_or_else(|_| value.expose().to_vec(), |s| s.into_owned().into_bytes()),
        Err(_) => value.expose().to_vec(),
    });
    let mut salted = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
        &normalized,
        &challenge.salt,
        challenge.iterations,
        &mut *salted,
    );
    let final_without_proof = format!("c=biws,r={}", challenge.nonce);
    let server = std::str::from_utf8(&server).map_err(|_| auth_error())?;
    let auth_message = format!("{first},{server},{final_without_proof}");
    let client_key = Zeroizing::new(rtk_crypto::hmac_sha256(&*salted, b"Client Key"));
    let stored_key = Zeroizing::new(rtk_crypto::sha256(&*client_key));
    let signature = Zeroizing::new(rtk_crypto::hmac_sha256(
        &*stored_key,
        auth_message.as_bytes(),
    ));
    let mut proof = Zeroizing::new([0u8; 32]);
    for ((dst, key), sig) in proof
        .iter_mut()
        .zip(client_key.iter())
        .zip(signature.iter())
    {
        *dst = key ^ sig;
    }
    let server_key = Zeroizing::new(rtk_crypto::hmac_sha256(&*salted, b"Server Key"));
    let server_signature = Zeroizing::new(rtk_crypto::hmac_sha256(
        &*server_key,
        auth_message.as_bytes(),
    ));
    let encoded = Zeroizing::new(data_encoding::BASE64.encode(&*proof));
    Ok((
        Zeroizing::new(format!("{final_without_proof},p={}", *encoded).into_bytes()),
        server_signature,
    ))
}
async fn message(connection: &mut (impl AsyncRead + Unpin)) -> Result<(u8, Zeroizing<Vec<u8>>)> {
    let tag = connection.read_u8().await.map_err(|_| auth_error())?;
    let len = connection.read_u32().await.map_err(|_| auth_error())? as usize;
    if !(4..=16384).contains(&len) {
        return Err(auth_error());
    }
    let mut body = Zeroizing::new(vec![0; len - 4]);
    connection
        .read_exact(&mut body)
        .await
        .map_err(|_| auth_error())?;
    Ok((tag, body))
}
async fn auth_message(
    connection: &mut (impl AsyncRead + Unpin),
    expected: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let (tag, body) = message(connection).await?;
    let code = body
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes);
    if tag != b'R' || code != Some(expected) {
        return Err(auth_error());
    }
    Ok(Zeroizing::new(body[4..].to_vec()))
}
async fn password_message(connection: &mut rtk_net::Connection, body: &[u8]) -> Result<()> {
    let len = u32::try_from(body.len() + 4).map_err(|_| auth_error())?;
    connection.write_u8(b'p').await.map_err(|_| auth_error())?;
    connection.write_u32(len).await.map_err(|_| auth_error())?;
    connection.write_all(body).await.map_err(|_| auth_error())
}
impl Custodian {
    pub(crate) async fn execute_postgres(
        &self,
        plan: &PostgresPlan,
        destination: &Destination,
        value: &SecretValue,
    ) -> Result<Projection> {
        let Destination::Origin {
            origin,
            identity_pin,
        } = destination
        else {
            return Err(outside());
        };
        let network = self
            .network(Some(*identity_pin))
            .ok_or_else(|| Error::from(Outcome::CapabilityAbsent))?;
        let mut connection = network
            .connect_postgres(
                rtk_net::Destination::parse(origin)?,
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(|e| Error::new(rtk_types::HasOutcome::outcome(&e), crate::net::NOT_SENT))?;
        let params = format!(
            "user\0{}\0database\0{}\0application_name\0ratatoskr-custodian\0\0",
            plan.username, plan.database
        );
        connection
            .write_u32((params.len() + 8) as u32)
            .await
            .map_err(|_| auth_error())?;
        connection
            .write_u32(196608)
            .await
            .map_err(|_| auth_error())?;
        connection
            .write_all(params.as_bytes())
            .await
            .map_err(|_| auth_error())?;
        let mechanisms = auth_message(&mut connection, 10).await?;
        if !mechanisms.ends_with(&[0, 0])
            || !mechanisms.split(|b| *b == 0).any(|m| m == b"SCRAM-SHA-256")
        {
            return Err(auth_error());
        }
        let nonce = data_encoding::BASE64URL_NOPAD.encode(&self.random::<24>());
        let first = format!("n=,r={nonce}");
        let initial = format!("n,,{first}");
        let mut initial_response = b"SCRAM-SHA-256\0".to_vec();
        initial_response.extend_from_slice(&(initial.len() as u32).to_be_bytes());
        initial_response.extend_from_slice(initial.as_bytes());
        password_message(&mut connection, &initial_response).await?;
        let server_first = auth_message(&mut connection, 11).await?;
        let challenge = Challenge::parse(&server_first, &nonce)?;
        let value = SecretValue::new(Zeroizing::new(value.expose().to_vec()));
        let (response, expected) = self
            .compute(move || proof(value, challenge, first, server_first.to_vec()))
            .await??;
        password_message(&mut connection, &response).await?;
        let server_final = auth_message(&mut connection, 12).await?;
        let signature = server_final
            .strip_prefix(b"v=")
            .and_then(|s| data_encoding::BASE64.decode(s).ok())
            .ok_or_else(auth_error)?;
        if signature.len() != 32 || !bool::from(expected.as_slice().ct_eq(&signature)) {
            return Err(auth_error());
        }
        if !auth_message(&mut connection, 0).await?.is_empty() {
            return Err(auth_error());
        }
        for _ in 0..64 {
            let (tag, body) = message(&mut connection).await?;
            match tag {
                b'S' | b'K' => {}
                b'Z' if body.as_slice() == b"I" => {
                    connection
                        .write_all(&[b'X', 0, 0, 0, 4])
                        .await
                        .map_err(|_| auth_error())?;
                    return postgres::project(
                        "connect",
                        &serde_json::json!({"authenticated":true}),
                    );
                }
                _ => return Err(auth_error()),
            }
        }
        Err(auth_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// §22.8: the server speaks before it has proved anything. A message is taken whole or
        /// refused, and never beyond its limit.
        #[test]
        fn a_servers_message_is_taken_whole_or_refused(
            tag in any::<u8>(),
            length in prop_oneof![0_u32..64, 16_380_u32..16_390, any::<u32>()],
            body in prop_oneof![
                prop::collection::vec(any::<u8>(), 0..64),
                Just(vec![0; 16_390]),
            ],
        ) {
            let sent = [&[tag][..], &length.to_be_bytes(), &body].concat();
            let read = futures::executor::block_on(message(&mut &sent[..]));
            let whole = (4..=16_384).contains(&length) && body.len() >= length as usize - 4;
            prop_assert_eq!(read.is_ok(), whole);
            if let Ok((read_tag, content)) = read {
                prop_assert_eq!(read_tag, tag);
                prop_assert_eq!(&content[..], &body[..length as usize - 4]);
            }
            let asked = futures::executor::block_on(auth_message(&mut &sent[..], 11));
            prop_assert_eq!(
                asked.is_ok(),
                whole && tag == b'R' && length >= 8 && body[..4] == 11_u32.to_be_bytes()
            );
        }
    }
}
