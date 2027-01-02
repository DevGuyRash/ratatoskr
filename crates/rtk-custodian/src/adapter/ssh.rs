//! SSH user authentication and git service proxying (DEC-E1-SSH). The custodian is the
//! SSH client. Only it sees the key; no SSH agent protocol or forwarding API is exposed.
//! The key signs the adopted client's own session transcript, on ComputePool, after host
//! authentication. A shell command is an operation of its own: whoever may run one has the
//! account's authority on that host, so it takes the creator's separate pass-through grant and
//! promises nothing about what comes back (MRA-4).
use super::schema::{AdapterManifest, fixed_error, outside, ssh};
use super::{BoundAdapter, Finish, Plan, PlanInput, Projection, StepResult};
use crate::value::SecretValue;
use crate::{Custodian, Error, Result};
use rtk_secrets::policy::Destination;
use rtk_types::Outcome;
use russh::keys::{PrivateKey, PublicKeyOrCertificate, agent::AgentIdentity};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct SshPlan {
    username: String,
    command: String,
    input: Vec<u8>,
    operation: &'static str,
}
pub(crate) struct Adapter;
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &ssh::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let (username, command, data) =
            match ssh::Operation::parse(input.operation.name, input.params)? {
                ssh::Operation::GitUploadPack(p) => (
                    p.username,
                    git_command("git-upload-pack", &p.repository)?,
                    input.content.ok_or_else(outside)?.to_vec(),
                ),
                ssh::Operation::GitReceivePack(p) => (
                    p.username,
                    git_command("git-receive-pack", &p.repository)?,
                    input.content.ok_or_else(outside)?.to_vec(),
                ),
                ssh::Operation::HostExec(p) => (
                    p.username,
                    Some(p.command)
                        .filter(|command| !command.trim().is_empty())
                        .ok_or_else(outside)?,
                    Vec::new(),
                ),
            };
        let Destination::Origin {
            origin,
            identity_pin,
        } = &input.clause.destination
        else {
            return Err(outside());
        };
        if *identity_pin == [0; 32]
            || rtk_net::Destination::parse(origin)?.protocol() != rtk_net::Protocol::Ssh
        {
            return Err(outside());
        }
        Ok(Plan::Ssh(SshPlan {
            username,
            command,
            input: data,
            operation: input.operation.name,
        }))
    }
    fn finish(&self, _input: &PlanInput<'_>, _result: StepResult<'_>) -> Result<Finish> {
        Err(fixed_error())
    }
}
fn git_command(service: &str, repository: &str) -> Result<String> {
    if repository.is_empty()
        || repository.len() > 1024
        || repository.starts_with('-')
        || repository.split('/').any(|p| matches!(p, "." | ".."))
        || !repository
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(outside());
    }
    Ok(format!("{service} '{repository}'"))
}

struct Peer {
    pin: [u8; 32],
}
impl russh::client::Handler for Peer {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // Certificates need a separate CA profile; this profile pins the exact host key.
        if key.certificate().is_some() {
            return Ok(false);
        }
        Ok(key
            .public_key()
            .to_bytes()
            .is_ok_and(|bytes| rtk_crypto::sha256(&bytes) == self.pin))
    }
}
struct Signer {
    key: Arc<PrivateKey>,
    compute: Arc<rtk_crypto::ComputePool>,
}
impl From<russh::SendError> for Error {
    fn from(_: russh::SendError) -> Self {
        Error::failed("SSH authentication channel closed")
    }
}
impl russh::Signer for Signer {
    type Error = Error;
    async fn auth_sign(
        &mut self,
        identity: &AgentIdentity,
        hash: Option<russh::keys::HashAlg>,
        mut data: Vec<u8>,
    ) -> Result<Vec<u8>> {
        use russh::keys::{signature::Signer as _, ssh_encoding::Encode};
        let AgentIdentity::PublicKey { key, .. } = identity else {
            return Err(outside());
        };
        if key.key_data() != self.key.public_key().key_data() || hash.is_some() || data.len() > 8192
        {
            return Err(outside());
        }
        let key = self.key.clone();
        self.compute
            .submit(move || {
                let signature: russh::keys::ssh_key::Signature = key
                    .key_data()
                    .try_sign(&data)
                    .map_err(|_| Error::failed("SSH signature"))?;
                let mut encoded = Vec::new();
                signature
                    .encode(&mut encoded)
                    .map_err(|_| Error::failed("SSH signature encoding"))?;
                let len = u32::try_from(encoded.len())
                    .map_err(|_| Error::failed("SSH signature bound"))?;
                data.extend_from_slice(&len.to_be_bytes());
                data.extend_from_slice(&encoded);
                Ok(data)
            })?
            .await?
    }
}

fn key(value: SecretValue) -> Result<PrivateKey> {
    if let Ok(seed) = <[u8; 32]>::try_from(value.expose()) {
        let seed = Zeroizing::new(seed);
        return Ok(PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed),
        ));
    }
    if value.expose().len() > 16384 {
        return Err(outside());
    }
    let text = std::str::from_utf8(value.expose()).map_err(|_| outside())?;
    let key =
        PrivateKey::from_openssh(text).map_err(|_| Error::denied("SSH private key format"))?;
    if key.algorithm() != russh::keys::Algorithm::Ed25519 {
        return Err(Outcome::CapabilityAbsent.into());
    }
    Ok(key)
}

impl Custodian {
    pub(crate) async fn execute_ssh(
        &self,
        plan: &SshPlan,
        destination: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<Projection> {
        let Destination::Origin {
            origin,
            identity_pin,
        } = destination
        else {
            return Err(outside());
        };
        let network = self
            .network(None)
            .ok_or_else(|| Error::from(Outcome::CapabilityAbsent))?;
        let target = rtk_net::Destination::parse(origin)?;
        let connection = network
            .connect_ssh(
                target,
                rtk_net::Limits {
                    request_bytes: 1024 * 1024,
                    response_bytes: 1024 * 1024,
                    ..rtk_net::Limits::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(|e| Error::new(rtk_types::HasOutcome::outcome(&e), crate::net::NOT_SENT))?;
        let value = SecretValue::new(Zeroizing::new(value.expose().to_vec()));
        let scrubber =
            crate::scrub::Scrubber::for_kind(value.expose(), rtk_types::SecretKind::SshKey);
        let key = Arc::new(self.compute(move || key(value)).await??);
        let mut signer = Signer {
            key: key.clone(),
            compute: self.inner.compute.clone(),
        };
        // The adopted SSH actor owns only this duplex stream. Cancelling the owned bridge
        // closes its sole transport, including while connect_stream is waiting for KEX.
        let (client_io, mut bridge_io) = tokio::io::duplex(65536);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let mut connection = connection;
            let _ = tokio::io::copy_bidirectional(&mut bridge_io, &mut connection).await;
        });
        let mut config = russh::client::Config::default();
        config.window_size = 524288;
        config.maximum_packet_size = 32768;
        config.channel_buffer_size = 16;
        config.inactivity_timeout = Some(std::time::Duration::from_secs(10));
        let config = Arc::new(config);
        let connected =
            russh::client::connect_stream(config, client_io, Peer { pin: *identity_pin }).await;
        let mut session = match connected {
            Ok(session) => session,
            Err(_) => {
                tasks.shutdown().await;
                return Err(Error::denied("SSH host authentication"));
            }
        };
        // Each stream as it arrived, kept toward a Tier L release once the command ends, however
        // it ends (a deadline included): a value split across channel messages is still one
        // occurrence in its stream (§7.11 Tier L). stdout and stderr stay separate streams, each
        // under the same bound.
        let mut stdout = Zeroizing::new(Vec::new());
        let mut stderr = Zeroizing::new(Vec::new());
        let run = async {
            let authenticated = session
                .authenticate_publickey_with(
                    plan.username.clone(),
                    key.public_key().clone(),
                    None,
                    &mut signer,
                )
                .await?;
            if !authenticated.success() {
                return Err(Error::denied("SSH user authentication"));
            }
            let channel = session
                .channel_open_session()
                .await
                .map_err(|_| Error::failed("SSH session channel"))?;
            received.sending();
            channel
                .exec(true, plan.command.as_bytes())
                .await
                .map_err(|_| Error::unknown("SSH command start"))?;
            let mut status = None;
            // Duplex channel traffic is polled together: a full receive window cannot prevent
            // input delivery, and a command producing output before stdin EOF cannot deadlock.
            let (mut receiver, sender) = channel.split();
            let send = async {
                sender
                    .data(plan.input.as_slice())
                    .await
                    .map_err(|_| Error::unknown("SSH input"))?;
                sender.eof().await.map_err(|_| Error::unknown("SSH EOF"))
            };
            let receive = async {
                while let Some(message) = receiver.wait().await {
                    match message {
                        russh::ChannelMsg::Data { data } => {
                            stdout.extend_from_slice(&data);
                            if stdout.len() > 524288 {
                                return Err(Error::unknown("SSH output bound"));
                            }
                        }
                        russh::ChannelMsg::ExtendedData { data, .. } if received.keeps() => {
                            stderr.extend_from_slice(&data);
                            if stderr.len() > 524288 {
                                return Err(Error::unknown("SSH output bound"));
                            }
                        }
                        russh::ChannelMsg::ExtendedData { .. } => {}
                        russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                        russh::ChannelMsg::ExitSignal { .. } => {
                            return Err(Error::unknown("SSH command interrupted"));
                        }
                        _ => {}
                    }
                }
                Ok(())
            };
            let (sent, read) = tokio::join!(send, receive);
            sent?;
            read?;
            let status = status
                .filter(|s| *s <= 255)
                .ok_or_else(|| Error::unknown("SSH exit status missing"))?;
            let output = received.scrub(&scrubber, &stdout, b"[sealed credential]");
            ssh::project(
                plan.operation,
                &serde_json::json!({"status":status,"stdout_base64":data_encoding::BASE64.encode(&output)}),
            )
        };
        let result = tokio::time::timeout(std::time::Duration::from_secs(15), run)
            .await
            .unwrap_or_else(|_| Err(Error::unknown("SSH deadline")));
        received.keep(&stdout);
        received.keep(&stderr);
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        tasks.shutdown().await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), session).await;
        result
    }
}
