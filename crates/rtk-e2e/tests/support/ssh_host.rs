//! An SSH server that lets one key in and keeps what it was asked to run.
use russh::{
    ChannelId,
    keys::{PrivateKey, PublicKey, ssh_key::private::Ed25519Keypair},
    server::{Auth, Config, Handler, Msg, Session},
};
use std::sync::{Arc, Mutex};

pub struct SshHost {
    port: u16,
    pin: String,
    ran: Arc<Mutex<Vec<String>>>,
    server: tokio::task::JoinHandle<()>,
}
impl SshHost {
    /// Lets `account` in with the Ed25519 key made of `seed`, and answers every command with
    /// `output` and the seed itself.
    pub async fn start(account: &str, seed: [u8; 32], output: &str) -> Self {
        let mut host = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut host);
        let host = PrivateKey::from(Ed25519Keypair::from_seed(&host));
        let pin = rtk_crypto::sha256(&host.public_key().to_bytes().unwrap());
        let mut config = Config::default();
        config.keys = vec![host];
        config.auth_rejection_time = std::time::Duration::ZERO;
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ran = Arc::new(Mutex::new(Vec::new()));
        let peer = Peer {
            account: account.to_owned(),
            client: PrivateKey::from(Ed25519Keypair::from_seed(&seed))
                .public_key()
                .clone(),
            answer: [output.as_bytes(), &seed].concat(),
            ran: ran.clone(),
        };
        let server = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (config, peer) = (config.clone(), peer.clone());
                tokio::spawn(async move {
                    if let Ok(session) = russh::server::run_stream(config, tcp, peer).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Self {
            port,
            pin: data_encoding::HEXLOWER.encode(&pin),
            ran,
            server,
        }
    }
    pub fn origin(&self) -> String {
        format!("ssh://localhost:{}", self.port)
    }
    /// SHA-256 of the host key, as a policy names it.
    pub fn pin(&self) -> &str {
        &self.pin
    }
    pub fn ran(&self) -> Vec<String> {
        self.ran.lock().unwrap().clone()
    }
}
impl Drop for SshHost {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[derive(Clone)]
struct Peer {
    account: String,
    client: PublicKey,
    answer: Vec<u8>,
    ran: Arc<Mutex<Vec<String>>>,
}
impl Handler for Peer {
    type Error = russh::Error;
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if user == self.account && key.public_key == &self.client {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
    async fn channel_open_session(
        &mut self,
        _: russh::Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.ran
            .lock()
            .unwrap()
            .push(String::from_utf8(command.to_vec()).unwrap());
        session.channel_success(channel)?;
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, self.answer.clone())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}
