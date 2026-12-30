//! §17.3 and §21.2. One private-CA loopback origin for delivery and the signed origin challenge.
use super::*;
use rtk_net::{
    Destination, HttpRequest, Limits, Network, SendProgress,
    tls::{TlsIdentity, server_config},
};
use rtk_webhooks::{
    registration::{Registration, RegistrationChecks, RegistrationJournal},
    workers::{WorkerLimits, Workers},
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Inventory(std::sync::Mutex<Vec<rtk_proto::ControlPayload>>);
impl Inventory {
    pub(super) fn bridge_declaration(
        &self,
    ) -> Result<rtk_bridges::registration::Declaration, Error> {
        let saved = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match saved.as_slice() {
            [rtk_proto::ControlPayload::Domain { name, body }]
                if name == "rtk-bridges.registration" =>
            {
                Ok(rtk_codec::from_slice(body)?)
            }
            _ => Err(Error::Malformed),
        }
    }
}
impl RegistrationJournal for Inventory {
    async fn declare(&self, declaration: &rtk_proto::ControlPayload) -> rtk_webhooks::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(declaration.clone());
        Ok(())
    }
    async fn remove(&self, _: &rtk_proto::AuthorityEvent) -> rtk_webhooks::Result<()> {
        Err(rtk_webhooks::Error::new(
            Outcome::PolicyDenied,
            "unexpected removal",
        ))
    }
}

pub(super) struct Loopback {
    pub origin: String,
    pub network: Network,
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    clock: Arc<rtk_env::ManualClock>,
}

impl Loopback {
    pub async fn new() -> Result<Self, Error> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| Error::Worker)?;
        let addr = listener.local_addr().map_err(|_| Error::Worker)?;
        let origin = format!("https://{addr}");
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = || rcgen::KeyPair::generate().map_err(|_| Error::Worker);
        let ca = rcgen::CertifiedIssuer::self_signed(params, key()?).map_err(|_| Error::Worker)?;
        let server_key = key()?;
        let cert = rcgen::CertificateParams::new(vec![addr.ip().to_string()])
            .map_err(|_| Error::Worker)?
            .signed_by(&server_key, &ca)
            .map_err(|_| Error::Worker)?;
        let tls = TlsIdentity::from_pkcs8(
            vec![cert.der().clone()],
            Zeroizing::new(server_key.serialize_der()),
        )?;
        let now = Timestamp::from_millis(1_791_000_000_000);
        let clock = Arc::new(rtk_env::ManualClock::new(now));
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&tls, None, clock.clone())?);
        let network = Network::https(
            std::slice::from_ref(&origin),
            &[ca.der().to_vec()],
            &[(origin.clone(), vec![addr.ip()])],
            clock.clone(),
        )?;
        Ok(Self {
            origin,
            network,
            listener,
            acceptor,
            clock,
        })
    }

    pub async fn redirect(&self, expected: &str, destination: &str) -> Result<(), Error> {
        let reply = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {destination}\r\nCache-Control: max-age=600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        self.respond(expected, &reply).await
    }

    async fn respond(&self, expected: &str, reply: &str) -> Result<(), Error> {
        let (socket, _) = self.listener.accept().await.map_err(|_| Error::Worker)?;
        let mut stream = self
            .acceptor
            .accept(socket)
            .await
            .map_err(|_| Error::Worker)?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") && request.len() < 16384 {
            request.push(stream.read_u8().await.map_err(|_| Error::Worker)?);
        }
        if request.split(|c| *c == b'\r').next() != Some(expected.as_bytes()) {
            return Err(Error::Malformed);
        }
        stream
            .write_all(reply.as_bytes())
            .await
            .map_err(|_| Error::Worker)?;
        stream.flush().await.map_err(|_| Error::Worker)
    }
}

pub(super) async fn redirects(
    results: &mut Results,
    rng: &mut SeededRng,
    signer: &SigningKey,
    mut config: rtk_webhooks::registration::Config,
) -> Result<(), Error> {
    use rtk_env::Clock;
    let server = Loopback::new().await?;
    let clock = &server.clock;
    let network = &server.network;
    let now = clock.now();
    let origin = &server.origin;
    config.sink_url = format!("{origin}/hook");
    config.expires = now.saturating_add(DurationMs::from_days(1));
    let url = Destination::parse(&config.sink_url)?;
    let id = config.id;
    let mut registration = Registration::propose(
        config,
        RegistrationChecks {
            right: Ok(()),
            space_allows: Ok(()),
            standing_approval: Ok(()),
            scope_right_and_approval: Ok(()),
            own_device: true,
        },
        network,
        now,
    )
    .await?;
    let inventory = Inventory::default();
    registration.publish(&inventory, now).await?;
    let token = registration
        .challenge(signer, None, rng, now)?
        .token()
        .to_owned();
    let workers = Workers::new(WorkerLimits {
        total: 2,
        per_sink: 1,
        per_registrant: 2,
        max_sinks: 2,
        requests_per_minute: 10,
        breaker_failures: 3,
        breaker_cooldown: DurationMs::from_secs(30),
    })?;
    let serve = async {
        for expected in [
            "POST /hook HTTP/1.1".to_owned(),
            format!("GET /.well-known/ratatoskr-sink/{id} HTTP/1.1"),
        ] {
            server.redirect(&expected, "/unexpected").await?;
        }
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{token}",
            token.len()
        );
        server
            .respond(
                &format!("GET /.well-known/ratatoskr-sink/{id} HTTP/1.1"),
                &answer,
            )
            .await
    };
    let client = async {
        let post = network
            .send(
                HttpRequest::new(http::Method::POST, url, Zeroizing::new(vec![])),
                Limits::webhook(),
                SendProgress::default(),
            )
            .await;
        let verify = registration
            .verify_challenge(network, &workers, clock.as_ref())
            .await;
        results.entry("H-LNK-5").or_default().push(check(
            "TLS POST and signed GET challenge reject a redirect and leave delivery disabled",
            post.is_err_and(|e| {
                e.kind == rtk_net::ErrorKind::Redirect && e.response_status == Some(307)
            }) && verify.is_err()
                && registration.may_deliver(now).is_err(),
        ));
        registration
            .verify_challenge(network, &workers, clock.as_ref())
            .await?;
        Ok(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::try_join!(serve, client)
    })
    .await
    .map_err(|_| Error::Worker)??;
    let checks = results.entry("H-REST-1").or_default();
    let live = registration.may_deliver(now).is_ok();
    let event = super::recovery::removal(
        checks,
        now,
        registration.config().space,
        id,
        rtk_proto::RegistrationKind::Webhook,
    )
    .await?;
    registration.apply_authority(&event);
    checks.push(check(
        "webhook removal stops delivery after rollback",
        live && refused(registration.may_deliver(now), Outcome::PolicyDenied),
    ));
    Ok(())
}
