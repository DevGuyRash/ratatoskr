#![cfg(unix)]
//! An installation has to keep working (PRD §4.1, §4.7): what certifies it lasts 30 days and is
//! renewed. These tests move one clock through the real daemon, client and broker code. The
//! broker is a standalone one whose operator never touches it again: its pinned trust holds the
//! authority certificate of the first day throughout, and it is restarted with that same file.

#[path = "support/ops_l_api.rs"]
mod api;

use rtk_broker::wire::{KtCurrent, KtRead};
use rtk_crypto::{KeyClass, SigningKey};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_identity::{RecoveryAdmission, RecoveryAnnouncement, RecoveryCode, RecoveryKeyRotation};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_sdk::local_broker::{self, LocalSequencer};
use rtk_types::{
    ClientClass, DeviceId, DurationMs, HasOutcome, KeyCustody, Outcome, PrincipalId, Timestamp,
};
use rtkd_core::config::ConsentConfig;
use rtkd_core::endpoint::{EndpointRuntime, EnrollAs, RemoteBrokerProvision};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(60);

fn days(days: u64) -> DurationMs {
    DurationMs::from_days(days)
}

/// One maintenance round of `runtime`, as `rtkd run` makes them.
async fn maintain(runtime: &EndpointRuntime, founder: &EndpointRuntime) -> rtkd_core::Result<()> {
    rtkd_core::identity::maintenance_round(runtime, founder, &ConsentConfig::default()).await
}

async fn until(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let deadline = std::time::Instant::now() + WAIT;
    while !check().await {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The founder of an org, its broker, and one more agent of the installation.
struct Installation {
    state: tempfile::TempDir,
    clock: ManualClock,
    founder: Arc<EndpointRuntime>,
    agent: Arc<EndpointRuntime>,
    broker: LocalSequencer,
    address: String,
}

async fn open(state: &Path, clock: &ManualClock) -> Arc<EndpointRuntime> {
    // The key store is exclusive: what held it before lets go of it in its own time.
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        match EndpointRuntime::open_at(state, &EnrollAs::Agent, Arc::new(clock.clone())).await {
            Ok(runtime) => return Arc::new(runtime),
            Err(error) => assert!(std::time::Instant::now() < deadline, "{error}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn serve(directory: &Path, clock: &ManualClock, port: u16) -> LocalSequencer {
    let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![std::fs::read(directory.join("tls.der")).unwrap().into()],
        zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
    )
    .unwrap();
    local_broker::listen(
        directory,
        &tls,
        None,
        Arc::new(clock.clone()),
        ([127, 0, 0, 1], port).into(),
    )
    .await
    .unwrap()
}

impl Installation {
    async fn new() -> Self {
        Self::founded_at(SystemClock.now()).await
    }

    async fn founded_at(now: Timestamp) -> Self {
        let state = rtk_testkit::private_tempdir().unwrap();
        let clock = ManualClock::new(now);
        let founder = open(state.path(), &clock).await;
        let directory = state.path().join("broker");
        let anchor = founder.broker_anchor().await.unwrap();
        local_broker::prepare(&directory, anchor.clone(), 34999).unwrap();
        local_broker::provision_endpoint(&directory, founder.endpoint())
            .await
            .unwrap();
        let broker = serve(&directory, &clock, 0).await;
        let address = format!("wss://127.0.0.1:{}/v1/ws", broker.local_addr().port());
        let provision = RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: address.clone(),
            ca: std::fs::read(directory.join("tls.der")).unwrap(),
            broker: local_broker::key(&directory).unwrap(),
            anchor,
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            behind_proxy: false,
        };
        std::fs::write(
            state.path().join("remote-broker.rce"),
            rtk_codec::to_vec(&provision).unwrap(),
        )
        .unwrap();
        founder.start_remote_broker(&address).await.unwrap();
        let agent = Arc::new(
            EndpointRuntime::open_agent(&Self::agent_dir(state.path()), &founder, None)
                .await
                .unwrap(),
        );
        agent.attach_with(&founder).await.unwrap();
        Self {
            state,
            clock,
            founder,
            agent,
            broker,
            address,
        }
    }

    fn agent_dir(state: &Path) -> PathBuf {
        state.join("agents").join("second")
    }

    /// One maintenance round of each daemon, as `rtkd run` makes them, once each is connected.
    async fn round(&self) {
        for runtime in [&self.founder, &self.agent, &self.founder, &self.agent] {
            until("a maintenance round", async || {
                maintain(runtime, &self.founder).await.is_ok()
            })
            .await;
        }
    }

    /// The machine was off: the daemon and the broker stop, `off` passes, and both start.
    async fn off(self, off: DurationMs) -> Self {
        let Self {
            state,
            clock,
            founder,
            agent,
            broker,
            address,
        } = self;
        let port = broker.local_addr().port();
        drop((founder, agent));
        broker.shutdown().await;
        clock.advance(off);
        let broker = serve(&state.path().join("broker"), &clock, port).await;
        let founder = open(state.path(), &clock).await;
        founder.start_remote_broker(&address).await.unwrap();
        let agent = Arc::new(
            EndpointRuntime::open_agent(&Self::agent_dir(state.path()), &founder, None)
                .await
                .unwrap(),
        );
        agent.attach_with(&founder).await.unwrap();
        Self {
            state,
            clock,
            founder,
            agent,
            broker,
            address,
        }
    }

    /// Both principals work with the broker and see one another certified for long enough.
    async fn works(&self) {
        let now = self.clock.now();
        for runtime in [&self.founder, &self.agent] {
            until("an authenticated request", async || {
                let client = runtime.sequencer().await.unwrap();
                client.register_endpoint_state().await.is_ok()
            })
            .await;
            let expiry = runtime.endpoint().credential_expiry().await.unwrap();
            assert!(expiry > now, "certified until {expiry:?}, now {now:?}");
        }
    }

    /// After the clock was put right: what certifies both begins in the past and lasts no longer
    /// than a renewal, wherever it is read.
    async fn corrected(&self) {
        until("both are certified as of now", async || {
            let _ = maintain(&self.founder, &self.founder).await;
            let _ = maintain(&self.agent, &self.founder).await;
            let now = self.clock.now();
            let mut right = true;
            for runtime in [&self.founder, &self.agent] {
                let endpoint = runtime.endpoint();
                let ends = endpoint.credential_expiry().await.unwrap();
                right &= endpoint.credential_begins().await.unwrap() <= now
                    && ends <= now.saturating_add(days(31))
                    && self.expiry_of(runtime.principal()).await == ends;
            }
            right
        })
        .await;
        self.works().await;
    }

    /// Time goes on until `day`, which a clock that ran ahead already put into the journals, and two
    /// weeks beyond. Both principals are renewed throughout.
    async fn goes_on_beyond(&self, day: Timestamp) {
        while self.clock.now() < day.saturating_add(days(14)) {
            self.clock.advance(days(8));
            self.round().await;
            self.works().await;
            for principal in [self.founder.principal(), self.agent.principal()] {
                assert!(self.expiry_of(principal).await > self.clock.now().saturating_add(days(7)));
            }
        }
    }

    async fn expiry_of(&self, principal: PrincipalId) -> Timestamp {
        let facts = self
            .founder
            .endpoint()
            .identity_facts(principal)
            .await
            .unwrap();
        facts.credential.statement.expiry
    }

    async fn close(self) {
        drop((self.founder, self.agent));
        self.broker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_installation_that_runs_keeps_working_for_more_than_a_year() {
    let home = Installation::new().await;
    let first = home.founder.endpoint().identity().await.unwrap();
    let start = home.clock.now();
    let mut renewals = 0;
    let mut last = first.credential.statement.expiry;
    while home.clock.now().saturating_since(start) < days(400) {
        home.clock.advance(days(8));
        home.round().await;
        home.works().await;
        for principal in [home.founder.principal(), home.agent.principal()] {
            // Never less than a week ahead, so a week without the authority breaks nothing.
            assert!(home.expiry_of(principal).await > home.clock.now().saturating_add(days(7)));
        }
        let expiry = home.founder.endpoint().credential_expiry().await.unwrap();
        renewals += u32::from(expiry > last);
        last = expiry;
    }
    assert!((15..=25).contains(&renewals), "{renewals} renewals");
    // A renewal moves the expiry and nothing else.
    let now = home.founder.endpoint().identity().await.unwrap();
    assert_eq!(now.certificate, first.certificate);
    let mut same = now.credential.statement.clone();
    same.expiry = first.credential.statement.expiry;
    assert_eq!(same, first.credential.statement);
    assert_eq!(now.authority.key, first.authority.key);
    home.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_installation_that_was_off_for_months_comes_back_by_itself() {
    let mut home = Installation::new().await;
    for off in [31, 60, 100, 400] {
        home = home.off(days(off)).await;
        home.round().await;
        home.works().await;
        assert!(home.expiry_of(home.agent.principal()).await > home.clock.now());
    }
    home.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_week_without_the_authority_breaks_nothing_and_a_longer_absence_heals() {
    let home = Installation::new().await;
    // The worst day to lose the authority: the last one before a renewal is due.
    home.clock.advance(days(19));
    home.round().await;
    for _ in 0..8 {
        home.clock.advance(days(1));
        until("the agent goes on without the authority", async || {
            maintain(&home.agent, &home.founder).await.is_ok()
        })
        .await;
        home.works().await;
    }
    // Now the credential lapses. The agent is refused until the authority is back, and then
    // reads its renewal with the lapsed one: nobody has to enroll it again.
    home.clock.advance(days(14));
    let lapsed = home.agent.endpoint().credential_expiry().await.unwrap();
    assert!(lapsed < home.clock.now());
    assert!(maintain(&home.agent, &home.founder).await.is_err());
    home.round().await;
    home.works().await;
    home.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_principal_is_left_to_lapse() {
    let home = Installation::new().await;
    let revoked = home.agent.principal();
    let before = home.expiry_of(revoked).await;
    let client = home.agent.sequencer().await.unwrap();
    // It ends the session it is asked for in, and the answer may be lost with that. What follows
    // shows that the revocation holds.
    let answer: rtk_sdk::Result<rtk_broker::wire::AuthorityAck> = client
        .request(
            &rtk_broker::wire::RevokeSubmit {
                id: rtk_proto::RevocationId::from_bytes([7; 16]),
                target: rtk_proto::RevocationTarget::Principal(revoked),
                compromised_since: None,
                requested_at: home.clock.now(),
            },
            WAIT,
        )
        .await;
    if let Err(error) = answer {
        assert_eq!(error.outcome(), Outcome::OutcomeUnknown { reason: None });
    }
    home.clock.advance(days(21));
    until("the founder's round", async || {
        maintain(&home.founder, &home.founder).await.is_ok()
    })
    .await;
    assert_eq!(home.expiry_of(revoked).await, before);
    assert!(home.expiry_of(home.founder.principal()).await > before);
    // The device still holds its key and an unexpired credential, and gets nothing for them.
    assert!(maintain(&home.agent, &home.founder).await.is_err());
    assert_eq!(
        home.agent.endpoint().credential_expiry().await.unwrap(),
        before
    );
    home.close().await;
}

/// A clock set years ahead certifies until then, and once it is right again that is taken back: by
/// the founder, and by the agent that had taken it on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_that_ran_ahead_leaves_nothing_certified_for_years() {
    let home = Installation::new().await;
    let now = home.clock.now();
    home.clock.advance(days(4 * 365));
    let home = home.off(DurationMs::from_mins(1)).await;
    home.round().await;
    let ahead = now.saturating_add(days(4 * 365));
    assert!(home.agent.endpoint().credential_expiry().await.unwrap() > ahead);
    home.clock.set(now);
    let home = home.off(DurationMs::from_mins(1)).await;
    home.corrected().await;
    home.close().await;
}

/// A clock that ran more than a month ahead for a while had the credentials renewed, which the
/// identity journals hold with that date. They go on once it is right, and when that day comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewals_go_on_when_the_day_comes_that_a_clock_had_run_ahead_to() {
    let home = Installation::new().await;
    home.round().await;
    let now = home.clock.now();
    let ahead = now.saturating_add(days(40));
    home.clock.set(ahead);
    let home = home.off(DurationMs::from_mins(1)).await;
    home.round().await;
    home.works().await;
    home.clock.set(now);
    let home = home.off(DurationMs::from_mins(1)).await;
    home.corrected().await;
    home.goes_on_beyond(ahead).await;
    home.close().await;
}

/// An installation founded, and an agent enrolled, while the clock was more than a month ahead:
/// both work once it is right, before that day comes and after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_installation_founded_by_a_clock_that_ran_ahead_works_once_it_is_right() {
    let now = SystemClock.now();
    let ahead = now.saturating_add(days(40));
    let home = Installation::founded_at(ahead).await;
    // `rtk up` has the founder's device bind its recovery signer at once.
    home.founder
        .endpoint()
        .prepare_recovery_handoff()
        .await
        .unwrap();
    home.round().await;
    home.clock.set(now);
    let home = home.off(DurationMs::from_mins(1)).await;
    home.corrected().await;
    let template = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Solo);
    let space = home
        .agent
        .endpoint()
        .create_space(template, rtk_sdk::SpaceKind::Solo)
        .await;
    assert!(space.is_ok(), "{space:?}");
    // What the agent states of itself is in its journal already, and is not put there every round.
    let stated = async || {
        home.agent
            .endpoint()
            .identity_notices()
            .await
            .unwrap()
            .len()
    };
    home.round().await;
    let before = stated().await;
    home.round().await;
    assert_eq!(stated().await, before);
    home.goes_on_beyond(ahead).await;
    home.close().await;
}

/// The recovery signer is bound after everything the device's history holds, so a founder whose clock
/// ran ahead when the device was certified gets one as well once the clock is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_founder_certified_ahead_binds_its_recovery_signer_once_the_clock_is_right() {
    let now = SystemClock.now();
    let home = Installation::founded_at(now.saturating_add(days(40))).await;
    home.clock.set(now);
    let home = home.off(DurationMs::from_mins(1)).await;
    home.corrected().await;
    home.founder
        .endpoint()
        .prepare_recovery_handoff()
        .await
        .unwrap();
    home.corrected().await;
    home.close().await;
}

/// Whoever runs this machine is told that its clock is wrong, because the broker refuses whom it
/// adds to a space then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_ahead_of_the_brokers_is_noticed() {
    let mut home = Installation::new().await;
    assert_eq!(home.founder.endpoint().clock_difference(), None);
    let port = home.broker.local_addr().port();
    home.broker.shutdown().await;
    let behind = ManualClock::new(home.clock.now());
    home.clock.advance(DurationMs::from_mins(10));
    home.broker = serve(&home.state.path().join("broker"), &behind, port).await;
    until("the new session", async || {
        let _ = home.founder.start_remote_broker(&home.address).await;
        home.founder.endpoint().clock_difference().is_some()
    })
    .await;
    let (by, ahead) = home.founder.endpoint().clock_difference().unwrap();
    assert!(ahead && by >= DurationMs::from_mins(9) && by <= DurationMs::from_mins(11));
    let api = api::Api::start(home.state.path(), home.founder.clone()).await;
    let status = api::completed(
        api.call::<rtk_api::ops::DaemonStatus>(&rtk_api::dto::Empty {})
            .await,
    );
    assert!(
        status
            .clock
            .is_some_and(|clock| clock.ahead && clock.by == by)
    );
    // The same session learns the correction on its next dated answer.
    home.clock.set(behind.now());
    let client = home.founder.sequencer().await.unwrap();
    until("a dated reply after correction", async || {
        client.refresh_authority().await.is_ok()
    })
    .await;
    let corrected = api::completed(
        api.call::<rtk_api::ops::DaemonStatus>(&rtk_api::dto::Empty {})
            .await,
    );
    assert!(corrected.clock.is_none());
    drop(client);
    api.close().await;
    home.close().await;
}

/// A key the running daemon in `state` holds, read from a copy of its key store: the store itself
/// admits one process.
fn key_of(state: &Path, name: &str) -> SigningKey {
    let (from, copy) = (
        state.join("endpoint"),
        rtk_testkit::private_tempdir().unwrap(),
    );
    for file in ["machine.key", "keys.rce", "keys.rce.params"] {
        std::fs::copy(from.join(file), copy.path().join(file)).unwrap();
    }
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let wrapping =
        rtk_crypto::MachineKey::load_or_create(&copy.path().join("machine.key")).unwrap();
    let keys = rtk_crypto::FileKeyStore::open(
        &copy.path().join("keys.rce"),
        rtk_crypto::Unlock::MachineKey(&wrapping),
        &machine,
    )
    .unwrap();
    rtk_crypto::KeyStore::signing_key(&keys, name)
        .unwrap()
        .unwrap()
}

/// The founder's recovery code, as the native client gets it that confirmed the ceremony. The org's
/// root declares the device separate from its agents, as it would a person's own.
async fn recovery_code(home: &Installation) -> RecoveryCode {
    let endpoint = home.founder.endpoint();
    let now = home.clock.now();
    let id = endpoint.prepare_recovery_handoff().await.unwrap().unwrap();
    let proposal = endpoint.proposal(id).await.unwrap();
    let separation = rtk_types::ControllerSeparation::Cc1;
    let identity = endpoint.identity().await.unwrap();
    let controllers = identity.credential.statement.controller_set.unwrap();
    let posture = rtk_sdk::MemberPosture {
        principal: home.founder.principal(),
        device: home.founder.device(),
        generation: rtk_types::Generation(now.as_millis()),
        at: now,
        expires: now.saturating_add(days(1)),
        declaration: rtk_policy::MemberDeclaration {
            controller_separation: separation,
            ..Default::default()
        },
        controllers: controllers
            .keys()
            .iter()
            .cloned()
            .map(|key| rtk_sdk::ControllerLocation {
                key,
                separation,
                on_agent_host: false,
            })
            .collect(),
        issued: None,
    };
    let root = key_of(home.state.path(), "daemon-org-root");
    endpoint
        .record_posture(Signed::sign(posture, &root).unwrap())
        .await
        .unwrap();
    let confirmation = rtk_proto::CeremonyConfirmation {
        proposal: id,
        class: proposal.proposal.class,
        decision: rtk_proto::CeremonyDecision::Confirm,
        rendered: proposal.digest,
        channel: rtk_proto::CeremonyChannel::SeparateDevice,
        device: home.founder.device(),
        confirmed_at: now,
    };
    let device = key_of(home.state.path(), rtk_sdk::DEVICE_KEY);
    let code = endpoint
        .take_recovery_handoff(Signed::sign(confirmation, &device).unwrap())
        .await
        .unwrap();
    RecoveryCode::from_bytes(&code).unwrap()
}

/// A new device that `code` admits to `principal` at `now`, and what it sends of itself. `next`
/// replaces the code.
fn admission(
    principal: PrincipalId,
    code: &RecoveryCode,
    next: &RecoveryCode,
    now: Timestamp,
) -> (DeviceId, RecoveryAdmission) {
    let key = SigningKey::generate(&mut rand_core::OsRng, KeyClass::Device);
    let recovered = DeviceCertificate {
        device: DeviceId::from_bytes(key.verifying_key().to_bytes()[..16].try_into().unwrap()),
        principal,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: now,
    };
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: next.verifying_key(),
        rotated_at: now,
        old_key: None,
    };
    let device = recovered.device;
    let admission = RecoveryAdmission {
        controllers: None,
        announcement: Signed::sign(RecoveryAnnouncement::recovered(&recovered), &key).unwrap(),
        device_signature: key
            .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        rotation: Signed {
            signature: code.sign(&rotation).unwrap(),
            statement: rotation,
        },
        certificate: Signed {
            signature: code.sign(&recovered).unwrap(),
            statement: recovered,
        },
    };
    (device, admission)
}

/// Two recoveries wait at the authority, and the first is dated ahead of the broker's clock. The
/// second goes with the code that the first brings, so it waits too: nothing is journaled before the
/// first one's time has come, and then both are, in their order, before the log names either (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_waits_for_the_one_that_brings_its_code() {
    let home = Installation::new().await;
    let code = recovery_code(&home).await;
    let principal = home.founder.principal();
    let endpoint = home.founder.endpoint();
    let start = home.clock.now();
    let identity = endpoint.identity().await.unwrap();
    let codes = [(); 2].map(|()| RecoveryCode::generate(&mut rand_core::OsRng));

    home.clock.advance(days(5));
    let mut devices = Vec::new();
    for (code, next) in [(&code, &codes[0]), (&codes[0], &codes[1])] {
        home.clock.advance(DurationMs::from_mins(1));
        let (device, admission) = admission(principal, code, next, home.clock.now());
        let authority = identity.authority.key;
        endpoint
            .admit_recovered_device(admission, authority)
            .await
            .unwrap();
        devices.push(device);
    }

    let authority = key_of(home.state.path(), "daemon-identity-authority");
    // What refuses the announcement now, and whose recoveries the journal holds then. `None` while a
    // session that the clock ended is opened anew.
    let announce = async || {
        let client = home.founder.sequencer().await.ok()?;
        let access = rtk_broker::wire::IdentityAuthorityAccess {
            org: identity.credential.statement.org,
            principal,
            issued_at: home.clock.now(),
        };
        let access = rtk_broker::wire::AuthorityAccess {
            access: Signed::sign(access, &authority).unwrap(),
            authority: identity.authority.clone(),
        };
        let announced = endpoint.announce_admitted(&client, access, principal).await;
        let state = endpoint.sync_identity(&client).await.ok()?;
        let journaled: Vec<_> = state
            .recoveries
            .iter()
            .map(|record| record.announcement.statement.device.unwrap())
            .collect();
        Some((announced.err().map(|error| error.outcome()), journaled))
    };
    home.clock
        .set(start.saturating_add(DurationMs::from_mins(1)));
    until("the first one is refused for its date", async || {
        let answer = announce().await;
        assert!(answer.as_ref().is_none_or(|(_, held)| held.is_empty()));
        answer.is_some_and(|(refused, _)| refused == Some(Outcome::PolicyDenied))
    })
    .await;
    home.clock.set(start.saturating_add(days(5)));
    home.clock.advance(DurationMs::from_mins(5));
    until("both are announced in their order", async || {
        announce().await == Some((None, devices.clone()))
    })
    .await;

    let listed = async || {
        let client = home.founder.sequencer().await.unwrap();
        let current: KtCurrent = client.request(&KtRead { principal }, WAIT).await.unwrap();
        let listed = current.entry.unwrap().devices;
        devices
            .iter()
            .filter(|device| listed.iter().any(|held| held.device == **device))
            .count()
    };
    assert_eq!(listed().await, 0);
    until("the log names both", async || {
        let _ = maintain(&home.founder, &home.founder).await;
        listed().await == 2
    })
    .await;
    home.close().await;
}

/// A device was admitted with the recovery code while the clock was two months ahead. No reader
/// accepts what it announces, and it stays out of the log (§4.6). Everything else the authority has
/// to say of its own principal and of the others is published all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_that_is_refused_for_good_holds_up_nothing_else() {
    let home = Installation::new().await;
    let code = recovery_code(&home).await;
    let principal = home.founder.principal();
    let endpoint = home.founder.endpoint();
    let start = home.clock.now();

    home.clock.advance(days(60));
    let next = RecoveryCode::generate(&mut rand_core::OsRng);
    let (_, admission) = admission(principal, &code, &next, home.clock.now());
    let authority = endpoint.identity().await.unwrap().authority.key;
    endpoint
        .admit_recovered_device(admission, authority)
        .await
        .unwrap();

    // The clock is right again, and three weeks later both credentials are due.
    home.clock.set(start.saturating_add(days(21)));
    let entry = async |principal: PrincipalId| -> Option<rtk_kt::KtEntry> {
        let client = home.founder.sequencer().await.ok()?;
        let current: KtCurrent = client.request(&KtRead { principal }, WAIT).await.ok()?;
        current.entry
    };
    for principal in [home.founder.principal(), home.agent.principal()] {
        until("the log has the renewed credential", async || {
            let _ = maintain(&home.founder, &home.founder).await;
            let _ = maintain(&home.agent, &home.founder).await;
            entry(principal)
                .await
                .is_some_and(|entry| entry.credentials[0].expiry > start.saturating_add(days(31)))
        })
        .await;
    }
    let devices = entry(principal).await.unwrap().devices;
    let devices: Vec<_> = devices.iter().map(|device| device.device).collect();
    assert_eq!(devices, [home.founder.device()]);
    home.close().await;
}
