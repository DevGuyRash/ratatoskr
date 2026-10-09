//! Persistent endpoint assembly for the daemon surface.
//!
//! The SDK remains the owner of identity, MLS, storage and outbox decisions. This module only
//! supplies the daemon's durable inputs, performs the local first-device enrollment ceremony for
//! `rtk up`, and translates the small set of reference surface operations into SDK calls.
#![cfg(unix)]

use crate::{Error, Result};
use rtk_crypto::{
    ComputePool, FileKeyStore, KeyClass, KeyStore, MachineId, MachineKey, OsRng, SeededRng,
    SigningKey, Unlock,
};
use rtk_identity::{
    EnrollmentMode, EnrollmentTicket, IdentityAuthorityKeyCertificate, OrgRoot, TicketIssuer,
};
use rtk_kt::{
    IndependenceStatement, NoteRole, TransparencySigningKey, VrfKey, WitnessPolicy, WitnessRecord,
};
use rtk_mls::{ApprovedProfiles, ProfileRegistry, SuiteApproval};
use rtk_policy::{OperationRegistry, SpaceTemplate, TemplateDocument};
use rtk_proto::{PrincipalCredential, PrincipalKind, Signed};
use rtk_sdk::{Endpoint, EndpointConfig, Identity, KtTrust, SpaceInfo, SpaceKind, TrustAnchors};
use rtk_store::EndpointStore;
use rtk_types::{ClientClass, DeviceId, DurationMs, KeyCustody, OrgId, PrincipalId, Timestamp};
use std::{num::NonZeroUsize, path::Path, sync::Arc};

const ROOT_KEY: &str = "daemon-org-root";
const AUTHORITY_KEY: &str = "daemon-identity-authority";
const RELEASE_KEY: &str = "daemon-release-signer";
const ORG_FILE: &str = "daemon.org";

/// One persistent SDK endpoint owned by the `run` process.
#[derive(Clone)]
pub struct EndpointRuntime {
    endpoint: Endpoint,
    principal: PrincipalId,
    device: DeviceId,
    release: SigningKey,
}

impl EndpointRuntime {
    /// Open or create the endpoint in `state_dir`, then ensure a local agent identity exists.
    pub async fn open(state_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let key_dir = state_dir.join("endpoint");
        rtk_ipc::ensure_secure_socket_dir(&key_dir)?;
        let machine = MachineId::detect().map_err(domain)?;
        let machine_key =
            MachineKey::load_or_create(&key_dir.join("machine.key")).map_err(domain)?;
        let key_file = key_dir.join("keys.rce");
        let keystore = if key_file.exists() {
            FileKeyStore::open(&key_file, Unlock::MachineKey(&machine_key), &machine)
        } else {
            FileKeyStore::create(
                &key_file,
                Unlock::MachineKey(&machine_key),
                Default::default(),
                &machine,
            )
        }
        .map_err(domain)?;
        let keystore = Arc::new(keystore);
        let root = signing_key(keystore.as_ref(), ROOT_KEY, KeyClass::OrgRoot)?;
        let authority = signing_key(
            keystore.as_ref(),
            AUTHORITY_KEY,
            KeyClass::IdentityAuthority,
        )?;
        let release = signing_key(keystore.as_ref(), RELEASE_KEY, KeyClass::ReleaseSigner)?;
        let org = load_org(&state_dir.join(ORG_FILE))?;
        let now = Timestamp::from_millis(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::malformed("system clock before epoch"))?
                .as_millis() as u64,
        );
        let clock: Arc<dyn rtk_env::Clock> = Arc::new(rtk_env::SystemClock);
        let pool = Arc::new(
            ComputePool::new(
                NonZeroUsize::new(2).ok_or_else(|| Error::malformed("compute workers"))?,
                NonZeroUsize::new(64).ok_or_else(|| Error::malformed("compute queue"))?,
            )
            .map_err(domain)?,
        );
        let authority_certificate = IdentityAuthorityKeyCertificate::sign(
            org,
            authority.verifying_key(),
            Timestamp::from_millis(
                now.as_millis()
                    .saturating_sub(DurationMs::from_hours(1).as_millis()),
            ),
            now.saturating_add(DurationMs::from_days(30)),
            &root,
        )
        .map_err(domain)?;
        let trust = TrustAnchors {
            kt: local_kt_trust(),
            org_roots: vec![OrgRoot::new(org, root.verifying_key())],
            broker: authority.verifying_key(),
            release_signers: vec![release.verifying_key()],
        };
        let profiles = approved_profiles(&release)?;
        let config = EndpointConfig {
            keystore: keystore.clone(),
            clock,
            rng: Box::new(OsRng),
            pool,
            profiles,
            trust,
            operations: OperationRegistry::core(),
            wake: rtk_sdk::WakeLimits::default(),
        };
        let db_path = state_dir.join("endpoint.db");
        let endpoint = if db_path.exists() {
            Endpoint::open(EndpointStore::open(&db_path).map_err(domain)?, config)
                .await
                .map_err(domain)?
        } else {
            Endpoint::create(EndpointStore::open(&db_path).map_err(domain)?, config)
                .await
                .map_err(domain)?
        };
        if endpoint.identity().await.is_err() {
            let principal = PrincipalId::from_bytes(
                rtk_crypto::sha256(endpoint.device().as_bytes())[..16]
                    .try_into()
                    .map_err(|_| Error::malformed("principal id"))?,
            );
            let (mut ticket, token) = EnrollmentTicket::issue_default(
                TicketIssuer::Org(org),
                org,
                Some(principal),
                EnrollmentMode::AgentTicket,
                now,
                &mut SeededRng::from_u64(u64::from(endpoint.device().as_bytes()[0]) + 17),
            )
            .map_err(domain)?;
            let proof = endpoint.enrollment_proof(&ticket, &token).map_err(domain)?;
            let claim = ticket.redeem(&token, &proof, now).map_err(domain)?;
            let certificate = ticket
                .certificate_template(
                    &claim,
                    principal,
                    ClientClass::Native,
                    KeyCustody::PrincipalHeld,
                    now,
                    Some(endpoint.device()),
                )
                .map_err(domain)?;
            let certificate = endpoint.certify_device(certificate).await.map_err(domain)?;
            let credential = Signed::sign(
                PrincipalCredential {
                    principal_id: principal,
                    kind: PrincipalKind::Agent,
                    org,
                    handle: None,
                    controller_set: None,
                    issued_at: Timestamp::from_millis(
                        now.as_millis()
                            .saturating_sub(DurationMs::from_secs(1).as_millis()),
                    ),
                    expiry: now.saturating_add(DurationMs::from_days(30)),
                },
                &authority,
            )
            .map_err(domain)?;
            endpoint
                .install_identity(Identity {
                    certificate: certificate.clone(),
                    certificate_signer: endpoint.device_key(),
                    credential,
                    authority: authority_certificate,
                })
                .await
                .map_err(domain)?;
        }
        let identity = endpoint.identity().await.map_err(domain)?;
        Ok(Self {
            principal: identity.certificate.statement.principal,
            device: identity.certificate.statement.device,
            endpoint,
            release,
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn device(&self) -> DeviceId {
        self.device
    }
    pub fn release_template(&self, template: SpaceTemplate) -> Result<TemplateDocument> {
        TemplateDocument::builtin(template)
            .sign(&self.release)
            .map_err(domain)
    }

    /// Create the local solo space used by `rtk up`. This operation is idempotent after the
    /// first successful bootstrap.
    pub async fn ensure_solo(&self) -> Result<(rtk_types::SpaceId, SpaceInfo)> {
        if let Some(space) = self
            .endpoint
            .spaces()
            .await
            .map_err(domain)?
            .into_iter()
            .next()
        {
            return Ok((
                space,
                self.endpoint.space_info(space).await.map_err(domain)?,
            ));
        }
        let space = self
            .endpoint
            .create_space(self.release_template(SpaceTemplate::Solo)?, SpaceKind::Solo)
            .await
            .map_err(domain)?;
        let info = self.endpoint.space_info(space).await.map_err(domain)?;
        Ok((space, info))
    }
}

fn domain(error: impl rtk_types::HasOutcome) -> Error {
    Error::refused(error.outcome(), "endpoint assembly")
}

fn signing_key(store: &dyn KeyStore, name: &str, class: KeyClass) -> Result<SigningKey> {
    if let Some(key) = store.signing_key(name).map_err(domain)? {
        return Ok(key);
    }
    let mut rng = OsRng;
    let key = SigningKey::generate(&mut rng, class);
    store.put_signing_key(name, &key).map_err(domain)?;
    Ok(key)
}

fn load_org(path: &Path) -> Result<OrgId> {
    if let Ok(bytes) = std::fs::read(path) {
        if bytes.len() == 16 {
            return Ok(OrgId::from_bytes(
                bytes.try_into().map_err(|_| Error::malformed("org id"))?,
            ));
        }
        return Err(Error::malformed("org id file"));
    }
    let org = OrgId::from_bytes([0x52; 16]);
    std::fs::write(path, org.as_bytes())?;
    Ok(org)
}

fn approved_profiles(release: &SigningKey) -> Result<ApprovedProfiles> {
    let record = Signed::sign(
        ProfileRegistry {
            generation: rtk_types::Generation(1),
            suites: vec![SuiteApproval {
                suite: 1,
                published_specification: "RFC 9420".into(),
                independent_interop: "daemon bootstrap".into(),
                review_record: "daemon bootstrap".into(),
            }],
        },
        release,
    )
    .map_err(domain)?;
    ApprovedProfiles::verify(&[record], &[release.verifying_key()], 1, None).map_err(domain)
}

fn local_kt_trust() -> KtTrust {
    let log = TransparencySigningKey::from_seed("daemon-kt-log", NoteRole::Log, &[0x31; 32])
        .expect("static KT key name");
    let vrf = VrfKey::from_secret(&[0x32; 32]);
    let witnesses = (1..=2)
        .map(|seed| {
            let key =
                SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), KeyClass::Witness);
            WitnessRecord {
                name: format!("daemon-witness-{seed}"),
                public_key: TransparencySigningKey::from_seed(
                    format!("daemon-witness-{seed}"),
                    NoteRole::Witness,
                    &[seed; 32],
                )
                .expect("static witness key name")
                .public_key(),
                declared_operator: format!("daemon-op-{seed}"),
                declared_infrastructure: format!("daemon-infra-{seed}"),
                cosigning_endpoint: "https://127.0.0.1/unused".into(),
                independence: IndependenceStatement {
                    controlling_entity: format!("daemon-op-{seed}"),
                    administrators: vec![format!("daemon-admin-{seed}")],
                    hosting_account: format!("daemon-host-{seed}"),
                    state_backend: format!("daemon-state-{seed}"),
                    infrastructure: vec![format!("daemon-infra-{seed}")],
                },
                declaration_key: key.verifying_key(),
                declaration_signature: None,
            }
            .sign_declaration(&key)
            .expect("static witness declaration")
        })
        .collect();
    let host = IndependenceStatement {
        controlling_entity: "daemon-host".into(),
        administrators: vec!["daemon-host-admin".into()],
        hosting_account: "daemon-host-account".into(),
        state_backend: "daemon-host-state".into(),
        infrastructure: vec!["daemon-host-infra".into()],
    };
    KtTrust {
        origin: "rtkd/kt".into(),
        log_key: log.public_key(),
        vrf: vrf.public_key(),
        witnesses: WitnessPolicy::new(2, witnesses, host).expect("static witness policy"),
    }
}
