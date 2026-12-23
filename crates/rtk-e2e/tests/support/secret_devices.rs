//! Two genuinely enrolled device identities for one principal. No provider value is part of
//! enrollment. The controller key is moved off the importing device before either process runs.
#![allow(dead_code)]
use rtk_crypto::{FileKeyStore, KeyStore, MachineId, MachineKey, Unlock};
use rtk_sdk::{ChainEntry, Endpoint, EndpointConfig, Identity, TrustAnchors};
use rtk_types::*;
use std::{path::Path, sync::Arc};

fn keys(state: &Path) -> Arc<FileKeyStore> {
    let directory = state.join("endpoint");
    rtk_ipc_dir(&directory);
    let machine = MachineId::detect().unwrap();
    let machine_key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let file = directory.join("keys.rce");
    Arc::new(if file.exists() {
        FileKeyStore::open(&file, Unlock::MachineKey(&machine_key), &machine).unwrap()
    } else {
        FileKeyStore::create(
            &file,
            Unlock::MachineKey(&machine_key),
            Default::default(),
            &machine,
        )
        .unwrap()
    })
}
fn rtk_ipc_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}
/// The deployment's release signer, which signs release templates and withdrawals of broken
/// mechanisms (§23.4). Read only while no daemon holds the key store.
pub fn release_signer(state: &Path) -> rtk_crypto::SigningKey {
    keys(state)
        .signing_key("daemon-release-signer")
        .unwrap()
        .unwrap()
}
/// The local org's root key, which signs its deployment declarations (postures). Read only
/// while no daemon holds the key store.
pub fn org_root(state: &Path) -> rtk_crypto::SigningKey {
    keys(state).signing_key("daemon-org-root").unwrap().unwrap()
}
/// Signing keys the fixture keeps to play forged or misdirected ceremony inputs. They are read
/// before either process starts; the daemon holds its key store exclusively while it runs.
pub struct Keys {
    pub importing_device: rtk_crypto::SigningKey,
    pub confirming_device: rtk_crypto::SigningKey,
    pub controller: rtk_crypto::SigningKey,
    /// The set's offline recovery controller; it stays on the importing device's store.
    pub recovery_controller: rtk_crypto::SigningKey,
}

/// Give the confirming device another controller key of the set, as a human holding both
/// would, so it can sign with each (§12.9 use threshold).
pub fn hold_controller(second: &Path, name: &str, key: &rtk_crypto::SigningKey) {
    keys(second).put_signing_key(name, key).unwrap();
}

pub async fn enroll(state: &Path, second: &Path) -> (rtkd_core::endpoint::PublicBootstrap, Keys) {
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let identity = runtime.endpoint().identity().await.unwrap();
    let anchor = runtime.broker_anchor().await.unwrap();
    drop(runtime);
    let first_keys = keys(state);
    let release = first_keys
        .signing_key("daemon-release-signer")
        .unwrap()
        .unwrap();
    let second_keys = keys(second);
    let clock: Arc<dyn rtk_env::Clock> = Arc::new(rtk_env::SystemClock);
    let broker = rtk_sdk::local_broker::key(&state.join("broker")).unwrap();
    let config = |keystore: Arc<FileKeyStore>| EndpointConfig {
        keystore,
        clock: clock.clone(),
        rng: Box::new(rtk_crypto::OsRng),
        pool: Arc::new(
            rtk_crypto::ComputePool::new(
                std::num::NonZeroUsize::MIN,
                std::num::NonZeroUsize::new(32).unwrap(),
            )
            .unwrap(),
        ),
        profiles: rtkd_core::endpoint::approved_profiles(&release).unwrap(),
        trust: TrustAnchors {
            kt: rtk_sdk::local_broker::kt_trust(&state.join("broker")).unwrap(),
            org_roots: vec![rtk_identity::OrgRoot::new(anchor.org, anchor.root)],
            broker,
            release_signers: vec![release.verifying_key()],
        },
        operations: rtk_policy::OperationRegistry::core(),
        wake: rtk_sdk::WakeLimits::default(),
    };
    let first = Endpoint::open(
        rtk_store::EndpointStore::open(state.join("endpoint.db")).unwrap(),
        config(first_keys.clone()),
    )
    .await
    .unwrap();
    let endpoint = Endpoint::create(
        rtk_store::EndpointStore::open(second.join("endpoint.db")).unwrap(),
        config(second_keys.clone()),
    )
    .await
    .unwrap();
    let certificate = first
        .certify_device(rtk_proto::DeviceCertificate {
            device: endpoint.device(),
            principal: identity.certificate.statement.principal,
            device_key: endpoint.device_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: rtk_proto::Admitter::Device(first.device()),
            issued_at: clock.now(),
        })
        .await
        .unwrap();
    first.prepare_recovery_handoff().await.unwrap();
    let mut facts = first.secret_identity_facts().await.unwrap();
    facts.chain.push(ChainEntry {
        certificate: certificate.clone(),
        signer: first.device_key(),
    });
    endpoint.record_principal(facts.clone()).await.unwrap();
    let second_identity = Identity {
        certificate,
        certificate_signer: first.device_key(),
        credential: identity.credential.clone(),
        authority: identity.authority.clone(),
    };
    endpoint
        .install_identity(second_identity.clone())
        .await
        .unwrap();
    first.record_principal(facts).await.unwrap();
    first
        .configure_consent(
            None,
            Some(rtk_policy::AgentConsentPolicy {
                own_org: Some(identity.credential.statement.org),
                contained_secret_principals: std::collections::BTreeSet::from([identity
                    .credential
                    .statement
                    .principal_id]),
                operation_allow_list: std::collections::BTreeSet::from([
                    "secret.use".into(),
                    "secret.create".into(),
                    // A custody backup is journaled in each space as the user's own backup.
                    rtk_sdk::BACKUP_OPERATION.into(),
                ]),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    drop(endpoint);
    drop(first);
    drop(first_keys);
    let first_keys = keys(state);
    let controller = first_keys
        .signing_key("daemon-working-controller")
        .unwrap()
        .unwrap();
    second_keys
        .put_signing_key("daemon-working-controller", &controller)
        .unwrap();
    assert!(first_keys.remove("daemon-working-controller").unwrap());
    let keys = Keys {
        importing_device: first_keys.signing_key("rtk-sdk.device").unwrap().unwrap(),
        confirming_device: second_keys.signing_key("rtk-sdk.device").unwrap().unwrap(),
        controller,
        recovery_controller: first_keys
            .signing_key("daemon-recovery-controller")
            .unwrap()
            .unwrap(),
    };
    drop(first_keys);
    drop(second_keys);
    std::fs::write(
        second.join("endpoint-bootstrap.rce"),
        rtk_codec::to_vec(&rtkd_core::endpoint::PublicBootstrap {
            identity: second_identity,
            anchor: anchor.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    (
        rtkd_core::endpoint::PublicBootstrap { identity, anchor },
        keys,
    )
}
