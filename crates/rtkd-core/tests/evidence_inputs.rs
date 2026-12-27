//! PRD §21.4/§23.2: the real running artifact, active configuration, and installer-pinned signer.
#![cfg(target_os = "linux")]
use rtk_crypto::{ComputePool, KeyClass, SeededRng, SigningKey, StatementClass};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::config::{ConfigStore, DaemonConfig};
use std::{num::NonZeroUsize, path::Path, sync::Arc};
fn pool() -> Arc<ComputePool> {
    Arc::new(ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(16).unwrap()).unwrap())
}
fn configuration(signer: &SigningKey) -> DaemonConfig {
    DaemonConfig::from_json(
        &serde_json::to_vec(
            &serde_json::json!({"trust":{"release_signers":[signer.verifying_key()]}}),
        )
        .unwrap(),
    )
    .unwrap()
}
fn manifest(config: &DaemonConfig) -> rtk_labels::EvidenceManifest {
    let binary = rtk_crypto::sha256(&std::fs::read("/proc/self/exe").unwrap());
    let hash = rtk_crypto::sha256(config.to_toml().unwrap().as_bytes());
    let id = format!(
        "daemon-config-sha256:{}",
        hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    rtk_labels::EvidenceManifest::new(binary, id)
}
fn write(
    directory: &Path,
    mut manifest: rtk_labels::EvidenceManifest,
    signer: &SigningKey,
) -> rtk_labels::EvidenceManifest {
    manifest.signature = Some(
        signer
            .sign(
                StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
                &manifest,
            )
            .unwrap(),
    );
    std::fs::write(
        directory.join("evidence-manifest.json"),
        serde_json::to_vec(
            &serde_json::json!({"manifest":manifest,"verification_key":signer.verifying_key()}),
        )
        .unwrap(),
    )
    .unwrap();
    manifest
}
#[tokio::test]
async fn evidence_uses_running_bytes_and_never_trusts_the_artifacts_own_signer() {
    let directory = tempfile::tempdir().unwrap();
    let signer = SigningKey::generate(&mut SeededRng::from_u64(29101), KeyClass::ReleaseSigner);
    let active = configuration(&signer);
    let expected = manifest(&active);
    let store = ConfigStore::open(directory.path().join("daemon.toml"), active, pool()).unwrap();
    let missing = store.evidence(directory.path()).await.unwrap();
    assert_eq!(missing.build_hash, expected.build_hash);
    assert_eq!(missing.configuration, expected.configuration);
    assert!(missing.signature.is_none());
    assert_eq!(missing.capabilities.len(), expected.capabilities.len());
    assert!(
        missing
            .capabilities
            .values()
            .all(|entry| entry.statuses.is_empty() && !entry.meets_requirement())
    );
    let signed = write(directory.path(), expected.clone(), &signer);
    assert_eq!(store.evidence(directory.path()).await.unwrap(), signed);
    let attacker = SigningKey::generate(&mut SeededRng::from_u64(29102), KeyClass::ReleaseSigner);
    write(directory.path(), expected.clone(), &attacker);
    assert_eq!(
        store
            .evidence(directory.path())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let mut stale = expected;
    stale.build_hash[0] ^= 1;
    write(directory.path(), stale, &signer);
    assert_eq!(
        store
            .evidence(directory.path())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}
#[tokio::test]
async fn pending_configuration_does_not_relabel_the_running_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let signer = SigningKey::generate(&mut SeededRng::from_u64(29103), KeyClass::ReleaseSigner);
    let active = configuration(&signer);
    let expected = write(directory.path(), manifest(&active), &signer);
    let path = directory.path().join("daemon.toml");
    let workers = pool();
    let store = ConfigStore::open(path.clone(), active.clone(), workers.clone()).unwrap();
    let mut value: toml::Value = toml::from_str(&active.to_toml().unwrap()).unwrap();
    value["operational"]["bundle-max-items"] = toml::Value::Integer(1);
    let next = DaemonConfig::from_toml(&toml::to_string(&value).unwrap()).unwrap();
    assert!(
        store
            .replace(next.to_toml().unwrap())
            .await
            .unwrap()
            .restart_required
    );
    assert_eq!(store.evidence(directory.path()).await.unwrap(), expected);
    let restarted = ConfigStore::open(path, next, workers).unwrap();
    assert_eq!(
        restarted
            .evidence(directory.path())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

/// PRD §3.9/§25 C1: existing duration spellings migrate to the consumed operational value.
#[test]
fn legacy_operational_bounds_and_declared_backup_retention_remain_configurable() {
    let config = rtkd_core::config::DaemonConfig::from_toml(
        "[bounds]\nairlock-window = \"7d\"\nkt-witness-n = \"3\"\nbackup-retention = \"30d\"\n",
    )
    .unwrap();
    assert_eq!(
        config.operational().airlock_window,
        rtk_types::DurationMs::from_days(7)
    );
    assert_eq!(config.operational().kt_witness_n, 3);
    assert_eq!(
        config
            .bounds()
            .get(&rtk_types::Param::BackupRetention)
            .unwrap(),
        "30d"
    );
    let canonical = config.to_toml().unwrap();
    let reopened = rtkd_core::config::DaemonConfig::from_toml(&canonical).unwrap();
    assert_eq!(reopened.operational(), config.operational());
    assert_eq!(reopened.bounds(), config.bounds());
}
