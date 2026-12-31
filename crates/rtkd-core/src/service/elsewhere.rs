//! An installed service whose custodian runs on another machine (PRD §17.5 "Any platform, remote
//! custodian", §17.6). Which custodian a service uses is its administrator's to say, and the
//! service's own configuration can be written by the operator's agents, so it comes through the
//! installer.
//!
//! The administrator pairs in a directory of their own, with the steps of `rtkd
//! remote-custodian`, and names that directory to the installer. What the installer keeps is
//! readable by everybody, as all of an installation's configuration is, but for the client key:
//! that is sealed under the seed which only this service and its administrator can read.
use super::{Service, configuration};
use crate::{Error, Result, config::RemoteCustodian, ops::domain};
use rtk_crypto::{AeadKey, AeadNonce};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

/// What the installer calls this configuration.
pub(super) const KIND: &str = "remote-custodian";
/// Where the service has the files that its connection reads, below its state.
const DIRECTORY: &str = "remote-custodian";
/// The three files that `RemoteCustodian` names, as the service has them.
const FILES: [&str; 3] = ["authority.der", "client.der", "client.key"];

/// `None` once the administrator gave the service its own custodian back.
#[derive(Serialize, Deserialize)]
struct Given(Option<Paired>);

#[derive(Serialize, Deserialize)]
struct Paired {
    custodian: RemoteCustodian,
    #[serde(with = "serde_bytes")]
    authority: Vec<u8>,
    #[serde(with = "serde_bytes")]
    certificate: Vec<u8>,
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
}

fn sealing(service: Service, seed: &[u8; 32]) -> Result<AeadKey> {
    let mut key = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        service.name().as_bytes(),
        seed,
        b"ratatoskr.service.remote-custodian",
        &mut *key,
    )
    .map_err(domain)?;
    Ok(AeadKey::from_bytes(key))
}

/// What the installer keeps for `service`, which holds `seed`, of the pairing made in
/// `directory`. An empty path gives the service its own custodian back.
pub(super) fn given(service: Service, directory: &Path, seed: &[u8; 32]) -> Result<Vec<u8>> {
    let paired = if directory.as_os_str().is_empty() {
        None
    } else {
        Some(paired(service, directory, seed)?)
    };
    rtk_codec::to_vec(&Given(paired)).map_err(domain)
}

fn paired(service: Service, directory: &Path, seed: &[u8; 32]) -> Result<Paired> {
    if service == Service::Gateway {
        return Err(Error::absent("a remote custodian for the gateway service"));
    }
    let config = crate::config::DaemonConfig::load(directory.join("daemon.toml"))?;
    let mut custodian = config.remote_custodian().cloned().ok_or_else(|| {
        Error::refused(
            rtk_types::Outcome::NotFound,
            "this directory was paired with no custodian; run `rtkd remote-custodian request` and `connect` in it first",
        )
    })?;
    if matches!(service, Service::Bridge(_)) && !custodian.bridge {
        return Err(Error::denied(
            "a bridge's custodian lets a secret into bound uses only; set that machine's up with `rtkd remote-custodian init --bridge`",
        ));
    }
    // Reads the three files and proves that the key belongs to the certificate. Dials nobody.
    // A build without the feature has no way to such a custodian, and its installer no option for it.
    #[cfg(feature = "remote-custodian")]
    custodian.open().map_err(domain)?;
    let key = Zeroizing::new(std::fs::read(&custodian.client_key)?);
    let nonce = AeadNonce::random(&mut rand_core::OsRng);
    let (authority, certificate) = (
        std::fs::read(&custodian.ca)?,
        std::fs::read(&custodian.client_certificate)?,
    );
    // Where the administrator had them is nobody's business.
    for path in [
        &mut custodian.ca,
        &mut custodian.client_certificate,
        &mut custodian.client_key,
    ] {
        path.clear();
    }
    Ok(Paired {
        authority,
        certificate,
        nonce: nonce.0,
        key: sealing(service, seed)?
            .seal(&nonce, service.name().as_bytes(), &key)
            .map_err(domain)?,
        custodian,
    })
}

/// What [`given`] kept in `bytes`: the custodian, and the contents of its [`FILES`].
type Opened = (RemoteCustodian, [Zeroizing<Vec<u8>>; 3]);

fn opened(service: Service, bytes: &[u8], seed: &[u8; 32]) -> Result<Option<Opened>> {
    let given: Given =
        rtk_codec::from_slice(bytes).map_err(Error::unreadable("installed remote custodian"))?;
    let Some(paired) = given.0 else {
        return Ok(None);
    };
    let key = sealing(service, seed)?
        .open(
            &AeadNonce(paired.nonce),
            service.name().as_bytes(),
            &paired.key,
        )
        .map_err(domain)?;
    let files = [paired.authority, paired.certificate, key.to_vec()].map(Zeroizing::new);
    Ok(Some((paired.custodian, files)))
}

/// The custodian on another machine that the administrator chose for `service`, if any, with its
/// files in the service's own state. Every start writes them again.
pub fn remote_custodian(service: Service) -> Result<Option<RemoteCustodian>> {
    let Some(bytes) = configuration(service, KIND)? else {
        return Ok(None);
    };
    let Some((custodian, contents)) = opened(service, &bytes, &*super::credential("link")?)? else {
        return Ok(None);
    };
    let directory = service.state().join(DIRECTORY);
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    for (name, contents) in FILES.iter().zip(&contents) {
        crate::connection::replace(&directory, name, contents)?;
    }
    let [ca, client_certificate, client_key] = FILES.map(|name| directory.join(name));
    Ok(Some(RemoteCustodian {
        ca,
        client_certificate,
        client_key,
        ..custodian
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_types::{HasOutcome, Outcome};

    /// A pairing as `rtkd remote-custodian connect` leaves it.
    fn pairing(bridge: bool) -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        let at = |name: &str| directory.path().join(name);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["client".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        for name in ["ca", "certificate"] {
            std::fs::write(at(name), certificate.der()).unwrap();
        }
        std::fs::write(at("key"), key.serialize_der()).unwrap();
        let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
        let statement =
            rtk_crypto::SigningKey::generate(&mut rand_core::OsRng, rtk_crypto::KeyClass::Device);
        let custodian = RemoteCustodian {
            endpoint: "https://custodian.example:8443".into(),
            addresses: vec!["192.0.2.7".parse().unwrap()],
            ca: at("ca"),
            spki: vec![hex(&[1; 32]), hex(&[2; 32])],
            custodian_key: hex(&[9; 32]),
            statement_key: hex(&statement.verifying_key().to_bytes()),
            client_certificate: at("certificate"),
            client_key: at("key"),
            ownership: None,
            bridge,
        };
        let table = toml::Table::from_iter([(
            "custodian".to_owned(),
            toml::Value::try_from(&custodian).unwrap(),
        )]);
        std::fs::write(at("daemon.toml"), toml::to_string(&table).unwrap()).unwrap();
        directory
    }

    /// Everybody can read what the installer keeps. The client key in it opens for the service it
    /// was given to and nobody else, and the service gets exactly the files that were paired.
    #[test]
    fn only_the_service_it_was_given_to_opens_a_pairing() {
        let (directory, seed) = (pairing(false), [7; 32]);
        let kept = given(Service::Endpoint, directory.path(), &seed).unwrap();
        let key = std::fs::read(directory.path().join("key")).unwrap();
        let holds = |part: &[u8]| kept.windows(part.len()).any(|bytes| bytes == part);
        assert!(!holds(&key));
        assert!(!holds(directory.path().to_str().unwrap().as_bytes()));
        let (custodian, files) = opened(Service::Endpoint, &kept, &seed).unwrap().unwrap();
        assert_eq!(custodian.endpoint, "https://custodian.example:8443");
        for (name, contents) in ["ca", "certificate", "key"].iter().zip(&files) {
            assert_eq!(
                std::fs::read(directory.path().join(name)).unwrap(),
                **contents
            );
        }
        let slack = Service::Bridge(crate::process::BridgePlatform::Slack);
        assert!(opened(Service::Endpoint, &kept, &[8; 32]).is_err());
        assert!(opened(slack, &kept, &seed).is_err());
    }

    /// A bridge is paired only with a custodian that was set up for one, and a service that is
    /// given its own custodian back is paired with none.
    #[test]
    fn a_bridge_needs_a_custodian_for_bound_uses_and_no_directory_means_none() {
        let slack = Service::Bridge(crate::process::BridgePlatform::Slack);
        let refused = given(slack, pairing(false).path(), &[7; 32]).unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied);
        assert!(given(slack, pairing(true).path(), &[7; 32]).is_ok());
        let none = given(slack, Path::new(""), &[7; 32]).unwrap();
        assert!(opened(slack, &none, &[7; 32]).unwrap().is_none());
    }
}
