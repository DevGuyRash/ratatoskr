mod common;
#[path = "../../rtk-net/tests/common/mod.rs"]
mod net;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{dropbox::*, machine::*, serving::*, urls::*, *};
use rtk_proto::{BrokerId, Scope};
use rtk_store::*;
use rtk_types::*;
use std::io::Write;
use tokio::process::Command;

#[tokio::test]
async fn curl_and_stock_age_fetch_descriptor_and_deposit_armored_ciphertext() {
    let mut root_params = rcgen::CertificateParams::default();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "dropbox test root");
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = std::sync::Arc::new(
        rcgen::CertifiedIssuer::self_signed(root_params, rcgen::KeyPair::generate().unwrap())
            .unwrap(),
    );
    let mut leaf_params = rcgen::CertificateParams::new(vec!["sink.test".into()]).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "sink.test");
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let ca = net::Ca {
        root: issuer.der().clone(),
        issuer,
        identity: rtk_net::tls::TlsIdentity::from_pkcs8(
            vec![leaf.der().clone()],
            zeroize::Zeroizing::new(leaf_key.serialize_der()),
        )
        .unwrap(),
        clock: std::sync::Arc::new(rtk_env::ManualClock::new(NOW)),
    };
    let listener = net::listener().await;
    let origin = net::destination(&listener, "https", "/").origin().clone();
    let port = listener.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let mut ca_file = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        data_encoding::BASE64.encode(&ca.root)
    );
    ca_file.write_all(pem.as_bytes()).unwrap();
    let mut spec = spec(211, LinkLevel::L1, LinkVerb::Post);
    spec.uses = Some(1);
    let (live, _) = activate(spec);
    let declaration = live.declaration().clone();
    let fragment = Fragment::generate(origin.clone());
    let mut identity = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    identity
        .write_all(fragment.identity_text().as_bytes())
        .unwrap();
    let box_ = seal_box(
        &declaration,
        &fragment,
        None,
        &signer(),
        &mut SeededRng::from_u64(211),
    )
    .unwrap();
    let link = NewLink::dropbox(live, box_).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let primary = SqlitePrimaryStore::in_memory().unwrap();
        let journal = SqliteJournalStore::in_memory().unwrap();
        let clock = rtk_env::ManualClock::new(NOW);
        let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
        primary
            .advance_generation(space(), lease.generation, lease.holder)
            .await
            .unwrap();
        journal
            .advance_generation(Scope::Space(space()), lease.generation, lease.holder)
            .await
            .unwrap();
        let store = LinkStore {
            primary: &primary,
            authority: &journal,
            space: space(),
            lease,
            restore: &RestoreDecision::Serve,
            clock: &clock,
            apply: apply_authority::<<SqlitePrimaryStore as JournalApplier>::ApplyTxn>,
        };
        let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
        let broker = BrokerSigner {
            id: lease.holder,
            key: &key,
            compute: pool(),
        };
        store.create(link, vec![1]).await.unwrap();
        for _ in 0..3 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let (headers, body) = net::read_http(&mut tls).await;
            let method = if headers.starts_with("POST ") {
                Method::Post
            } else {
                Method::Get
            };
            let request = ServeRequest {
                link: id(211),
                method,
                authorization: None,
                gateway: None,
                ip: IpClass::Private,
            };
            let response = if method == Method::Get {
                store
                    .serve(request, ready_facts(&facts()), &broker)
                    .await
                    .unwrap()
            } else {
                let authorization = headers
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                            .map(|(_, v)| v.trim())
                    })
                    .unwrap();
                let credential =
                    DepositCredential::parse(authorization.strip_prefix("Bearer ").unwrap())
                        .unwrap();
                let deposit = Deposit::from_age(&declaration, None, body).unwrap();
                // The receiver takes it at once; the box has one use.
                let posted = store
                    .post_deposit(
                        posting(&deposit),
                        queue::Admission::Bearer {
                            credential: &credential,
                            depositor_stands: true,
                        },
                        IpClass::Private,
                        &facts(),
                        &broker,
                    )
                    .await;
                match posted.unwrap() {
                    queue::PostResult::Stands(id, _) => {
                        let taken = store
                            .accept_deposit(
                                id,
                                acceptance(&deposit),
                                receiver_of(&deposit),
                                &facts(),
                                &broker,
                            )
                            .await
                            .unwrap();
                        assert!(matches!(taken, deposits::DepositResult::Redeemed { .. }));
                        assert_eq!(
                            deposit
                                .open_external(&declaration, &drop_identity())
                                .unwrap()
                                .as_slice(),
                            b"R2 data from standard tools"
                        );
                        pages::response(200, "text/plain", b"accepted".to_vec())
                    }
                    queue::PostResult::Refused => pages::not_found(),
                    queue::PostResult::InDoubt => panic!("deposit failed"),
                }
            };
            let headers: Vec<_> = response
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
                .collect();
            net::write_http(
                &mut tls,
                response.status().as_u16(),
                &headers,
                response.body(),
            )
            .await;
        }
        assert_eq!(store.inspect(id(211)).await.unwrap().redemptions(), 1);
    });
    let public = PublicLinkUrl::new(origin, id(211)).unwrap();
    let curl = || {
        let mut command = Command::new("curl");
        // The ephemeral test CA publishes no revocation list for Schannel.
        #[cfg(windows)]
        command.arg("--ssl-revoke-best-effort");
        command
            .args([
                "--http1.1",
                "--silent",
                "--show-error",
                "--tlsv1.3",
                "--tls-max",
                "1.3",
                "--noproxy",
                "*",
                "--cacert",
            ])
            .arg(ca_file.path())
            .arg("--resolve")
            .arg(format!("sink.test:{port}:127.0.0.1"))
            .arg(public.as_str());
        command
    };
    let check_curl = |response: &std::process::Output| {
        assert!(
            response.status.success(),
            "curl {:?}: {}",
            response.status.code(),
            String::from_utf8_lossy(&response.stderr)
        );
    };
    let response = curl().output().await.unwrap();
    check_curl(&response);
    let mut file = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    file.write_all(&response.stdout).unwrap();
    let opened = Command::new("age")
        .args(["-d", "-i"])
        .arg(identity.path())
        .arg(file.path())
        .output()
        .await
        .unwrap();
    assert!(opened.status.success());
    let container = zeroize::Zeroizing::new(opened.stdout);
    let offset = b"rtk-linkbox/1\n".len();
    let record_len = u32::from_be_bytes(container[offset..offset + 4].try_into().unwrap()) as usize;
    let descriptor = &container[offset + 4 + record_len..];
    let body = descriptor.strip_prefix(b"rtk-dropbox/2\n").unwrap();
    let receiver: serde_json::Value = serde_json::from_slice(&body[23..]).unwrap();
    let mut headers = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    headers.write_all(b"Authorization: Bearer ").unwrap();
    headers.write_all(&body[..22]).unwrap();
    headers
        .write_all(b"\nContent-Type: application/age\n")
        .unwrap();
    let mut content = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    content.write_all(b"R2 data from standard tools").unwrap();
    let encrypted = Command::new("age")
        .args(["-a", "-r"])
        .arg(receiver["age_recipient"].as_str().unwrap())
        .arg(content.path())
        .output()
        .await
        .unwrap();
    assert!(encrypted.status.success());
    let mut upload = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    upload.write_all(&encrypted.stdout).unwrap();
    // The same upload again is the same deposit, of a box with one use.
    for _ in 0..2 {
        let response = curl()
            .args(["-X", "POST", "--header"])
            .arg(format!("@{}", headers.path().display()))
            .arg("--data-binary")
            .arg(format!("@{}", upload.path().display()))
            .output()
            .await
            .unwrap();
        check_curl(&response);
        assert_eq!(response.stdout, b"accepted");
    }
    server.await.unwrap();
}
