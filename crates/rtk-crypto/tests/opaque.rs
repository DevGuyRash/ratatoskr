//! OPAQUE for backup retrieval and web sign-in (§4.11; ID-4.11-OPAQUE).
#![cfg(feature = "opaque")]

use rtk_crypto::{
    CryptoError, OpaqueClientLogin, OpaqueClientRegistration, OpaqueRecord, OpaqueServerSetup,
    Passphrase, SeededRng,
};

const ACCOUNT: &[u8] = b"alice@org.example";

fn register(
    rng: &mut SeededRng,
    server: &OpaqueServerSetup,
    passphrase: &Passphrase,
) -> (OpaqueRecord, [u8; 64]) {
    let (client, request) = OpaqueClientRegistration::start(rng, passphrase).unwrap();
    let response = server.registration_response(&request, ACCOUNT).unwrap();
    let (upload, export_key) = client.finish(rng, passphrase, &response).unwrap();
    // The server stores only the record; it never sees the passphrase.
    let record = OpaqueRecord::from_upload(&upload).unwrap();
    assert!(
        !record
            .to_bytes()
            .windows(passphrase.expose_secret().len())
            .any(|window| window == passphrase.expose_secret().as_bytes())
    );
    (record, *export_key)
}

#[test]
fn login_with_the_registered_passphrase_agrees_on_keys() {
    let mut rng = SeededRng::from_u64(80);
    let server = OpaqueServerSetup::generate(&mut rng);
    let passphrase = Passphrase::new("backup retrieval passphrase".into());
    let (record, registration_export) = register(&mut rng, &server, &passphrase);

    // The server's setup and the record survive storage.
    let server = OpaqueServerSetup::from_bytes(&server.to_bytes()).unwrap();
    let record = OpaqueRecord::from_bytes(&record.to_bytes()).unwrap();

    let (client, request) = OpaqueClientLogin::start(&mut rng, &passphrase).unwrap();
    let (server_login, response) = server
        .login_start(&mut rng, Some(&record), &request, ACCOUNT)
        .unwrap();
    let (finalization, client_session, login_export) =
        client.finish(&passphrase, &response).unwrap();
    let server_session = server_login.finish(&finalization).unwrap();

    assert_eq!(*client_session, *server_session);
    // The export key is stable across registration and login, so it can unwrap a backup.
    assert_eq!(*login_export, registration_export);
}

#[test]
fn a_wrong_passphrase_or_unknown_account_fails_at_the_client() {
    let mut rng = SeededRng::from_u64(81);
    let server = OpaqueServerSetup::generate(&mut rng);
    let passphrase = Passphrase::new("the real passphrase".into());
    let (record, _) = register(&mut rng, &server, &passphrase);

    let wrong = Passphrase::new("a guessed passphrase".into());
    let (client, request) = OpaqueClientLogin::start(&mut rng, &wrong).unwrap();
    let (_, response) = server
        .login_start(&mut rng, Some(&record), &request, ACCOUNT)
        .unwrap();
    assert!(matches!(
        client.finish(&wrong, &response),
        Err(CryptoError::VerificationFailed)
    ));

    // An unknown account still gets a response, so accounts cannot be enumerated.
    let (client, request) = OpaqueClientLogin::start(&mut rng, &passphrase).unwrap();
    let (_, response) = server
        .login_start(&mut rng, None, &request, b"nobody@org.example")
        .unwrap();
    assert!(matches!(
        client.finish(&passphrase, &response),
        Err(CryptoError::VerificationFailed)
    ));
}

#[test]
fn malformed_messages_are_refused() {
    let mut rng = SeededRng::from_u64(82);
    let server = OpaqueServerSetup::generate(&mut rng);
    assert!(matches!(
        server.registration_response(b"short", ACCOUNT),
        Err(CryptoError::Malformed)
    ));
    assert!(matches!(
        server.login_start(&mut rng, None, &[0; 3], ACCOUNT),
        Err(CryptoError::Malformed)
    ));
    assert!(matches!(
        OpaqueRecord::from_upload(&[1, 2, 3]),
        Err(CryptoError::Malformed)
    ));
    assert!(matches!(
        OpaqueServerSetup::from_bytes(&[0; 10]),
        Err(CryptoError::Malformed)
    ));
    assert!(matches!(
        OpaqueRecord::from_bytes(&[0; 10]),
        Err(CryptoError::Malformed)
    ));
}
