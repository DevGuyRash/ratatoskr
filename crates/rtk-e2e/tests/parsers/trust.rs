//! What a stranger's key, log, extension or file says: certificates, signatures, checkpoints,
//! WebAssembly, call descriptions, and configuration written by another program.
use super::{Target, choice};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_types::{ClientClass, OpClass, Timestamp};
use std::collections::BTreeSet;
use std::path::Path;

const CLASS: StatementClass =
    StatementClass::new("ratatoskr.controller-test", KeyClass::Controller);

pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "foreign-signature",
            seeds: || {
                vec![
                    fixture("ssh-ed25519.pub"),
                    fixture("sshsig-controller.sig"),
                    fixture("openpgp-cert.asc"),
                    fixture("openpgp-sig-primary.asc"),
                    certificate().0,
                    br#"{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.org"}"#
                        .to_vec(),
                ]
            },
            run: signature,
        },
        Target {
            name: "log-note",
            seeds: || {
                vec![
                    b"log.example/keys\n7\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n\xe2\x80\x94 log.example/keys AAAAAAAA\n".to_vec(),
                    b"old 3\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\nlog.example/keys\n7\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n".to_vec(),
                ]
            },
            run: |input| {
                let _ = rtk_kt::LogHead::parse_checkpoint_text(input);
                let _ = rtk_kt::CheckpointNote::from_note(input.to_vec());
                let _ = rtk_kt::AddCheckpointRequest::parse(input);
            },
        },
        Target {
            name: "extension-module",
            seeds: || {
                [
                    "(module (memory (export \"memory\") 1) (func (export \"run\") (param i32 i32) (result i64) i64.const 0) (func (export \"health_check\") (result i32) i32.const 0))",
                    "(module)",
                ]
                .map(|text| wat::parse_str(text).unwrap())
                .to_vec()
            },
            run: extension,
        },
        Target {
            name: "call-description",
            seeds: || {
                vec![
                    b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\na=setup:actpass\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n".to_vec(),
                    vec![0, 0xa0],
                ]
            },
            run: |input| {
                let text = String::from_utf8_lossy(input);
                for mode in [
                    rtk_calls::machine::SpeakingMode::Hidden,
                    rtk_calls::machine::SpeakingMode::Visible,
                ] {
                    let _ = rtk_calls::media::validate_offer(&text, 8, mode);
                }
                let forwarder = "203.0.113.1:3478".parse().unwrap();
                let _ = rtk_calls::media::validate_answer(&text, forwarder);
                let _ = rtk_calls::ipc::Command::decode(input);
                let _ = rtk_calls::ipc::Response::decode(input);
            },
        },
        Target {
            name: "configuration",
            seeds: || {
                vec![
                    b"state_dir = \"/tmp/state\"\n".to_vec(),
                    b"{\"state_dir\":\"/tmp/state\"}".to_vec(),
                    b"listen = \"127.0.0.1:0\"\norigin = \"https://broker.example\"\n".to_vec(),
                    b"[broker]\norigin = \"https://broker.example\"\nid = \"AAAA\"\n".to_vec(),
                    b"rtk1abc def\n".to_vec(),
                ]
            },
            run: configuration,
        },
        Target {
            name: "release-package",
            // A map without entries. Its fields are for the fuzzer to find.
            seeds: || vec![vec![0xa0], rtk_codec::to_vec(&("release", 1)).unwrap()],
            run: |input| {
                let _ = rtk_codec::from_slice::<rtkd_core::release::ReleasePackage>(input);
                let _ = rtk_codec::from_slice::<rtkd_core::release::ReleaseConfiguration>(input);
            },
        },
        Target {
            name: "program-hooks",
            seeds: || {
                vec![
                    br#"{"hooks":{"SessionStart":[{"matcher":"","hooks":[{"type":"command","command":"rtk hook"}]}]}}"#.to_vec(),
                    b"[features]\nhooks = false\n".to_vec(),
                ]
            },
            run: hooks,
        },
    ]
}

fn fixture(name: &str) -> Vec<u8> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rtk-crypto/tests/fixtures");
    std::fs::read(fixtures.join(name)).unwrap()
}

/// A self-signed certificate and its key, both PEM, made once.
fn certificate() -> (Vec<u8>, Vec<u8>) {
    static MADE: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    MADE.get_or_init(|| {
        let made = rcgen::generate_simple_self_signed(["peer.example".to_owned()]).unwrap();
        (
            made.cert.pem().into_bytes(),
            made.signing_key.serialize_pem().into_bytes(),
        )
    })
    .clone()
}

fn signature(input: &[u8]) {
    use rtk_crypto::{OpenPgpCert, SshPublicKey, WebAuthnRelyingParty};
    let now = Timestamp::from_millis(1_700_000_000_000);
    let text = String::from_utf8_lossy(input);
    let known = |name| String::from_utf8(fixture(name)).unwrap();

    let _ = SshPublicKey::from_openssh(&text);
    let ssh = SshPublicKey::from_openssh(&known("ssh-ed25519.pub")).unwrap();
    let namespace = rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE;
    let _ = rtk_crypto::verify_sshsig(&ssh, namespace, CLASS, &0_u8, &text, false);

    let _ = rtk_crypto::parse_openpgp_signature(&text);
    if let Ok(certificate) = OpenPgpCert::from_armored(&text) {
        let _ = certificate.verify_mail_bindings();
    }
    let _ = OpenPgpCert::from_binary(input);

    let _ = rtk_crypto::verify_smime_detached(b"content", input, now);
    let _ = rtk_crypto::verify_smime_statement(input, CLASS, &0_u8, input, now);

    let (chain, key) = certificate();
    let _ = rtk_net::tls::TlsIdentity::from_pem(input, &key);
    let _ = rtk_net::tls::TlsIdentity::from_pem(&chain, input);

    let party = WebAuthnRelyingParty::new("example.org", "https://example.org").unwrap();
    let _ = party.verify_assertion(b"id", input, b"challenge", input, input, input);
    let (_, registration) = party.start_registration(b"user", "name");
    let encoded = data_encoding::BASE64URL_NOPAD.encode(input);
    let _ = party.finish_registration(&registration, "id", &encoded, &encoded);
}

fn extension(input: &[u8]) {
    use rtk_wasm::{ExtensionHost, ExtensionPackage};
    let _ = rtk_wasm::ipc::decode_command(input);
    let _ = rtk_wasm::ipc::decode_response(input);
    let manifest = rtk_wasm::Manifest {
        namespace: "test.example".into(),
        side: rtk_wasm::Side::Endpoint,
        capabilities: BTreeSet::new(),
        kinds: BTreeSet::new(),
        operations: vec![rtk_wasm::OperationDescriptor {
            name: "test.example.run".parse().unwrap(),
            export: "run".into(),
            arguments_schema: "{}".into(),
            required_rights: BTreeSet::new(),
            op_class: OpClass::Inform,
            effect_class: None,
            e3_stance: rtk_types::E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            external_retention: None,
            outcome_lookup: None,
            approval_required: false,
            human_ceremony: false,
            completion: BTreeSet::new(),
        }],
        state: None,
        reentrant: false,
        output_destinations: BTreeSet::new(),
        log_destinations: BTreeSet::new(),
    };
    // The publisher is the stranger here, so its signature holds.
    let key = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(3),
        KeyClass::ReleaseSigner,
    );
    if let Ok(package) = ExtensionPackage::sign(manifest, input.to_vec(), &key) {
        let pin = rtk_crypto::sha256(input);
        let _ = rtk_wasm::WasmiHost::new().check(&package, &key.verifying_key(), pin);
    }
}

fn configuration(input: &[u8]) {
    let text = String::from_utf8_lossy(input);
    let _ = rtkd_core::config::DaemonConfig::from_toml(&text);
    let _ = rtkd_core::config::DaemonConfig::from_json(input);
    let _ = rtkd_core::bridge_role::BridgeConfig::parse(&text);
    let _ = rtkd_core::second_device::parse::<ClientClass>(&text, "device text");
    let _ = rtk_broker::config::BrokerConfig::parse(&text);
    let _ = serde_json::from_slice::<rtk_gateway::launch::GatewayConfig>(input);
    let _ = rtk_sdk::provision::Connection::from_toml(&text);
}

/// The settings another program keeps, which the daemon reads before it adds its own lines.
fn hooks(input: &[u8]) {
    use rtk_adapters::hooks::{Harness, inspect};
    let directory = tempfile::tempdir().unwrap();
    let (harness, content) = choice(input, 2);
    for name in ["settings.json", "hooks.json", "config.toml"] {
        std::fs::write(directory.path().join(name), content).unwrap();
    }
    let _ = inspect(
        [Harness::ClaudeCode, Harness::Codex][harness],
        directory.path(),
    );
}
