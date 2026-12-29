//! A person's first device (PRD §4.1, §4.2): `rtkd device enroll` as the person answers it, with the
//! passkey behind their browser.
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
};

/// `rtkd device enroll`, as a person answers it.
pub struct Enrolling {
    pub client: Child,
    pub said: std::io::Lines<BufReader<std::process::ChildStdout>>,
}
impl Enrolling {
    /// Start `command`, a whole `rtkd device enroll`.
    pub fn start(mut command: Command) -> Self {
        let mut client = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let said = BufReader::new(client.stdout.take().unwrap()).lines();
        Self { client, said }
    }
    /// Read on until a line with `start`: everything up to it, and what follows it there.
    pub fn line_with(&mut self, start: &str) -> (String, String) {
        let mut all = String::new();
        for line in self.said.by_ref() {
            let line = line.unwrap();
            all.push_str(&line);
            all.push('\n');
            if let Some((_, rest)) = line.split_once(start) {
                return (all, rest.trim().to_owned());
            }
        }
        panic!("the client never said {start:?}");
    }
    /// Read the decision, type its code and use the passkey.
    pub fn confirm(&mut self) {
        let (decision, code) = self.line_with("type: CONFIRM ");
        assert!(
            decision.contains("Losing every device and the recovery code loses this identity"),
            "{decision}"
        );
        let typed = self.client.stdin.as_mut().unwrap();
        writeln!(typed, "CONFIRM {code}").unwrap();
        let (_, page) = self.line_with("http://localhost:47654/");
        Passkey::new().use_at(&format!("http://localhost:47654/{page}"), &code);
    }
    /// The recovery code it shows at the end.
    pub fn finish(mut self) -> String {
        let (_, code) = self.line_with("Recovery code");
        let (_, confirm) = self.line_with("written it down, type: CONFIRM ");
        writeln!(self.client.stdin.as_mut().unwrap(), "CONFIRM {confirm}").unwrap();
        for line in self.said.by_ref() {
            assert!(!line.unwrap().contains("Recovery code"));
        }
        assert!(self.client.wait().unwrap().success());
        code
    }
}

/// A person's authenticator behind their browser, as the enrollment page drives it.
struct Passkey(rcgen::KeyPair);
impl Passkey {
    const ID: [u8; 32] = [0x5a; 32];

    fn new() -> Self {
        Self(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap())
    }
    fn authenticator_data(flags: u8, credential: &[u8]) -> Vec<u8> {
        [
            rtk_crypto::sha256(b"localhost").as_slice(),
            &[flags],
            &1u32.to_be_bytes(),
            credential,
        ]
        .concat()
    }
    /// Make a passkey with the options in the page at `url`, sign its challenge, and answer.
    fn use_at(&self, url: &str, code: &str) {
        let base64 = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
        // The page is on this computer and not encrypted: no certificates, which not every machine has.
        let http = reqwest::blocking::Client::builder()
            .tls_certs_only([])
            .build()
            .unwrap();
        let page = http.get(url).send().unwrap().text().unwrap();
        let after = |start: &str, end: &str| {
            let rest = page.split_once(start).unwrap().1;
            rest.split_once(end).unwrap().0.to_owned()
        };
        assert!(page.contains(&format!("<strong>{code}</strong>")), "{page}");
        let options: Value = serde_json::from_str(&after("const registration = ", ";\n")).unwrap();
        assert_eq!(options["rp"]["id"], "localhost");
        assert_eq!(
            options["authenticatorSelection"]["userVerification"],
            "required"
        );
        let client_data = |kind: &str, challenge: &str| {
            json!({"type": kind, "challenge": challenge, "origin": "http://localhost:47654", "crossOrigin": false})
                .to_string()
                .into_bytes()
        };
        let point = self.0.public_key_raw();
        let credential = [
            &[0; 16][..],
            &(Self::ID.len() as u16).to_be_bytes(),
            &Self::ID,
            // The canonical COSE form of an ES256 key.
            &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
            &point[1..33],
            &[0x22, 0x58, 0x20],
            &point[33..65],
        ]
        .concat();
        let made = Self::authenticator_data(0x45, &credential);
        // {"fmt": "none", "attStmt": {}, "authData": …}
        let attestation = [
            b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".as_slice(),
            &[u8::try_from(made.len()).unwrap()],
            &made,
        ]
        .concat();
        let created = client_data("webauthn.create", options["challenge"].as_str().unwrap());
        let signed = Self::authenticator_data(0x05, &[]);
        let asserted = client_data("webauthn.get", &after("const challenge = \"", "\""));
        let signature = rcgen::SigningKey::sign(
            &self.0,
            &[signed.as_slice(), &rtk_crypto::sha256(&asserted)].concat(),
        )
        .unwrap();
        let answer = json!({
            "registration": {
                "id": base64(&Self::ID),
                "attestationObject": base64(&attestation),
                "clientDataJSON": base64(&created),
            },
            "assertion": {
                "authenticatorData": base64(&signed),
                "clientDataJSON": base64(&asserted),
                "signature": base64(&signature),
            },
        });
        let post = |origin: &str, url: &str, answer: &Value| {
            http.post(url)
                .header("origin", origin)
                .header("content-type", "application/json")
                .body(answer.to_string())
                .send()
                .unwrap()
                .status()
        };
        let here = "http://localhost:47654";
        // Neither another site open in the same browser, nor a program that does not know the
        // page's address, nor a passkey that signed something else answers in their place.
        assert_eq!(post("https://elsewhere.example", url, &answer), 403);
        assert_eq!(http.get(here).send().unwrap().status(), 404);
        let mut other = answer.clone();
        other["assertion"]["clientDataJSON"] =
            base64(&client_data("webauthn.get", &base64(&[7; 32]))).into();
        assert_eq!(post(here, url, &other), 400);
        assert_eq!(post(here, url, &answer), 204);
    }
}
