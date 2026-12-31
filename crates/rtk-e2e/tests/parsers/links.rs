//! What stands in a link, behind it, and in the answers of the servers that keep it.
use super::Target;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{
    deposits::ReceiverIdentity,
    linkbox::{self, Provenance},
    locator, notify,
    snapshot::Snapshot,
    ticket::{self, TicketCredential},
    tickets::{TicketAnswer, TicketSubmission},
    urls::{Fragment, OpenUrl, PublicLinkUrl, new_link_id},
};
use rtk_net::Origin;
use rtk_proto::{Admitter, DeviceCertificate};
use rtk_types::*;

pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "link-address",
            seeds: || {
                let sealed = fixture();
                let public = PublicLinkUrl::new(origin(), sealed.provenance.link).unwrap();
                let shared = sealed.fragment.share(public.as_str()).unwrap();
                vec![
                    public.as_str().as_bytes().to_vec(),
                    shared.as_bytes().to_vec(),
                    format!(
                        "rtk-link-credential/1\n{}\n{}",
                        SpaceId::from_bytes([1; 16]),
                        shared.as_str()
                    )
                    .into_bytes(),
                    b"https://broker.example/r#abc".to_vec(),
                    b"https://[2001:db8::1]:8443/a?b=c".to_vec(),
                ]
            },
            run: |input| {
                let text = String::from_utf8_lossy(input);
                if let Ok(link) = PublicLinkUrl::parse(&text) {
                    assert_eq!(PublicLinkUrl::parse(link.as_str()).unwrap(), link);
                }
                let _ = Fragment::parse(&text);
                let _ = OpenUrl::parse(&text);
                let _ = locator::parse(&text);
                let _ = rtk_net::Destination::parse(&text);
                let _ = Origin::parse(&text);
                let _ = rtk_sdk::links::LinkCredential::parse(input);
                let _ = rtk_sdk::TicketHandoff::parse(&text);
                let _ = TicketCredential::parse(&text);
            },
        },
        Target {
            name: "link-box",
            seeds: || {
                let mut sealed = fixture();
                vec![
                    b"An immutable snapshot.".to_vec(),
                    b"age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 10\n".to_vec(),
                    sealed.seal(b"inner"),
                ]
            },
            run: boxed,
        },
        Target {
            name: "link-answer",
            seeds: || {
                vec![
                    Snapshot::default().encode().unwrap(),
                    rtk_codec::to_vec(&TicketAnswer::OutcomeUnknown).unwrap(),
                    br#"{"event":"mention","count":1}"#.to_vec(),
                    b"2026-12-31T23:59:59+00:00".to_vec(),
                ]
            },
            run: |input| {
                let _ = Snapshot::decode(input);
                let _ = TicketSubmission::decode(input);
                let _ = rtk_codec::from_slice::<TicketAnswer>(input);
                let _ = rtk_codec::from_slice::<rtk_links::client::AdmissionHandle>(input);
                let _ = notify::validate(input);
                let _ = notify::spoken(input);
                let _ = rtk_links::shortener::expiry_matches(
                    &String::from_utf8_lossy(input),
                    Timestamp::from_millis(1_000),
                );
            },
        },
    ]
}

fn origin() -> Origin {
    Origin::parse("https://broker.example").unwrap()
}

struct Fixture {
    rng: SeededRng,
    signer: SigningKey,
    certificate: DeviceCertificate,
    provenance: Provenance,
    fragment: Fragment,
}

fn fixture() -> Fixture {
    let mut rng = SeededRng::from_u64(5);
    let signer = SigningKey::generate(&mut rng, KeyClass::Device);
    let certificate = DeviceCertificate {
        device: DeviceId::from_bytes([1; 16]),
        principal: PrincipalId::from_bytes([2; 16]),
        device_key: signer.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(DeviceId::from_bytes([3; 16])),
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let provenance = Provenance {
        link: new_link_id(&mut rng),
        creator: certificate.principal,
        device: certificate.device,
        created_at: Timestamp::from_millis(10),
        source_label: ConfidentialityLabel::Sealed,
        level: LinkLevel::L1,
        view_kind: None,
        content_digest: [0; 32],
    };
    let fragment = Fragment::generate(origin());
    Fixture {
        rng,
        signer,
        certificate,
        provenance,
        fragment,
    }
}

impl Fixture {
    fn seal(&mut self, content: &[u8]) -> Vec<u8> {
        linkbox::seal(
            &self.fragment,
            None,
            self.provenance.clone(),
            content,
            &self.signer,
            &mut self.rng,
        )
        .unwrap()
    }

    fn open(&self, ciphertext: &[u8]) {
        let link = self.provenance.link;
        let _ = linkbox::open(ciphertext, &self.fragment, None, &self.certificate, link);
        let _ =
            rtk_links::dropbox::open_box(ciphertext, &self.fragment, None, &self.certificate, link);
        let _ = ticket::open_box(ciphertext, &self.fragment, None, &self.certificate, link);
    }
}

/// The input as the file a server hands out, and as the content a link's own creator sealed.
fn boxed(input: &[u8]) {
    let mut sealed = fixture();
    sealed.open(input);
    if input.len() <= linkbox::MAX_BOX_BYTES - 8192 {
        let ciphertext = sealed.seal(input);
        sealed.open(&ciphertext);
    }
    let _ = linkbox::parse_passphrase_header(input);
    let receiver = ReceiverIdentity::from_secret(&[4; 32]).unwrap();
    let _ = receiver.open_sealed(input);
    let _ = ReceiverIdentity::parse(input);
}
