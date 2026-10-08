use proptest::prelude::*;
use rtk_authority::*;
use serde::{Serialize, de::DeserializeOwned};

fn canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) {
    if let Ok(value) = rtk_codec::from_slice_with_limits::<T>(
        bytes,
        rtk_codec::Limits {
            max_size: 4096,
            max_depth: 16,
            max_seq_len: 128,
        },
    ) {
        assert_eq!(rtk_codec::to_vec(&value).unwrap(), bytes);
    }
}
proptest! {
    #[test]
    fn hostile_handler_messages_are_bounded_and_canonical(bytes in prop::collection::vec(any::<u8>(),0..4096)) {
        canonical::<rtk_proto::Signed<OperatorCommand<IssueTicket>>>(&bytes);
        canonical::<rtk_proto::Signed<CodeSelection>>(&bytes);
        canonical::<rtk_proto::Signed<DeviceCodePoll>>(&bytes);
        canonical::<rtk_proto::Signed<CommitRequest>>(&bytes);
        canonical::<CosignRequest>(&bytes);
        canonical::<ForwardRequest>(&bytes);
        canonical::<MonitorRegistration>(&bytes);
        canonical::<VerifierConfiguration>(&bytes);
    }
    #[test]
    fn normalization_never_panics_and_accepted_handles_are_idempotent(input in ".{0,512}") {
        if let Ok(handle)=rtk_identity::normalize_handle(&input) {
            prop_assert_eq!(rtk_identity::normalize_handle(&handle.as_str()).unwrap(),handle);
        }
    }
}

#[cfg(feature = "openpgp")]
#[test]
fn openpgp_revocation_is_self_authenticating_and_key_bound() {
    let live = include_bytes!("../../rtk-crypto/tests/fixtures/openpgp-cert.asc");
    let revoked = include_bytes!("../../rtk-crypto/tests/fixtures/openpgp-cert-revoked.asc");
    let cert = rtk_crypto::OpenPgpCert::from_armored(std::str::from_utf8(live).unwrap()).unwrap();
    let key = rtk_proto::KeyMaterial::OpenPgp {
        fingerprint: cert.fingerprint(),
        primary: cert.fingerprint(),
    };
    assert!(verify_external_revocation(&key, live).unwrap().is_none());
    let evidence = verify_external_revocation(&key, revoked).unwrap().unwrap();
    assert_eq!(evidence.document_digest, rtk_crypto::sha256(revoked));
    assert!(
        verify_external_revocation(
            &rtk_proto::KeyMaterial::OpenPgp {
                fingerprint: vec![1; 20],
                primary: vec![1; 20]
            },
            revoked
        )
        .is_err()
    );
}

#[cfg(feature = "openpgp")]
proptest! {
    #[test]
    fn untrusted_external_documents_never_panic(bytes in prop::collection::vec(any::<u8>(),0..4096)) {
        let key=rtk_proto::KeyMaterial::OpenPgp {fingerprint:vec![1;20],primary:vec![1;20]};
        let _=verify_external_revocation(&key,&bytes);
    }
}
