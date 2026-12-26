//! PRD §4.3 and §5.1. Grow existing members' witnessed entries beyond an inline Welcome.
use super::sdk::{Member, Pki};

pub async fn grow(pki: &Pki, endpoint: &rtk_sdk::Endpoint, members: &[Member]) {
    let mut size = 0;
    for member in members {
        let certificate = member.endpoint.identity().await.unwrap().certificate;
        let attributes = (0..1500u32)
            .map(|n| rtk_kt::KtAttribute::IdentityAttestation {
                peer: member.principal,
                digest: rtk_crypto::sha256(&n.to_be_bytes()),
            })
            .collect();
        let mut facts = member.facts.clone();
        facts.kt = vec![pki.kt_with_attributes(certificate.statement, attributes)];
        size += rtk_codec::to_vec(&facts).unwrap().len();
        endpoint.record_principal(facts).await.unwrap();
    }
    assert!(size > 256 * 1024);
}
