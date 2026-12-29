//! The home and identity a shipped daemon actually installed (PRD §4.1, §4.6, §18.6).
use rtk_types::{OrgId, PrincipalId};
use rtkd_core::endpoint::PublicBootstrap;

fn installed(state: &std::path::Path) -> PublicBootstrap {
    let public: PublicBootstrap =
        rtk_codec::from_slice(&std::fs::read(state.join("endpoint-bootstrap.rce")).unwrap())
            .unwrap();
    let credential = public
        .identity
        .credential
        .verify(&public.identity.authority.key)
        .unwrap();
    assert!(
        public
            .anchor
            .authorities
            .iter()
            .any(|cert| cert.key == public.identity.authority.key)
    );
    credential.require_home().unwrap();
    assert_eq!(credential.org, public.anchor.org);
    assert_eq!(
        credential.principal_id,
        public.identity.certificate.statement.principal
    );
    public
}

pub fn home(state: &std::path::Path) -> (OrgId, PrincipalId, [u8; 16]) {
    let credential = installed(state).identity.credential.statement;
    (
        credential.org,
        credential.principal_id,
        credential.home_nonce.unwrap(),
    )
}
