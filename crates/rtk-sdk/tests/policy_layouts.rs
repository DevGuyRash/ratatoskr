//! PRD §4.2/§22.8: a space policy and a signed invitation encoded before named roles, sequenced
//! grants and replacement authority joined the policy bundle (§12.2, §12.3) keep decoding, and
//! re-encode to the same bytes, so the signatures over them still verify.
mod common;
use common::Member;
use rtk_policy::SpaceTemplate;
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::{Invitation, SpaceKind, SpacePolicy};
use std::path::Path;

fn pinned<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(name: &str, value: &T) -> T {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::write(&path, rtk_codec::to_vec(value).unwrap()).unwrap();
    }
    let bytes = std::fs::read(path).unwrap();
    let decoded: T = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), bytes);
    decoded
}

#[tokio::test]
async fn policies_and_invitations_from_before_roles_keep_decoding_byte_for_byte() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 10971, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10972, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let policy = alice.endpoint.managed_policy(space).await.unwrap();
    let _: SpacePolicy = pinned("632d706f-space-policy.rce", &policy);
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let _: Signed<Invitation> = pinned("632d706f-invitation.rce", &invitation);
}
