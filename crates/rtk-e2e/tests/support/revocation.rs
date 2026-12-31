//! PRD §4.7, §21.3. A revocation is issued while the broker that journals it keeps crashing.
use super::{common, storage};
use common::{Binding, Client, Env};
use rtk_broker::wire::{AuthorityAck, RevokeSubmit};
use rtk_proto::{RevocationId, RevocationTarget, Scope};
use rtk_types::Outcome;
use std::net::SocketAddr;

pub async fn denied(env: &Env, address: SocketAddr, phone: &common::Identity) {
    assert_eq!(
        Client::establish(address, &env.ca, phone, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "revoked device regained access"
    );
}

/// Revoke a device while the broker crashes on either side of the journal append, and check that
/// the revocation is in force once and never earlier than it is committed.
pub async fn revoke(env: &Env, address: SocketAddr) -> common::Identity {
    let owner = env.org.identity();
    let phone = env.org.device_of(owner.principal);
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(common::random16()),
        target: RevocationTarget::Device {
            principal: owner.principal,
            device: phone.device,
        },
        compromised_since: None,
        requested_at: common::now(),
    };
    for point in ["journal.before_append", "journal.after_append"] {
        let mut broker = storage::restart(
            env,
            address,
            Some(&format!("{point}=crash")),
            false,
            "Serving",
        )
        .await;
        // The second establishment proves the first crash did not apply an uncommitted removal.
        Client::connect(address, &env.ca, &phone)
            .await
            .close()
            .await;
        let mut client = Client::connect(address, &env.ca, &owner).await;
        assert!(
            client.try_call(&revoke).await.is_none(),
            "acknowledged at {point}"
        );
        assert!(!broker.wait().await.success());
        let scope =
            common::SqlParam::Bytes(rtk_codec::to_vec(&Scope::Principal(owner.principal)).unwrap());
        let applied=env.query_count(common::Db::Primary,
            "SELECT count(*) FROM journal_progress WHERE kind = 'authority' AND scope = $1 AND position > 0",
            &[scope]).await;
        assert_eq!(applied, 0, "premature application at {point}");
        assert!(
            String::from_utf8_lossy(&broker.stderr())
                .contains(&format!("rtk failpoint {point}: crash"))
        );
    }
    let broker = storage::restart(env, address, None, false, "Serving").await;
    denied(env, address, &phone).await;
    let mut client = Client::connect(address, &env.ca, &owner).await;
    let ack: AuthorityAck = common::open_or_refusal(&client.call(&revoke).await).unwrap();
    assert!(ack.deduplicated);
    assert_eq!(ack.position, 1);
    client.close().await;
    drop(broker);
    phone
}
