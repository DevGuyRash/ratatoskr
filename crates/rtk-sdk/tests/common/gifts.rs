//! Secrets as their creators give them, for the tests of what every member records of them
//! (PRD §7.11 "Revoke and burn", "rotate").
#![allow(dead_code)]
use super::{Deployment, Member, WAIT, eventually};
use rtk_policy::SpaceTemplate;
use rtk_proto::{IngestOrigin, Payload, SecretEnvelope, SecretPayload};
use rtk_sdk::{BrokerClient, Compose, SecretGift, SecretStanding, SpaceKind};
use rtk_types::{
    DurationMs, Generation, HasOutcome, MessageRef, SecretHandle, SecretKind, SpaceId,
};

/// The `secret` message `payload`, sent by `from`.
pub async fn post(
    from: (&Member, &BrokerClient),
    space: SpaceId,
    payload: SecretPayload,
) -> MessageRef {
    let thread = from.0.endpoint.space_info(space).await.unwrap().main_thread;
    let compose = Compose::new(space, thread, Payload::Secret(payload));
    let sent = from.0.endpoint.send(compose).await.unwrap();
    from.1.wait_accepted(sent, WAIT).await.unwrap();
    from.0.endpoint.sent_ref(sent).await.unwrap()
}

/// Generation `generation` of the secret `from` makes from `nonce`, for `to`: what its message
/// carries, whose envelopes hold nothing, and the gift it is.
pub async fn sealed(
    from: &Member,
    space: SpaceId,
    nonce: u8,
    generation: u64,
    to: &[&Member],
) -> (SecretPayload, SecretGift) {
    let expires = from.endpoint.now().saturating_add(DurationMs::from_days(1));
    let authority = from
        .endpoint
        .sign_secret_authority(
            [nonce; 32],
            Generation(generation),
            space,
            IngestOrigin::Import,
            [0; 32],
        )
        .await
        .unwrap();
    let gift = SecretGift::new(&authority.statement, expires).unwrap();
    let custodian =
        rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(7265)).public_key();
    let payload = SecretPayload {
        handle: SecretHandle::new(
            gift.handle,
            "shared".into(),
            SecretKind::Token,
            Vec::new(),
            None,
            expires,
            Vec::new(),
        ),
        envelopes: to
            .iter()
            .map(|member| SecretEnvelope {
                device: member.device,
                custodian_key: custodian,
                envelope: rtk_crypto::hpke_seal(&custodian, b"custody", b"", b"sealed").unwrap(),
            })
            .collect(),
        policy: vec![1],
        authority: Some(authority),
    };
    (payload, gift)
}

/// Give it as the creator's daemon does: the end of the generation before goes to the journal
/// first.
pub async fn give(
    from: (&Member, &BrokerClient),
    space: SpaceId,
    nonce: u8,
    generation: u64,
    to: &[&Member],
) -> (MessageRef, SecretGift) {
    let (payload, gift) = sealed(from.0, space, nonce, generation, to).await;
    if generation > 1 {
        from.1
            .revoke_secret(space, gift.handle, Some(Generation(generation - 1)))
            .await
            .map_err(|error| error.outcome())
            .unwrap();
    }
    (post(from, space, payload).await, gift)
}

/// Burn `message`, whose burn the space's broker journals.
pub async fn burn(by: (&Member, &BrokerClient), message: MessageRef) {
    let request = by.0.endpoint.request_burn(message).await.unwrap();
    by.1.burn(request).await.unwrap();
}

/// A space of `owner` with `members`, each of whom took note of everybody in it: content is sent only
/// to a membership its sender knows.
pub async fn space_with(
    world: &Deployment,
    owner: (&Member, &BrokerClient),
    members: &[(&Member, &BrokerClient)],
) -> SpaceId {
    let space = owner
        .0
        .endpoint
        .create_space(world.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    world.publish(owner.0, owner.1, space).await;
    for (member, client) in members {
        client.flush();
        world.join(owner.0, owner.1, member, space).await;
    }
    for (member, _) in members.iter().chain([&owner]) {
        eventually(&member.endpoint, || async {
            let info = member.endpoint.space_info(space).await.unwrap();
            info.devices.len() == members.len() + 1
        })
        .await;
        super::confirm_growth(member, space).await;
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    space
}

/// `member` reads its feeds and the space's log up to where `ahead` stands.
pub async fn read(member: (&Member, &BrokerClient), ahead: &Member, space: SpaceId) {
    let head = ahead.endpoint.space_info(space).await.unwrap().cursor;
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        let cursor = member.0.endpoint.space_info(space).await.unwrap().cursor;
        let feeds = member.1.refresh_authority().await;
        if cursor >= head && feeds.is_ok() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "it read {cursor:?} of {head:?}, its feeds: {feeds:?}, its client: {:?}",
            *member.1.status().borrow()
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

pub async fn standing(member: &Member, gift: SecretGift) -> SecretStanding {
    member.endpoint.secret_standing(gift).await.unwrap()
}
