//! Secrets as their creators give them, for the tests of what every member records of them
//! (PRD §7.11 "Revoke and burn", "rotate").
#![allow(dead_code)]
use super::{Member, WAIT};
use rtk_proto::{IngestOrigin, Payload, SecretEnvelope, SecretPayload};
use rtk_sdk::{BrokerClient, Compose, SecretGift, SecretStanding};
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
    vouched(from).await;
    from.0.endpoint.sent_ref(sent).await.unwrap()
}

/// `from` reads what it has to, gives the word on its secrets that is due, and what is on its way is
/// sequenced. Says how many words that took.
pub async fn vouched(from: (&Member, &BrokerClient)) -> usize {
    super::eventually(&from.0.endpoint, || async {
        if from.0.endpoint.vouching_waits().await.unwrap() {
            // The sender may be reconnecting after delivery. Only this
            // read is repeatable. The send and the vouch stay outside the wait.
            match from.1.refresh_use_authority().await {
                Err(error) if error.outcome() == rtk_types::Outcome::TargetUnavailable => {
                    return false;
                }
                result => result.unwrap(),
            }
        }
        !from.0.endpoint.vouching_waits().await.unwrap()
    })
    .await;
    let words = from.0.endpoint.vouch_for_secrets().await.unwrap();
    for word in &words {
        from.1.wait_accepted(*word, WAIT).await.unwrap();
    }
    words.len()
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
    let expires = from
        .endpoint
        .now()
        .saturating_add(DurationMs::from_days(30));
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

/// `member` reads its feeds and the space's log up to where `ahead` stands.
pub async fn read(member: (&Member, &BrokerClient), ahead: &Member, space: SpaceId) {
    let head = ahead.endpoint.space_info(space).await.unwrap().cursor;
    // A client that was started again reads its spaces on once it is told to, as a daemon tells it.
    member.1.flush();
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
