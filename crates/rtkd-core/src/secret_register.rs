//! Carrying a sequenced secret's reservations between its custodian and its creating space
//! (PRD §7.11 `sequenced`, §6.13), for a use and for a relay alike. The custodian signs the
//! reservation and decides the winner from its own verified replay; this endpoint only publishes
//! the sealed write and hands over the space's messages.
use crate::ops::domain;
use crate::{Error, Result};
use rtk_custodian::protocol::{ReserveProofBody, ReserveProofItem};
use rtk_proto::Signed;
use rtk_sdk::secret_gate::SpendPrefixBody;
use rtk_types::{HasOutcome, Outcome, RequestId, Seq, SpaceId};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(30);
/// Reservations one use or relay makes before it gives up on a contended spend register.
pub(crate) const ROUNDS: usize = 8;

/// Publish a custodian-signed reservation as an ordinary sealed `state` write and return
/// a sequence the space holds it by: its own, or, when this endpoint's register view saw a
/// conflicting write first, the space's position after it.
pub(crate) async fn publish(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    space: SpaceId,
    proposal: &Signed<rtk_secrets::sealed_register::SpendProposal>,
) -> Result<Seq> {
    let unreachable = || {
        Error::refused(
            Outcome::SecretBudgetUnreachable,
            "the space sequencer did not sequence the reservation",
        )
    };
    rtk_env::failpoint!("secret.reserve.publish").map_err(|_| unreachable())?;
    let position = endpoint.space_position(space).await.map_err(domain)?;
    let value = rtk_codec::to_vec(proposal).map_err(domain)?;
    let intent = rtk_proto::tagged_digest("ratatoskr.secret.spend-reservation/1", &(space, &value))
        .map_err(domain)?;
    let key = RequestId::from_bytes(
        intent[..16]
            .try_into()
            .map_err(|_| Error::malformed("reservation key"))?,
    );
    let outbox = endpoint
        .send_idempotent(
            rtk_sdk::Compose::new(
                space,
                position.main_thread,
                rtk_proto::Payload::State(rtk_proto::RegisterWrite {
                    register: rtk_secrets::sealed_register::register_name(
                        proposal.statement.handle,
                    ),
                    value,
                    if_seq: proposal.statement.if_seq,
                }),
            ),
            key,
            intent,
        )
        .await
        .map_err(|_| unreachable())?;
    match client.wait_accepted(outbox, WAIT).await {
        Ok(seq) => Ok(seq),
        Err(error) if error.outcome() == Outcome::CasConflict => {
            Ok(endpoint.space_position(space).await.map_err(domain)?.cursor)
        }
        Err(_) => Err(unreachable()),
    }
}

/// The space's next messages after `after`, through at most `terminal`, for the custodian's
/// replay: a bounded page. One this endpoint does not hold yet is waited for, within a deadline.
pub(crate) async fn page(
    endpoint: &rtk_sdk::Endpoint,
    space: SpaceId,
    after: Seq,
    terminal: Seq,
) -> Result<Vec<ReserveProofItem>> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let page = endpoint
            .secret_spend_prefix(space, after, terminal)
            .await
            .map_err(domain)?;
        if !page.is_empty() {
            return Ok(page
                .into_iter()
                .map(|item| ReserveProofItem {
                    annotation: item.annotation,
                    body: match item.body {
                        SpendPrefixBody::Message {
                            header,
                            mut opening,
                        } => ReserveProofBody::Message {
                            header,
                            opening: opening
                                .as_mut()
                                .map(|opening| std::mem::take(&mut **opening).into()),
                        },
                        SpendPrefixBody::Notice(encoded) => {
                            ReserveProofBody::Notice(encoded.into())
                        }
                    },
                })
                .collect());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::refused(
                Outcome::SecretBudgetUnreachable,
                "the space's messages before the reservation",
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
