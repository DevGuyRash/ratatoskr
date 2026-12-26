//! Operator-side direct space succession over the original stores (PRD §18.4, §19).
//! Configuration and the server's key stay local to its operator.

use crate::{Error, Result};
use data_encoding::{BASE64, HEXLOWER};
use rtk_broker::{BrokerError, BrokerKeys, config::BrokerConfig, succession::Appointment};
use rtk_types::{HasOutcome, Outcome, SpaceId};
use std::path::Path;

fn refusal(error: BrokerError) -> Error {
    let reason = match &error {
        BrokerError::Failed("missing or changed member feed projection") => {
            "Ask the storage operator to restore the original private member-feed.key. Replacing it would break the chain of burn and authority records."
        }
        BrokerError::Failed("missing attachment inventory") => {
            "The operator must restore the original attachment inventory. A space created before inventories cannot move. Its members must start a new conversation."
        }
        BrokerError::Failed("missing or damaged sealed attachment") => {
            "The storage operator must restore every sealed attachment and its original chunks under blobs before moving this space."
        }
        BrokerError::Failed(
            "missing original signed audit log" | "missing or damaged signed space audit history",
        ) => {
            "The storage operator must restore the original signed audit.db with the complete audit history of this space."
        }
        _ => match error.outcome() {
            Outcome::CapabilityAbsent => {
                "The operator must provide live E1 durability, one direct conversation plus any private notebooks, the original local or PostgreSQL journals, single coordination and at most 4096 positions. Remove bootstrap_kt for the new server. Object journals, federation, external witnesses and operator inclusion proofs cannot move with this command."
            }
            Outcome::Fenced | Outcome::JournalUnavailable => {
                "The storage operator must supply the live primary, both complete journals, the original place and the current generation. A backup, a missing position or a conflicting history cannot be used."
            }
            Outcome::NotAdmitted => {
                "The operator must retain the organization's trust and both original, unrevoked voting devices."
            }
            Outcome::PolicyDenied => {
                "The creator must name this server before loss. Both people must supply valid votes on the same current offer for their direct conversation."
            }
            _ => {
                "The operator must check the replacement configuration, TLS, exclusive use of the original state directory and access to both journals."
            }
        },
    };
    Error::refused(error.outcome(), reason)
}

/// Prepare an identity before the outage, inspect the surviving state after
/// stopping the former service, or commit a pair of signed votes.
pub async fn operator(
    config: &Path,
    space: Option<SpaceId>,
    votes: &[String],
) -> Result<serde_json::Value> {
    let config = BrokerConfig::load(config).map_err(refusal)?;
    if config.state.successor.is_none() {
        return Err(Error::malformed(
            "The operator must set state.successor to a new positive number and keep state.dir at the original server directory.",
        ));
    }
    let dir = config.signing_directory();
    std::fs::create_dir_all(&dir)?;
    let keys = BrokerKeys::load_or_create(&dir, rtk_broker::KT_KEY_NAME).map_err(refusal)?;
    let broker = HEXLOWER.encode(keys.broker_id().as_bytes());
    match (space, votes) {
        (None, []) => Ok(
            serde_json::json!({"broker":broker,"guidance":"Give this ID to the creator to name in advance. Keep this configuration and key directory for the replacement."}),
        ),
        (Some(space), []) => {
            let offer = rtk_broker::succession_offer(&config, space)
                .await
                .map_err(refusal)?;
            let through = offer.statement.proposal.history.len();
            let bytes = rtk_codec::to_vec(&offer)
                .map_err(|_| Error::malformed("The signed offer could not be encoded."))?;
            Ok(
                serde_json::json!({"broker":broker,"space":space,"through":through,"checked_at":offer.statement.checked_at,"offer":BASE64.encode(&bytes),"guidance":"Give this file to both people. Keep the original process stopped and collect a vote from each person."}),
            )
        }
        (None, [a, b]) => {
            let decode = |value: &String| -> Result<rtk_delivery::SuccessionVote> {
                let invalid = || {
                    Error::malformed(
                        "Ask each person for a signed vote from rtk space successors after confirming.",
                    )
                };
                let bytes = BASE64.decode(value.as_bytes()).map_err(|_| invalid())?;
                rtk_codec::from_slice(&bytes).map_err(|_| invalid())
            };
            let votes = vec![decode(a)?, decode(b)?];
            let statement = votes[0].statement.statement.clone();
            if statement.new_broker != keys.broker_id()
                || votes[1].statement.statement != statement
                || votes[0].device == votes[1].device
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "Both people must vote for this replacement on the same offer. Ask each person for their own vote.",
                ));
            }
            let space = statement.space;
            rtk_broker::take_over(&config, Appointment { statement, votes })
                .await
                .map_err(refusal)?;
            Ok(
                serde_json::json!({"broker":broker,"space":space,"installed":true,"guidance":"The former server is retired. Start rtk-broker with this configuration at the original address. Each daemon verifies the installation automatically."}),
            )
        }
        _ => Err(Error::malformed(
            "Give exactly two vote files for installation or one space for a new offer.",
        )),
    }
}
