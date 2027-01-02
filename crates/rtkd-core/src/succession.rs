//! Operator-side space succession over the original stores (PRD §18.4, §19).
//! Configuration and the server's key stay local to its operator.

use crate::{Error, Result};
use data_encoding::{BASE64, HEXLOWER};
pub use rtk_broker::succession::MAX_VOTES;
use rtk_broker::{BrokerError, BrokerKeys, config::BrokerConfig, succession::Appointment};
use rtk_types::{HasOutcome, Outcome, SpaceId};
use std::path::Path;

fn refusal(error: BrokerError) -> Error {
    if let Some(reason) = error.explanation() {
        return Error::Explained {
            outcome: error.outcome(),
            reason,
        };
    }
    if let BrokerError::Config(reason) = &error {
        return Error::Explained {
            outcome: error.outcome(),
            reason: reason.clone(),
        };
    }
    let reason = match &error {
        BrokerError::Failed("missing or changed member feed projection") => {
            "Ask the storage operator to restore the original private member-feed.key. Replacing it would break the chain of burn and authority records."
        }
        BrokerError::Failed("missing attachment inventory") => {
            "The operator must restore the original attachment inventory. A space created before inventories cannot move. Its members must start a new conversation."
        }
        BrokerError::Failed(
            "missing original signed audit log" | "missing or damaged signed space audit history",
        ) => {
            "The storage operator must restore the original signed audit.db with the complete audit history of this space."
        }
        _ => match error.outcome() {
            Outcome::BrokerRecordRegressed => {
                "The original server lost messages and closed this space. Restore the complete history before attempting an intact transfer."
            }
            Outcome::OutcomeUnknown {
                reason: Some(rtk_types::UnknownReason::EvidenceGap),
            } => {
                "Resolve the outstanding evidence gaps on the original server before transferring this space. Do not repeat the outside actions."
            }
            Outcome::CapabilityAbsent => {
                "The operator must provide live E1 durability and set state.successor. This build may also lack a feature that the configuration asks for, such as Raft, ACME or the oblivious gateway."
            }
            Outcome::Fenced | Outcome::JournalUnavailable => {
                "The storage operator must supply the live primary, both complete journals, the original place and the current generation. A backup, a missing position or a conflicting history cannot be used."
            }
            Outcome::NotAdmitted => {
                "Keep the organization’s original trust. Restore a lost authority and its complete journals before attempting new admissions. An appointment cannot replace a missing root or establish that a device is current."
            }
            Outcome::PolicyDenied => {
                "A direct chat needs both votes. A group needs the published number of distinct current administrators. Ask the voters for the same named server and checkpoint. Check the current administrator set and the published threshold. If the threshold no longer gives an attainable strict majority, a current administrator must publish a new one."
            }
            _ => {
                "The operator must check the replacement configuration, TLS, exclusive use of the original state directory and access to both journals."
            }
        },
    };
    Error::refused(error.outcome(), reason)
}

/// Make the state directory of `config` a further node of an appointed server's cluster.
pub async fn add_node(
    config: &Path,
    first: &Path,
    audit: Option<&Path>,
) -> Result<serde_json::Value> {
    let config = BrokerConfig::load(config).map_err(refusal)?;
    rtk_broker::add_node(&config, first, audit)
        .await
        .map_err(refusal)?;
    Ok(
        serde_json::json!({"node":config.state.dir,"guidance":"Mount the volume with the attachments of the first node at blobs in this directory. Then start the node with this configuration. With Raft its first start prints the member ID and the key that the other nodes need. Only one node serves at a time, and the others stand by."}),
    )
}

/// Carry the appointed server's refusal back to the withdrawing voter.
pub async fn retire(config: &Path, text: &str) -> Result<serde_json::Value> {
    let config = BrokerConfig::load(config).map_err(refusal)?;
    let invalid = || Error::malformed("Give the signed request from retire-vote.");
    let bytes = BASE64.decode(text.as_bytes()).map_err(|_| invalid())?;
    let request = rtk_codec::from_slice(&bytes).map_err(|_| invalid())?;
    let receipt = rtk_broker::retire_vote(&config, request)
        .await
        .map_err(|error| match error.outcome() {
            Outcome::Fenced => Error::refused(
                Outcome::Fenced,
                "This server didn't withdraw the vote. Most likely the move that it is for has begun or is done. Inspect the space here, and if so, go on with the move. Otherwise another process uses the state directory, or this server has an older state than the vote names. Stop that process, or give the server the complete state, and ask again.",
            ),
            _ => refusal(error),
        })?;
    let encoded = rtk_codec::to_vec(&receipt).map_err(|_| invalid())?;
    Ok(serde_json::json!({"retirement":BASE64.encode(&encoded)}))
}

/// Prepare an identity before the outage, inspect the surviving state after
/// stopping the former service, or commit a quorum of signed votes.
pub async fn operator(
    config: &Path,
    space: Option<SpaceId>,
    votes: &[String],
    voters: &[rtk_types::PrincipalId],
    attempt: u64,
) -> Result<serde_json::Value> {
    let config = BrokerConfig::load(config).map_err(refusal)?;
    if config.state.successor.is_none() {
        return Err(Error::malformed(
            "The operator must set state.successor to a new positive number and keep state.dir at the original server directory.",
        ));
    }
    let dir = config.signing_directory();
    std::fs::create_dir_all(&dir)?;
    let keys = BrokerKeys::of(&config).map_err(refusal)?;
    let broker = HEXLOWER.encode(keys.broker_id().as_bytes());
    match (space, votes) {
        (None, []) => {
            let key = HEXLOWER.encode(&keys.verifying_key().to_bytes());
            let mut prepared = serde_json::json!({"broker":broker,"key":key,"guidance":"Give this ID to the creator or a group administrator to name in advance. Keep this configuration and key directory for the replacement."});
            let log = keys.log();
            prepared["log"] = serde_json::json!({"origin":log.origin,"key":log.key,"guidance":"If independent witnesses watch the former server, name them in this server's configuration too. They know this log by its own name. Members then follow later changes of this server's key by themselves. Otherwise they need the file that the change writes."});
            if config.federation.is_some() {
                prepared["partners"] = "People of partner organizations come through their own servers. Give each of those operators this key and peering.toml from this server's directory, over two different channels. After the move they run rtkd server peer replace with both. If the replacement listens at another address, run rtkd server peer open with it first, which writes peering.toml anew.".into();
            }
            Ok(prepared)
        }
        (Some(space), []) => {
            let selection = rtk_delivery::VoterSelection {
                voters: voters.iter().copied().collect(),
                attempt,
            };
            if selection.voters.len() != voters.len() {
                return Err(Error::malformed("Name each voting principal once."));
            }
            let (offer, agreed_destination) =
                rtk_broker::selected_succession(&config, space, selection)
                    .await
                    .map_err(refusal)?;
            let through = offer.statement.proposal.tip().0;
            let files = offer.statement.files.map(
                |files| serde_json::json!({"withheld":files.withheld,"missing":files.missing}),
            );
            let unaudited = (offer.statement.unaudited > 0).then(|| {
                format!(
                    "The audit log of the former server lacks {} journal entries and messages of this space. The move can go on. This server adds what they show under its own key and marks it as recorded after the move.",
                    offer.statement.unaudited
                )
            });
            let bytes = rtk_codec::to_vec(&offer)
                .map_err(|_| Error::malformed("The signed offer could not be encoded."))?;
            Ok(
                serde_json::json!({"broker":broker,"space":space,"voters":offer.statement.proposal.selection.voters,"attempt":attempt,"agreed_destination":agreed_destination,"through":through,"checked_at":offer.statement.checked_at,"files":files,"unaudited":unaudited,"offer":BASE64.encode(&bytes),"guidance":"Give this private file to members. Keep the original process stopped and collect exactly the named votes for an intact move. For a fresh move the history reports name the voters."}),
            )
        }
        (None, files) if !files.is_empty() && files.len() <= MAX_VOTES => {
            let mut continuity = None;
            let decode = |value: &String| -> Result<rtk_delivery::SuccessionVote> {
                let invalid = || {
                    Error::malformed(
                        "Ask each person for a signed vote from rtk space successors after confirming.",
                    )
                };
                let bytes = BASE64.decode(value.as_bytes()).map_err(|_| invalid())?;
                if let Ok(ballot) =
                    rtk_codec::from_slice::<rtk_broker::succession::PairBallot>(&bytes)
                {
                    if continuity
                        .as_ref()
                        .is_some_and(|old| old != &ballot.continuity)
                    {
                        return Err(Error::refused(
                            Outcome::PolicyInputStale,
                            "Collect the pair votes with the same signed bridge report.",
                        ));
                    }
                    continuity = Some(ballot.continuity);
                    return Ok(ballot.vote);
                }
                rtk_codec::from_slice(&bytes).map_err(|_| invalid())
            };
            let votes = files.iter().map(decode).collect::<Result<Vec<_>>>()?;
            let statement = votes[0].statement.decision.clone();
            let mut seen = std::collections::BTreeSet::new();
            if !keys.answers_to(&statement.new_broker)
                || votes
                    .iter()
                    .any(|v| v.statement.decision != statement || !seen.insert(v.statement.device))
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "Ask each voter for a separate vote on the same offer naming this replacement.",
                ));
            }
            let space = statement.space;
            rtk_broker::take_over(
                &config,
                Appointment {
                    statement,
                    votes,
                    continuity,
                    changes: Default::default(),
                },
            )
            .await
            .map_err(refusal)?;
            Ok(
                serde_json::json!({"broker":broker,"space":space,"installed":true,"guidance":"The former server is retired. Start rtk-broker with this configuration at the original address. Voting daemons verify the installation on connection. Give the offer and votes to the other members for rtk space successors --follow. Verify that messages arrive in both directions."}),
            )
        }
        _ => Err(Error::malformed(
            "Give one file per required voter for installation or one space for a new offer.",
        )),
    }
}

/// Verify an appointment independently of the people who collected it.
/// The certificate can be presented repeatedly, including after restart.
pub async fn appointment(
    config: &Path,
    encoded: &str,
    agreements: bool,
) -> Result<serde_json::Value> {
    let config = BrokerConfig::load(config).map_err(refusal)?;
    let invalid = || {
        Error::malformed(if agreements {
            "Ask the members for the result of rtk space recover with step assemble, including every person's agreement."
        } else {
            "Ask the members for the result of rtk space recover with step certify."
        })
    };
    let bytes = BASE64.decode(encoded.as_bytes()).map_err(|_| invalid())?;
    let (plan, work) = if agreements {
        let assembly = rtk_codec::from_slice(&bytes).map_err(|_| invalid())?;
        rtk_broker::accept_fresh_agreements(&config, assembly)
            .await
            .map_err(|error| match error.outcome() {
                Outcome::PolicyDenied => Error::refused(
                    Outcome::PolicyDenied,
                    "Check the old quorum and ask every named person for one current agreement to the same appointment. Run assemble again with the complete set.",
                ),
                Outcome::CasConflict => Error::refused(
                    Outcome::CasConflict,
                    "This operator already recorded a different destination. Keep both records and compare the original appointments.",
                ),
                _ => refusal(error),
            })?
    } else {
        let certificate = rtk_codec::from_slice(&bytes).map_err(|_| invalid())?;
        rtk_broker::check_fresh_appointment(&config, certificate)
            .await
            .map_err(refusal)?
    };
    let guidance = if agreements {
        "Each named person agreed. The operator saved the roster. The new conversation is not serving. Keep the original stores and all recovery files."
    } else {
        "The quorum appointed this destination. No conversation has started. Each member must agree separately. Keep the original stores and the certificate."
    };
    let pages = work
        .iter()
        .map(|page| {
            rtk_codec::to_vec(page)
                .map(|bytes| BASE64.encode(&bytes))
                .map_err(|_| invalid())
        })
        .collect::<Result<Vec<_>>>()?;
    let actions: Vec<_> = work.iter().enumerate()
        .flat_map(|(page, batch)| batch.statement.attempts.iter().map(move |item| (page, item)))
        .map(|(page, item)| {
            serde_json::json!({
                "work_page":page + 1,"request_part":work[page].statement.part, "space":plan.statement.space, "request":item.request, "attempt":item.attempt,
                "class":item.class, "recorded":item.recorded, "resolution":item.resolution,
                "epoch":item.epoch, "claim_generation":item.claim_generation,
                "review":if item.class == rtk_types::EffectClass::E3 ||
                    item.resolution.is_none() && item.recorded.is_none_or(|status| status == rtk_proto::OutcomeStatus::Unknown) { "outcome-unknown" }
                    else { "Check with the original executor. Do not repeat the action." }
            })
        })
        .collect();
    let encoded = pages.first().ok_or_else(invalid)?;
    Ok(serde_json::json!({
        "work":encoded, "work_pages":pages, "actions":actions, "agreed_destination":agreements.then_some(plan.destination),
        "space":plan.statement.space, "destination":plan.destination, "members":plan.members, "left_out":plan.left_out,
        "through":plan.statement.anchor.seq, "end":plan.end, "fork":plan.fork,
        "generation":plan.statement.generation, "installed":false,
        "guidance":guidance
    }))
}

/// Agree to take over a space whose server is lost with its stores (§18.4). `former` is the lost
/// server's configuration, if its authority journal can still be read, and `home` the key of the
/// server that answers for the members' organization now.
pub async fn rebuild(
    config: &Path,
    encoded: &str,
    former: Option<&Path>,
    home: Option<&str>,
    accept: bool,
) -> Result<serde_json::Value> {
    let config = BrokerConfig::load(config).map_err(refusal)?;
    let invalid = || Error::malformed("Ask a member for the rebuild step of rtk space recover.");
    let bytes = BASE64.decode(encoded.as_bytes()).map_err(|_| invalid())?;
    let report: rtk_proto::Signed<rtk_broker::succession::lost::LostReport> =
        rtk_codec::from_slice(&bytes).map_err(|_| invalid())?;
    let told = &report.statement;
    let people: std::collections::BTreeSet<_> = told
        .space
        .roster
        .values()
        .map(|cert| cert.statement.principal)
        .collect();
    let space = told.proposal.space;
    let through = told.proposal.tip().0;
    let missing = "This server gets no file, no message and no record from the lost one. Every old file that no member downloaded is gone. Messages and deletions that reached no member are gone. Spending limits start at zero. Unfinished outside actions count as unknown.";
    let record = match former {
        Some(_) => "The lost server's authority journal is read for removals and deletions.",
        None => {
            "No authority journal of the lost server is given, so a removal that no member knows of stays unknown, and the members are told so. If that journal can still be read, give the lost server's configuration with --former."
        }
    };
    if !accept {
        return Ok(serde_json::json!({
            "space":space,"members":people,"through":through,"missing":missing,"journal":record,"accepted":false,
            "guidance":"Nothing was signed. Check over another channel that these people ask you to take over this space. Then repeat the command with --accept."
        }));
    }
    let home = home
        .map(|text| {
            HEXLOWER
                .decode(text.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .and_then(|bytes| rtk_crypto::VerifyingKey::from_bytes(&bytes).ok())
                .ok_or_else(|| Error::malformed("Give the home server's 64-digit lowercase key."))
        })
        .transpose()?;
    let former = former
        .map(BrokerConfig::load)
        .transpose()
        .map_err(refusal)?
        .map(Box::new);
    let offer = rtk_broker::rebuild_succession(
        &config,
        rtk_broker::Rebuild {
            report,
            former,
            home,
        },
    )
    .await
    .map_err(|error| match error.outcome() {
        Outcome::CasConflict => Error::refused(
            Outcome::CasConflict,
            "These stores hold records of this space. Use --space to inspect them.",
        ),
        Outcome::PolicyStaleSyncRequired => Error::refused(
            Outcome::PolicyStaleSyncRequired,
            "The account is too old or names another server's key. Ask the member to repeat the rebuild step with the key that this command prints without --space.",
        ),
        Outcome::NotFound => Error::refused(
            Outcome::NotFound,
            "The lost server's configuration leads to no authority journal with this space. Correct it, or leave out --former and tell the members that its removals are unknown.",
        ),
        _ => refusal(error),
    })?;
    let found = offer
        .statement
        .lost
        .as_ref()
        .and_then(|lost| lost.journal.as_ref())
        .map(|found| serde_json::json!({"revoked":found.revoked,"deleted":found.burned.len()}));
    let bytes = rtk_codec::to_vec(&offer).map_err(|_| invalid())?;
    Ok(serde_json::json!({
        "space":space,"members":people,"through":through,"missing":missing,"journal":record,"found":found,"accepted":true,
        "offer":BASE64.encode(&bytes),
        "guidance":"Give this private file to the members. Each voter starts with the history step of rtk space recover. Nothing opens before everybody who goes on has agreed."
    }))
}

/// Recover a lost reply by repeating the original operator command.
pub async fn open(config: &Path, encoded: &str) -> Result<serde_json::Value> {
    let config = BrokerConfig::load(config).map_err(refusal)?;
    let invalid =
        || Error::malformed("Ask the organizer for the opening step of rtk space recover.");
    let bytes = BASE64.decode(encoded.as_bytes()).map_err(|_| invalid())?;
    let opening = rtk_codec::from_slice(&bytes).map_err(|_| invalid())?;
    let receipt = rtk_broker::open_successor(&config,opening).await.map_err(|e| match e.outcome() {
        Outcome::PolicyDenied=>Error::refused(e.outcome(),"Save every person's agreement with --agreements first. Use the organizer's opening for that exact appointment."),
        Outcome::PolicyInputStale=>Error::refused(e.outcome(),"The organizer’s home check expired before retirement. The old space is unchanged. Have the organizer repeat opening with home available and use that result for --open."),
        Outcome::CasConflict=>Error::refused(e.outcome(),"This destination or a different opening is already recorded. Use the original opening. Never replace an existing space."),
        Outcome::Fenced|Outcome::JournalUnavailable=>Error::refused(e.outcome(),"Keep the original server stopped. Check the primary and both journals. Repeat --open with the same file to resume the switch. If the original records changed before retirement, inspect them again."),
        _=>refusal(e),
    })?;
    Ok(serde_json::json!({
        "source":receipt.statement.opening.statement.source,
        "remaining":receipt.statement.remaining,
        "space":receipt.statement.destination,"generation":receipt.statement.generation,
        "receipt":BASE64.encode(&rtk_codec::to_vec(&receipt).map_err(|_|invalid())?),
        "guidance":"The old space is closed for writing. Run the appointed server with this configuration and give this receipt to the agreed members. Keep the original journals for unresolved work."
    }))
}
