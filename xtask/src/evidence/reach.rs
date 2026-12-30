//! PRD §17.4 and §21.2. Qualify one scripted client per complete class across the
//! workspace test programs. Never transfer a test executable's result to a release binary.
use super::{BTreeMap, KeyClass, Path, ResultRecord, RunOutcome, Serialize, SigningKey};
use crate::ci::{Outcome, Record};
use std::fs;

#[derive(Serialize)]
struct Contract {
    capability: &'static str,
    client: &'static str,
    succeeds: &'static str,
    handles: &'static str,
    cases: &'static [(&'static str, &'static str)],
}

const LINKS: &str = "rtk-e2e.test.links";
const GATEWAY: &str = "rtk-e2e.test.gateway";
const LINK_CASES: &[(&str, &str)] = &[
    (
        LINKS,
        "rtk_paste_prints_a_url_that_opens_once_and_a_passphrase_makes_it_l2",
    ),
    (
        LINKS,
        "rtk_link_create_makes_a_drop_box_whose_deposits_the_daemon_screens",
    ),
];

const CONTRACTS: &[Contract] = &[
    Contract {
        capability: "reach.r0",
        client: "rtk-testkit GET reader",
        succeeds: "fetch L0 handle and instruction page, extract upgrade instructions",
        handles: "truncated and cached replies, stripped fragment, refused origin",
        cases: LINK_CASES,
    },
    Contract {
        capability: "reach.r1",
        client: "scripted curl",
        succeeds: "read L3 with a header, POST once, post, reply, claim, return a result, use a gateway handle",
        handles: "duplicate key, truncated reply, URL credential rejected without logging, unsupported-for-reach-class",
        cases: &[
            (
                GATEWAY,
                "a_header_only_client_leaves_a_message_in_a_drop_box_of_the_gateway",
            ),
            (
                GATEWAY,
                "an_operator_brings_a_gateway_into_service_and_takes_it_out_again",
            ),
            (
                "rtk-gateway.test.process",
                "standalone_gateway_with_handle::sqlite",
            ),
        ],
    },
    Contract {
        capability: "reach.r2",
        client: "scripted HTTPS reader with age and rtk-links",
        succeeds: "open repeatable and once L1, open L2, deposit, verify provenance",
        handles: "excessive work factor, malformed box, invalid provenance",
        cases: LINK_CASES,
    },
];

pub(crate) fn tracked(id: &str) -> bool {
    CONTRACTS
        .iter()
        .any(|c| c.cases.iter().any(|&(program, _)| program == id))
}

fn observed(directory: &Path, id: &str, case: &str) -> RunOutcome {
    let read = |suffix| fs::read(directory.join(format!("{id}.{suffix}"))).ok();
    let Some(record) = read("json").and_then(|b| serde_json::from_slice::<Record>(&b).ok()) else {
        return RunOutcome::Skipped;
    };
    if record.program.id() != id || record.outcome != Outcome::Passed {
        return RunOutcome::Failed;
    }
    let Some(bytes) = read("log") else {
        return RunOutcome::Skipped;
    };
    let prefix = format!("test {case} ... ");
    let log = String::from_utf8_lossy(&bytes);
    let mut matches = log.lines().filter_map(|line| line.strip_prefix(&prefix));
    match (matches.next(), matches.next()) {
        (Some("ok"), None) => RunOutcome::Passed,
        (None, _) | (Some("ignored"), None) => RunOutcome::Skipped,
        _ => RunOutcome::Failed,
    }
}

/// The bundle is the set of executables that actually ran, plus the class contracts.
/// Publish even on a failed join, withholding credit for potentially mixed revisions.
pub fn publish(results: &Path, configuration: &str, joined: bool) -> Result<(), String> {
    let directory = results.join("programs");
    let mut programs = BTreeMap::new();
    for &(id, _) in CONTRACTS.iter().flat_map(|c| c.cases) {
        if let Ok(hash) = fs::read_to_string(directory.join(format!("{id}.sha256")))
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            programs.insert(id, hash);
        }
    }
    let bundle = serde_json::json!({"programs": programs, "contracts": CONTRACTS});
    let build = rtk_crypto::sha256(&serde_json::to_vec(&bundle).map_err(|e| e.to_string())?);
    let mut tested = BTreeMap::new();
    let mut records = Vec::new();
    let mut missing = BTreeMap::new();
    for c in CONTRACTS {
        let mut outcome = RunOutcome::Passed;
        for &(id, case) in c.cases {
            let status = if joined && programs.contains_key(id) {
                observed(&directory, id, case)
            } else {
                RunOutcome::Skipped
            };
            if status != RunOutcome::Passed {
                missing
                    .entry(c.capability)
                    .or_insert_with(Vec::new)
                    .push((id, case, status));
                if outcome != RunOutcome::Failed {
                    outcome = status;
                }
            }
        }
        if outcome == RunOutcome::Passed {
            tested.insert(c.capability, c.client);
        }
        let bytes = super::test_result(build, configuration, c.client, c.capability, outcome)?;
        records.push(ResultRecord::from_artifact(c.capability, &bytes).map_err(|e| e.to_string())?);
    }
    let signer = SigningKey::generate(&mut rtk_crypto::OsRng, KeyClass::ReleaseSigner);
    let manifest = super::sign_records(build, configuration, records, &signer)?;
    super::save(
        &manifest,
        &signer,
        &[],
        &results.join("agents-evidence.json"),
    )?;
    let report = serde_json::json!({"build_hash": build, "bundle": bundle, "tested": tested, "unproven": missing});
    fs::write(
        results.join("tested-agents.json"),
        serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

/// Keep the test failure primary if the collector also fails.
pub fn publish_after(
    results: &Path,
    configuration: &str,
    tests: Result<(), String>,
) -> Result<(), String> {
    let publication = publish(results, configuration, tests.is_ok());
    super::after_tests(tests, publication)
}
