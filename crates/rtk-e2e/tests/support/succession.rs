//! Common steps for moving a space through the operator and membership commands (§18.4).
use crate::{
    common::Env,
    provisioned,
    support::{Daemon, completed},
};
use rtk_api::{
    dto::{ConfirmRequest, CryptoProfile, HistoryPolicy, SpaceCreateRequest, UpRequest, UpResult},
    ops,
};
use rtk_types::{Confidentiality, Discoverability};
use serde_json::{Value, json};
use std::fs;

pub async fn up(person: &Daemon, remote: &str) -> UpResult {
    completed(
        person
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.into()),
                display_name: None,
            })
            .await,
    )
}

pub async fn done(person: &Daemon, args: &[&str]) -> Value {
    let (_, response) = person.cli(args, None).await;
    assert_eq!(response["reply"]["status"], "completed", "{response}");
    response["reply"]["result"].clone()
}

pub async fn approve(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    space: &str,
    file: &str,
    offer: &Value,
) -> Value {
    let checked = done(person, &["space", "successors", space, "--offer", file]).await;
    let candidate = checked["successors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["broker"] == offer["broker"])
        .unwrap();
    assert_eq!(candidate["ready_for_approval"], true, "{checked}");
    assert_eq!(candidate["can_take_over"], false);
    let (_, asked) = person
        .cli(
            &["space", "approve-successor", space, "--offer", file],
            None,
        )
        .await;
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    let proposal = asked["reply"]["proposal_id"].as_str().unwrap();
    let (_, shown) = person.cli(&["confirm", proposal], None).await;
    let words = shown["reply"]["reason"].as_str().unwrap();
    for id in [&checked["current"], &offer["broker"]] {
        assert!(words.contains(id.as_str().unwrap()), "{words}");
    }
    assert!(words.contains(&format!("through {}", offer["through"])));
    assert!(
        words.contains("No positions are being discarded."),
        "{words}"
    );
    let files = format!(
        "will not open after the move: {}.",
        offer["files"]["withheld"]
    );
    let told = [words, candidate["reason"].as_str().unwrap()];
    for text in told {
        assert_eq!(
            text.contains(&files),
            offer["files"]["withheld"] != 0,
            "{text}"
        );
    }
    assert!(words.contains("both journals"));
    assert!(words.contains("expires after five minutes"));
    assert!(words.contains("can never take this space back"));
    let (_, code) = words.rsplit_once("Code: ").unwrap();
    let (_, shared) = person
        .cli(&["confirm", proposal, "--code", code], None)
        .await;
    assert_eq!(
        shared["reply"]["outcome"], "separation-required",
        "{shared}"
    );
    assert!(done(person, &["space", "successors", space]).await["vote"].is_null());
    let proposal = proposal.parse().unwrap();
    let (_, rendered, yes) = provisioned::confirmed(person, key, device, proposal).await;
    assert!(words.contains(rendered.trim()));
    let args = serde_json::to_string(&ConfirmRequest {
        proposal,
        confirmation: Some(yes),
        secret_grants: vec![],
    })
    .unwrap();
    done(person, &["confirm", "--args", &args]).await;
    let ballot = done(person, &["space", "successors", space]).await;
    assert!(ballot["vote"].is_string());
    ballot
}

pub fn replacement_config<'a>(
    env: &Env,
    remote: &'a str,
) -> (std::path::PathBuf, std::path::PathBuf, &'a str) {
    let state = env.path("provisioned-broker");
    let replacement = state.join("replacement.toml");
    let address = remote
        .strip_prefix("wss://")
        .unwrap()
        .strip_suffix("/v1/ws")
        .unwrap();
    let text = returning_config(&state, address)
        .replace("Example Operator", "Replacement Operator")
        .replace(
            "[state]\n",
            // The former key moves there with the home service, if a test keeps one.
            &format!(
                "[state]\nsuccessor = 2\nformer_seed = '{}'\n",
                env.path("home").display()
            ),
        );
    fs::write(&replacement, text).unwrap();
    (state, replacement, address)
}

/// Bootstrap entries are for an empty hosted log. On a restart the
/// broker loads the current entries that changed during introductions.
pub fn returning_config(state: &std::path::Path, address: &str) -> String {
    fs::read_to_string(state.join("broker.toml"))
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("bootstrap_kt"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("127.0.0.1:0", address)
}

pub async fn group(a: &Daemon) -> rtk_types::SpaceId {
    group_with_retention(a, false).await
}

pub async fn group_with_retention(a: &Daemon, short: bool) -> rtk_types::SpaceId {
    use rtk_types::{BurnTrigger, DurationMs, RetentionClass};
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    completed(
        a.call::<ops::SpaceCreate>(&SpaceCreateRequest {
            external_rejoin: false,
            name: "team".into(),
            template: "template.community".parse().unwrap(),
            confidentiality: Confidentiality::Sealed,
            discoverability: Discoverability::Unlisted,
            required_capabilities: vec![],
            required_proven: vec![],
            keep_little: false,
            default_burn: short.then(|| rtk_api::dto::BurnChoice {
                triggers: vec![BurnTrigger::AfterDuration {
                    after: DurationMs::from_days(1),
                }],
                hide_until_floor: false,
            }),
            retention: short.then(|| {
                RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(7))).unwrap()
            }),
            policy: Some(policy),
            profile: CryptoProfile::Standard,
            history_policy: HistoryPolicy::None,
            archive_custodians: vec![],
            witnesses: None,
            kt_max_staleness: None,
            verified_within: None,
        })
        .await,
    )
    .space
}

pub use crate::support::{until, wait_for_audit};

pub async fn join_group(owner: &Daemon, who: &Daemon, space: rtk_types::SpaceId) {
    use rtk_api::dto::{JoinDecisionRequest, JoinRequest, Reply, RequestRef};
    let ask = JoinRequest {
        accept_disclosure: false,
        space: Some(space),
        link: None,
        note: "joining the team".into(),
        introduction: None,
    };
    let requested = std::cell::Cell::new(None);
    until("the group accepts requests", async || {
        if let Reply::Completed { result } = who.call::<ops::Join>(&ask).await.reply {
            requested.set(Some(result.request));
            return true;
        }
        false
    })
    .await;
    let request = requested.get().unwrap();
    let approval = JoinDecisionRequest {
        space: None,
        request,
        approve: true,
        proposal: None,
    };
    until("the owner receives the request", async || {
        matches!(
            owner.call::<ops::JoinApprove>(&approval).await.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
        )
    })
    .await;
    until("the new member holds the group", async || {
        completed(
            who.call::<ops::RequestGet>(&RequestRef { space, request })
                .await,
        )
        .status
        .accepted
    })
    .await;
}

pub async fn recovery_step(person: &Daemon, args: Value) -> Value {
    person
        .cli(&["space", "recover", "--args", &args.to_string()], None)
        .await
        .1["reply"]
        .clone()
}

pub async fn separated(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    proposal: &Value,
) -> String {
    let (rendered, reply) = decided(person, key, device, proposal).await;
    assert_eq!(reply["status"], "completed", "{reply}");
    rendered
}

/// What the separate device showed, and the daemon's answer to its decision.
pub async fn decided(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    proposal: &Value,
) -> (String, Value) {
    let (_, rendered, yes) = provisioned::confirmed(
        person,
        key,
        device,
        proposal.as_str().unwrap().parse().unwrap(),
    )
    .await;
    let args = serde_json::to_string(&rtk_api::dto::ConfirmRequest {
        proposal: proposal.as_str().unwrap().parse().unwrap(),
        confirmation: Some(yes),
        secret_grants: vec![],
    })
    .unwrap();
    let (_, answer) = person.cli(&["confirm", "--args", &args], None).await;
    (rendered, answer["reply"].clone())
}

// A reconnecting daemon may accept a plain send durably before the
// broker replies. Never resubmit it. The caller checks actual delivery.
pub fn accepted_send(reply: &Value) {
    assert!(
        reply["status"] == "completed" || reply["outcome"] == "durably-queued",
        "{reply}"
    );
}

pub async fn send_once(person: &Daemon, space: &str, text: &str) {
    let (_, answer) = person
        .cli(&["send", "--space", space, "--text", text], None)
        .await;
    accepted_send(&answer["reply"]);
}

/// The first message after another member joined may require a
/// separate approval of the larger audience before it can be queued.
pub async fn send_after_growth(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    space: &str,
    text: &str,
) {
    let args = ["send", "--space", space, "--text", text];
    let (_, reply) = person.cli(&args, None).await;
    if reply["reply"]["outcome"] == "ceremony-required" {
        let proposal = &reply["reply"]["proposal_id"];
        separated(person, key, device, proposal).await;
        send_once(person, space, text).await;
    } else {
        accepted_send(&reply["reply"]);
    }
}

pub async fn receives(person: &Daemon, text: &str) {
    until(text, async || {
        let (_, reply) = person.cli(&["inbox"], None).await;
        reply["reply"]["result"]["messages"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item["text"] == text))
    })
    .await;
}

/// Lose the reply after each boundary of one transfer. Each new
/// invocation has only the original operator file and the surviving stores.
pub async fn open_after_stops(
    organizer: &mut Daemon,
    name: &str,
    next: &Value,
    file: &std::path::Path,
    config: &str,
) -> Value {
    let opening = json!({"step":"opening","space":next});
    let signed = recovery_step(organizer, opening.clone()).await;
    assert_eq!(signed["result"]["space"], *next, "{signed}");
    organizer.restart().await;
    assert_eq!(signed, recovery_step(organizer, opening).await);
    fs::write(file, json!({"reply":signed}).to_string()).unwrap();
    let open = [
        "operator",
        "succession",
        "--config",
        config,
        "--open",
        file.to_str().unwrap(),
    ];
    // Each invocation starts a new process. Carry on from the last durable
    // write even when the previous process died before answering at all.
    let binary = crate::support::binary("rtk-cli", "rtk").await;
    for point in [
        "succession.after_primary",
        "succession.after_authority_fence",
        "succession.after_evidence_fence",
        "succession.after_apply",
        "succession.fresh_fence",
        "succession.fresh_policy",
        "succession.fresh_roster",
    ] {
        let cut = tokio::process::Command::from(rtk_testkit::crash_command(&binary))
            .arg("--json")
            .args(open)
            .env("RTK_FAILPOINTS", format!("{point}=crash"))
            .output()
            .await
            .unwrap();
        assert!(!cut.status.success(), "{point} unexpectedly completed");
        assert!(
            String::from_utf8_lossy(&cut.stderr).contains(&format!("rtk failpoint {point}: crash")),
            "{point}: {} {}",
            String::from_utf8_lossy(&cut.stderr),
            String::from_utf8_lossy(&cut.stdout)
        );
    }
    let (status, ready) = organizer.cli(&open, None).await;
    assert!(status.success(), "{ready}");
    assert_eq!(ready["source"], name);
    assert_eq!(ready["space"], *next);
    assert!(ready["receipt"].is_string());
    assert_eq!(ready, organizer.cli(&open, None).await.1);
    let launch = json!({"step":"activate","receipt":ready["receipt"]});
    for point in [
        "succession.endpoint_closed",
        "succession.endpoint_opened",
        "succession.endpoint_saved",
    ] {
        organizer
            .restart_with_failpoints(&format!("{point}=crash"))
            .await;
        let _ = organizer
            .run_cli(
                true,
                &["space", "recover", "--args", &launch.to_string()],
                None,
            )
            .await;
        let stopped = organizer.process.as_mut().unwrap();
        assert!(!stopped.wait().await.success());
        assert!(
            String::from_utf8_lossy(&stopped.stderr())
                .contains(&format!("rtk failpoint {point}: crash"))
        );
    }
    organizer.restart().await;
    let started = recovery_step(organizer, launch.clone()).await;
    assert_eq!(started["result"]["space"], *next, "{started}");
    organizer.restart().await;
    assert_eq!(started, recovery_step(organizer, launch).await);
    let history = done(organizer, &["space", "recovery", next.as_str().unwrap()]).await;
    assert_eq!(history["recovered_from"]["source"], name);
    assert!(history["prepared"].is_null());

    ready
}

pub async fn admit_after_stop(
    organizer: &mut Daemon,
    principal: rtk_types::PrincipalId,
    answer: Value,
    point: Option<&str>,
) -> Value {
    let args = json!({"step":"admit","offer":answer});
    if let Some(point) = point {
        organizer
            .restart_with_failpoints(&format!("{point}=crash"))
            .await;
        let mut refusal = Value::Null;
        until(point, async || {
            let (_, bytes) = organizer
                .run_cli(
                    true,
                    &["space", "recover", "--args", &args.to_string()],
                    None,
                )
                .await;
            if let Ok(reply) = serde_json::from_slice::<Value>(&bytes)
                && reply["reply"]["status"] == "reported"
                && refusal != reply["reply"]["outcome"]
            {
                refusal = reply["reply"]["outcome"].clone();
                eprintln!(
                    "Waiting for {point}: {refusal} {}",
                    reply["reply"]["reason"]
                );
            }
            organizer
                .process
                .as_mut()
                .unwrap()
                .child
                .try_wait()
                .unwrap()
                .is_some()
        })
        .await;
        assert!(
            String::from_utf8_lossy(&organizer.process.as_ref().unwrap().stderr())
                .contains(&format!("rtk failpoint {point}: crash"))
        );
        organizer.restart().await;
    }
    let mut admitted = Value::Null;
    until(
        "the elected organizer commits the consenting member",
        async || {
            let reply = recovery_step(organizer, args.clone()).await;
            if reply["status"] == "reported" && admitted["outcome"] != reply["outcome"] {
                eprintln!(
                    "Waiting for admission: {} {}",
                    reply["outcome"], reply["reason"]
                );
            }
            admitted = reply;
            admitted["status"] == "completed"
        },
    )
    .await;
    organizer.restart().await;
    until("lost Welcome reply", async || {
        recovery_step(organizer, args.clone()).await == admitted
    })
    .await;
    let welcome = &admitted["result"]["handovers"][0];
    assert_eq!(welcome["to"], json!(principal));

    welcome["text"].clone()
}

pub const THREE_DAYS: u64 = 3 * 24 * 60 * 60 * 1000;

pub async fn no_admin(who: &Daemon, space: &str, principal: rtk_types::PrincipalId) {
    let authority = completed(
        who.call::<ops::AuthorityGet>(&rtk_api::dto::AuthorityRequest {
            space: space.parse().unwrap(),
            principal,
            operation: None,
            thread: None,
        })
        .await,
    );
    assert!(!authority.rights.iter().any(|r| r.as_str() == "space:admin"));
}

/// Fixture for an organization whose home can be brought back independently
/// of the lost ordering service (§§5.1, 18.4). Only non-space journals go
/// to the separate home stores. Rebuild the directory from its own journal.
pub async fn separate_home(env: &Env, state: &std::path::Path) {
    use crate::common::{Db, Stores};
    let dir = env.path("home");
    let anchor = rtk_codec::from_slice(&fs::read(state.join("org.rce")).unwrap()).unwrap();
    let stores = Stores::named(env, "home").await;
    let config = crate::common::write_config_for(env, &dir, &stores, &[&anchor], "");
    if fs::read_to_string(state.join("broker.toml"))
        .unwrap()
        .contains("member_operated_log = true")
    {
        let settings = fs::read_to_string(&config).unwrap();
        fs::write(
            config,
            settings.replacen("[state]\n", "[state]\nmember_operated_log = true\n", 1),
        )
        .unwrap();
    }
    // The home keeps its original signing identity and the generation it
    // took on the directory journal. Neither belongs to the successor.
    for file in ["broker.seed", "generation"] {
        fs::rename(state.join(file), dir.join(file)).unwrap();
    }
    // What a replaced key vouched for concerns the journals of both.
    for entry in fs::read_dir(state).unwrap() {
        let name = entry.unwrap().file_name();
        let text = name.to_str().unwrap();
        if text == "key-line.rce" || text.starts_with("key-cut-") {
            fs::copy(state.join(&name), dir.join(&name)).unwrap();
        }
    }
    let holder = rtk_broker::BrokerKeys::load_or_create(&dir, rtk_broker::KT_KEY_NAME)
        .unwrap()
        .broker_id();
    for (db, name) in [
        (Db::Authority, &stores.authority),
        (Db::Evidence, &stores.evidence),
    ] {
        if let Some(pg) = &env.pg {
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 2))
                    .await
                    .unwrap();
            let home = rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(name, 2), &primary)
                .await
                .unwrap();
            non_space_journal(&env.pg_journal(db).await, &home, holder).await;
        } else {
            let main = Stores::main(env);
            let from = if db == Db::Authority {
                main.authority
            } else {
                main.evidence
            };
            let old = rtk_store::SqliteJournalStore::open(env.path(&from)).unwrap();
            let home = rtk_store::SqliteJournalStore::open(env.path(name)).unwrap();
            non_space_journal(&old, &home, holder).await;
        }
    }
}

async fn non_space_journal<J: rtk_store::JournalStore>(
    old: &J,
    home: &J,
    holder: rtk_proto::BrokerId,
) {
    for scope in old.scopes().await.unwrap() {
        if matches!(scope, rtk_proto::Scope::Space(_)) {
            continue;
        }
        let head = old.head(scope).await.unwrap();
        let mut through = rtk_proto::JournalHead::genesis(scope);
        while through.position < head.position {
            let entries = old
                .read_from(scope, through.position + 1, 128)
                .await
                .unwrap();
            assert!(!entries.is_empty());
            for entry in entries {
                if through.generation != entry.generation() {
                    home.advance_generation(scope, entry.generation(), holder)
                        .await
                        .unwrap();
                }
                home.append_cas(
                    scope,
                    entry.position(),
                    rtk_store::SequencerLease::new(entry.generation(), holder),
                    entry.prev_hash(),
                    entry.dedup_key(),
                    entry.body().to_vec(),
                )
                .await
                .unwrap();
                through = entry.head();
            }
        }
        if through.generation != head.generation {
            home.advance_generation(scope, head.generation, holder)
                .await
                .unwrap();
        }
        assert_eq!(home.head(scope).await.unwrap(), head);
    }
}

pub async fn home_service(
    env: &Env,
    organizer: &Daemon,
    elapsed_ms: u64,
) -> crate::support::Process {
    home_with_lookup(env, organizer, elapsed_ms, None).await
}

pub async fn home_with_lookup(
    env: &Env,
    organizer: &Daemon,
    elapsed_ms: u64,
    unavailable: Option<rtk_types::PrincipalId>,
) -> crate::support::Process {
    let fault = unavailable.map(|id| {
        format!(
            "kt.unavailable.{}=error",
            data_encoding::HEXLOWER.encode(id.as_bytes())
        )
    });
    let (service, address, mode) = crate::support::Process::broker_at(
        &env.path("home/broker.toml"),
        &env.path("home/captures"),
        fault.as_deref(),
        false,
        elapsed_ms,
    )
    .await;
    assert_eq!(mode, "Serving");
    let state = organizer.state.path();
    let mut home: rtkd_core::endpoint::RemoteBrokerProvision =
        rtk_codec::from_slice(&fs::read(state.join("remote-broker.rce")).unwrap()).unwrap();
    home.endpoint = format!("wss://{address}/v1/ws");
    fs::write(
        state.join("succession-home.rce"),
        rtk_codec::to_vec(&home).unwrap(),
    )
    .unwrap();
    service
}
