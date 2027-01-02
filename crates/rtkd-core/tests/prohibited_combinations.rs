#![cfg(unix)]
//! PRD §23.3: every prohibited combination, tried the way a caller really takes. [`PATHS`] names the
//! tests that do it, one row for each rule of `rtk_labels::combinations::PROHIBITED`. The tests in
//! `rtk-labels` hand the rules their facts, so they cannot show a check that nobody calls. What no
//! other suite submits is submitted here, as the JSON that any client of the local API can send.
#[path = "support/ops_l_api.rs"]
mod support;

use rtk_api::{Operation, dto::*, ops};
use rtk_types::{DurationMs, LinkLevel, Outcome};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path, time::Duration};
use support::{Api, completed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HERE: &str = "rtkd-core/tests/prohibited_combinations.rs";
const MALFORMED: &str = "what_no_operation_offers_is_refused_as_malformed";
const LINKS: &str = "a_refused_link_or_space_leaves_nothing_behind";
const SECRETS: &str = "rtkd-core/tests/ops_c_secret.rs";
const SECRET_POLICY: &str = "a_prohibited_secret_policy_is_refused_before_anything_is_stored";

/// Rule, suite below `crates/`, test. Two rules that one check refuses on one path share a test.
#[rustfmt::skip]
const PATHS: &[(&str, &str, &str)] = &[
    ("PC-01", "rtk-sdk/tests/service_admission.rs", "a_host_confidential_space_admits_a_gateway_only_if_the_host_does_not_operate_it"),
    ("PC-02", "rtk-sdk/tests/service_admission.rs", "a_host_confidential_space_refuses_a_device_whose_code_the_host_serves"),
    ("PC-03", "rtk-e2e/tests/gateway.rs", "a_host_operated_gateway_is_kept_out_of_a_host_confidential_space"),
    ("PC-04", "rtk-e2e/tests/fork_attachments.rs", "refused_configurations"),
    ("PC-05", "rtkd-core/tests/ops_d_members.rs", "a_cross_post_into_a_transparent_space_is_declassified_and_marked_for_good"),
    ("PC-06", "rtk-sdk/tests/label_runtime.rs", "admission_provenance_and_custody_are_real_and_closing_policy_preserves_marks"),
    ("PC-07", "rtk-sdk/tests/label_contract.rs", "an_operator_cannot_raise_a_label_by_omitting_a_previously_declared_host_path"),
    ("PC-08", "rtk-e2e/tests/fork_attachments.rs", "refused_configurations"),
    ("PC-09", "rtk-e2e/tests/fork_attachments.rs", "refused_configurations"),
    ("PC-10", "rtk-e2e/tests/fork_attachments.rs", "refused_configurations"),
    ("PC-11", "rtk-e2e/tests/fork_attachments.rs", "refused_configurations"),
    ("PC-12", "rtk-sdk/tests/pipeline.rs", "an_incoming_request_is_refused_for_its_short_lived_evidence"),
    ("PC-13", "rtk-e2e/tests/fork_attachments.rs", "refused_configurations"),
    ("PC-14", "rtkd-core/tests/webhooks.rs", "a_delivery_whose_answer_the_broker_never_records_is_unknown_and_never_repeated"),
    ("PC-15", HERE, "a_journal_record_has_no_place_for_arguments"),
    ("PC-16", "rtk-sdk/tests/effects.rs", "uncertain_append"),
    ("PC-17", "rtk-e2e/tests/authority.rs", "a_restored_local_journal_fails_closed_and_never_claims_independence"),
    ("PC-18", "rtk-broker/tests/requests.rs", "a_broker_grants_by_what_another_one_was_told"),
    ("PC-19", "rtk-store-pg/tests/topology.rs", "synchronous_ack_waits_for_a_standby_and_independent_journal_is_observed"),
    ("PC-19", "rtk-store-pg/tests/topology.rs", "asynchronous_standby_never_advertises_e1_across_promotion"),
    ("PC-20", "rtk-e2e/tests/boundaries.rs", "a_provider_call_needs_a_price_for_the_actual_model"),
    ("PC-21", "rtkd-core/tests/core.rs", "real_toml_files_use_canonical_handles_bounds_and_closed_fields"),
    ("PC-22", HERE, MALFORMED),
    ("PC-23", "rtk-e2e/tests/extensions.rs", "a_policy_module_that_asks_for_content_cannot_start_the_broker"),
    ("PC-24", "rtk-sdk/tests/pipeline.rs", "a_header_that_disagrees_with_its_body_is_refused_before_injection"),
    ("PC-25", "rtk-sdk/tests/operations.rs", "replies_resolve_at_the_recipient_with_checked_quotes_and_the_replied_to_flag"),
    ("PC-26", "rtk-mls/tests/admission.rs", "receiving_members_reverify_join_consent_at_merge"),
    ("PC-27", "rtk-sdk/tests/admission_contract.rs", "a_member_that_adds_a_third_person_to_a_direct_space_is_named"),
    ("PC-28", "rtk-bridges/tests/pair.rs", "a_platform_user_who_starts_talking_gets_a_locked_bridged_pair_never_called_direct"),
    ("PC-29", "rtkd-core/tests/ops_d_edges.rs", "bridge_operations_follow_the_e3_gate_and_notify_uses_real_registration_state"),
    ("PC-30", "rtk-sdk/tests/consent_sealed.rs", "an_agents_first_local_manifest_cannot_opt_in_to_a_bridge"),
    ("PC-30", "rtk-sdk/tests/consent_sealed.rs", "a_sealed_loosening_needs_the_controllers_too"),
    ("PC-31", "rtkd-core/tests/ops_identity_controller.rs", "an_unvetoed_change_matures_after_its_window_and_is_published_through_kt"),
    ("PC-32", "rtk-sdk/tests/label_runtime.rs", "external_key_observations_require_a_live_role_at_a_fresh_witnessed_head"),
    ("PC-33", "rtkd-core/tests/webhooks.rs", "withdrawal_withheld"),
    ("PC-33", "rtk-bridges/tests/mirror.rs", "a_stable_opt_in_is_published_again_before_its_projection_goes_stale"),
    ("PC-34", "rtk-bridges/tests/mirror.rs", "an_opt_in_withdrawn_after_the_ledger_entry_stops_the_resumed_post"),
    ("PC-35", "rtkd-core/tests/ops_d_members.rs", "every_surface_reports_the_same_refusal_by_a_recipients_policy"),
    ("PC-36", "rtkd-core/tests/ops_d_notify.rs", "email_notify_is_recipient_owned_policy_checked_declared_and_removed_durably"),
    ("PC-37", "rtk-bridges/tests/mail_bridge.rs", "relay_sealed_mail_is_readable_only_with_the_bound_key_and_stops_at_revocation"),
    ("PC-38", "rtk-e2e/tests/boundaries.rs", "secret_ingest_keeps_the_value_out_of_storage_while_waiting_for_activation"),
    ("PC-39", "rtk-bridges/tests/sender.rs", "a_secret_notice_has_only_the_fixed_words_and_a_resolvable_locator"),
    ("PC-40", "rtk-sdk/tests/secret_carriers.rs", "no_copy_is_made_of_a_secret"),
    ("PC-41", "rtk-e2e/tests/boundaries.rs", "an_unconfined_agent_cannot_use_an_s2_secret"),
    ("PC-42", "rtk-e2e/tests/boundaries.rs", "a_relay_to_a_principal_outside_the_space_is_refused_sqlite"),
    ("PC-43", HERE, MALFORMED),
    ("PC-43", SECRETS, SECRET_POLICY),
    ("PC-44", SECRETS, SECRET_POLICY),
    ("PC-45", HERE, MALFORMED),
    ("PC-45", "rtk-e2e/tests/boundaries.rs", "an_agent_gets_no_contained_use_without_its_creators_acknowledgment"),
    ("PC-46", HERE, MALFORMED),
    ("PC-47", SECRETS, SECRET_POLICY),
    ("PC-47", "rtk-e2e/tests/boundaries.rs", "an_opted_in_custody_backup_restores_a_lost_custodian_without_partitioned_slices_sqlite"),
    ("PC-48", HERE, MALFORMED),
    ("PC-48", "rtk-cli/tests/cli.rs", "a_secret_value_is_not_taken_as_an_argument"),
    ("PC-49", HERE, MALFORMED),
    ("PC-50", "rtk-e2e/tests/directory.rs", "a_name_lists_nobody_and_a_controller_lists_edits_and_unlists"),
    ("PC-51", "rtk-broker/tests/timing.rs", "private_and_unknown_identifiers_take_the_same_time"),
    ("PC-51", "rtk-broker/tests/requests.rs", "hidden_space"),
    ("PC-52", "rtkd-core/tests/ops_g_governance.rs", "a_request_into_a_host_confidential_space_is_approved_by_comparing_codes"),
    ("PC-53", HERE, MALFORMED),
    ("PC-54", HERE, LINKS),
    ("PC-55", HERE, MALFORMED),
    ("PC-56", HERE, MALFORMED),
    ("PC-56", "rtk-e2e/tests/authority.rs", "opaque_serves_backup_retrieval_and_scoped_web_sessions_and_nothing_else"),
    ("PC-57", "rtk-mls/tests/hostile_peers.rs", "staged_commit_rejects_a_forged_certificate_and_a_wrong_leaf_key"),
    ("PC-58", "rtkd-core/tests/ops_identity_controller.rs", "a_contact_can_check_a_two_way_ssh_attestation_without_granting_a_role"),
    ("PC-59", HERE, LINKS),
    ("PC-60", "rtk-sdk/tests/links.rs", "a_snapshot_takes_no_message_whose_views_are_counted"),
    ("PC-61", HERE, LINKS),
    ("PC-61", "rtk-sdk/tests/join_links.rs", "a_join_link_the_policy_does_not_allow_is_refused_before_anything_exists"),
    ("PC-62", HERE, MALFORMED),
    ("PC-63", "rtkd-core/tests/ops_links.rs", "a_shortener_is_refused_with_the_secret_use_outcome_and_nothing_is_created"),
    ("PC-64", "rtk-sdk/tests/links.rs", "a_once_link_is_redeemed_by_exactly_one_post_and_never_by_a_get"),
    ("PC-65", "rtk-bridges/tests/mirror.rs", "a_view_once_message_never_crosses_even_from_an_opted_in_author"),
    ("PC-66", "rtk-bridges/tests/identity.rs", "an_unlinked_accounts_operation_is_run_by_the_first_approver_who_confirms_it"),
    ("PC-67", "rtk-bridges/tests/identity.rs", "a_typed_operation_from_a_linked_account_runs_only_after_its_principal_confirms_it_once"),
    ("PC-68", "rtk-sdk/tests/effects.rs", "a_human_approval_needs_a_ceremony_from_a_verified_client_on_a_separated_channel"),
    ("PC-69", "rtkd-core/tests/core.rs", "every_platform_row_keeps_unbuilt_or_unlaunched_constructions_absent"),
    ("PC-70", "rtk-calls/tests/processes.rs", "daemon_loss_terminates_child_and_forwarder_rejects_key_opcode"),
    ("PC-71", HERE, LINKS),
    ("PC-72", "rtkd-core/tests/core.rs", "web_code_provenance_and_ceremony_unavailability_do_not_claim_human_confirmation"),
    ("PC-72", "rtk-sdk/tests/service_admission.rs", "both_the_floor_and_a_later_earned_label_keep_host_served_devices_out"),
    ("PC-73", HERE, MALFORMED),
    ("PC-74", "rtk-webhooks/tests/ingest.rs", "forged_stale_old_events_are_refused_and_external_content_stays_inert"),
    ("PC-75", "rtkd-core/tests/webhooks.rs", "host_ingest"),
    ("PC-76", SECRETS, SECRET_POLICY),
    ("PC-76", "rtkd-core/tests/webhooks.rs", "egress"),
    ("PC-77", "rtkd-core/tests/webhooks.rs", "a_lost_event_file_never_authorizes_different_bytes"),
    ("PC-78", "rtk-sdk/tests/effects.rs", "an_operation_needing_approval_runs_only_with_a_named_approvers_approval"),
    ("PC-79", "rtk-sdk/tests/bundles.rs", "a_bundle_older_than_the_importers_marks_is_stale_and_its_content_history_only"),
    ("PC-79", "rtk-proto/tests/bundle.rs", "a_bundle_over_100000_items_is_refused_before_any_item_is_read"),
    ("PC-80", "rtk-sdk/tests/authority.rs", "stale_authority_starts_no_effect_and_admits_no_device_while_reading_and_queueing_work"),
    ("PC-81", "rtk-sdk/tests/templates.rs", "a_partner_template_requires_the_home_orgs_grant_for_this_person_and_publisher"),
    ("PC-82", HERE, MALFORMED),
    ("PC-83", HERE, MALFORMED),
];

/// A rule that no suite submits, or whose test was renamed or removed, fails here.
#[test]
fn every_prohibited_combination_is_submitted_on_a_real_path() {
    let registered: BTreeSet<_> = rtk_labels::combinations::PROHIBITED
        .iter()
        .map(|rule| rule.id)
        .collect();
    let submitted: BTreeSet<_> = PATHS.iter().map(|(rule, ..)| *rule).collect();
    assert_eq!(submitted, registered);
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for (rule, suite, test) in PATHS {
        let text = std::fs::read_to_string(crates.join(suite)).unwrap();
        // A macro that runs a test on both stores takes its name without `fn`.
        assert!(
            ["fn {}(", "fn {}<", "{} =>"]
                .iter()
                .any(|form| text.contains(&form.replace("{}", test))),
            "{rule}: {suite} has no {test}"
        );
    }
}

fn golden(operation: &str) -> Value {
    let all: Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    all[operation].clone()
}

/// The reply to `arguments` as they are: a typed client could not send most of them.
async fn submit(api: &Api, state: &Path, operation: &str, arguments: &Value) -> Value {
    let body = arguments.to_string();
    let token = api.context().tokens.mint(&mut rand_core::OsRng).unwrap();
    let request = format!(
        "POST /v1/operations/{operation} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        token.authorization_header().as_str(),
        body.len()
    );
    let mut stream = tokio::net::UnixStream::connect(state.join("api.sock"))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_string(&mut answer))
        .await
        .unwrap()
        .unwrap();
    let (start, end) = (answer.find('{').unwrap(), answer.rfind('}').unwrap());
    serde_json::from_str::<Value>(&answer[start..=end]).unwrap()["reply"].take()
}

/// The combinations that the API has no words for. Each request is one that decodes, with the one
/// addition that would ask for the combination, and the addition is what gets it refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_no_operation_offers_is_refused_as_malformed() {
    let (state, runtime, server, space, info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let mut contained = golden("secret.put");
    contained["metadata"]["policy"]["contained_uses"] = json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {"kind": "origin", "origin": "https://example.org", "method": "GET", "path_prefix": "/"},
        "rate": {"uses": 1, "per": 60_000}
    }]);
    let mut bound = golden("secret.put");
    bound["metadata"]["policy"]["bound_uses"] = json!([{
        "adapter": "shlink", "operation": "delete", "charged": false, "parameters": {},
        "destination": {"kind": "origin", "origin": "https://short.example"},
        "rate": {"uses": 10, "per": 60_000}
    }]);
    let sent = runtime
        .endpoint()
        .send_text(space, info.main_thread, "located".into())
        .await
        .unwrap();
    let client = runtime.sequencer().await.unwrap();
    client
        .wait_accepted(sent, Duration::from_secs(20))
        .await
        .unwrap();
    let sent = runtime.endpoint().sent_ref(sent).await.unwrap();
    let located = completed(
        api.call::<ops::Locate>(&LocateRequest {
            target: rtk_proto::LocatorTarget {
                space,
                kind: rtk_proto::LocatorKind::Message,
                seq: sent.seq,
                header_digest: sent.header_digest,
            },
            web: false,
        })
        .await,
    );
    let locator = json!({"locator": located.locator});
    let link = golden("link.create");
    let cases: Vec<(&str, &str, Value, &str, Value)> = vec![
        (
            "PC-22",
            "message.send",
            golden("message.send"),
            "/hide_sender_from_broker",
            json!(true),
        ),
        (
            "PC-43",
            "secret.put",
            contained.clone(),
            "/metadata/policy/expiry",
            Value::Null,
        ),
        (
            "PC-45",
            "secret.put",
            contained,
            "/metadata/policy/contained_uses/0/rate",
            Value::Null,
        ),
        (
            "PC-46",
            "secret.put",
            bound,
            "/metadata/policy/bound_uses/0/reviewed",
            json!(true),
        ),
        (
            "PC-48",
            "secret.put",
            golden("secret.put"),
            "/value",
            json!("public-marker"),
        ),
        (
            "PC-49",
            "locator.resolve",
            locator.clone(),
            "/excerpt",
            json!("words"),
        ),
        (
            "PC-49",
            "locator.resolve",
            locator,
            "/operation",
            json!("message.send"),
        ),
        ("PC-53", "paste", golden("paste"), "/creator", Value::Null),
        (
            "PC-55",
            "link.create",
            link.clone(),
            "/passphrase",
            json!("public-marker"),
        ),
        (
            "PC-56",
            "link.create",
            link.clone(),
            "/passphrase_verifier",
            json!("public-marker"),
        ),
        ("PC-62", "link.create", link.clone(), "/level", json!("L4")),
        (
            "PC-73",
            "webhook.register",
            golden("webhook.register"),
            "/include/0",
            json!("text"),
        ),
        (
            "PC-82",
            "consent.narrow",
            golden("consent.narrow"),
            "/changes/0/right",
            json!("admit"),
        ),
        (
            "PC-83",
            "link.create",
            link,
            "/password",
            json!("public-marker"),
        ),
    ];
    for (rule, operation, mut arguments, at, asked) in cases {
        let spec = rtk_api::operation(operation).unwrap();
        spec.decode_request(arguments.to_string().as_bytes())
            .unwrap_or_else(|error| panic!("{rule}: the request without the addition: {error:?}"));
        let (object, field) = at.rsplit_once('/').unwrap();
        match arguments.pointer_mut(object).unwrap() {
            Value::Array(items) => items[field.parse::<usize>().unwrap()] = asked,
            fields => fields[field] = asked,
        }
        let reply = submit(&api, state.path(), operation, &arguments).await;
        assert_eq!(reply["outcome"], "malformed", "{rule} {at}: {reply}");
    }
    assert!(links(&api, space).await.is_empty());
    api.close().await;
    server.shutdown().await;
}

async fn links(api: &Api, space: rtk_types::SpaceId) -> Vec<LinkView> {
    let page = PageRequest {
        space: Some(space),
        cursor: None,
        limit: 32,
    };
    completed(api.call::<ops::LinkList>(&page).await).items
}

async fn spaces(api: &Api) -> usize {
    let page = PageRequest {
        space: None,
        cursor: None,
        limit: 32,
    };
    completed(api.call::<ops::SpaceList>(&page).await)
        .items
        .len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_link_or_space_leaves_nothing_behind() {
    let (state, runtime, server, space, info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer().await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "may be linked".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let sent = endpoint.send(compose).await.unwrap();
    client
        .wait_accepted(sent, Duration::from_secs(20))
        .await
        .unwrap();
    endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: None,
        shortener: None,
        space,
        level: LinkLevel::L1,
        verb: rtk_policy::LinkVerb::View,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![endpoint.sent_ref(sent).await.unwrap()],
        expiry: Some(endpoint.now().saturating_add(DurationMs::from_hours(2))),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: None,
        enroll: None,
    };
    // Without the prohibited part it is made, as soon as the consent came back from the broker. A
    // link that names no end gets one (PC-59).
    let endless = LinkCreateRequest {
        expiry: None,
        ..request.clone()
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let made = loop {
        let response = api.call::<ops::LinkCreate>(&endless).await;
        if let Reply::Completed { result } = response.reply {
            break result;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "an allowed link is made: {response:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(made.expiry > endpoint.now());

    let mut granting = request.clone();
    granting.rights = vec![rtk_policy::Right::new("admit").unwrap()];
    let mut joining = request.clone();
    joining.messages.clear();
    joining.verb = rtk_policy::LinkVerb::JoinGuest;
    joining.mode = Some(rtk_policy::RetrievalMode::Once);
    joining.join = Some(LinkJoinInput {
        threads: vec![],
        approve_on_redeem: true,
        projection: None,
    });
    let shortened = |origin: &str| {
        let mut shortened = request.clone();
        shortened.shortener = Some(ShortenerInput {
            origin: origin.into(),
            credential: rtk_types::SecretHandleId::from_bytes([5; 16]),
            max_visits: 3,
            tags: vec![],
        });
        shortened
    };
    for (rule, refused) in [
        ("PC-59", granting),
        ("PC-61", joining),
        (
            "PC-54",
            shortened("https://short.example/?key=public-marker"),
        ),
        ("PC-54", shortened("https://short.example/public-marker")),
    ] {
        let response = api.call::<ops::LinkCreate>(&refused).await;
        assert!(
            matches!(
                response.reply,
                Reply::Reported {
                    outcome: Outcome::PolicyDenied,
                    ..
                }
            ),
            "{rule}: {response:?}"
        );
    }
    let kept = links(&api, space).await;
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].link, made.link);

    // PC-71: a sealed space with a feed, asked for when it is made and afterwards.
    let before = spaces(&api).await;
    let template = rtk_policy::SpaceTemplate::Team;
    let mut policy = rtk_policy::TemplateDocument::builtin(template).policy;
    assert_eq!(policy.confidentiality, rtk_types::Confidentiality::Sealed);
    policy.forum_feeds = true;
    let mut creation = golden("space.create");
    creation["name"] = "a feed for outsiders".into();
    creation["template"] = template.id().into();
    creation["discoverability"] = "private".into();
    creation["policy"] = json!(policy);
    let held = endpoint.space_info(space).await.unwrap().policy_generation;
    let mut solo = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Solo).policy;
    solo.forum_feeds = true;
    let mut change = golden("space.update");
    change["space"] = json!(space);
    change["if_generation"] = json!(held);
    change["policy"] = json!(solo);
    for (operation, arguments) in [
        (ops::SpaceCreate::ID.as_str(), creation),
        (ops::SpaceUpdate::ID.as_str(), change),
    ] {
        let reply = submit(&api, state.path(), operation, &arguments).await;
        assert_eq!(
            reply["outcome"], "prohibited-combination:PC-71",
            "{operation}: {reply}"
        );
    }
    assert_eq!(spaces(&api).await, before);
    assert_eq!(
        endpoint.space_info(space).await.unwrap().policy_generation,
        held
    );
    api.close().await;
    server.shutdown().await;
}

/// PC-15: what an executor appends before an effect names its arguments only by a keyed commitment.
/// A record with a bare digest of them, or with a value, does not decode, so no journal takes it.
#[test]
fn a_journal_record_has_no_place_for_arguments() {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Loose<T> {
        attempt_id: rtk_types::AttemptId,
        effect_id: rtk_types::EffectId,
        request_id: rtk_types::RequestId,
        claim_generation: rtk_types::Generation,
        effect_class: rtk_types::EffectClass,
        executor: rtk_types::DeviceId,
        time: rtk_types::Timestamp,
        disclosure_ref: Option<rtk_proto::LedgerId>,
        args_commitment: rtk_proto::ArgsCommitment,
        #[serde(skip_serializing_if = "Option::is_none")]
        args: Option<T>,
    }
    fn record<T: serde::Serialize>(args: Option<T>) -> Vec<u8> {
        rtk_codec::to_vec(&Loose {
            attempt_id: rtk_types::AttemptId::from_bytes([1; 16]),
            effect_id: rtk_types::EffectId::from_bytes([2; 32]),
            request_id: rtk_types::RequestId::from_bytes([3; 16]),
            claim_generation: rtk_types::Generation(1),
            effect_class: rtk_types::EffectClass::E3,
            executor: rtk_types::DeviceId::from_bytes([4; 16]),
            time: rtk_types::Timestamp::from_millis(1),
            disclosure_ref: None,
            args_commitment: rtk_proto::ArgsCommitment([5; 32]),
            args,
        })
        .unwrap()
    }
    let decodes =
        |bytes: Vec<u8>| rtk_codec::from_slice::<rtk_proto::AttemptRecord>(&bytes).is_ok();
    assert!(decodes(record::<()>(None)));
    assert!(!decodes(record(Some(rtk_crypto::sha256(b"amount=4")))));
    assert!(!decodes(record(Some("amount=4"))));
}
