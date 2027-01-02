#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod support;
use rtk_api::{dto::*, ops};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome};
use support::{Fixture, until};
fn reported<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    assert!(
        matches!(response.reply, Reply::Reported { ref outcome, .. } if *outcome == expected),
        "expected {expected}, got {response:?}"
    );
}
/// Under which ID a decision waits for the controllers (PRD §20.1).
fn asked<T: std::fmt::Debug>(response: Response<T>) -> rtk_types::ProposalId {
    match response.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(proposal),
            ..
        } => proposal,
        _ => panic!("expected a decision that waits, got {response:?}"),
    }
}
fn page(space: rtk_types::SpaceId) -> PageRequest {
    PageRequest {
        space: Some(space),
        cursor: None,
        limit: 32,
    }
}
fn role(space: rtk_types::SpaceId, generation: u64, right: &str) -> RoleWriteRequest {
    RoleWriteRequest {
        space,
        role: "worker".into(),
        if_generation: Generation(generation),
        rights: vec![rtk_policy::Right::new(right).unwrap()],
        constraints: vec![],
        holders: vec![],
        parents: vec![],
        expires: None,
        reason: format!("{right} for workers"),
        stop: vec![],
    }
}

/// Whoever changes a role hears where the change stands: in effect, refused once it was sequenced, or
/// waiting for the broker. A refusal never looks like something that still waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_changes_a_role_hears_where_the_change_stands() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let bob = f.members[1].principal();
    let named = |name: &str, right: &str, holders: &[rtk_types::PrincipalId]| RoleWriteRequest {
        role: name.into(),
        holders: holders.to_vec(),
        ..role(f.space, 0, right)
    };
    let stands = |response: Response<RoleView>| match response.reply {
        Reply::Reported {
            outcome, reason, ..
        } => (outcome, reason.unwrap_or_default()),
        reply => panic!("a report: {reply:?}"),
    };
    let creator = named("creator", "role:create", &[bob]);
    let (outcome, reason) = stands(a.call::<ops::RoleCreate>(&creator).await);
    assert_eq!(outcome, Outcome::DurablyQueued);
    assert!(reason.starts_with("In effect since position"), "{reason}");
    let space = f.space;
    until(async || {
        let held = f.members[1].endpoint().authority_view(space, bob).await;
        held.is_ok_and(|held| {
            held.rights
                .iter()
                .any(|right| right.as_str() == "role:create")
        })
    })
    .await;

    // Both make the same role at the same moment. The space takes the first.
    for index in 0..8 {
        let same = named(&format!("contested-{index}"), "send", &[]);
        let (one, other) = tokio::join!(
            a.call::<ops::RoleCreate>(&same),
            b.call::<ops::RoleCreate>(&same)
        );
        let mut both = [stands(one), stands(other)];
        both.sort_by_key(|(outcome, _)| *outcome != Outcome::DurablyQueued);
        let [(taken, how), (refused, why)] = both;
        assert_eq!(taken, Outcome::DurablyQueued, "{how}");
        assert!(how.starts_with("In effect since position"), "{how}");
        assert_eq!(refused, Outcome::CasConflict, "{why}");
    }

    f.broker.shutdown().await;
    // The daemon waits for the broker for a while before it says so.
    let later = named("later", "send", &[]);
    let patient = a.another_client();
    let answer = patient.call::<ops::RoleCreate>(&later, std::time::Duration::from_secs(60));
    let (outcome, reason) = stands(answer.await.unwrap());
    assert_eq!(outcome, Outcome::DurablyQueued);
    // It may have been under way when the broker went.
    let honest = ["Not confirmed", "Not sent yet"];
    assert!(
        honest.iter().any(|start| reason.starts_with(start)),
        "{reason}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn role_mutations_and_reads_use_rights_and_role_versions() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    reported(
        b.call::<ops::RoleCreate>(&role(f.space, 0, "send")).await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::RoleCreate>(&role(f.space, 0, "send")).await,
        Outcome::DurablyQueued,
    );
    let get = RoleRequest {
        space: f.space,
        role: "worker".into(),
    };
    until(async || {
        matches!(
            b.call::<ops::RoleGet>(&get).await.reply,
            Reply::Completed { .. }
        )
    })
    .await;
    let initial = api::completed(b.call::<ops::RoleGet>(&get).await);
    assert_eq!(initial.version, Generation(1));
    assert_eq!(
        api::completed(b.call::<ops::RoleList>(&page(f.space)).await).items,
        vec![initial.clone()]
    );
    // Alice edits at the generation her own endpoint shows. It applies her edit when the broker
    // accepts it, and the broker delivers an item to the other members first: so wait for Alice's
    // view of each edit, not only Bob's, before she edits again.
    until(async || matches!(a.call::<ops::RoleGet>(&get).await.reply, Reply::Completed { result } if result.version == Generation(1))).await;
    reported(
        b.call::<ops::RoleEdit>(&role(f.space, 1, "claim")).await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::RoleEdit>(&role(f.space, 2, "claim")).await,
        Outcome::CasConflict,
    );
    reported(
        a.call::<ops::RoleEdit>(&role(f.space, 1, "claim")).await,
        Outcome::DurablyQueued,
    );
    until(async || matches!(b.call::<ops::RoleGet>(&get).await.reply, Reply::Completed { result } if result.version == Generation(2))).await;
    until(async || matches!(a.call::<ops::RoleGet>(&get).await.reply, Reply::Completed { result } if result.version == Generation(2))).await;
    reported(
        b.call::<ops::RoleReplaceAuthority>(&role(f.space, 2, "send"))
            .await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::RoleReplaceAuthority>(&role(f.space, 2, "send"))
            .await,
        Outcome::DurablyQueued,
    );
    until(async || matches!(b.call::<ops::RoleGet>(&get).await.reply, Reply::Completed { result } if result.version == Generation(3))).await;
    reported(
        a.call::<ops::RoleGet>(&RoleRequest {
            space: f.space,
            role: "missing".into(),
        })
        .await,
        Outcome::NotFound,
    );
    assert_eq!(
        f.members[0]
            .endpoint()
            .space_info(f.space)
            .await
            .unwrap()
            .policy_generation,
        Generation(1)
    );
    // The broker records each sequenced role control once, without the sealed role or reason.
    let scope = rtk_proto::Scope::Space(f.space);
    for _ in 0..2 {
        let mut log = rtk_retention::audit::AuditLog::new(scope);
        let mut changes = Vec::new();
        for row in f.broker.audit_records(scope, 1).await.unwrap() {
            let event = log.apply(&row, &f.broker_signer.verifying_key()).unwrap();
            if event.kind == rtk_retention::audit::AuditKind::RoleChanged {
                assert_eq!(event.actor, Some(f.members[0].device()));
                changes.push(event.subject);
            }
        }
        assert_eq!(changes.len(), 3, "{changes:?}");
        assert!(changes.iter().all(|subject| matches!(subject, rtk_retention::audit::AuditSubject::Message(m) if m.space == f.space)));
        assert_ne!(changes[0], changes[1]);
        assert_ne!(changes[1], changes[2]);
    }
    // A member can submit opaque control bytes to the broker. Every endpoint still rejects a
    // signed role control from an editor who lacks role:create; this reaches the receive guard.
    #[derive(serde::Serialize)]
    struct Conferral {
        statement: rtk_proto::Signed<rtk_sdk::RoleEdit>,
        postures: Vec<()>,
    }
    let forged = Conferral {
        statement: rtk_proto::Signed::sign(
            rtk_sdk::RoleEdit {
                space: f.space,
                editor: f.members[1].principal(),
                issuer: f.members[1].device(),
                issued_at: f.members[1].endpoint().now(),
                role: "forged-role".into(),
                version: Generation(1),
                rights: [rtk_policy::Right::new("send").unwrap()].into(),
                constraints: [].into(),
                holders: [f.members[1].principal()].into(),
                parents: vec![],
                expires: None,
                mutation: rtk_sdk::RoleMutation::Create,
                reason: "mine".into(),
                authority_generation: Generation(1),
                stop: [].into(),
            },
            &f.devices[1],
        )
        .unwrap(),
        postures: vec![],
    };
    let id = f.members[1]
        .endpoint()
        .send(rtk_sdk::Compose::new(
            f.space,
            f.members[1]
                .endpoint()
                .space_info(f.space)
                .await
                .unwrap()
                .main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.role/3".into(),
                body: rtk_codec::to_vec(&forged).unwrap(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        f.members[1]
            .sequencer()
            .await
            .unwrap()
            .wait_accepted(id, support::WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    reported(
        a.call::<ops::RoleGet>(&RoleRequest {
            space: f.space,
            role: "forged-role".into(),
        })
        .await,
        Outcome::NotFound,
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_issue_list_and_revoke_refuse_unauthorized_members() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let grant = GrantRequest {
        space: f.space,
        principal: f.members[1].principal(),
        rights: vec![rtk_policy::Right::new("send").unwrap()],
        expiry: f.members[0]
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(10)),
        delegable: false,
        thread: None,
    };
    reported(
        b.call::<ops::GrantIssue>(&grant).await,
        Outcome::PolicyDenied,
    );
    let granted = api::completed(a.call::<ops::GrantIssue>(&grant).await);
    // The grant counts, and is listed, from its sequenced position on.
    until(async || {
        api::completed(a.call::<ops::GrantList>(&page(f.space)).await).items
            == vec![granted.clone()]
    })
    .await;
    let revoke = GrantRevokeRequest {
        space: f.space,
        capability_ref: granted.capability_ref.clone(),
    };
    reported(
        b.call::<ops::GrantRevoke>(&revoke).await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::GrantRevoke>(&revoke).await,
        Outcome::DurablyQueued,
    );
    assert!(
        api::completed(a.call::<ops::GrantList>(&page(f.space)).await)
            .items
            .is_empty()
    );
    let prior = f.members[0]
        .endpoint()
        .authority_view(f.space, f.members[0].principal())
        .await
        .unwrap()
        .rights;
    let mut narrowed = prior.clone();
    narrowed.remove(&rtk_policy::Right::new("grant:issue").unwrap());
    let id = f.members[0]
        .endpoint()
        .publish_authority(
            f.space,
            f.members[0].principal(),
            rtk_sdk::AuthorityRules {
                rights: Some(narrowed),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    f.members[0]
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, support::WAIT)
        .await
        .unwrap();
    reported(
        a.call::<ops::GrantIssue>(&grant).await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::GrantRevoke>(&GrantRevokeRequest {
            space: f.space,
            capability_ref: granted.capability_ref.clone(),
        })
        .await,
        Outcome::PolicyDenied,
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn andon_controls_merge_and_name_only_members() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let andon = |control, raised| AndonRequest {
        space: f.space,
        scope: AndonTarget::Space,
        control,
        raised,
    };
    reported(
        b.call::<ops::Andon>(&andon(rtk_proto::AndonControl::PauseDispatch, true))
            .await,
        Outcome::PolicyDenied,
    );
    for (control, raised) in [
        (rtk_proto::AndonControl::StopExecution, true),
        (rtk_proto::AndonControl::PauseDispatch, true),
        (rtk_proto::AndonControl::PauseDispatch, false),
    ] {
        reported(
            a.call::<ops::Andon>(&andon(control, raised)).await,
            Outcome::DurablyQueued,
        );
        until(async || {
            for member in &f.members[..2] {
                if !member
                    .endpoint()
                    .andons(f.space)
                    .await
                    .unwrap()
                    .iter()
                    .any(|(_, held)| {
                        held.stop_execution
                            && held.pause_dispatch
                                == (control == rtk_proto::AndonControl::PauseDispatch && raised)
                    })
                {
                    return false;
                }
            }
            true
        })
        .await;
    }
    // The committer applies its own andon when its message comes back, which can be after the
    // other member applied it.
    until(async || {
        f.members[0]
            .endpoint()
            .andons(f.space)
            .await
            .unwrap()
            .iter()
            .any(|(_, v)| v.stop_execution && !v.pause_dispatch)
    })
    .await;
    // Whoever works in the space can see what holds it, and a preflight says so too.
    let held = vec![AndonView {
        scope: AndonScope::Space,
        pause_dispatch: false,
        stop_execution: true,
    }];
    assert_eq!(
        api::completed(
            b.call::<ops::AndonList>(&SpaceRequest { space: f.space })
                .await
        )
        .andons,
        held
    );
    assert_eq!(preflight_send(&b, f.space).await.andons, held);
    let nobody = rtk_types::PrincipalId::from_bytes([0xee; 16]);
    for scope in [
        AndonTarget::Principals(vec![f.members[1].principal(), nobody]),
        AndonTarget::Principals(vec![]),
        AndonTarget::Role("nobody-holds-this".into()),
    ] {
        reported(
            a.call::<ops::Andon>(&AndonRequest {
                scope,
                ..andon(rtk_proto::AndonControl::PauseDispatch, true)
            })
            .await,
            Outcome::TargetUnavailable,
        );
    }
    assert_eq!(
        api::completed(
            a.call::<ops::AndonList>(&SpaceRequest { space: f.space })
                .await
        )
        .andons,
        held
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

/// One command stops whoever holds a role (§14.5). The answer names them, the list names who came to
/// the role since, and lifting it reaches those who left the role and nobody who was stopped apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_andon_for_a_role_reaches_its_holders_and_names_who_joins_later() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let [owner, worker, apart] = [0, 1, 2].map(|index| f.members[index].principal());
    let workers = |generation, holders: &[rtk_types::PrincipalId]| RoleWriteRequest {
        holders: holders.to_vec(),
        ..role(f.space, generation, "send")
    };
    let control = rtk_proto::AndonControl::StopExecution;
    let send = async |scope, raised| {
        let request = AndonRequest {
            space: f.space,
            scope,
            control,
            raised,
        };
        match a.call::<ops::Andon>(&request).await.reply {
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                result: Some(sent),
                ..
            } => sent.scopes.into_iter().collect::<Vec<_>>(),
            reply => panic!("a queued andon: {reply:?}"),
        }
    };
    let list = async || {
        api::completed(
            a.call::<ops::AndonList>(&SpaceRequest { space: f.space })
                .await,
        )
    };
    let stopped = async |expected: &[rtk_types::PrincipalId]| {
        let expected: std::collections::BTreeSet<_> = expected.iter().copied().collect();
        until(async || {
            for member in &f.members {
                let held: std::collections::BTreeSet<_> = member
                    .endpoint()
                    .andons(f.space)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter_map(|(scope, andon)| match scope {
                        rtk_sdk::AndonScope::Principal(held) if andon.stop_execution => Some(held),
                        _ => None,
                    })
                    .collect();
                if held != expected {
                    return false;
                }
            }
            true
        })
        .await;
    };
    let mut both = vec![AndonScope::Principal(worker), AndonScope::Principal(apart)];
    both.sort_by_key(|scope| match scope {
        AndonScope::Principal(principal) => Some(*principal),
        AndonScope::Space => None,
    });

    reported(
        a.call::<ops::RoleCreate>(&workers(0, &[worker, apart]))
            .await,
        Outcome::DurablyQueued,
    );
    assert_eq!(
        send(AndonTarget::Principals(vec![apart]), true).await,
        [AndonScope::Principal(apart)]
    );
    stopped(&[apart]).await;
    assert_eq!(send(AndonTarget::Role("worker".into()), true).await, both);
    stopped(&[worker, apart]).await;
    assert_eq!(list().await.joined_later, []);

    reported(
        a.call::<ops::RoleEdit>(&workers(1, &[owner, apart])).await,
        Outcome::DurablyQueued,
    );
    let later = [AndonJoinedLater {
        role: "worker".into(),
        control,
        principals: vec![owner],
    }];
    until(async || list().await.joined_later == later).await;

    assert_eq!(
        send(AndonTarget::Role("worker".into()), false).await,
        [AndonScope::Principal(worker)]
    );
    stopped(&[apart]).await;
    assert_eq!(list().await.joined_later, []);

    // Once more reaches whoever could still be held for the role, and not who was stopped apart.
    let mut again = vec![AndonScope::Principal(owner), AndonScope::Principal(worker)];
    again.sort_by_key(|scope| match scope {
        AndonScope::Principal(principal) => Some(*principal),
        AndonScope::Space => None,
    });
    assert_eq!(send(AndonTarget::Role("worker".into()), false).await, again);
    let other = f.members[1].endpoint();
    let main = other.space_info(f.space).await.unwrap().main_thread;
    let marker = f.members[0]
        .endpoint()
        .send_text(f.space, main, "after both".into())
        .await
        .unwrap();
    until(async || {
        let sent = f.members[0].endpoint().sent_ref(marker).await;
        match sent {
            Ok(sent) => other.space_info(f.space).await.unwrap().cursor >= sent.seq,
            Err(_) => false,
        }
    })
    .await;
    stopped(&[apart]).await;
    a.close().await;
    f.close().await;
}

/// Two andon commands reach the daemon together, before either has been applied at this endpoint
/// (an operator's script, or two clients at once): each changes only the control it names, so
/// neither overwrites the other, whichever the broker sequences first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn andon_controls_issued_together_both_take_effect() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let other = a.another_client();
    let andon = |control| AndonRequest {
        space: f.space,
        scope: AndonTarget::Space,
        control,
        raised: true,
    };
    let (stop_request, pause_request) = (
        andon(rtk_proto::AndonControl::StopExecution),
        andon(rtk_proto::AndonControl::PauseDispatch),
    );
    let (stop, pause) = tokio::join!(a.call::<ops::Andon>(&stop_request), async {
        other
            .call::<ops::Andon>(&pause_request, std::time::Duration::from_secs(15))
            .await
            .unwrap()
    });
    reported(stop, Outcome::DurablyQueued);
    reported(pause, Outcome::DurablyQueued);
    let both = [(
        rtk_sdk::AndonScope::Space,
        rtk_sdk::Andon {
            pause_dispatch: true,
            stop_execution: true,
        },
    )];
    until(async || {
        for member in &f.members[..2] {
            if member.endpoint().andons(f.space).await.unwrap() != both {
                return false;
            }
        }
        true
    })
    .await;
    a.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_narrow_and_withdraw_sequence_only_derivative_rules() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let narrow = ConsentNarrowRequest {
        base_version: 1,
        changes: vec![ConsentNarrowChange::AddDeny {
            subject: rtk_proto::ConsentSubject::Anyone,
            action: rtk_proto::ConsentAction::Derivatives,
            scope: rtk_proto::ConsentScope::Space(f.space),
            bridge: None,
        }],
    };
    reported(
        a.call::<ops::ConsentNarrow>(&ConsentNarrowRequest {
            base_version: 99,
            ..narrow.clone()
        })
        .await,
        Outcome::PolicyInputStale,
    );
    reported(
        a.call::<ops::ConsentNarrow>(&narrow).await,
        Outcome::DurablyQueued,
    );
    // Every standing allowance is listed with its age, and signing a narrowing of another rule
    // does not make an unchanged one look new.
    let standing = api::completed(a.call::<ops::ConsentList>(&ConsentRequest::default()).await);
    let manifest = standing.manifest.decode().unwrap().statement;
    assert_eq!(manifest.version, 2);
    let allowances = standing.allowances.unwrap();
    assert_eq!(
        allowances
            .iter()
            .map(|allowance| allowance.rule as usize)
            .collect::<Vec<_>>(),
        manifest
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.decision() == rtk_proto::ConsentDecision::Allow)
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
    );
    assert!(!allowances.is_empty());
    for allowance in &allowances {
        assert_eq!(allowance.older_than_30_days, Some(true), "{allowance:?}");
        assert!(allowance.since < manifest.issued_at);
        assert_eq!(
            allowance.grows_with_membership,
            !matches!(allowance.subject, rtk_proto::ConsentSubject::Principal(_)),
        );
    }
    // Another member's private manifest stays private.
    reported(
        b.call::<ops::ConsentList>(&ConsentRequest {
            principal: Some(f.members[0].principal()),
            space: None,
        })
        .await,
        Outcome::NotVisible,
    );
    until(async || {
        f.members[1]
            .endpoint()
            .derivative_narrowing(f.space, f.members[0].principal())
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let projection = api::completed(
        b.call::<ops::ConsentList>(&ConsentRequest {
            principal: Some(f.members[0].principal()),
            space: Some(f.space),
        })
        .await,
    )
    .manifest
    .decode()
    .unwrap();
    assert_eq!(projection.statement.rules.len(), 1);
    assert_eq!(
        projection.statement.rules[0].decision(),
        rtk_proto::ConsentDecision::Deny
    );
    assert!(
        projection
            .statement
            .rules
            .iter()
            .all(|r| r.action() == rtk_proto::ConsentAction::Derivatives)
    );
    reported(
        a.call::<ops::ConsentNarrow>(&ConsentNarrowRequest {
            base_version: 2,
            changes: vec![ConsentNarrowChange::ChangeDecision {
                rule: 10,
                decision: NarrowDecision::Ask,
            }],
        })
        .await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::ConsentWithdraw>(&ConsentNarrowRequest {
            base_version: 2,
            changes: vec![ConsentNarrowChange::WithdrawBridge {
                target: rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes(
                    [88; 16],
                )),
                scope: rtk_proto::ConsentScope::Space(f.space),
            }],
        })
        .await,
        Outcome::DurablyQueued,
    );
    until(async || matches!(f.members[1].endpoint().derivative_narrowing(f.space, f.members[0].principal()).await.unwrap(), Some(p) if p.statement.version == 3)).await;
    a.close().await;
    b.close().await;
    f.close().await;
}

fn controller(
    f: &Fixture,
    body: rtk_proto::ControllerStatementBody,
    both: bool,
) -> rtk_proto::SignedControllerStatement {
    let working = &f.working;
    let recovery = &f.recovery;
    let signers = if both {
        vec![working, recovery]
    } else {
        vec![working]
    };
    rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal: f.members[0].principal(),
            body: body.sealed(&mut rand_core::OsRng).unwrap(),
            signed_at: f.members[0].endpoint().now(),
        },
        &signers,
    )
    .unwrap()
}
/// The decision that waits is one that the device with the controller keys can show in words.
async fn decision_says(api: &api::Api, waits: rtk_types::ProposalId, words: &str) {
    let view = api::completed(
        api.call::<ops::ProposalGet>(&ProposalRequest { proposal: waits })
            .await,
    );
    let shown = rtk_sdk::render_proposal(&view.proposal.decode().unwrap()).unwrap();
    assert!(shown.text.contains(words), "{}", shown.text);
}
fn statement(value: &rtk_proto::SignedControllerStatement) -> ControllerStatementRequest {
    ControllerStatementRequest {
        statement: Rce::new(value).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_change_veto_revert_and_statement_types_are_guarded() {
    use rtk_proto::{ControllerSetChange, ControllerStatementBody as Body};
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let change = controller(
        &f,
        Body::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::SetThresholds {
                use_threshold: 1,
                change_threshold: 2,
            },
            proposed_at: f.members[0].endpoint().now(),
        },
        false,
    );
    let mut unsigned = change.clone();
    unsigned.signatures.clear();
    let waits = asked(a.call::<ops::ControllerChange>(&statement(&unsigned)).await);
    assert_eq!(
        asked(a.call::<ops::ControllerChange>(&statement(&unsigned)).await),
        waits
    );
    decision_says(
        &a,
        waits,
        "need 1 signatures to use the controller and 2 to change it at once",
    )
    .await;
    reported(
        b.call::<ops::ControllerChange>(&statement(&change)).await,
        Outcome::NotAdmitted,
    );
    reported(
        a.call::<ops::ControllerChange>(&statement(&change)).await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::ProposalGet>(&ProposalRequest { proposal: waits })
            .await,
        Outcome::NotFound,
    );
    let set = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest {
            principal: f.members[0].principal(),
        })
        .await,
    );
    assert_eq!(set.pending.len(), 1);
    let pending = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Controller(f.members[0].principal()),
            diagram: false,
        })
        .await,
    )
    .controller
    .unwrap();
    assert_eq!(pending.pending, set.pending);
    let own_veto = controller(
        &f,
        Body::Veto {
            change: change.digest().unwrap(),
        },
        false,
    );
    reported(
        a.call::<ops::ControllerVeto>(&statement(&own_veto)).await,
        Outcome::PolicyDenied,
    );
    let veto = controller(
        &f,
        Body::Veto {
            change: change.digest().unwrap(),
        },
        true,
    );
    let mut unsigned = veto.clone();
    unsigned.signatures.clear();
    assert_eq!(
        vec![asked(
            a.call::<ops::ControllerVeto>(&statement(&unsigned)).await
        )],
        set.pending
    );
    reported(
        a.call::<ops::ControllerVeto>(&statement(&veto)).await,
        Outcome::DurablyQueued,
    );
    assert!(
        api::completed(
            a.call::<ops::ControllerGet>(&PrincipalRequest {
                principal: f.members[0].principal()
            })
            .await
        )
        .pending
        .is_empty()
    );
    let explained = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Controller(f.members[0].principal()),
            diagram: true,
        })
        .await,
    )
    .controller
    .unwrap();
    assert!(explained.pending.is_empty());
    assert_eq!(explained.vetoes.len(), 1);
    assert_eq!(explained.vetoes[0].decode().unwrap(), veto);
    reported(
        a.call::<ops::ConsentLoosen>(&statement(&change)).await,
        Outcome::Malformed,
    );
    let revert = controller(
        &f,
        Body::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::SetThresholds {
                use_threshold: 2,
                change_threshold: 2,
            },
            proposed_at: f.members[0].endpoint().now(),
        },
        true,
    );
    let mut unsigned = revert.clone();
    unsigned.signatures.clear();
    let waits = asked(a.call::<ops::ControllerRevert>(&statement(&unsigned)).await);
    assert_eq!(
        asked(a.call::<ops::ControllerRevert>(&statement(&unsigned)).await),
        waits
    );
    decision_says(
        &a,
        waits,
        "need 2 signatures to use the controller and 2 to change it at once",
    )
    .await;
    reported(
        a.call::<ops::ControllerRevert>(&statement(&revert)).await,
        Outcome::DurablyQueued,
    );
    assert_eq!(
        f.members[0]
            .endpoint()
            .controller_set()
            .await
            .unwrap()
            .use_threshold(),
        2
    );
    reported(
        a.call::<ops::ControllerRevert>(&statement(&revert)).await,
        Outcome::PolicyDenied,
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_list_tracks_the_journaled_controller_set_instead_of_the_enrollment_snapshot() {
    use rtk_proto::{ControllerSetChange, ControllerStatementBody as Body};
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let principal = f.members[0].principal();
    let keys = |response: Response<Page<KeyView>>| api::completed(response).items;
    let request = PrincipalPageRequest {
        principal,
        cursor: None,
        limit: 10,
    };
    let before = keys(a.call::<ops::KeyList>(&request).await);
    let removed = before[0].key;
    let new_key = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(881),
        rtk_crypto::KeyClass::Controller,
    );
    let new_material = rtk_proto::KeyMaterial::ExternalEd25519(new_key.verifying_key());
    let new_id: ControllerKeyId = new_material.id().unwrap().into();
    let change = controller(
        &f,
        Body::ControllerChange {
            base_version: 1,
            proposed_at: f.members[0].endpoint().now(),
            change: ControllerSetChange::ReplaceKey {
                old: removed.into(),
                new: new_material,
            },
        },
        true,
    );
    // Both keys meet the change threshold: the journaled change is in force at once.
    reported(
        a.call::<ops::ControllerChange>(&statement(&change)).await,
        Outcome::DurablyQueued,
    );
    let after = keys(a.call::<ops::KeyList>(&request).await);
    assert_eq!(after.len(), 2);
    assert!(after.iter().any(|key| key.key == new_id));
    assert!(!after.iter().any(|key| key.key == removed));
    a.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_controller_mutations_require_signed_controller_authority() {
    use rtk_proto::ControllerStatementBody as Body;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let thread = f.members[0]
        .endpoint()
        .space_info(f.space)
        .await
        .unwrap()
        .main_thread;
    let id = f.members[0]
        .endpoint()
        .send(rtk_sdk::Compose::new(
            f.space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "governed derivative".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    let seq = f.members[0]
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, support::WAIT)
        .await
        .unwrap();
    let target = f.members[0]
        .endpoint()
        .history(f.space)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message.seq == seq)
        .unwrap()
        .message;
    let old = f.members[0]
        .endpoint()
        .consent_manifest(f.members[0].principal())
        .await
        .unwrap()
        .unwrap()
        .statement;
    let replacement = rtk_proto::ConsentManifest {
        version: 2,
        base_version: Some(1),
        ..old.clone()
    };
    let loosen = controller(&f, Body::ConsentLoosen(replacement.clone()), true);
    let mut unsigned = loosen.clone();
    unsigned.signatures.clear();
    let waits = asked(a.call::<ops::ConsentLoosen>(&statement(&unsigned)).await);
    assert_eq!(
        asked(a.call::<ops::ConsentLoosen>(&statement(&unsigned)).await),
        waits
    );
    decision_says(&a, waits, "Loosen").await;
    reported(
        b.call::<ops::ConsentLoosen>(&statement(&loosen)).await,
        Outcome::NotAdmitted,
    );
    reported(
        a.call::<ops::ConsentLoosen>(&statement(&loosen)).await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::ProposalGet>(&ProposalRequest { proposal: waits })
            .await,
        Outcome::NotFound,
    );
    // An exact retry returns the journaled decision. A distinct signed change based
    // on version one still loses the compare-and-set.
    reported(
        a.call::<ops::ConsentLoosen>(&statement(&loosen)).await,
        Outcome::DurablyQueued,
    );
    let stale = controller(&f, Body::ConsentLoosen(replacement), true);
    reported(
        a.call::<ops::ConsentLoosen>(&statement(&stale)).await,
        Outcome::CasConflict,
    );
    let replace = controller(
        &f,
        Body::ConsentReplace(rtk_proto::ConsentManifest {
            version: 3,
            base_version: Some(2),
            ..old
        }),
        true,
    );
    let mut unsigned = replace.clone();
    unsigned.signatures.clear();
    let waits = asked(a.call::<ops::ConsentReplace>(&statement(&unsigned)).await);
    assert_eq!(
        asked(a.call::<ops::ConsentReplace>(&statement(&unsigned)).await),
        waits
    );
    decision_says(&a, waits, "Replace").await;
    reported(
        a.call::<ops::ConsentReplace>(&statement(&replace)).await,
        Outcome::DurablyQueued,
    );
    let opt = controller(
        &f,
        Body::BridgeOptIn {
            target: rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes(
                [91; 16],
            )),
            space: Some(f.space),
            expiry: f.members[0]
                .endpoint()
                .now()
                .saturating_add(DurationMs::from_days(1)),
        },
        true,
    );
    // §25 F3: an agent's opt-in names one attachment and ends within 30 days, however many of its
    // controllers sign.
    let attachment =
        rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes([91; 16]));
    let whole = rtk_proto::BridgeTarget::Platform {
        platform: "telegram".into(),
        operator: "somebody".into(),
    };
    for (target, days) in [(attachment, 31), (whole, 1)] {
        let now = f.members[0].endpoint().now();
        let wide = Body::BridgeOptIn {
            target,
            space: Some(f.space),
            expiry: now.saturating_add(DurationMs::from_days(days)),
        };
        reported(
            a.call::<ops::ConsentBridgeOptIn>(&statement(&controller(&f, wide, true)))
                .await,
            Outcome::PolicyDenied,
        );
    }
    let mut unsigned = opt.clone();
    unsigned.signatures.clear();
    let waits = asked(
        a.call::<ops::ConsentBridgeOptIn>(&statement(&unsigned))
            .await,
    );
    assert_eq!(
        asked(
            a.call::<ops::ConsentBridgeOptIn>(&statement(&unsigned))
                .await
        ),
        waits
    );
    decision_says(&a, waits, "bridge").await;
    // The same as typed data, from somebody who has no signed artifact at hand.
    let typed: ControllerStatementRequest = serde_json::from_value(serde_json::json!({
        "statement": {
            "principal": f.members[0].principal(),
            "body": opt.statement.body.opened(),
        },
    }))
    .unwrap();
    assert_eq!(
        asked(a.call::<ops::ConsentBridgeOptIn>(&typed).await),
        waits
    );
    reported(
        a.call::<ops::ConsentBridgeOptIn>(&statement(&opt)).await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::ProposalGet>(&ProposalRequest { proposal: waits })
            .await,
        Outcome::NotFound,
    );
    assert_eq!(
        f.members[0]
            .endpoint()
            .consent_manifest(f.members[0].principal())
            .await
            .unwrap()
            .unwrap()
            .statement
            .version,
        4
    );
    let relax = controller(
        &f,
        Body::DerivativeRelax {
            target,
            policy: Default::default(),
        },
        true,
    );
    let mut unsigned = relax.clone();
    unsigned.signatures.clear();
    let waits = asked(
        a.call::<ops::ConsentDerivativeRelax>(&statement(&unsigned))
            .await,
    );
    assert_eq!(
        asked(
            a.call::<ops::ConsentDerivativeRelax>(&statement(&unsigned))
                .await
        ),
        waits
    );
    decision_says(&a, waits, "message").await;
    reported(
        a.call::<ops::ConsentDerivativeRelax>(&statement(&relax))
            .await,
        Outcome::DurablyQueued,
    );
    let answer = controller(
        &f,
        Body::AskAnswer {
            proposal: rtk_types::ProposalId::from_bytes([92; 16]),
            answer: rtk_proto::AskAnswer::Deny,
        },
        true,
    );
    let mut unsigned = answer.clone();
    unsigned.signatures.clear();
    reported(
        a.call::<ops::ConsentAnswer>(&statement(&unsigned)).await,
        Outcome::NotFound,
    );
    reported(
        a.call::<ops::ConsentAnswer>(&statement(&answer)).await,
        Outcome::NotFound,
    );
    reported(
        a.call::<ops::ConsentNarrow>(&ConsentNarrowRequest {
            base_version: 4,
            changes: vec![ConsentNarrowChange::ChangeDecision {
                rule: 1,
                decision: NarrowDecision::Ask,
            }],
        })
        .await,
        Outcome::DurablyQueued,
    );
    let space = f.members[2]
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let invitation = f.members[2]
        .endpoint()
        .invite(space, f.members[0].principal())
        .await
        .unwrap();
    assert!(matches!(
        f.members[0]
            .endpoint()
            .consider_invitation(invitation)
            .await
            .unwrap(),
        rtk_sdk::JoinDecision::Held { .. }
    ));
    let proposal = f.members[0]
        .endpoint()
        .airlock()
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.space == space)
        .unwrap()
        .proposal;
    let answer = controller(
        &f,
        Body::AskAnswer {
            proposal,
            answer: rtk_proto::AskAnswer::Deny,
        },
        true,
    );
    reported(
        a.call::<ops::ConsentAnswer>(&statement(&answer)).await,
        Outcome::DurablyQueued,
    );
    assert!(
        !f.members[0]
            .endpoint()
            .airlock()
            .await
            .unwrap()
            .iter()
            .any(|item| item.space == space)
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

/// Whether `bytes` name `who` anywhere.
fn names(bytes: &[u8], who: rtk_types::PrincipalId) -> bool {
    let name = rtk_codec::to_vec(&who).unwrap();
    bytes.windows(name.len()).any(|part| part == name)
}

/// §12.9: the manifest stays with the person. Bob is blocked and shares a space with whoever blocked
/// him. When the controllers lift the block of somebody else, neither the journal that the server
/// gives him nor what his own program keeps of it says whom they still refuse, or whom they did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_member_does_not_read_in_the_journal_whom_a_person_refuses() {
    use rtk_proto::{AuthorityEvent, ControllerStatementBody as Body};
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (alice, bob) = (f.members[0].principal(), f.members[1].principal());
    let carol = rtk_types::PrincipalId::from_bytes([0xc4; 16]);
    let refuses = |who| {
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Principal(who),
            rtk_proto::ConsentAction::Mention,
            rtk_proto::ConsentDecision::Deny,
            None,
            rtk_proto::ConsentScope::Global,
            None,
            false,
            None,
            None,
        )
        .unwrap()
    };
    let held = async || {
        let endpoint = f.members[0].endpoint();
        let held = endpoint.consent_manifest(alice).await.unwrap();
        held.unwrap().statement
    };
    let after = |held: rtk_proto::ConsentManifest| rtk_proto::ConsentManifest {
        base_version: Some(held.version),
        version: held.version + 1,
        ..held
    };
    let mut blocked = after(held().await);
    blocked.rules.extend([bob, carol].map(refuses));
    let endpoint = f.members[0].endpoint();
    endpoint.narrow_consent(blocked).await.unwrap();

    let mut lifted = after(held().await);
    lifted.rules.retain(|rule| *rule != refuses(carol));
    let lift = controller(&f, Body::ConsentReplace(lifted), true);
    reported(
        a.call::<ops::ConsentReplace>(&statement(&lift)).await,
        Outcome::DurablyQueued,
    );
    let rules = held().await.rules;
    assert!(rules.contains(&refuses(bob)) && !rules.contains(&refuses(carol)));
    // What the controllers change next stands behind it, and members have to follow that.
    let change = Body::ControllerChange {
        base_version: 1,
        change: rtk_proto::ControllerSetChange::SetThresholds {
            use_threshold: 2,
            change_threshold: 2,
        },
        proposed_at: endpoint.now(),
    };
    let change = statement(&controller(&f, change, true));
    reported(
        a.call::<ops::ControllerChange>(&change).await,
        Outcome::DurablyQueued,
    );

    let reader = f.members[1].sequencer().await.unwrap();
    let read = rtk_broker::wire::IdentityLogRead {
        principal: alice,
        after: 0,
        authority: None,
        space: Some(f.space),
        org: None,
    };
    let page: rtk_broker::wire::IdentityLog = reader.request(&read, support::WAIT).await.unwrap();
    let lifts = |event: &AuthorityEvent| matches!(event, AuthorityEvent::ControllerSetChange(_));
    assert!(page.entries.iter().any(|entry| lifts(&entry.event)));
    let served = rtk_codec::to_vec(&page).unwrap();
    f.members[1]
        .endpoint()
        .sync_member_identities(&reader)
        .await
        .unwrap();
    let kept = f.members[1].endpoint().identity_notices_of(alice).await;
    let kept = kept.unwrap();
    assert!(kept.iter().any(|notice| lifts(&notice.event)));
    let read = f.members[1].endpoint().identity_events(alice).await;
    let set = read.unwrap().controller_set.unwrap();
    assert_eq!((set.version(), set.use_threshold()), (2, 2));
    let kept = rtk_codec::to_vec(&kept).unwrap();
    for (what, bytes) in [("the server", &served), ("his own program", &kept)] {
        assert!(!names(bytes, bob), "{what} tells Bob that he is blocked");
        assert!(!names(bytes, carol), "{what} tells Bob of Carol");
    }
    a.close().await;
    f.close().await;
}

/// An approval shows in `join.list` until somebody came in by it, and a decline takes it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_is_taken_back_through_the_local_api() {
    let f = Fixture::community().await;
    f.publish_card().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    let join = JoinRequest {
        space: Some(f.space),
        link: None,
        note: "let me in".into(),
        accept_disclosure: false,
        introduction: None,
    };
    let request = api::completed(c.call::<ops::Join>(&join).await).request;
    let page = PageRequest {
        space: Some(f.space),
        cursor: None,
        limit: 10,
    };
    let approved = async || {
        let page = api::completed(a.call::<ops::JoinList>(&page).await);
        page.items.first().map(|item| item.approved)
    };
    until(async || approved().await == Some(false)).await;
    // The requester goes away and does not answer.
    c.close().await;
    for (approve, listed) in [(true, Some(true)), (false, None)] {
        reported(
            a.call::<ops::JoinApprove>(&JoinDecisionRequest {
                space: None,
                request,
                approve,
                proposal: None,
            })
            .await,
            Outcome::DurablyQueued,
        );
        assert_eq!(approved().await, listed);
    }
    a.close().await;
    f.close().await;
}

/// Into a host-confidential space `join.approve` first asks the approver to compare a short code
/// with the requester (§13.9 step 4, §21.2). Confirming that approves the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_into_a_host_confidential_space_is_approved_by_comparing_codes() {
    let f = Fixture::new().await;
    f.publish_card().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    let request = api::completed(
        c.call::<ops::Join>(&JoinRequest {
            space: Some(f.space),
            link: None,
            note: "let me in".into(),
            accept_disclosure: false,
            introduction: None,
        })
        .await,
    )
    .request;
    let waiting = async || {
        let requests = f.members[0].endpoint().join_requests(f.space).await;
        requests.unwrap().iter().any(|r| r.request == request)
    };
    until(&waiting).await;
    let approve = JoinDecisionRequest {
        space: None,
        request,
        approve: true,
        proposal: None,
    };
    reported(
        a.call::<ops::JoinApprove>(&approve).await,
        Outcome::CeremonyRequired,
    );
    let get = JoinGetRequest { request };
    let asked = api::completed(a.call::<ops::JoinGet>(&get).await);
    let own = api::completed(c.call::<ops::JoinGet>(&get).await);
    assert_eq!(asked.comparison_code, own.comparison_code);
    let member = |index: usize| f.members[index].endpoint();
    let members = member(0).space_info(f.space).await.unwrap().members;
    assert!(!members.contains(&f.members[2].principal()));

    let proposal = asked.proposal.expect("a ceremony waits");
    let shown = member(0).proposal(proposal).await.unwrap();
    assert!(
        shown
            .text
            .contains(&own.comparison_code.expect("a code to compare"))
    );
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: shown.proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: shown.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: f.members[0].device(),
            confirmed_at: member(0).now(),
        },
        &f.devices[0],
    )
    .unwrap();
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            proposal,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
            secret_grants: vec![],
        })
        .await,
        Outcome::DurablyQueued,
    );
    // Every member checks the confirmation that came with the Add.
    for index in 0..3 {
        until(async || {
            member(index)
                .space_info(f.space)
                .await
                .is_ok_and(|info| info.members.contains(&f.members[2].principal()))
        })
        .await;
    }
    a.close().await;
    c.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_join_offer_notifies_the_requester() {
    let f = Fixture::community().await;
    f.publish_card().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    let request = api::completed(
        c.call::<ops::Join>(&JoinRequest {
            space: Some(f.space),
            note: "request with a malformed offer".into(),
            accept_disclosure: false,
            introduction: None,
            link: None,
        })
        .await,
    )
    .request;
    until(async || {
        f.members[0]
            .endpoint()
            .join_requests(f.space)
            .await
            .unwrap()
            .iter()
            .any(|r| r.request == request)
    })
    .await;
    c.close().await;
    reported(
        a.call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request,
            approve: true,
            proposal: None,
        })
        .await,
        Outcome::DurablyQueued,
    );
    let client = f.members[2].sequencer().await.unwrap();
    let bytes = tokio::time::timeout(support::WAIT, async {
        loop {
            if let Some(bytes) = client
                .join_request(f.space, request, vec![], None, None, support::WAIT)
                .await
                .unwrap()
            {
                break bytes;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let rtk_sdk::JoinHandoff::Invitation(invitation, _) = rtk_codec::from_slice(&bytes).unwrap()
    else {
        panic!("approval invitation")
    };
    let rtk_sdk::JoinHandoff::Offer(mut offer) = f.members[2]
        .endpoint()
        .answer_join_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("requester consent")
    };
    // This is not an MLS KeyPackage. The broker transports opaque bytes; the approver must
    // reject them and durably send the public not-admitted result to the waiting requester.
    offer.key_package = vec![0];
    client
        .join_request(
            f.space,
            request,
            vec![],
            Some(rtk_codec::to_vec(&rtk_sdk::JoinHandoff::Offer(offer)).unwrap()),
            Some(f.members[0].principal()),
            support::WAIT,
        )
        .await
        .unwrap();
    drop(client);
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    until(async || matches!(c.call::<ops::RequestGet>(&RequestRef { space: f.space, request }).await.reply, Reply::Completed { result } if result.status.outcome == Some(Outcome::NotAdmitted))).await;
    // The approver marks the exchange failed once the broker has taken the decline for the
    // requester, so the requester can see the result first: wait for the approver's own record.
    until(async || {
        f.members[0]
            .endpoint()
            .join_progress(request)
            .await
            .unwrap()
            .is_some_and(|progress| progress.status != rtk_sdk::JoinStatus::Pending)
    })
    .await;
    let progress = f.members[0]
        .endpoint()
        .join_progress(request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        progress.status,
        rtk_sdk::JoinStatus::Failed(Outcome::Malformed)
    );
    assert!(
        f.members[0]
            .endpoint()
            .join_requests(f.space)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        !f.members[0]
            .endpoint()
            .space_info(f.space)
            .await
            .unwrap()
            .members
            .contains(&f.members[2].principal())
    );
    for viewer in [&a, &c] {
        let result = api::completed(
            viewer
                .call::<ops::Explain>(&ExplainRequest {
                    target: ExplainTarget::JoinRequest(request),
                    diagram: false,
                })
                .await,
        );
        assert_eq!(
            result.detail.unwrap()["join-request"]["status"],
            "not-admitted"
        );
    }
    a.close().await;
    c.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_and_decline_are_sealed_guarded_and_resume_after_restart() {
    let f = Fixture::community().await;
    f.publish_card().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    let join = JoinRequest {
        space: Some(f.space),
        note: "untrusted sealed note".into(),
        accept_disclosure: false,
        introduction: None,
        link: None,
    };
    let first = api::completed(c.call::<ops::Join>(&join).await);
    assert_eq!(first.state, RequestStateView::Submitted);
    reported(
        c.call::<ops::RequestGet>(&RequestRef {
            space: rtk_types::SpaceId::from_bytes([93; 16]),
            request: first.request,
        })
        .await,
        Outcome::NotFound,
    );
    until(async || {
        !f.members[0]
            .endpoint()
            .join_requests(f.space)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    for viewer in [&a, &c] {
        let result = api::completed(
            viewer
                .call::<ops::Explain>(&ExplainRequest {
                    target: ExplainTarget::JoinRequest(first.request),
                    diagram: true,
                })
                .await,
        );
        assert_eq!(
            result.detail.as_ref().unwrap()["join-request"]["status"],
            "pending"
        );
        assert!(!serde_json::to_string(&result).unwrap().contains(&join.note));
    }
    reported(
        b.call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request: first.request,
            approve: false,
            proposal: None,
        })
        .await,
        Outcome::NotFound,
    );
    reported(
        a.call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request: first.request,
            approve: false,
            proposal: None,
        })
        .await,
        Outcome::DurablyQueued,
    );
    // The queued decision reaches requester and inviter through independent async paths.
    until(async || {
        for viewer in [&a, &c] {
            if !matches!(viewer.call::<ops::RequestGet>(&RequestRef { space: f.space, request: first.request }).await.reply, Reply::Completed { result } if result.status.outcome == Some(Outcome::NotAdmitted)) {
                return false;
            }
        }
        true
    }).await;
    for viewer in [&a, &c] {
        let result = api::completed(
            viewer
                .call::<ops::Explain>(&ExplainRequest {
                    target: ExplainTarget::JoinRequest(first.request),
                    diagram: true,
                })
                .await,
        );
        assert_eq!(
            result.detail.unwrap()["join-request"]["status"],
            "not-admitted"
        );
    }
    assert!(
        f.members[0]
            .endpoint()
            .join_requests(f.space)
            .await
            .unwrap()
            .is_empty()
    );
    reported(
        a.call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request: first.request,
            approve: true,
            proposal: None,
        })
        .await,
        Outcome::NotFound,
    );
    let second = api::completed(c.call::<ops::Join>(&join).await);
    until(async || {
        f.members[0]
            .endpoint()
            .join_requests(f.space)
            .await
            .unwrap()
            .iter()
            .any(|r| r.request == second.request)
    })
    .await;
    reported(
        a.call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request: second.request,
            approve: true,
            proposal: None,
        })
        .await,
        Outcome::DurablyQueued,
    );
    a.close().await;
    b.close().await;
    c.close().await;
    // Reopen the actual daemon endpoint files and create fresh Unix API servers. No old loop
    // owns the exchange after the dispatch contexts and sessions below are released.
    let mut f = f;
    f.members.clear();
    for (member_index, dir) in f.dirs.iter().enumerate() {
        // BrokerClient's task set aborts on drop. Wait for those task destructors to release
        // the exclusive keystore lock before testing startup; never bypass the lock.
        tokio::time::timeout(support::WAIT, async {
            let key_dir = dir.path().join("endpoint");
            let machine = rtk_crypto::MachineId::detect().unwrap();
            let key = rtk_crypto::MachineKey::load_or_create(&key_dir.join("machine.key")).unwrap();
            loop {
                match rtk_crypto::FileKeyStore::open(
                    &key_dir.join("keys.rce"),
                    rtk_crypto::Unlock::MachineKey(&key),
                    &machine,
                ) {
                    Ok(store) => {
                        drop(store);
                        break;
                    }
                    Err(rtk_crypto::KeyStoreError::InUse) => tokio::task::yield_now().await,
                    Err(error) => panic!("endpoint keystore after shutdown: {error}"),
                }
            }
        })
        .await
        .expect("old broker tasks must release the endpoint keystore");
        let runtime = std::sync::Arc::new(
            rtkd_core::endpoint::EndpointRuntime::open(dir.path())
                .await
                .unwrap(),
        );
        runtime
            .start_remote_broker(&f.address)
            .await
            .unwrap_or_else(|error| panic!("reopen member {member_index}: {error:?}"));
        support::synchronize(
            runtime.endpoint(),
            &f.broker_signer,
            &f.feeds,
            &f.dirs[0].path().join("broker/evidence.db"),
        )
        .await;
        f.members.push(runtime);
    }
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    // The retry resumes the persisted approval; it neither mints a new invitation nor
    // requires the broker to go backwards to AwaitApproval.
    let _ = a
        .call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request: second.request,
            approve: true,
            proposal: None,
        })
        .await;
    let admitted = tokio::time::timeout(support::WAIT, async {
        loop {
            let progress = api::completed(
                c.call::<ops::RequestGet>(&RequestRef {
                    space: f.space,
                    request: second.request,
                })
                .await,
            )
            .status;
            assert!(
                progress.outcome.is_none(),
                "join validation failed: {progress:?}"
            );
            if progress.accepted {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        admitted.is_ok(),
        "join stalled: requester={:?}, approver={:?}",
        f.members[2]
            .endpoint()
            .join_progress(second.request)
            .await
            .unwrap(),
        f.members[0]
            .endpoint()
            .join_progress(second.request)
            .await
            .unwrap(),
    );
    assert!(
        f.members[2]
            .endpoint()
            .space_info(f.space)
            .await
            .unwrap()
            .members
            .contains(&f.members[2].principal())
    );
    until(async || {
        f.members[0]
            .endpoint()
            .join_progress(second.request)
            .await
            .unwrap()
            .is_some_and(|progress| progress.status == rtk_sdk::JoinStatus::Admitted)
    })
    .await;
    for viewer in [&a, &c] {
        let result = api::completed(
            viewer
                .call::<ops::Explain>(&ExplainRequest {
                    target: ExplainTarget::JoinRequest(second.request),
                    diagram: true,
                })
                .await,
        );
        assert_eq!(result.detail.unwrap()["join-request"]["status"], "admitted");
        let declined = api::completed(
            viewer
                .call::<ops::Explain>(&ExplainRequest {
                    target: ExplainTarget::JoinRequest(first.request),
                    diagram: false,
                })
                .await,
        );
        assert_eq!(
            declined.detail.unwrap()["join-request"]["status"],
            "not-admitted"
        );
    }
    a.close().await;
    c.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_external_key_bindings_and_controller_suspect_ranges_use_retained_records() {
    use rtk_proto::{ControllerSetChange, ControllerStatementBody as Body};
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let principal = f.members[0].principal();
    let signer =
        rtk_crypto::SigningKey::generate(&mut rand_core::OsRng, rtk_crypto::KeyClass::Controller);
    let material = rtk_proto::KeyMaterial::ExternalEd25519(signer.verifying_key());
    let key = material.id().unwrap();
    let now = f.members[0].endpoint().now();
    let binding = rtk_proto::RoleBinding {
        role: rtk_proto::BindingRole::Controller,
        key: material.clone(),
        validity_start: now,
        expiry: now.saturating_add(DurationMs::from_hours(1)),
        status_sources: vec!["https://example.org/key-status".into()],
    };
    let statement = controller(&f, Body::RoleBinding(binding.clone()), true);
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        binding.expiry,
        &f.working,
        &signer,
        None,
    )
    .unwrap();
    let client = f.members[0].sequencer().await.unwrap();
    f.members[0]
        .endpoint()
        .bind_external_key(&client, statement, attestation.evidence(None, None))
        .await
        .unwrap();
    let change = controller(
        &f,
        Body::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::AddKey(material),
            proposed_at: now,
        },
        true,
    );
    f.members[0]
        .endpoint()
        .submit_controller_statement(&client, change)
        .await
        .unwrap();
    let response = a
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Key(key.into()),
            diagram: true,
        })
        .await;
    let Reply::Reported {
        outcome: Outcome::PolicyInputStale,
        result: Some(result),
        reason: Some(reason),
        ..
    } = response.reply
    else {
        panic!("missing fresh external status must be explicit: {response:?}");
    };
    assert!(reason.contains("KT role evidence"));
    let observed = result.key.unwrap();
    assert_eq!(observed.bindings.len(), 1);
    assert_eq!(observed.bindings[0].decode().unwrap(), binding);
    assert!(!observed.revoked);
    let page = api::completed(
        a.call::<ops::KeyList>(&PrincipalPageRequest {
            principal,
            cursor: None,
            limit: 10,
        })
        .await,
    );
    let listed = page
        .items
        .iter()
        .find(|item| item.key == observed.key)
        .unwrap();
    for card in [&observed, listed] {
        let json = serde_json::to_value(card).unwrap();
        let pairs = json["attestations"].as_array().unwrap();
        assert_eq!(pairs.len(), 1);
        let pair = &pairs[0];
        assert_eq!(pair["purpose"], "controller");
        assert!(
            pair["controller_to_key"]
                .as_str()
                .unwrap()
                .contains(&principal.to_string())
        );
        assert!(
            pair["key_to_principal"]
                .as_str()
                .unwrap()
                .contains(&principal.to_string())
        );
        assert_eq!(
            pair["expiry"],
            serde_json::to_value(binding.expiry).unwrap()
        );
        assert_eq!(
            json["external_status_warning"],
            "external-status-stale: An external revocation could be unseen."
        );
    }
    let revocation = rtk_identity::RevocationRecord {
        id: rtk_proto::RevocationId::from_bytes([108; 16]),
        target: rtk_proto::RevocationTarget::ExternalBinding { principal, key },
        sequenced_at: f.members[0].endpoint().now(),
        compromised_since: Some(now),
        journal_position: None,
    };
    let ack = f.members[0]
        .endpoint()
        .publish_device_revocation(&f.members[0].sequencer().await.unwrap(), &revocation)
        .await
        .unwrap();
    let result = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Controller(principal),
            diagram: true,
        })
        .await,
    )
    .controller
    .unwrap();
    assert_eq!(
        result.suspect_ranges,
        vec![SuspectRange {
            key: key.into(),
            start: now,
            end: Some(revocation.sequenced_at)
        }]
    );
    let response = a
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Key(key.into()),
            diagram: false,
        })
        .await;
    let result = match response.reply {
        Reply::Completed { result }
        | Reply::Reported {
            outcome: Outcome::PolicyInputStale,
            result: Some(result),
            ..
        } => result,
        other => panic!("revoked key metadata must remain visible: {other:?}"),
    };
    let head = result.authority.last().unwrap().decode().unwrap();
    assert_eq!(head.position, ack.position);
    assert_eq!(result.generation, Some(head.generation));
    assert!(result.key.as_ref().unwrap().revoked);
    let detail = result.detail.unwrap();
    assert_eq!(detail["role_binding_evidence"], "unreviewed");
    assert!(
        detail["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |property| property["name"] == "role binding live at a fresh KT head"
                    && property["assurance"] == "unavailable"
                    && property["holds"] == false
            )
    );
    a.close().await;
    f.close().await;
}

/// PRD §11.8: a `defect-report` routes to the owner role. The sender names no recipient.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_defect_report_goes_to_whoever_holds_the_owner_role() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let report = |key: u8, observed: &str| DefectReportRequest {
        space: f.space,
        thread: None,
        target: "release build".into(),
        steps: vec!["cargo build --release".into()],
        observed: observed.into(),
        expected: "it links".into(),
        severity: rtk_proto::Severity::Critical,
        fingerprint: None,
        idempotency_key: rtk_types::RequestId::from_bytes([key; 16]),
    };
    reported(
        b.call::<ops::DefectReport>(&DefectReportRequest {
            observed: "  ".into(),
            ..report(1, "")
        })
        .await,
        Outcome::Malformed,
    );
    // Nobody published an owner role: the space's creator holds the owner's rights.
    let first = report(2, "undefined symbol");
    for _ in 0..2 {
        // A repeated call is one report.
        let sent = b.call::<ops::DefectReport>(&first).await;
        assert!(
            matches!(
                sent.reply,
                Reply::Completed { .. }
                    | Reply::Reported {
                        outcome: Outcome::DurablyQueued,
                        ..
                    }
            ),
            "{sent:?}"
        );
    }
    let received = async |member: usize| {
        let mut found = Vec::new();
        let endpoint = f.members[member].endpoint();
        for entry in endpoint.history(f.space).await.unwrap() {
            if entry.kind != rtk_types::Kind::DefectReport
                || endpoint.inbox_entry(entry.message).await.unwrap().is_none()
            {
                continue;
            }
            let trace = endpoint.message_trace(entry.message).await.unwrap();
            let rtk_proto::Payload::DefectReport(report) = endpoint
                .visible_message(entry.message)
                .await
                .unwrap()
                .payload
            else {
                panic!("defect report payload")
            };
            found.push((report, trace.requested));
        }
        found
    };
    until(async || !received(0).await.is_empty()).await;
    let at_creator = received(0).await;
    assert_eq!(at_creator.len(), 1);
    let (got, wake) = &at_creator[0];
    assert_eq!(got.observed, "undefined symbol");
    assert_eq!(got.severity, rtk_proto::Severity::Critical);
    assert!(!got.fingerprint.is_empty());
    assert_eq!(*wake, rtk_types::WakeLevel::Normal);

    // Once the role names somebody else, the next report goes there.
    reported(
        a.call::<ops::RoleCreate>(&RoleWriteRequest {
            role: "owner".into(),
            holders: vec![f.members[1].principal()],
            ..role(f.space, 0, "send")
        })
        .await,
        Outcome::DurablyQueued,
    );
    let owner = RoleRequest {
        space: f.space,
        role: "owner".into(),
    };
    until(async || {
        matches!(
            a.call::<ops::RoleGet>(&owner).await.reply,
            Reply::Completed { .. }
        )
    })
    .await;
    a.call::<ops::DefectReport>(&report(3, "cannot find -lssl"))
        .await;
    until(async || !received(1).await.is_empty()).await;
    assert_eq!(received(1).await[0].0.observed, "cannot find -lssl");
    assert_eq!(received(0).await.len(), 1);
    a.close().await;
    b.close().await;
}

/// PRD §20: "each answer below is available as a typed result through the CLI and the local
/// API". The answers about a shared space, each read from the state the two members made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn security_questions_about_a_shared_space_are_answered_from_its_state() {
    use rtk_labels::TypedAnswer;
    use rtk_labels::ux::*;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let ask = async |question: SecurityQuestion| {
        api::completed(a.call::<ops::SecurityAnswer>(&question).await)
    };
    let space = f.space;
    let (alice, bob) = (&f.members[0], &f.members[1]);

    let origin = ask(SecurityQuestion::DeviceOrigin {
        device: bob.device(),
    })
    .await;
    assert_eq!(origin.text(), "new principal");
    assert!(matches!(
        origin.answer(),
        TypedAnswer::Membership(answer)
            if answer.principal == bob.principal() && answer.device == bob.device()
    ));
    reported(
        a.call::<ops::SecurityAnswer>(&SecurityQuestion::DeviceOrigin {
            device: rtk_types::DeviceId::from_bytes([9; 16]),
        })
        .await,
        Outcome::NotFound,
    );

    let TypedAnswer::Conversation(conversation) = ask(SecurityQuestion::TwoPerson { space })
        .await
        .answer()
        .clone()
    else {
        panic!("UX-4")
    };
    assert_eq!(
        conversation,
        ConversationAnswer::Group { members: 2 },
        "two members are not a conversation locked to two people"
    );

    let readers = ask(SecurityQuestion::Readers { space }).await;
    let TypedAnswer::Confidentiality(answer) = readers.answer() else {
        panic!("UX-3")
    };
    let mut roster: Vec<_> = answer.roster.iter().map(|entry| entry.principal).collect();
    roster.sort();
    let mut members = vec![alice.principal(), bob.principal()];
    members.sort();
    assert_eq!(roster, members);
    assert!(
        readers
            .not_established()
            .iter()
            .any(|gap| gap.contains("no current declaration")),
        "a member that declared nothing is a gap, not a reassurance: {readers:?}"
    );

    assert!(matches!(
        ask(SecurityQuestion::Visibility { space: Some(space) })
            .await
            .answer(),
        TypedAnswer::Visibility(Visibility::Private)
    ));

    let verification = ask(SecurityQuestion::Verification { space }).await;
    assert!(matches!(
        verification.answer(),
        TypedAnswer::Verification(VerificationAnswer {
            state: VerificationState::Missing,
            sending_stopped: false,
            ..
        })
    ));

    let consent = ask(SecurityQuestion::Consent {}).await;
    let TypedAnswer::Consent(answer) = consent.answer() else {
        panic!("UX-9")
    };
    assert_eq!(answer.manifest_version, Some(1));
    assert!(!answer.rules.is_empty());
    assert!(
        answer
            .rules
            .iter()
            .filter(|rule| rule.decision == "allow")
            .all(|rule| rule.older_than_30_days == Some(true) && rule.expiry.is_some())
    );

    let loss = ask(SecurityQuestion::RecoveryLoss {}).await;
    let TypedAnswer::Loss(answer) = loss.answer() else {
        panic!("UX-16")
    };
    assert_eq!(answer.live_devices, [alice.device()]);
    assert!(
        answer.lost[0].contains("reissued — no continuity"),
        "{answer:?}"
    );
    assert!(
        answer
            .lost
            .iter()
            .any(|line| line.contains("1 other space"))
    );

    let guarantee = ask(SecurityQuestion::Guarantee {
        space,
        guarantee: None,
    })
    .await;
    let TypedAnswer::Guarantee(answer) = guarantee.answer() else {
        panic!("UX-18")
    };
    let ids: std::collections::BTreeSet<_> = answer
        .guarantees
        .iter()
        .map(|line| line.id.as_str())
        .collect();
    assert_eq!(ids.len(), answer.guarantees.len());
    assert_eq!(
        ids,
        rtk_labels::guarantees::catalog()
            .map(|entry| entry.id)
            .collect()
    );
    for id in ["burn-and-expiry", "burn-receipts", "burn-key-erasure"] {
        assert!(ids.contains(id), "{id}");
    }
    let effects = answer
        .guarantees
        .iter()
        .find(|line| line.id == "effects")
        .unwrap();
    for text in [&*effects.statement, guarantee.text()] {
        for label in [
            "E1",
            "E2",
            "enforced-conditional",
            "key-retention window",
            "E3",
        ] {
            assert!(text.contains(label), "{text}");
        }
    }
    assert!(
        effects.conditions.iter().any(|(condition, holds)| condition
            .contains("external system honors")
            && holds.is_none())
    );
    assert_ne!(effects.in_force, Some(true));
    let authenticity = answer
        .guarantees
        .iter()
        .find(|line| line.id == "authenticity")
        .unwrap();
    assert_eq!(
        authenticity.conditions["the device signing key remains uncompromised"],
        None
    );
    assert_eq!(authenticity.in_force, None);
    assert!(
        answer
            .guarantees
            .iter()
            .all(|line| line.in_force != Some(true) || line.unchecked.is_empty())
    );
    reported(
        a.call::<ops::SecurityAnswer>(&SecurityQuestion::Guarantee {
            space,
            guarantee: Some("absolute-safety".into()),
        })
        .await,
        Outcome::NotFound,
    );
    // Guarantee answers must use the same artifact validation as the evidence API.
    std::fs::write(f.dirs[0].path().join("evidence-manifest.json"), b"{}").unwrap();
    reported(
        a.call::<ops::SecurityAnswer>(&SecurityQuestion::Guarantee {
            space,
            guarantee: Some("authenticity".into()),
        })
        .await,
        Outcome::Malformed,
    );
    a.close().await;
}

async fn preflight_send(api: &api::Api, space: rtk_types::SpaceId) -> PreflightResult {
    preflight_mention(api, space, None, true).await
}

fn proposed_send(
    space: rtk_types::SpaceId,
    mentioned: Option<rtk_types::PrincipalId>,
) -> MessageSendRequest {
    MessageSendRequest {
        space,
        thread: None,
        text: "would you see this?".into(),
        idempotency_key: rtk_types::RequestId::from_bytes([61; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: mentioned
            .into_iter()
            .map(|principal| rtk_proto::Mention {
                target: rtk_proto::MentionTarget::Principal(principal),
                start: 6,
                end: 9,
            })
            .collect(),
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: rtk_types::WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    }
}

/// A conflicting retry must not spend the recipient's single attachment view (§8.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changed_retry_leaves_a_stored_attachment_view_for_its_recipient() {
    let f = Fixture::with_humans(2, &[1]).await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let mut source = proposed_send(f.space, None);
    source.burn = Some(MessageBurnChoice {
        request: None,
        triggers: vec![rtk_types::BurnTrigger::ViewOnce],
        hide_until_floor: false,
    });
    source.derivative_policy = Some(Default::default());
    source.attachments.push(AttachmentInput {
        expires_after: None,
        name: "one.txt".into(),
        media_type: "text/plain".into(),
        expires_at: None,
        source: AttachmentSource::Inline {
            data: b"once".to_vec(),
        },
    });
    let MessageSendResult::Accepted(sent) =
        api::completed(a.call::<ops::MessageSend>(&source).await)
    else {
        panic!("source was not accepted")
    };
    let message = sent.message;
    until(async || {
        f.members[1]
            .endpoint()
            .inbox_entry(message)
            .await
            .unwrap()
            .is_some()
    })
    .await;

    // The same key on the second device is independent. Bind it there to a plain send.
    let mut retry = proposed_send(f.space, None);
    let first = api::completed(b.call::<ops::MessageSend>(&retry).await);
    retry.attachments.push(AttachmentInput {
        expires_after: None,
        name: "copy.txt".into(),
        media_type: "text/plain".into(),
        expires_at: None,
        source: AttachmentSource::Stored { message, index: 0 },
    });
    reported(
        b.call::<ops::MessageSend>(&retry).await,
        Outcome::CasConflict,
    );
    // A fresh key reaches the real copy-source checks, beyond the retry gate.
    let mut copy = retry.clone();
    copy.idempotency_key = rtk_types::RequestId::from_bytes([62; 16]);
    let preview = PreflightRequest {
        action: PreflightAction::Send(copy),
        cached_only: true,
    };
    for _ in 0..100 {
        let report = api::completed(b.call::<ops::Preflight>(&preview).await);
        assert!(
            report
                .unknown
                .iter()
                .any(|s| s.contains("view authorization"))
        );
    }
    let read = AttachmentReadRequest {
        message,
        index: 0,
        offset: 0,
        length: 4,
    };
    let chunk = api::completed(b.call::<ops::AttachmentRead>(&read).await);
    assert_eq!(chunk.data, b"once");
    assert!(chunk.complete);
    assert!(matches!(
        b.call::<ops::AttachmentRead>(&read).await.reply,
        Reply::Reported { .. }
    ));
    retry.attachments.clear();
    assert_eq!(
        api::completed(b.call::<ops::MessageSend>(&retry).await),
        first
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

async fn preflight_mention(
    api: &api::Api,
    space: rtk_types::SpaceId,
    mentioned: Option<rtk_types::PrincipalId>,
    cached_only: bool,
) -> PreflightResult {
    preview_action(
        api,
        PreflightAction::Send(proposed_send(space, mentioned)),
        cached_only,
    )
    .await
}

async fn preview_action(
    api: &api::Api,
    action: PreflightAction,
    cached_only: bool,
) -> PreflightResult {
    let reply = api
        .call::<ops::Preflight>(&PreflightRequest {
            action,
            cached_only,
        })
        .await;
    match reply.reply {
        Reply::Completed { result } => result,
        Reply::Reported {
            result: Some(result),
            ..
        } => result,
        other => panic!("{other:?}"),
    }
}

/// §12.9, §21.5: members see how to reach a principal once it publishes that into the space, and
/// a preflight answers from it; about anybody who published nothing it says `unknown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preflight_answers_from_the_consent_a_member_published() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let bob = f.members[1].principal();
    let predicted = async || {
        let preview = preflight_send(&a, f.space).await;
        assert_eq!(
            preview.conditions["authenticity"]["the device signing key remains uncompromised"],
            None
        );
        assert_eq!(
            preview.conditions["direct-space-lock"]["the space remains a direct space"],
            Some(false)
        );
        preview
            .recipients
            .into_iter()
            .find(|recipient| recipient.principal == bob)
            .unwrap()
    };
    let before = predicted().await;
    assert_eq!(
        (before.reached, before.outcome),
        (Prediction::Unknown, Some(Outcome::Unknown))
    );
    api::completed(
        b.call::<ops::ConsentPublish>(&SpaceRequest { space: f.space })
            .await,
    );
    // No polling or explicit synchronization by the caller after the other member publishes.
    let refreshed = preflight_mention(&a, f.space, None, false).await;
    assert!(!refreshed.cached_only);
    let after = refreshed
        .recipients
        .iter()
        .find(|r| r.principal == bob)
        .unwrap();
    assert_eq!(after.reached, Prediction::Yes);
    assert_eq!(after.flagged, Prediction::No);
    let mention = preflight_mention(&a, f.space, Some(bob), true).await;
    assert_eq!(
        mention
            .recipients
            .iter()
            .find(|r| r.principal == bob)
            .unwrap()
            .flagged,
        Prediction::Yes
    );
    // Only the recipient's publication names this role.
    let alice = f.members[0].principal();
    reported(
        a.call::<ops::RoleCreate>(&RoleWriteRequest {
            holders: vec![alice],
            ..role(f.space, 0, "send")
        })
        .await,
        Outcome::DurablyQueued,
    );
    until(async || {
        f.members[0]
            .endpoint()
            .role_record(f.space, "worker".into())
            .await
            .is_ok()
    })
    .await;
    let version = f.members[1]
        .endpoint()
        .consent_manifest(bob)
        .await
        .unwrap()
        .map_or(0, |signed| signed.statement.version);
    reported(
        b.call::<ops::ConsentNarrow>(&ConsentNarrowRequest {
            base_version: version,
            changes: vec![ConsentNarrowChange::AddDeny {
                subject: rtk_proto::ConsentSubject::Role {
                    space: f.space,
                    role: "worker".into(),
                },
                action: rtk_proto::ConsentAction::Mention,
                scope: rtk_proto::ConsentScope::Global,
                bridge: None,
            }],
        })
        .await,
        Outcome::DurablyQueued,
    );
    api::completed(
        b.call::<ops::ConsentPublish>(&SpaceRequest { space: f.space })
            .await,
    );
    let narrowed = preflight_mention(&a, f.space, Some(bob), false).await;
    let recipient = narrowed
        .recipients
        .iter()
        .find(|r| r.principal == bob)
        .unwrap();
    assert_eq!(recipient.reached, Prediction::Yes);
    assert_eq!(recipient.flagged, Prediction::No);
    // The publisher learns nothing about the other member from its own publication.
    let other = preflight_send(&b, f.space)
        .await
        .recipients
        .into_iter()
        .find(|recipient| recipient.principal == f.members[0].principal())
        .unwrap();
    assert_eq!(other.reached, Prediction::Unknown);
    a.close().await;
    b.close().await;
}

/// `call:start` and `call:join` reach another member's effective authority through the local
/// API alone (PRD §6.14, §12.1–§12.3): a named role confers its rights on its holders, a scoped
/// grant counts only in its thread and until it is revoked, and an edit that removes the holder
/// is a tightening that applies at the next check. The role keeps its audited edit record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_rights_are_conferred_scoped_and_revoked_through_the_api() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let alice = f.members[0].principal();
    let bob = f.members[1].principal();
    let thread = f.members[0]
        .endpoint()
        .space_info(f.space)
        .await
        .unwrap()
        .main_thread;
    let ask = |operation: &str, thread: Option<rtk_types::ThreadId>| AuthorityRequest {
        space: f.space,
        principal: bob,
        operation: Some(operation.into()),
        thread,
    };
    let decision = async |api: &api::Api, request: &AuthorityRequest| {
        api::completed(api.call::<ops::AuthorityGet>(request).await)
            .decision
            .unwrap()
    };
    let start = decision(&b, &ask("call:start", None)).await;
    assert!(!start.allowed);
    assert_eq!(start.outcome, Some(Outcome::PolicyDenied));

    let caller = |generation: u64, holders: Vec<rtk_types::PrincipalId>| RoleWriteRequest {
        space: f.space,
        role: "caller".into(),
        if_generation: Generation(generation),
        rights: vec![rtk_policy::Right::new("call:start").unwrap()],
        constraints: vec![],
        holders,
        parents: vec![],
        expires: None,
        reason: "bob runs the stand-up calls".into(),
        stop: vec![],
    };
    reported(
        b.call::<ops::RoleCreate>(&caller(0, vec![bob])).await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::RoleCreate>(&caller(0, vec![bob])).await,
        Outcome::DurablyQueued,
    );
    until(async || decision(&b, &ask("call:start", None)).await.allowed).await;
    until(async || decision(&a, &ask("call:start", None)).await.allowed).await;
    let view = api::completed(b.call::<ops::AuthorityGet>(&ask("call:start", None)).await);
    assert!(
        view.rights
            .contains(&rtk_policy::Right::new("call:start").unwrap())
    );
    assert_eq!(
        view.roles,
        vec![HeldRoleView {
            role: "caller".into(),
            version: Generation(1)
        }]
    );

    // Alice holds `call:join` through her own role, and grants it to Bob for one thread.
    reported(
        a.call::<ops::RoleCreate>(&RoleWriteRequest {
            role: "host".into(),
            rights: vec![rtk_policy::Right::new("call:join").unwrap()],
            holders: vec![alice],
            reason: "alice hosts".into(),
            ..caller(0, vec![])
        })
        .await,
        Outcome::DurablyQueued,
    );
    let grant = GrantRequest {
        space: f.space,
        principal: bob,
        rights: vec![rtk_policy::Right::new("call:join").unwrap()],
        expiry: f.members[0]
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(30)),
        delegable: false,
        thread: Some(thread),
    };
    let granted = loop {
        match a.call::<ops::GrantIssue>(&grant).await.reply {
            Reply::Completed { result } => break result,
            // Her role takes effect at its sequenced position.
            _ => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
        }
    };
    until(async || decision(&b, &ask("call:join", Some(thread))).await.allowed).await;
    assert!(!decision(&b, &ask("call:join", None)).await.allowed);
    let listed = api::completed(b.call::<ops::GrantList>(&page(f.space)).await).items;
    assert_eq!(listed, vec![granted.clone()]);
    reported(
        a.call::<ops::GrantRevoke>(&GrantRevokeRequest {
            space: f.space,
            capability_ref: granted.capability_ref,
        })
        .await,
        Outcome::DurablyQueued,
    );
    until(async || !decision(&b, &ask("call:join", Some(thread))).await.allowed).await;

    // Removing Bob from the role is a tightening.
    reported(
        a.call::<ops::RoleEdit>(&caller(1, vec![])).await,
        Outcome::DurablyQueued,
    );
    until(async || !decision(&b, &ask("call:start", None)).await.allowed).await;
    let role = api::completed(
        b.call::<ops::RoleGet>(&RoleRequest {
            space: f.space,
            role: "caller".into(),
        })
        .await,
    );
    assert_eq!(role.version, Generation(2));
    let edit = role.edit.unwrap().decode().unwrap();
    assert_eq!(edit.editor, alice);
    assert_eq!(edit.removed_holders, [bob].into());
    assert_eq!(edit.reason, "bob runs the stand-up calls");
    assert_eq!(edit.kind(), rtk_policy::RoleEditKind::Tightening);
    a.close().await;
    b.close().await;
    f.close().await;
}

/// PRD §23.4 through the local API: a release signer's withdrawal applied at one daemon reaches
/// the other members of its spaces, and each refuses a space that requires the mechanism with
/// `capability-withdrawn:<id>`. A statement no release signer of the deployment signed withdraws
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_withdrawal_is_applied_spread_and_refused_through_the_api() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let release = &f
        .shared_keys
        .iter()
        .find(|(name, _)| *name == "daemon-release-signer")
        .unwrap()
        .1;
    let locator: rtk_types::CapabilityId = "locator".parse().unwrap();
    let withdrawal = |key: &rtk_crypto::SigningKey, capability: &rtk_types::CapabilityId| {
        CapabilityWithdrawRequest {
            statement: Rce::new(
                &rtk_proto::Signed::sign(
                    rtk_policy::CapabilityWithdrawal {
                        capability: capability.clone(),
                        withdrawn_at: f.members[0].endpoint().now(),
                        reason: "found broken".into(),
                    },
                    key,
                )
                .unwrap(),
            )
            .unwrap(),
        }
    };
    let stranger = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(8801),
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    reported(
        a.call::<ops::CapabilityWithdraw>(&withdrawal(&stranger, &locator))
            .await,
        Outcome::PolicyDenied,
    );
    // This space does not require locator. Only a message carrying one needs it.
    let native = f.members[0]
        .endpoint()
        .create_space_locator(f.space)
        .await
        .unwrap();
    let mut send = proposed_send(f.space, None);
    send.refs
        .push(Rce::new(&rtk_sdk::parse_locator(&native).unwrap()).unwrap());
    let preview = |send: &MessageSendRequest| PreflightRequest {
        action: PreflightAction::Send(send.clone()),
        cached_only: true,
    };
    api::completed(a.call::<ops::Preflight>(&preview(&send)).await);
    let applied = api::completed(
        a.call::<ops::CapabilityWithdraw>(&withdrawal(release, &locator))
            .await,
    );
    assert_eq!(applied.capability, locator);
    assert!(applied.newly_withdrawn);
    assert!(
        !api::completed(
            a.call::<ops::CapabilityWithdraw>(&withdrawal(release, &locator))
                .await
        )
        .newly_withdrawn
    );
    let withdrawn = Outcome::CapabilityWithdrawn {
        id: locator.clone(),
    };
    reported(
        a.call::<ops::Preflight>(&preview(&send)).await,
        withdrawn.clone(),
    );
    reported(a.call::<ops::MessageSend>(&send).await, withdrawn);
    send.refs.clear();
    api::completed(a.call::<ops::Preflight>(&preview(&send)).await);
    assert!(matches!(
        a.call::<ops::MessageSend>(&send).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
    ));
    send.text.push('!');
    reported(
        a.call::<ops::Preflight>(&preview(&send)).await,
        Outcome::CasConflict,
    );
    reported(
        a.call::<ops::MessageSend>(&send).await,
        Outcome::CasConflict,
    );
    let requiring: SpaceCreateRequest = serde_json::from_value(serde_json::json!({
        "name": "requires a withdrawn mechanism",
        "template": "template.team",
        "confidentiality": "sealed",
        "discoverability": "private",
        "required_capabilities": [locator.clone()],
        "retention": null,
        "policy": null,
        "profile": "standard",
        "history_policy": "none",
        "archive_custodians": [],
        "witnesses": null,
        "kt_max_staleness": null
    }))
    .unwrap();
    reported(
        a.call::<ops::SpaceCreate>(&requiring).await,
        Outcome::CapabilityWithdrawn {
            id: locator.clone(),
        },
    );
    // Bob's daemon learns it from the space they share.
    until(async || {
        matches!(
            b.call::<ops::SpaceCreate>(&requiring).await.reply,
            Reply::Reported {
                outcome: Outcome::CapabilityWithdrawn { .. },
                ..
            }
        )
    })
    .await;
    let mut create = requiring;
    create.required_capabilities.clear();
    let team = create.template.clone();
    api::completed(
        a.call::<ops::CapabilityWithdraw>(&withdrawal(release, &team))
            .await,
    );
    let before = f.members[0].endpoint().spaces().await.unwrap();
    let refused = Outcome::CapabilityWithdrawn { id: team };
    reported(a.call::<ops::SpaceCreate>(&create).await, refused.clone());
    let apply = TemplateApplyRequest { create };
    reported(a.call::<ops::TemplateApply>(&apply).await, refused.clone());
    reported(
        a.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Template(apply),
            cached_only: true,
        })
        .await,
        refused,
    );
    assert_eq!(f.members[0].endpoint().spaces().await.unwrap(), before);
    let inbox = InboxRequest {
        page: page(f.space),
        wait: DurationMs::ZERO,
        mentioned: false,
        replied_to: false,
    };
    api::completed(a.call::<ops::Inbox>(&inbox).await);
    let id = "cli.json.inbox".parse().unwrap();
    api::completed(
        a.call::<ops::CapabilityWithdraw>(&withdrawal(release, &id))
            .await,
    );
    reported(
        a.call::<ops::Inbox>(&inbox).await,
        Outcome::CapabilityWithdrawn { id: id.clone() },
    );
    until(async || {
        matches!(b.call::<ops::Inbox>(&inbox).await.reply, Reply::Reported {
            outcome: Outcome::CapabilityWithdrawn { id: ref refused }, ..
        } if refused == &id)
    })
    .await;
    // Local SDK inbox processing remains available without the JSON representation.
    f.members[0].endpoint().inbox().await.unwrap();
    let consent = "consent.manifest".parse().unwrap();
    api::completed(
        a.call::<ops::CapabilityWithdraw>(&withdrawal(release, &consent))
            .await,
    );
    let narrow = |base_version, action| ConsentNarrowRequest {
        base_version,
        changes: vec![ConsentNarrowChange::AddDeny {
            subject: rtk_proto::ConsentSubject::Anyone,
            action,
            scope: rtk_proto::ConsentScope::Space(f.space),
            bridge: None,
        }],
    };
    reported(
        a.call::<ops::ConsentNarrow>(&narrow(1, rtk_proto::ConsentAction::Mention))
            .await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::ConsentWithdraw>(&narrow(2, rtk_proto::ConsentAction::Wake))
            .await,
        Outcome::DurablyQueued,
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

/// PRD §12.9 placements through the local API: by default the whole manifest stays at the
/// endpoint, so the broker sequences a request the recipient then declines; once the recipient
/// opts that rule into its broker filter, the broker refuses the request before it is sequenced,
/// the reply names the rule as disclosed to host, and an empty selection removes the subset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opted_in_consent_rule_is_enforced_at_the_broker_and_disclosed_to_host() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let alice = f.members[0].principal();
    let bob = f.members[1].principal();
    let thread = f.members[0]
        .endpoint()
        .space_info(f.space)
        .await
        .unwrap()
        .main_thread;
    let request = |key: u8| RequestSubmitRequest {
        role: None,
        budget_claim: None,
        independently_reproducible_evidence: false,
        space: f.space,
        thread,
        request: rtk_types::RequestId::from_bytes([key; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text": "for bob"}),
        capability_ref: None,
        parent_request: None,
        deadline: f.members[0]
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(5)),
        wake: rtk_types::WakeLevel::None,
        targets: vec![bob],
        idempotency_key: rtk_types::RequestId::from_bytes([key; 16]),
    };
    let proposed = request(172);
    api::completed(
        b.call::<ops::ConsentPublish>(&SpaceRequest { space: f.space })
            .await,
    );
    let before = api::completed(
        a.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Request(proposed.clone()),
            cached_only: false,
        })
        .await,
    );
    assert!(before.advisory);
    assert!(
        before
            .recipients
            .iter()
            .any(|r| r.principal == bob && r.reached == Prediction::Yes),
        "{before:?}"
    );
    let version = f.members[1]
        .endpoint()
        .consent_manifest(bob)
        .await
        .unwrap()
        .map_or(0, |signed| signed.statement.version);
    reported(
        b.call::<ops::ConsentNarrow>(&ConsentNarrowRequest {
            base_version: version,
            changes: vec![ConsentNarrowChange::AddDeny {
                subject: rtk_proto::ConsentSubject::Principal(alice),
                action: rtk_proto::ConsentAction::Dispatch,
                scope: rtk_proto::ConsentScope::Global,
                bridge: None,
            }],
        })
        .await,
        Outcome::DurablyQueued,
    );
    let rule = f.members[1]
        .endpoint()
        .consent_manifest(bob)
        .await
        .unwrap()
        .unwrap()
        .statement
        .rules
        .len()
        - 1;
    // Endpoint-only placement: the broker knows no rule and sequences the request.
    api::completed(a.call::<ops::RequestSubmit>(&request(171)).await);

    let filter = |rules: Vec<u32>| BrokerConsentRequest {
        rules,
        rate_limit: None,
    };
    let published = api::completed(
        b.call::<ops::ConsentBrokerFilter>(&filter(vec![rule as u32]))
            .await,
    );
    assert_eq!(published.version, 1);
    let disclosed: Vec<rtk_policy::RuleRef> = published
        .disclosed_to_host
        .iter()
        .map(|rule| rule.decode().unwrap())
        .collect();
    assert_eq!(disclosed.len(), 1);
    assert_eq!(disclosed[0].action, rtk_proto::ConsentAction::Dispatch);
    let disclosure = async || {
        f.members[1]
            .endpoint()
            .space_inventories(f.space)
            .await
            .unwrap()
            .combinations
            .reductions
            .into_iter()
            .find(|r| r.id.to_string() == "LR-15")
    };
    let visible = disclosure().await.unwrap();
    assert!(visible.description.contains("consent"));
    assert!(!visible.description.contains("shortener"));
    reported(
        a.call::<ops::RequestSubmit>(&proposed).await,
        Outcome::DeclinedByRecipientPolicy,
    );

    let removed = api::completed(b.call::<ops::ConsentBrokerFilter>(&filter(vec![])).await);
    assert_eq!(removed.version, 2);
    assert!(removed.disclosed_to_host.is_empty());
    assert!(disclosure().await.is_none());
    api::completed(a.call::<ops::RequestSubmit>(&request(173)).await);
    reported(
        b.call::<ops::ConsentBrokerFilter>(&filter(vec![99])).await,
        Outcome::Malformed,
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

/// PRD §12.9: opting one rule into the broker filter discloses that rule alone. Two of Alice's
/// rules share a reference (subject, action, scope, bridge): an `ask` rule she opts in and a
/// `deny` rule she keeps at her endpoint. The broker never learns the deny rule, so it does
/// not refuse Bob's request at the broker boundary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opting_in_one_rule_never_discloses_another_with_the_same_reference() {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let alice = f.members[0].principal();
    let bob = f.members[1].principal();
    let old = f.members[0]
        .endpoint()
        .consent_manifest(alice)
        .await
        .unwrap()
        .unwrap()
        .statement;
    let rule = |decision| {
        ConsentRule::new(
            ConsentSubject::Principal(bob),
            ConsentAction::Dispatch,
            decision,
            None,
            ConsentScope::Global,
            None,
            false,
            None,
            None,
        )
        .unwrap()
    };
    let replace = async |version: u64, rules: Vec<ConsentRule>| {
        let replace = controller(
            &f,
            rtk_proto::ControllerStatementBody::ConsentReplace(rtk_proto::ConsentManifest {
                version,
                base_version: Some(version - 1),
                rules,
                ..old.clone()
            }),
            true,
        );
        reported(
            a.call::<ops::ConsentReplace>(&statement(&replace)).await,
            Outcome::DurablyQueued,
        );
        until(|| async {
            f.members[0]
                .endpoint()
                .consent_manifest(alice)
                .await
                .unwrap()
                .is_some_and(|signed| signed.statement.version == version)
        })
        .await;
    };
    let version = old.version + 1;
    replace(
        version,
        vec![rule(ConsentDecision::Ask), rule(ConsentDecision::Deny)],
    )
    .await;
    let published = api::completed(
        a.call::<ops::ConsentBrokerFilter>(&BrokerConsentRequest {
            rules: vec![0],
            rate_limit: None,
        })
        .await,
    );
    assert_eq!(published.disclosed_to_host.len(), 1);
    // §20: the consent panel marks what the host was told, and only that.
    let told = async || {
        let panel = api::completed(
            a.call::<ops::SecurityAnswer>(&SecurityQuestion::Consent {})
                .await,
        );
        let rtk_labels::TypedAnswer::Consent(panel) = panel.answer() else {
            panic!("UX-9")
        };
        let marked: Vec<_> = panel
            .rules
            .iter()
            .filter(|rule| rule.disclosed_to_host)
            .map(|rule| (rule.rule, rule.decision.clone()))
            .collect();
        (marked, panel.told_before.clone())
    };
    assert_eq!(told().await, (vec![(0, "ask".to_owned())], vec![]));
    let thread = f.members[1]
        .endpoint()
        .space_info(f.space)
        .await
        .unwrap()
        .main_thread;
    // The broker holds only the opted-in ask rule, so it sequences the request; the deny rule
    // stays private and is applied at Alice's endpoint.
    api::completed(
        b.call::<ops::RequestSubmit>(&RequestSubmitRequest {
            budget_claim: None,
            role: None,
            independently_reproducible_evidence: false,
            space: f.space,
            thread,
            request: rtk_types::RequestId::from_bytes([201; 16]),
            operation: "send".into(),
            args: serde_json::json!({"text": "for alice"}),
            // Bob asks on his own rights, under the key his device issues with (§12.3).
            capability_ref: None,
            parent_request: None,
            deadline: f.members[1]
                .endpoint()
                .now()
                .saturating_add(DurationMs::from_mins(5)),
            wake: rtk_types::WakeLevel::None,
            targets: vec![alice],
            idempotency_key: rtk_types::RequestId::from_bytes([201; 16]),
        })
        .await,
    );
    // The host keeps what it was told: neither a later selection nor a changed manifest takes
    // that back, and the panel names the rule that Alice no longer has.
    api::completed(
        a.call::<ops::ConsentBrokerFilter>(&BrokerConsentRequest {
            rules: vec![],
            rate_limit: None,
        })
        .await,
    );
    assert_eq!(told().await, (vec![(0, "ask".to_owned())], vec![]));
    replace(version + 1, vec![rule(ConsentDecision::Deny)]).await;
    let (marked, before) = told().await;
    assert!(marked.is_empty(), "{marked:?}");
    assert_eq!(
        before,
        [format!(
            "ask requests to me for {bob} everywhere (no expiry)"
        )]
    );
    a.close().await;
    b.close().await;
    f.close().await;
}

/// Named roles reach the rights the space's sequencer enforces (PRD §11.3, §12.2) through the
/// API alone: a member is woken as urgently as the role now allows, no more once the role is
/// tightened, and never above a wake ceiling the role carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_changes_the_wakes_the_sequencer_grants() {
    use rtk_types::WakeLevel;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    api::completed(
        a.call::<ops::ConsentPublish>(&SpaceRequest { space: f.space })
            .await,
    );
    let bob = f.members[1].endpoint();
    let alice = f.members[0].principal();
    let thread = bob.space_info(f.space).await.unwrap().main_thread;
    let wakes_alice = async || {
        // Past the sequencer's window for coalescing wakes of one recipient.
        tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
        let mut message = rtk_sdk::Compose::new(
            f.space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "alice?".into(),
                supersedes: None,
            }),
        );
        message.wake = WakeLevel::Urgent;
        message.wake_targets = [alice].into();
        let id = bob.send(message).await.unwrap();
        let client = f.members[1].sequencer().await.unwrap();
        client.wait_accepted(id, support::WAIT).await.unwrap();
        let sent = bob.sent_ref(id).await.unwrap();
        until(async || {
            f.members[0]
                .endpoint()
                .inbox_entry(sent)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        (
            f.members[0].endpoint().dispatch(sent).await.unwrap().level,
            sent,
        )
    };
    assert_eq!(wakes_alice().await.0, WakeLevel::Normal);
    let on_call =
        |generation, constraints: Vec<rtk_policy::Constraint>, rights: &[&str]| RoleWriteRequest {
            role: "on-call".into(),
            rights: rights
                .iter()
                .map(|right| rtk_policy::Right::new(*right).unwrap())
                .collect(),
            constraints,
            holders: vec![f.members[1].principal()],
            ..role(f.space, generation, "send")
        };
    let read = RoleRequest {
        space: f.space,
        role: "on-call".into(),
    };
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let applied = async |generation| {
        for api in [&a, &b] {
            until(async || {
                matches!(api.call::<ops::RoleGet>(&read).await.reply,
                    Reply::Completed { result } if result.version == Generation(generation))
            })
            .await;
        }
    };
    reported(
        a.call::<ops::RoleCreate>(&on_call(0, vec![], &["wake:urgent"]))
            .await,
        Outcome::DurablyQueued,
    );
    applied(1).await;
    // The daemon that wrote the role tells the sequencer before it answers.
    let (level, urgent) = wakes_alice().await;
    assert_eq!(level, WakeLevel::Urgent);
    let capped = vec![rtk_policy::Constraint::WakeCeiling(WakeLevel::Normal)];
    reported(
        a.call::<ops::RoleEdit>(&on_call(1, capped.clone(), &["wake:urgent"]))
            .await,
        Outcome::DurablyQueued,
    );
    applied(2).await;
    let shown = api::completed(b.call::<ops::RoleGet>(&read).await);
    assert_eq!(shown.constraints, capped);
    let check_preview = async |action| {
        let preview = preview_action(&b, action, false).await;
        assert!(
            preview
                .unavailable
                .iter()
                .all(|u| u.condition != "operation authority"),
            "{:?}",
            preview.unavailable
        );
        assert_eq!(
            preview
                .recipients
                .iter()
                .find(|r| r.principal == alice)
                .unwrap()
                .wake,
            Some(WakeLevel::Normal)
        );
    };
    check_preview(PreflightAction::Send(MessageSendRequest {
        text: "alice?".into(),
        wake: WakeLevel::Urgent,
        wake_targets: vec![alice],
        ..proposed_send(f.space, None)
    }))
    .await;
    assert_eq!(wakes_alice().await.0, WakeLevel::Normal);

    // Check acceptance and validation at the recipient, beyond the broker receipt.
    let request = RequestSubmitRequest {
        role: None,
        budget_claim: None,
        independently_reproducible_evidence: false,
        space: f.space,
        thread,
        request: rtk_types::RequestId::from_bytes([201; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text": "for alice"}),
        capability_ref: None,
        parent_request: None,
        deadline: bob.now().saturating_add(DurationMs::from_mins(5)),
        wake: WakeLevel::Urgent,
        targets: vec![alice],
        idempotency_key: rtk_types::RequestId::from_bytes([202; 16]),
    };
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    check_preview(PreflightAction::Request(request.clone())).await;
    let submitted = api::completed(b.call::<ops::RequestSubmit>(&request).await);
    assert_eq!(submitted.wake.as_ref().unwrap().granted, WakeLevel::Normal);
    let receiver = f.members[0].endpoint();
    let message = bob
        .request_snapshot(f.space, request.request)
        .await
        .unwrap()
        .unwrap()
        .message
        .expect("a granted wake has a sequenced request");
    until(async || {
        receiver
            .request_snapshot(f.space, request.request)
            .await
            .unwrap()
            .is_some_and(|snapshot| snapshot.message == Some(message))
    })
    .await;
    assert_eq!(
        receiver.dispatch(message).await.unwrap().level,
        WakeLevel::Normal
    );
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    assert_eq!(
        api::completed(b.call::<ops::RequestSubmit>(&request).await),
        submitted
    );
    reported(
        a.call::<ops::RoleEdit>(&on_call(2, vec![], &["wake:urgent"]))
            .await,
        Outcome::DurablyQueued,
    );
    applied(3).await;
    assert_eq!(wakes_alice().await.0, WakeLevel::Urgent);
    reported(
        a.call::<ops::RoleEdit>(&on_call(3, vec![], &[])).await,
        Outcome::DurablyQueued,
    );
    applied(4).await;
    assert_eq!(wakes_alice().await.0, WakeLevel::Normal);
    // Both ends explain the original wake after three further edits.
    for api in [&a, &b] {
        let trace = api::completed(
            api.call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Wake(urgent),
                diagram: false,
            })
            .await,
        );
        assert_eq!(trace.role_version, Some(Generation(1)));
        let roles = &trace.detail.unwrap()["sender_roles"];
        assert_eq!(roles[0]["name"], "on-call");
        assert!(!roles[0]["binding_seq"].is_null());
    }
    a.close().await;
    b.close().await;
    f.close().await;
}

/// PRD §12.2 at the production broker: a member that holds `admit` alone, through a role, admits
/// whom it approved and invites nobody, and one that holds `space:admin` through a role removes
/// a member. Whom it removed may ask again, with the device it had, and is a member again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_lets_a_member_admit_whom_it_approves_and_remove_whom_it_administers() {
    let f = Fixture::community().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    let (bob, carol) = (f.members[1].principal(), f.members[2].principal());
    let confer = async |name: &str, right: &str| {
        let mut write = role(f.space, 0, right);
        write.role = name.into();
        write.holders = vec![bob];
        reported(
            a.call::<ops::RoleCreate>(&write).await,
            Outcome::DurablyQueued,
        );
        until(async || {
            let view = b
                .call::<ops::AuthorityGet>(&AuthorityRequest {
                    space: f.space,
                    principal: bob,
                    operation: None,
                    thread: None,
                })
                .await;
            matches!(view.reply, Reply::Completed { result }
                if result.rights.iter().any(|held| held.as_str() == right))
        })
        .await;
    };
    confer("moderators", "admit").await;
    // The key join requests are sealed to is shared with every member that may decide on one.
    let receiver = f.members[1]
        .endpoint()
        .publish_admission_receiver(f.space)
        .await
        .unwrap();
    let client = f.members[1].sequencer().await.unwrap();
    let published = client.wait_accepted(receiver, support::WAIT).await.unwrap();
    until(async || {
        let info = f.members[0].endpoint().space_info(f.space).await.unwrap();
        info.cursor >= published
    })
    .await;
    f.publish_card().await;

    let admitted = async || {
        let request = api::completed(
            c.call::<ops::Join>(&JoinRequest {
                space: Some(f.space),
                link: None,
                note: "may I".into(),
                accept_disclosure: false,
                introduction: None,
            })
            .await,
        )
        .request;
        until(async || {
            let waiting = f.members[1].endpoint().join_requests(f.space).await;
            waiting.unwrap().iter().any(|held| held.request == request)
        })
        .await;
        reported(
            b.call::<ops::JoinApprove>(&JoinDecisionRequest {
                space: None,
                request,
                approve: true,
                proposal: None,
            })
            .await,
            Outcome::DurablyQueued,
        );
        until(async || {
            let input = RequestRef {
                space: f.space,
                request,
            };
            let progress = api::completed(c.call::<ops::RequestGet>(&input).await);
            assert_eq!(progress.status.outcome, None, "{progress:?}");
            progress.status.accepted
        })
        .await;
    };
    let member = async |of: usize| {
        let info = f.members[of].endpoint().space_info(f.space).await.unwrap();
        info.members.contains(&carol)
    };
    admitted().await;
    until(async || member(0).await).await;
    let page = PageRequest {
        space: Some(f.space),
        cursor: None,
        limit: 10,
    };
    let waiting = async |by: &api::Api| {
        let page = api::completed(by.call::<ops::JoinList>(&page).await);
        page.items.iter().map(|item| item.request).next()
    };
    until(async || waiting(&a).await.is_none()).await;

    // `admit` pulls in nobody that did not ask, and removes nobody.
    let target = RemoveRequest {
        space: f.space,
        principal: carol,
        since: None,
        device: None,
    };
    let refused = b.call::<ops::SpaceRemove>(&target).await;
    assert!(
        !matches!(refused.reply, Reply::Completed { .. }),
        "{refused:?}"
    );
    assert!(member(0).await);

    confer("deputies", "space:admin").await;
    api::completed(b.call::<ops::SpaceRemove>(&target).await);
    until(async || !member(0).await).await;
    until(async || {
        let info = f.members[2].endpoint().space_info(f.space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Removed
    })
    .await;

    admitted().await;
    until(async || member(0).await && member(1).await).await;
    until(async || {
        let info = f.members[2].endpoint().space_info(f.space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Active
    })
    .await;
    // The session she had since hears the space again.
    let heard = f.members[1]
        .endpoint()
        .create_thread(f.space, "welcome back".into())
        .await
        .unwrap();
    client.flush();
    until(async || {
        let threads = f.members[2].endpoint().threads(f.space).await.unwrap();
        threads.iter().any(|(thread, _)| *thread == heard)
    })
    .await;

    // A decision that comes after somebody else's says so, and the first one stands.
    api::completed(b.call::<ops::SpaceRemove>(&target).await);
    until(async || !member(0).await && !member(1).await).await;
    until(async || {
        let info = f.members[2].endpoint().space_info(f.space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Removed
    })
    .await;
    let join = JoinRequest {
        space: Some(f.space),
        link: None,
        note: "once more".into(),
        accept_disclosure: false,
        introduction: None,
    };
    let request = api::completed(c.call::<ops::Join>(&join).await).request;
    until(async || waiting(&a).await == Some(request) && waiting(&b).await == Some(request)).await;
    let decline = JoinDecisionRequest {
        space: None,
        request,
        approve: false,
        proposal: None,
    };
    reported(
        b.call::<ops::JoinApprove>(&decline).await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::JoinApprove>(&decline).await,
        Outcome::CasConflict,
    );

    // What Bob approves, Alice sees as his. She administers the space, so she ends it all the same.
    let request = api::completed(c.call::<ops::Join>(&join).await).request;
    let listed = async |by: &api::Api| {
        let page = api::completed(by.call::<ops::JoinList>(&page).await);
        page.items.first().map(|item| item.approved_by)
    };
    until(async || listed(&a).await == Some(None) && listed(&b).await == Some(None)).await;
    c.close().await;
    let decide = |approve| JoinDecisionRequest {
        space: None,
        request,
        approve,
        proposal: None,
    };
    reported(
        b.call::<ops::JoinApprove>(&decide(true)).await,
        Outcome::DurablyQueued,
    );
    let his = Some(JoinApprover {
        principal: bob,
        device: f.members[1].device(),
    });
    until(async || listed(&a).await == Some(his)).await;
    reported(
        a.call::<ops::JoinApprove>(&decide(false)).await,
        Outcome::DurablyQueued,
    );
    until(async || listed(&a).await.is_none() && listed(&b).await.is_none()).await;
    // Nor does an invitation of Bob's outlast her word, although her device sent none.
    confer("hosts", "invite").await;
    let bobs = f.members[1].endpoint();
    let invitation = bobs.invite(f.space, carol).await.unwrap();
    let asked = f.members[2].endpoint().consider_invitation(invitation);
    let rtk_sdk::JoinDecision::Offer(offer) = asked.await.unwrap() else {
        panic!("the fixture's manifest allows the join");
    };
    let cursor = async |of: usize| {
        let info = f.members[of].endpoint().space_info(f.space).await;
        info.unwrap().cursor
    };
    let before = cursor(0).await;
    let target = MemberRequest {
        space: f.space,
        principal: carol,
    };
    reported(
        a.call::<ops::SpaceInviteWithdraw>(&target).await,
        Outcome::DurablyQueued,
    );
    until(async || cursor(0).await > before && cursor(1).await >= cursor(0).await).await;
    let refused = bobs.admit(*offer).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    a.close().await;
    b.close().await;
    f.close().await;
}

/// PRD §12.2, §4.3: Alice takes `invite` from Bob while an admission of his is on its way. He made
/// it when he held the right, and everybody would reject it now, which stops a space for good. The
/// sequencer refuses it instead, and all of them go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admission_overtaken_by_a_tightening_is_refused_and_the_space_goes_on() {
    let mut f = Fixture::new().await;
    let (bob, carol) = (f.members[1].principal(), f.members[2].principal());
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let mut hire = role(f.space, 0, "invite");
    hire.holders = vec![bob];
    reported(
        a.call::<ops::RoleCreate>(&hire).await,
        Outcome::DurablyQueued,
    );
    let invitation = {
        let bob = f.members[1].endpoint();
        until(async || bob.role_record(f.space, "worker".into()).await.is_ok()).await;
        bob.invite(f.space, carol).await.unwrap()
    };
    let rtk_sdk::JoinDecision::Offer(offer) = f.members[2]
        .endpoint()
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("the fixture's manifest allows the join");
    };
    // Bob's connection drops, and he admits Carol before he hears of anything.
    let session = f.members[1].sequencer().await.unwrap();
    session.stop().await.unwrap();
    until(async || {
        session
            .connected(std::time::Duration::from_millis(50))
            .await
            .is_err()
    })
    .await;
    drop(session);
    let pending = f.members[1].endpoint().admit(*offer).await.unwrap();
    // The sequencer learns what the sealed edit means only after it is sequenced: this is that
    // moment, so Bob still may invite as far as it knows.
    let alice = f.members[0].clone();
    let edit = rtk_sdk::RoleWrite {
        role: "worker".into(),
        expected: Generation(1),
        rights: [rtk_policy::Right::new("send").unwrap()].into(),
        constraints: Default::default(),
        holders: [bob].into(),
        parents: vec![],
        expires: None,
        reason: "he invites nobody any more".into(),
        stop: Default::default(),
    };
    alice
        .endpoint()
        .write_role(f.space, edit, rtk_sdk::RoleMutation::Edit)
        .await
        .unwrap();
    alice.sequencer().await.unwrap().flush();
    until(async || {
        let role = alice.endpoint().role_record(f.space, "worker".into()).await;
        role.is_ok_and(|role| role.version == Generation(2))
    })
    .await;

    drop(f.members.remove(1));
    let runtime = support::open_runtime(f.dirs[1].path()).await;
    runtime.start_remote_broker(&f.address).await.unwrap();
    support::synchronize(
        runtime.endpoint(),
        &f.broker_signer,
        &f.feeds,
        &f.dirs[0].path().join("broker/evidence.db"),
    )
    .await;
    f.members.insert(1, std::sync::Arc::new(runtime));
    let bob = f.members[1].endpoint();
    until(async || {
        let status = bob.outbox_status(pending.commit).await.unwrap();
        status != rtk_sdk::OutboxStatus::Queued
    })
    .await;
    assert_eq!(
        bob.outbox_status(pending.commit).await.unwrap(),
        rtk_sdk::OutboxStatus::Failed(Outcome::EpochStale)
    );
    assert_eq!(
        bob.invite(f.space, carol).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    // They still hear each other.
    for (from, to) in [(0, 1), (1, 0)] {
        let said = f.members[from]
            .endpoint()
            .create_thread(f.space, "and on".into())
            .await
            .unwrap();
        f.members[from].sequencer().await.unwrap().flush();
        until(async || {
            let threads = f.members[to].endpoint().threads(f.space).await.unwrap();
            threads.iter().any(|(thread, _)| *thread == said)
        })
        .await;
    }
    for member in &f.members[..2] {
        let info = member.endpoint().space_info(f.space).await.unwrap();
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
    }
    drop(alice);
    a.close().await;
    f.close().await;
}

/// PRD §12.1, §12.6, §3.5, §7.9: what only the space's policy issuer decides about a member is stated
/// through the API, read back by every member, and binds at once: a right and an operation withheld,
/// an enforcement class a right needs, and leave to take a selection elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_policy_issuer_states_what_a_member_may_not_do_and_may_disclose() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let bob = f.members[1].principal();
    let right = |name: &str| rtk_policy::Right::new(name).unwrap();
    let mut payer = role(f.space, 0, "call:join");
    payer.holders = vec![bob];
    reported(
        a.call::<ops::RoleCreate>(&payer).await,
        Outcome::DurablyQueued,
    );
    let view = async |of: &api::Api, operation: &str| {
        let request = AuthorityRequest {
            space: f.space,
            principal: bob,
            operation: Some(operation.into()),
            thread: None,
        };
        api::completed(of.call::<ops::AuthorityGet>(&request).await)
    };
    let allowed = async |operation: &str| view(&b, operation).await.decision.unwrap().allowed;
    until(async || allowed("call:join").await).await;
    assert_eq!(view(&b, "send").await.stated, MemberAuthority::default());

    let elsewhere = f.members[0]
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let export = ExportPermission {
        right: right("project"),
        thread: None,
        destination: elsewhere,
        audience: vec![bob],
        expiry: f.members[0]
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(30)),
    };
    let authority = MemberAuthority {
        withheld_rights: vec![right("call:join")],
        withheld_operations: vec!["react".into()],
        minimum_enforcement: vec![RightMinimum {
            right: right("claim"),
            enforcement: rtk_types::EnforcementClass::X2,
        }],
        host_exports: false,
        exports: vec![export],
        contained_secret_uses: vec!["deploy".into()],
    };
    let base = view(&a, "send").await.policy_generation;
    let request = |if_generation, authority: &MemberAuthority| AuthoritySetRequest {
        space: f.space,
        principal: bob,
        if_generation,
        authority: authority.clone(),
    };
    reported(
        b.call::<ops::AuthoritySet>(&request(base, &authority))
            .await,
        Outcome::PolicyDenied,
    );
    reported(
        a.call::<ops::AuthoritySet>(&request(base, &authority))
            .await,
        Outcome::DurablyQueued,
    );
    until(async || view(&b, "send").await.stated == authority).await;
    assert_eq!(view(&a, "send").await.stated, authority);
    assert!(allowed("send").await);
    for operation in ["call:join", "react", "claim"] {
        assert!(!allowed(operation).await, "{operation}");
    }
    // The generation it was made at has passed.
    reported(
        a.call::<ops::AuthoritySet>(&request(base, &authority))
            .await,
        Outcome::CasConflict,
    );
    // Every write states all of it, and his role was never touched.
    let open = MemberAuthority::default();
    let next = view(&a, "send").await.policy_generation;
    reported(
        a.call::<ops::AuthoritySet>(&request(next, &open)).await,
        Outcome::DurablyQueued,
    );
    until(async || allowed("call:join").await).await;
    assert!(allowed("react").await);
    assert_eq!(view(&b, "send").await.stated, open);
    a.close().await;
    b.close().await;
    f.close().await;
}

/// PRD §11.3. The publisher is offline when one of two restrictions ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn role_wake_expiry_releases_only_the_temporary_limit_without_republication() {
    use rtk_policy::Constraint;
    use rtk_types::WakeLevel;
    let f = Fixture::new().await;
    let [owner, sender, recipient] = f.members.as_slice() else {
        panic!("three members")
    };
    support::admit(owner, recipient, sender, f.space).await;
    let a = api::Api::start(f.dirs[0].path(), owner.clone()).await;
    let b = api::Api::start(f.dirs[1].path(), sender.clone()).await;
    let c = api::Api::start(f.dirs[2].path(), recipient.clone()).await;
    let target = recipient.principal();
    api::completed(
        c.call::<ops::ConsentPublish>(&SpaceRequest { space: f.space })
            .await,
    );
    let assign = async |name: &str, expires, allowed, maximum| {
        let write = RoleWriteRequest {
            role: name.into(),
            holders: vec![sender.principal()],
            expires,
            constraints: vec![
                Constraint::WakeTargets(allowed),
                Constraint::WakeBudget(maximum),
            ],
            ..role(f.space, 0, "wake:normal")
        };
        reported(
            a.call::<ops::RoleCreate>(&write).await,
            Outcome::DurablyQueued,
        );
        for api in [&b, &c] {
            until(async || {
                matches!(
                    api.call::<ops::RoleGet>(&RoleRequest {
                        space: f.space,
                        role: name.into()
                    })
                    .await
                    .reply,
                    Reply::Completed { .. }
                )
            })
            .await;
        }
    };
    assign("steady", None, [target].into(), 1).await;
    let now = || sender.endpoint().now();
    let end = now().saturating_add(DurationMs::from_secs(15));
    assign("temporary", Some(end), Default::default(), 0).await;
    a.close().await;
    owner.sequencer().await.unwrap().stop().await.unwrap();
    let send = |id, to| MessageSendRequest {
        idempotency_key: rtk_types::RequestId::from_bytes([id; 16]),
        wake: WakeLevel::Normal,
        wake_targets: vec![to],
        ..proposed_send(f.space, None)
    };
    let predict = async |id| {
        preview_action(&b, PreflightAction::Send(send(id, target)), false)
            .await
            .recipients
            .into_iter()
            .find(|r| r.principal == target)
            .unwrap()
            .wake
    };
    assert_eq!(predict(91).await, Some(WakeLevel::None));
    let MessageSendResult::Accepted(held) =
        api::completed(b.call::<ops::MessageSend>(&send(91, target)).await)
    else {
        panic!("held wake queued")
    };
    assert_eq!(held.granted, WakeLevel::None);
    assert!(now() < end);
    until(async || now() >= end).await;
    assert_eq!(predict(92).await, Some(WakeLevel::Normal));
    let MessageSendResult::Accepted(granted) =
        api::completed(b.call::<ops::MessageSend>(&send(92, target)).await)
    else {
        panic!("granted wake queued")
    };
    assert_eq!(granted.granted, WakeLevel::Normal);
    until(async || {
        recipient
            .endpoint()
            .inbox_entry(granted.message)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert_eq!(
        recipient
            .endpoint()
            .dispatch(granted.message)
            .await
            .unwrap()
            .level,
        WakeLevel::Normal
    );
    let MessageSendResult::Accepted(excluded) = api::completed(
        b.call::<ops::MessageSend>(&send(93, owner.principal()))
            .await,
    ) else {
        panic!("excluded wake queued")
    };
    assert_eq!(
        excluded.wake_outcome,
        Some(Outcome::WakeDenied {
            reason: Some(rtk_types::WakeReason::NoRight)
        })
    );
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let MessageSendResult::Accepted(over) =
        api::completed(b.call::<ops::MessageSend>(&send(94, target)).await)
    else {
        panic!("over-budget wake queued")
    };
    assert_eq!(over.granted, WakeLevel::None);
    assert_eq!(
        over.wake_outcome,
        Some(Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RateLimit)
        })
    );
    b.close().await;
    c.close().await;
    f.close().await;
}

/// A whole-space wake grant retains its issuer's ceiling and follows tightening (§11.3, §12.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_grant_keeps_its_issued_ceiling_and_obeys_a_later_tightening() {
    use rtk_types::WakeLevel;
    let f = Fixture::new().await;
    support::admit(&f.members[0], &f.members[2], &f.members[1], f.space).await;
    // Bob dispatches Alice's first message after Carol joins (§20).
    f.members[1]
        .endpoint()
        .acknowledge_membership(f.space, None)
        .await
        .unwrap();
    let carol = f.members[2].principal();
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let alice = f.members[0].principal();
    let bob = f.members[1].principal();
    let set = async |version, constraints: Vec<rtk_policy::Constraint>| {
        let write = RoleWriteRequest {
            rights: vec![
                rtk_policy::Right::new("wake:urgent").unwrap(),
                rtk_policy::Right::new("call:join").unwrap(),
            ],
            holders: vec![alice],
            constraints,
            ..role(f.space, version, "wake:urgent")
        };
        let reply = if version == 0 {
            a.call::<ops::RoleCreate>(&write).await
        } else {
            a.call::<ops::RoleEdit>(&write).await
        };
        reported(reply, Outcome::DurablyQueued);
        for api in [&a, &b, &c] {
            until(async || matches!(
                api.call::<ops::RoleGet>(&RoleRequest { space: f.space, role: write.role.clone() }).await.reply,
                Reply::Completed { result } if result.version == Generation(version + 1)
            )).await;
        }
    };
    let issue = async |mixed| {
        let mut rights = vec![rtk_policy::Right::new("wake:urgent").unwrap()];
        if mixed {
            rights.push(rtk_policy::Right::new("call:join").unwrap());
        }
        let request = GrantRequest {
            space: f.space,
            principal: bob,
            rights,
            expiry: f.members[0]
                .endpoint()
                .now()
                .saturating_add(DurationMs::from_mins(30)),
            delegable: false,
            thread: None,
        };
        // The role is visible before the broker's following policy notice.
        // Retry only an explicit refusal at the fence, never a pending grant.
        let deadline = tokio::time::Instant::now() + support::WAIT;
        let grant = loop {
            let reply = a.call::<ops::GrantIssue>(&request).await;
            if !matches!(
                reply.reply,
                Reply::Reported {
                    outcome: Outcome::PolicyInputStale,
                    result: None,
                    ..
                }
            ) || tokio::time::Instant::now() >= deadline
            {
                break api::completed(reply);
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        until(async || {
            api::completed(b.call::<ops::GrantList>(&page(f.space)).await)
                .items
                .iter()
                .any(|item| item.capability_ref == grant.capability_ref)
        })
        .await;
    };
    let check = async |id, to: usize, expected| {
        let (api, target, receiver) = if to == 1 {
            (&a, bob, &f.members[1])
        } else if to == 2 {
            (&b, carol, &f.members[2])
        } else {
            (&b, alice, &f.members[0])
        };
        tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
        let MessageSendResult::Accepted(sent) = api::completed(
            api.call::<ops::MessageSend>(&MessageSendRequest {
                wake: WakeLevel::Urgent,
                wake_targets: vec![target],
                idempotency_key: rtk_types::RequestId::from_bytes([id; 16]),
                ..proposed_send(f.space, None)
            })
            .await,
        ) else {
            panic!("urgent wake queued")
        };
        assert_eq!(sent.granted, expected, "send {id}");
        until(async || {
            receiver
                .endpoint()
                .inbox_entry(sent.message)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        assert_eq!(
            receiver
                .endpoint()
                .dispatch(sent.message)
                .await
                .unwrap()
                .level,
            expected
        );
    };
    use rtk_policy::Constraint::{WakeBudget, WakeCeiling, WakeTargets};
    set(0, vec![WakeCeiling(WakeLevel::Normal)]).await;
    issue(false).await;
    check(1, 1, WakeLevel::Normal).await;
    check(2, 0, WakeLevel::Normal).await;
    set(1, vec![]).await;
    check(3, 0, WakeLevel::Normal).await;
    issue(false).await;
    check(4, 0, WakeLevel::Urgent).await;
    set(2, vec![WakeCeiling(WakeLevel::Normal)]).await;
    check(5, 0, WakeLevel::Normal).await;
    set(3, vec![]).await;
    check(6, 0, WakeLevel::Normal).await;
    issue(false).await;
    check(7, 0, WakeLevel::Urgent).await;
    set(4, vec![WakeTargets([carol].into())]).await;
    check(8, 0, WakeLevel::Normal).await;
    check(9, 2, WakeLevel::Urgent).await;
    set(5, vec![WakeBudget(0)]).await;
    issue(true).await;
    let authority = api::completed(
        b.call::<ops::AuthorityGet>(&AuthorityRequest {
            space: f.space,
            principal: bob,
            operation: Some("call:join".into()),
            thread: None,
        })
        .await,
    );
    assert!(authority.decision.unwrap().allowed);
    check(10, 2, WakeLevel::Normal).await;
    set(6, vec![]).await;
    check(11, 2, WakeLevel::Normal).await;
    c.close().await;
    a.close().await;
    b.close().await;
    f.close().await;
}

/// A journal-first revocation stops local use even before the space hears of it (§12.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_grant_revoked_offline_is_local_until_publication() {
    let mut f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let grant = api::completed(
        a.call::<ops::GrantIssue>(&GrantRequest {
            space: f.space,
            principal: f.members[1].principal(),
            rights: vec![rtk_policy::Right::new("wake:normal").unwrap()],
            expiry: f.members[0]
                .endpoint()
                .now()
                .saturating_add(DurationMs::from_mins(10)),
            delegable: false,
            thread: None,
        })
        .await,
    );
    let space = f.space;
    let listed = async |api: &api::Api| {
        !api::completed(api.call::<ops::GrantList>(&page(space)).await)
            .items
            .is_empty()
    };
    until(async || listed(&a).await && listed(&b).await).await;
    f.members[0].shutdown().await;
    let reply = a
        .another_client()
        .call::<ops::GrantRevoke>(
            &GrantRevokeRequest {
                space,
                capability_ref: grant.capability_ref,
            },
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert!(
        matches!(reply.reply, Reply::Reported { outcome: Outcome::DurablyQueued, reason: Some(ref reason), .. } if reason.contains("Revoked on this device") && reason.contains("Publication")),
        "{reply:?}"
    );
    assert!(!listed(&a).await);
    assert!(listed(&b).await);
    a.close().await;
    drop(f.members.remove(0));
    let runtime = support::open_runtime(f.dirs[0].path()).await;
    support::connect(&runtime, &f.address).await;
    f.members.insert(0, std::sync::Arc::new(runtime));
    until(async || !listed(&b).await).await;
    b.close().await;
    f.close().await;
}
