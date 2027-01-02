#![cfg(all(
    any(unix, windows),
    feature = "adapter-platform-email",
    feature = "adapter-platform-slack",
    feature = "adapter-platform-discord",
    feature = "adapter-platform-sms",
    feature = "adapter-platform-twilio",
    feature = "adapter-platform-github",
    feature = "adapter-platform-teams",
    feature = "adapter-platform-matrix",
    feature = "adapter-platform-telegram",
    feature = "adapter-platform-voice"
))]
mod common;
use common::*;
use rtk_custodian::{
    Custodian,
    adapter::platform::{File, Output, PhoneCommand, Profile, Request, staged::STAGED_PART},
    protocol::{GateAnswer, GateCall, IngestAnswer, UseAnswer, UseCall},
};
use rtk_proto::{ExtKey, ExternalClass, IngestOrigin, UseEffect, UseResult};
use rtk_secrets::policy::{Destination, Parameter, ParameterRule, UseClause, UsePolicy};
use rtk_types::{AttemptId, EffectClass, MraClass, Outcome, SecretKind, SecretUseDeniedReason};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn fixed(s: &str) -> ParameterRule {
    ParameterRule::Enumeration([s.to_owned()].into())
}
fn effect() -> UseEffect {
    UseEffect::Journaled {
        class: ExternalClass::E3,
        attempt_id: AttemptId::from_bytes(random16()),
        ext_key: ExtKey(random32()),
        claim_generation: None,
    }
}
/// The one use that lets `profile` do what `request` does.
fn clause(profile: &Profile, destination: Destination, request: &Request) -> UseClause {
    let mut clause = bound(
        "bridge-platform",
        request.operation(),
        "bridge-platform",
        destination,
        MraClass::Mra3,
        if matches!(request.operation(), "send" | "upload" | "notify") {
            EffectClass::E3
        } else {
            EffectClass::E1
        },
    );
    for (name, parameter) in profile.parameters(request).unwrap() {
        let Parameter::Text(value) = parameter else {
            panic!("text parameter");
        };
        clause.parameters.insert(
            name.clone(),
            if name == "content_sha256" {
                ParameterRule::Text { max_bytes: 64 }
            } else {
                fixed(&value)
            },
        );
    }
    clause
}
async fn install(
    c: &Custodian,
    env: &Env,
    profile: &Profile,
    destination: Destination,
    request: &Request,
    value: &[u8],
) -> (Creator, Cell, UsePolicy) {
    install_as(
        SecretKind::Token,
        c,
        env,
        profile,
        destination,
        request,
        value,
    )
    .await
}
async fn install_as(
    kind: SecretKind,
    c: &Custodian,
    env: &Env,
    profile: &Profile,
    destination: Destination,
    request: &Request,
    value: &[u8],
) -> (Creator, Cell, UsePolicy) {
    let creator = Creator::new(1);
    let cell = Cell::register(c, env.now()).await;
    let clause = clause(profile, destination, request);
    let mut p = policy(
        &creator,
        c.identity().custodian_key,
        kind,
        vec![clause],
        None,
        env.now(),
    );
    // Without it, a key is for a custodian on another machine alone (PRD §25 F2).
    p.acknowledgments.same_host_custody = kind == SecretKind::SigningKey;
    import(c, &creator, &p, value, env.now()).await;
    (creator, cell, p)
}
fn call(
    creator: &Creator,
    cell: &Cell,
    p: &UsePolicy,
    profile: &Profile,
    request: &Request,
    effect: UseEffect,
    env: &Env,
) -> UseCall {
    cell.call(
        creator,
        p,
        &format!("bound:bridge-platform:{}", request.operation()),
        &profile.parameters(request).unwrap(),
        effect,
        Some(&request.encode().unwrap()),
        env.now(),
    )
}
fn output(answer: &UseAnswer, value: &[u8]) -> (u16, zeroize::Zeroizing<Vec<u8>>) {
    let bytes = rtk_codec::to_vec(answer).unwrap();
    assert!(!bytes.windows(value.len()).any(|p| p == value));
    Output::decode(&done(answer)).unwrap()
}

struct Gate {
    socket: std::path::PathBuf,
    token: rtk_ipc::ClientToken,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<rtk_custodian::Result<()>>,
}
impl Drop for Gate {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Gate {
    async fn start(env: &Env, c: Custodian) -> Self {
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rtk_crypto::OsRng).unwrap();
        let socket = env.dir.path().join("ipc/use.sock");
        let uid = rtk_ipc::current_user_id();
        let config = rtk_custodian::serve::ServeConfig {
            ingest_socket: env.dir.path().join("ipc/ingest.sock"),
            use_socket: socket.clone(),
            ingest_uid: uid,
            ingest_tokens: rtk_ipc::TokenRegistry::new(),
            gate_uid: uid,
            gate_tokens: tokens,
            creators: Default::default(),
        };
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(rtk_custodian::serve::serve(c, config, async {
            let _ = shutdown.await;
        }));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if rtk_ipc::connect_local(&socket, &token).await.is_ok() {
                    break;
                }
                assert!(!task.is_finished());
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        Self {
            socket,
            token,
            stop: Some(stop),
            task,
        }
    }
    async fn call(&self, call: UseCall) -> UseAnswer {
        use rtk_custodian::protocol::{GateAnswer, GateCall};
        match rtk_custodian::serve::gate(&self.socket, &self.token, &GateCall::Use(Box::new(call)))
            .await
            .unwrap()
        {
            GateAnswer::Use(answer) => answer,
            other => panic!("{other:?}"),
        }
    }
    async fn close(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        (&mut self.task).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_files_use_provider_grammars_over_tls_and_never_return_credentials() {
    for platform in [
        "slack", "github", "discord", "teams", "sms", "matrix", "telegram",
    ] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let value = data_encoding::HEXLOWER.encode(&random32());
        let origin = Arc::new(Mutex::new(String::new()));
        let fake=Fake::start(&ca,{
            let value=value.clone(); let origin=origin.clone();
            let resolved = std::sync::atomic::AtomicBool::new(false);
            move |seen| {
                if seen.path=="/upload" { assert!(seen.authorization.is_none()); assert_eq!(seen.body,b"file from a platform human"); return Reply::Raw(200,vec![],b"ok".to_vec()); }
                if platform=="telegram" {
                    assert!(seen.authorization.is_none());
                    assert!(seen.path.starts_with(&format!("/bot{value}/")));
                    return Reply::Json(200,json!({"ok":true,"result":{"message_id":1,"chat":{"id":-1}}}));
                }
                if seen.path=="/tenant/oauth2/v2.0/token" {
                    // The Teams credential is the bot's client secret; only this exchange sees it.
                    assert_eq!(platform,"teams");
                    assert!(seen.authorization.is_none());
                    let form: std::collections::BTreeMap<_,_> = url::form_urlencoded::parse(&seen.body).into_owned().collect();
                    assert_eq!(form["grant_type"],"client_credentials");
                    assert_eq!(form["client_id"],"app-1");
                    assert_eq!(form["client_secret"],value);
                    assert_eq!(form["scope"],"https://api.botframework.com/.default");
                    return Reply::Json(200,json!({"token_type":"Bearer","expires_in":3600,"access_token":"minted-access"}));
                }
                let bearer = match platform { "discord" => format!("Bot {value}"), "teams" => "Bearer minted-access".into(), _ => format!("Bearer {value}") };
                assert_eq!(seen.authorization.as_deref(),Some(bearer.as_str()));
                match seen.path.as_str() {
                    "/api/files.getUploadURLExternal"=>Reply::Json(200,json!({"ok":true,"file_id":"F123","upload_url":format!("{}/upload",origin.lock().unwrap())})),
                    "/api/files.completeUploadExternal"=>Reply::Json(200,json!({"ok":true,"files":[{"id":"F123"}]})),
                    "/api/chat.postMessage"=>{
                        let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                        assert_eq!(body["text"], "&lt;!channel&gt; &lt;!here&gt; &lt;@U123&gt; &amp; prose");
                        assert_eq!(body["parse"], "none");
                        assert_eq!(body["mrkdwn"], false);
                        Reply::Json(200,json!({"ok":true,"ts":"1.2"}))
                    },
                    "/api/chat.delete"=>{assert_eq!(serde_json::from_slice::<serde_json::Value>(&seen.body).unwrap(),json!({"channel":"channel","ts":"1.2"}));Reply::Json(200,json!({"ok":true}))},
                    "/teams/v3/conversations/channel/attachments"=>Reply::Json(200,json!({"id":"attachment"})),
                    "/teams/v3/conversations/channel/activities"=>Reply::Json(200,json!({"id":"post"})),
                    "/api/v10/channels/channel/messages"=>{assert!(seen.body.windows(26).any(|w|w==b"file from a platform human"));Reply::Json(200,json!({"id":"post"}))},
                    "/v2/media"=>Reply::Json(200,json!({"data":{"id":"media","url":"https://media.example/file"}})),
                    "/v2/messages"=>Reply::Json(200,json!({"data":{"id":"post"}})),
                    path if path.starts_with("/repos/owner/repo/contents/")=>Reply::Json(201,json!({"content":{"html_url":"https://github.example/owner/repo/blob/icon@2x.png","sha":"object"}})),
                    "/repos/owner/repo/issues/channel/comments"=>{let body:serde_json::Value=serde_json::from_slice(&seen.body).unwrap();let body=body["body"].as_str().unwrap();assert!(body.contains("@\u{200b}someone"));assert!(body.contains("https://github.example/owner/repo/blob/icon@2x.png"));assert!(!body.contains("icon@\u{200b}2x.png"));assert!(body.ends_with(rtk_custodian::adapter::platform::GITHUB_MARK));Reply::Json(201,json!({"id":17}))},
                    "/_matrix/client/v3/user/sender/account_data/m.direct" => {
                        let current = if resolved.swap(true, std::sync::atomic::Ordering::Relaxed) {"later"} else {"channel"};
                        Reply::Json(200,json!({"@reader:example.org":[current]}))
                    }
                    "/_matrix/client/v3/rooms/channel/state/m.room.encryption/"=>Reply::Json(404,json!({"errcode":"M_NOT_FOUND"})),
                    "/_matrix/client/v3/rooms/channel/state" => Reply::Json(200,json!([
                        {"type":"m.room.create","sender":"sender"},
                        {"type":"m.room.join_rules","content":{"join_rule":"invite"}},
                        {"type":"m.room.member","state_key":"sender","content":{"membership":"join"}},
                        {"type":"m.room.member","state_key":"@reader:example.org","content":{"membership":"join"}}
                    ])),
                    path if path.starts_with("/_matrix/media/v3/upload?")=>Reply::Json(200,json!({"content_uri":"mxc://matrix.example/file"})),
                    path if path.starts_with("/_matrix/client/v3/rooms/channel/send/")=>{assert_eq!(seen.method,"PUT");Reply::Json(200,json!({"event_id":"event"}))},
                    path if path.starts_with("/_matrix/client/v3/rooms/channel/redact/event/")=>Reply::Json(200,json!({})),
                    other=>panic!("unexpected provider route {other}"),
                }
            }
        }).await;
        *origin.lock().unwrap() = fake.origin.clone();
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let c = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: platform.into(),
            account: match platform {
                "github" => "owner/repo",
                "teams" => "app-1/teams",
                _ => "sender",
            }
            .into(),
            gateway: if platform == "teams" {
                format!("{}/tenant/oauth2/v2.0/token", fake.origin)
            } else {
                fake.origin.clone()
            },
            gateway_pin: fake.pin,
        };
        let request = Request::Post {
            thread: None,
            target: if platform == "matrix" {
                "@reader:example.org".into()
            } else {
                "channel".into()
            },
            text: if platform == "slack" {
                "<!channel> <!here> <@U123> & prose"
            } else if platform == "github" {
                "@someone"
            } else {
                "hello"
            }
            .into(),
            files: vec![File {
                name: "note.txt".into(),
                media_type: "text/plain".into(),
                bytes: b"file from a platform human".to_vec(),
            }],
        };
        let (creator, cell, policy) = install(
            &c,
            &env,
            &profile,
            fake.destination(),
            &request,
            value.as_bytes(),
        )
        .await;
        let gate = Gate::start(&env, c).await;
        let rejected = gate
            .call(call(
                &creator,
                &cell,
                &policy,
                &profile,
                &request,
                UseEffect::Internal,
                &env,
            ))
            .await;
        assert!(matches!(rejected.result, UseResult::Refused(_)));
        assert!(fake.seen().is_empty());
        let answer = gate
            .call(call(
                &creator,
                &cell,
                &policy,
                &profile,
                &request,
                effect(),
                &env,
            ))
            .await;
        let (status, _) = output(&answer, value.as_bytes());
        assert!((200..300).contains(&status));
        assert!(!fake.seen().is_empty());
        if platform == "teams" {
            // The upload and the post shared one minted token.
            assert_eq!(
                fake.seen()
                    .iter()
                    .filter(|seen| seen.path.ends_with("/token"))
                    .count(),
                1
            );
        }
        if platform == "matrix" {
            let (_, bytes) = output(&answer, value.as_bytes());
            let parts: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let parts: Vec<String> = serde_json::from_value(parts["bridge_parts"].clone()).unwrap();
            let delete = Request::Delete {
                target: "@reader:example.org".into(),
                post: parts.join(" "),
            };
            let answer = gate
                .call(call(
                    &creator,
                    &cell,
                    &policy,
                    &profile,
                    &delete,
                    effect(),
                    &env,
                ))
                .await;
            assert_eq!(output(&answer, value.as_bytes()).0, 200);
            assert_eq!(
                fake.seen()
                    .iter()
                    .filter(|s| s
                        .path
                        .starts_with("/_matrix/client/v3/rooms/channel/redact/event/"))
                    .count(),
                2
            );
        }
        if platform == "slack" {
            let delete = Request::Delete {
                target: "channel".into(),
                post: "1.2".into(),
            };
            let answer = gate
                .call(call(
                    &creator,
                    &cell,
                    &policy,
                    &profile,
                    &delete,
                    effect(),
                    &env,
                ))
                .await;
            assert_eq!(output(&answer, value.as_bytes()).0, 200);
            assert_eq!(fake.seen().last().unwrap().path, "/api/chat.delete");
        }
        gate.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twilio_signature_verdict_binds_exact_callback_and_sorted_parameters() {
    use hmac::{Hmac, KeyInit, Mac};
    let env = Env::new();
    let mut config = env.config();
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let key = random32();
    let profile = Profile {
        platform: "twilio".into(),
        account: "account".into(),
        gateway: "https://example.test/callback?x=1".into(),
        gateway_pin: [0; 32],
    };
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&key).unwrap();
    mac.update(b"https://example.test/callback?x=1BodyhelloFrom+15551234567MessageSidmessage-17");
    let signature = data_encoding::BASE64.encode(&mac.finalize().into_bytes());
    let request = Request::VerifyTwilio {
        url: profile.gateway.clone(),
        form: "MessageSid=message-17&From=%2B15551234567&Body=hello".into(),
        signature,
    };
    let (creator, cell, p) = install(&c, &env, &profile, executable(), &request, &key).await;
    let answer = c
        .use_secret(call(
            &creator,
            &cell,
            &p,
            &profile,
            &request,
            UseEffect::Internal,
            &env,
        ))
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output(&answer, &key).1).unwrap(),
        json!({"valid":true})
    );
    let mut altered = request;
    if let Request::VerifyTwilio { form, .. } = &mut altered {
        form.push('x');
    }
    let answer = c
        .use_secret(call(
            &creator,
            &cell,
            &p,
            &profile,
            &altered,
            UseEffect::Internal,
            &env,
        ))
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output(&answer, &key).1).unwrap(),
        json!({"valid":false})
    );
}

async fn line(s: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let b = s.read_u8().await.unwrap();
        bytes.push(b);
        if b == b'\n' {
            return bytes;
        }
        assert!(bytes.len() < 8192);
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slack_definitive_provider_rejections_are_refused() {
    for error in [
        "channel_not_found",
        "msg_too_long",
        "ratelimited",
        "fatal_error",
        "internal_error",
        "service_unavailable",
    ] {
        for request in [
            Request::Post {
                thread: None,
                target: "channel".into(),
                text: "hello".into(),
                files: vec![],
            },
            Request::Delete {
                target: "channel".into(),
                post: "1.2".into(),
            },
            Request::Upload {
                target: "channel".into(),
                file: File {
                    name: "file.txt".into(),
                    media_type: "text/plain".into(),
                    bytes: b"file".to_vec(),
                },
            },
        ] {
            let env = Env::new();
            let ca = rtk_testkit::TestCa::new();
            let fake = Fake::start(&ca, move |_| {
                Reply::Json(200, json!({"ok":false,"error":error}))
            })
            .await;
            let mut config = env.config();
            config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
            config.reviewed_adapters.insert(reviewed("bridge-platform"));
            let custodian = Custodian::open(config).await.unwrap();
            let profile = Profile {
                platform: "slack".into(),
                account: "sender".into(),
                gateway: fake.origin.clone(),
                gateway_pin: fake.pin,
            };
            let value = data_encoding::HEXLOWER.encode(&random32());
            let (creator, cell, policy) = install(
                &custodian,
                &env,
                &profile,
                fake.destination(),
                &request,
                value.as_bytes(),
            )
            .await;
            let answer = custodian
                .use_secret(call(
                    &creator,
                    &cell,
                    &policy,
                    &profile,
                    &request,
                    effect(),
                    &env,
                ))
                .await;
            if matches!(
                error,
                "ratelimited" | "fatal_error" | "internal_error" | "service_unavailable"
            ) {
                assert!(
                    matches!(
                        answer.result,
                        UseResult::Refused(Outcome::OutcomeUnknown { .. })
                    ),
                    "{error}"
                );
            } else {
                assert!(
                    matches!(answer.result, UseResult::Refused(Outcome::Failed)),
                    "{error}"
                );
            }
            assert_eq!(fake.seen().len(), 1);
        }
    }
}

/// A reply a provider's rejection discards is still checked for an echo (§7.11 scrubbing: every
/// match of the value is recorded as `secret-echo-detected`), toward a Tier H or M value too.
/// A Slack post answered `{"ok": false}` is refused `failed`; the signed record of that refusal
/// holds an echo exactly when the error body carried the value, and the creator is told to
/// rotate at the source.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_h_or_m_rejection_records_the_echo_it_discards() {
    // A Tier H token (the public cap is 48) and a Tier M one (cap 38).
    for (value, cap) in [
        ("Zk9vQ2mX7pLw4nRtY8cHj3Bd6FsA1eGu5oVi", 48),
        ("Xc7Lp2Qm9Vr4Tn8Wb3Hj", 38),
    ] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, move |seen| {
            let mut body = json!({"ok": false, "error": "invalid_auth"});
            if String::from_utf8_lossy(&seen.body).contains("echo") {
                body["detail"] = json!(value);
            }
            Reply::Json(200, body)
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let custodian = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: "slack".into(),
            account: "account".into(),
            gateway: fake.origin.clone(),
            gateway_pin: fake.pin,
        };
        let post = |text: &str| Request::Post {
            thread: None,
            target: "C1".into(),
            text: text.into(),
            files: vec![],
        };
        let (creator, cell, policy) = install(
            &custodian,
            &env,
            &profile,
            fake.destination(),
            &post("hello"),
            value.as_bytes(),
        )
        .await;
        assert_eq!(custodian.explain(policy.handle).await.unwrap().cap, cap);
        let use_once = |text: &str| {
            custodian.use_secret(call(
                &creator,
                &cell,
                &policy,
                &profile,
                &post(text),
                effect(),
                &env,
            ))
        };
        let clean = use_once("hello").await;
        assert_eq!(refusal(&clean), Outcome::Failed, "{value}");
        assert!(!clean.ledger.unwrap().statement.echo_detected, "{value}");
        assert!(
            custodian
                .explain(policy.handle)
                .await
                .unwrap()
                .advice
                .is_empty(),
            "{value}: nothing echoed yet"
        );
        let echoed = use_once("echo").await;
        assert_eq!(refusal(&echoed), Outcome::Failed, "{value}");
        assert!(echoed.ledger.unwrap().statement.echo_detected, "{value}");
        assert!(
            !custodian
                .explain(policy.handle)
                .await
                .unwrap()
                .advice
                .is_empty(),
            "{value}: the creator is told to rotate"
        );
        assert_eq!(fake.seen().len(), 2, "{value}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_imap_authenticate_only_after_starttls_and_keep_sasl_inside_custody() {
    // The last server has no IDLE (RFC 2177), and is never asked for it.
    for (smtp, notify, idles) in [
        (true, false, false),
        (true, true, false),
        (false, false, true),
        (false, false, false),
    ] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let cert = ca.issue_localhost();
        let pin = rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
            .unwrap()
            .0;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!(
            "{}://127.0.0.1:{}",
            if smtp { "smtp" } else { "imap" },
            listener.local_addr().unwrap().port()
        );
        let password = data_encoding::HEXLOWER.encode(&random32());
        let mut config = env.config();
        config.network = Some(network(&ca, &[&origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let c = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: "email".into(),
            account: "bridge@example.test".into(),
            gateway: origin.clone(),
            gateway_pin: pin,
        };
        let key = rtk_links::locator::LocatorKey::generate(&mut rtk_crypto::OsRng);
        let target = rtk_proto::LocatorTarget {
            space: rtk_types::SpaceId::from_bytes(random16()),
            kind: rtk_proto::LocatorKind::Message,
            seq: rtk_types::Seq(7),
            header_digest: rtk_types::HeaderDigest::from_bytes(random32()),
        };
        let reference =
            rtk_links::locator::native(&key.seal(&target, &mut rtk_crypto::OsRng).unwrap());
        let request = if notify {
            use rtk_links::notify::{Event, LocalAliases, Locator, Notice, OptIns};
            let mut aliases = LocalAliases::default();
            let space = target.space;
            aliases.set_space(space, "My room".into()).unwrap();
            let locator = Locator::parse(reference.clone()).unwrap();
            let notice = Notice::build(
                &aliases,
                space,
                Event::Digest,
                17,
                locator,
                None,
                OptIns::default(),
            )
            .unwrap();
            Request::Notify {
                target: "human@example.test".into(),
                notice: notice.bytes().unwrap(),
            }
        } else if smtp {
            Request::Mail {
                from: "bridge@example.test".into(),
                to: "human@example.test".into(),
                mime: b"Subject: safe\r\n\r\nhello\r\n.leading dot".to_vec(),
            }
        } else {
            Request::Mailbox {
                mailbox: "INBOX".into(),
                after_uid: 0,
                uid_validity: None,
                idle: true,
            }
        };
        let (creator, cell, p) = install(
            &c,
            &env,
            &profile,
            Destination::Origin {
                origin,
                identity_pin: pin,
            },
            &request,
            password.as_bytes(),
        )
        .await;
        let gate = Gate::start(&env, c.clone()).await;
        let server = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            if smtp {
                tcp.write_all(b"220 fixture\r\n").await.unwrap();
                assert!(line(&mut tcp).await.starts_with(b"EHLO "));
                tcp.write_all(b"250-fixture\r\n250 STARTTLS\r\n")
                    .await
                    .unwrap();
                assert_eq!(line(&mut tcp).await, b"STARTTLS\r\n");
                tcp.write_all(b"220 upgrade\r\n").await.unwrap();
            } else {
                tcp.write_all(b"* OK fixture\r\n").await.unwrap();
                assert_eq!(line(&mut tcp).await, b"rtk0 STARTTLS\r\n");
                tcp.write_all(b"rtk0 OK upgraded\r\n").await.unwrap();
            }
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()))
                .accept(tcp)
                .await
                .unwrap();
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            let mut expected = vec![0];
            expected.extend(profile.account.as_bytes());
            expected.push(0);
            expected.extend(password.as_bytes());
            if smtp {
                assert_eq!(line(&mut tls).await, b"EHLO localhost\r\n");
                tls.write_all(b"250-fixture\r\n250 AUTH PLAIN\r\n")
                    .await
                    .unwrap();
                let auth = line(&mut tls).await;
                let auth = std::str::from_utf8(&auth)
                    .unwrap()
                    .trim()
                    .strip_prefix("AUTH PLAIN ")
                    .unwrap();
                assert_eq!(
                    data_encoding::BASE64.decode(auth.as_bytes()).unwrap(),
                    expected
                );
                tls.write_all(b"235 authenticated\r\n").await.unwrap();
                assert_eq!(line(&mut tls).await, b"MAIL FROM:<bridge@example.test>\r\n");
                tls.write_all(b"250 ok\r\n").await.unwrap();
                assert_eq!(line(&mut tls).await, b"RCPT TO:<human@example.test>\r\n");
                tls.write_all(b"250 ok\r\n").await.unwrap();
                assert_eq!(line(&mut tls).await, b"DATA\r\n");
                tls.write_all(b"354 send\r\n").await.unwrap();
                let mut bytes = vec![];
                loop {
                    let l = line(&mut tls).await;
                    if l == b".\r\n" {
                        break;
                    }
                    bytes.extend(l);
                }
                if notify {
                    let message = std::str::from_utf8(&bytes).unwrap();
                    let (headers, body) = message.split_once("\r\n\r\n").unwrap();
                    assert!(headers.contains("Subject: Ratatoskr activity\r\n"));
                    assert!(headers.contains("Content-Transfer-Encoding: base64"));
                    assert!(body.is_ascii() && body.lines().all(|line| line.len() <= 76));
                    let decoded = data_encoding::BASE64
                        .decode(body.lines().collect::<String>().as_bytes())
                        .unwrap();
                    let Request::Notify { notice, .. } = &request else {
                        unreachable!()
                    };
                    assert_eq!(&decoded, notice);
                    let data: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
                    let parsed =
                        rtk_links::locator::parse(data["locator"].as_str().unwrap()).unwrap();
                    assert_eq!(key.open(&parsed).unwrap(), target);
                    assert_eq!(
                        data,
                        json!({
                            "event":"digest", "space_alias":"My room", "count":"6–20",
                            "locator":reference
                        })
                    );
                } else {
                    assert!(String::from_utf8_lossy(&bytes).contains("..leading dot"));
                }
                tls.write_all(b"250 queued\r\n").await.unwrap();
            } else {
                assert_eq!(line(&mut tls).await, b"cap CAPABILITY\r\n");
                let able = if idles { " IDLE" } else { "" };
                tls.write_all(
                    format!("* CAPABILITY IMAP4rev1 AUTH=PLAIN{able}\r\ncap OK ready\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
                assert_eq!(line(&mut tls).await, b"auth AUTHENTICATE PLAIN\r\n");
                tls.write_all(b"+\r\n").await.unwrap();
                let auth = line(&mut tls).await;
                assert_eq!(
                    data_encoding::BASE64
                        .decode(auth.strip_suffix(b"\r\n").unwrap())
                        .unwrap(),
                    expected
                );
                tls.write_all(b"auth OK authenticated\r\n").await.unwrap();
                assert_eq!(line(&mut tls).await, b"select SELECT \"INBOX\"\r\n");
                tls.write_all(b"* OK [UIDVALIDITY 123] stable\r\nselect OK selected\r\n")
                    .await
                    .unwrap();
                for _ in 0..2 {
                    assert_eq!(line(&mut tls).await, b"search UID SEARCH UID 1:*\r\n");
                    tls.write_all(b"* SEARCH\r\nsearch OK empty\r\n")
                        .await
                        .unwrap();
                    if !idles {
                        continue;
                    }
                    assert_eq!(line(&mut tls).await, b"idle IDLE\r\n");
                    tls.write_all(b"+ waiting\r\n* 1 EX").await.unwrap();
                    assert_eq!(line(&mut tls).await, b"DONE\r\n");
                    tls.write_all(b"ISTS\r\nidle OK ended\r\n").await.unwrap();
                }
                assert_eq!(line(&mut tls).await, b"search UID SEARCH UID 1:*\r\n");
                tls.write_all(b"* SEARCH 7\r\nsearch OK found\r\n")
                    .await
                    .unwrap();
                assert_eq!(
                    line(&mut tls).await,
                    b"fetch UID FETCH 7 (UID BODY.PEEK[])\r\n"
                );
                tls.write_all(b"* 1 FETCH (UID 7 BODY[] {5}\r\nhello)\r\nfetch OK done\r\n")
                    .await
                    .unwrap();
                let mut byte = [0];
                assert!(
                    matches!(tls.read(&mut byte).await, Ok(0) | Err(_)),
                    "retiring the mailbox credential closes TLS"
                );
            }
        };
        let client = async {
            if !smtp {
                for _ in 0..2 {
                    let start = std::time::Instant::now();
                    let quiet = gate
                        .call(call(
                            &creator,
                            &cell,
                            &p,
                            &profile,
                            &request,
                            UseEffect::Internal,
                            &env,
                        ))
                        .await;
                    assert!(start.elapsed() < std::time::Duration::from_secs(8));
                    let quiet: serde_json::Value =
                        serde_json::from_slice(&output(&quiet, password.as_bytes()).1).unwrap();
                    assert!(quiet["mail"].is_null());
                    assert_eq!(quiet["uid"], 0);
                    assert_eq!(quiet["uid_validity"], 123);
                }
                // A position from before the server numbered the mailbox anew: the answer names the
                // new number, and the server is asked nothing.
                let before = Request::Mailbox {
                    mailbox: "INBOX".into(),
                    after_uid: 6,
                    uid_validity: Some(122),
                    idle: true,
                };
                let anew = gate
                    .call(call(
                        &creator,
                        &cell,
                        &p,
                        &profile,
                        &before,
                        UseEffect::Internal,
                        &env,
                    ))
                    .await;
                let anew: serde_json::Value =
                    serde_json::from_slice(&output(&anew, password.as_bytes()).1).unwrap();
                assert!(anew["mail"].is_null());
                assert_eq!(anew["uid_validity"], 123);
            }
            let answer = gate
                .call(call(
                    &creator,
                    &cell,
                    &p,
                    &profile,
                    &request,
                    if smtp { effect() } else { UseEffect::Internal },
                    &env,
                ))
                .await;
            let (status, body) = output(&answer, password.as_bytes());
            assert_eq!(status, if smtp { 250 } else { 200 });
            if !smtp {
                let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(value["uid"], 7);
                assert_eq!(
                    data_encoding::BASE64
                        .decode(value["mail"].as_str().unwrap().as_bytes())
                        .unwrap(),
                    b"hello"
                );
                c.burn(p.handle).await.unwrap();
                let answer = gate
                    .call(call(
                        &creator,
                        &cell,
                        &p,
                        &profile,
                        &request,
                        UseEffect::Internal,
                        &env,
                    ))
                    .await;
                assert!(matches!(answer.result, UseResult::Refused(_)));
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(25), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
        if notify {
            let Request::Notify { target, notice } = &request else {
                unreachable!()
            };
            let mut extra = notice.clone();
            extra.pop();
            extra.extend_from_slice(br#","message":"unexpected"}"#);
            let mut padding = notice.clone();
            padding.push(b' ');
            let malformed = std::str::from_utf8(notice)
                .unwrap()
                .replace(&reference, "ratatoskr:loc/key.sealed")
                .into_bytes();
            for notice in [extra, padding, malformed, b"not a notification".to_vec()] {
                let invalid = Request::Notify {
                    target: target.clone(),
                    notice,
                };
                let answer = gate
                    .call(call(
                        &creator,
                        &cell,
                        &p,
                        &profile,
                        &invalid,
                        effect(),
                        &env,
                    ))
                    .await;
                assert!(matches!(
                    answer.result,
                    UseResult::Refused(Outcome::SecretUseDenied {
                        reason: Some(SecretUseDeniedReason::OutsideAdapter)
                    })
                ));
            }
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
        } else if smtp {
            let spoofed = Request::Mail {
                from: "spoof@example.test".into(),
                to: "human@example.test".into(),
                mime: b"Subject: spoofed\r\n\r\nhello".to_vec(),
            };
            let answer = gate
                .call(call(
                    &creator,
                    &cell,
                    &p,
                    &profile,
                    &spoofed,
                    effect(),
                    &env,
                ))
                .await;
            assert!(matches!(
                answer.result,
                UseResult::Refused(Outcome::SecretUseDenied {
                    reason: Some(SecretUseDeniedReason::OutsideAdapter)
                })
            ));
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
        }
        gate.close().await;
    }
}

proptest::proptest! {
    #[test]
    fn untrusted_platform_documents_are_bounded(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)) {
        let _=Request::decode(&bytes);
        let _=Output::decode(&bytes);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slack_socket_mode_acks_after_receipt_and_discord_gateway_auth_stays_in_custody() {
    use futures::{SinkExt, StreamExt};
    for platform in ["slack", "discord"] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let certificate = ca.issue_localhost();
        let pin = rtk_net::tls::SpkiPin::from_certificate(&certificate.chain()[0])
            .unwrap()
            .0;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = format!("wss://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let token = data_encoding::HEXLOWER.encode(&random32());
        let fake = Fake::start(&ca, {
            let gateway = gateway.clone();
            let token = token.clone();
            move |seen| {
                assert_eq!(seen.path, "/api/apps.connections.open");
                assert_eq!(
                    seen.authorization.as_deref(),
                    Some(format!("Bearer {token}").as_str())
                );
                Reply::Json(
                    200,
                    json!({"ok":true,"url":format!("{gateway}/socket?ticket=ephemeral")}),
                )
            }
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin, &gateway], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let c = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: platform.into(),
            account: "workspace".into(),
            gateway,
            gateway_pin: pin,
        };
        let request = Request::Socket {
            acknowledge: None,
            resume: None,
        };
        let (creator, cell, p) = install(
            &c,
            &env,
            &profile,
            fake.destination(),
            &request,
            token.as_bytes(),
        )
        .await;
        let gate = Gate::start(&env, c.clone()).await;
        let delivered = tokio::sync::Notify::new();
        let heartbeat_observed = tokio::sync::Notify::new();
        let quiet_poll_complete = tokio::sync::Notify::new();
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(certificate.server_config()))
                .accept(tcp)
                .await
                .unwrap();
            let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
            if platform == "slack" {
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    json!({"type":"hello"}).to_string().into(),
                ))
                .await
                .unwrap();
                ws.send(tokio_tungstenite::tungstenite::Message::Text(json!({"type":"events_api","envelope_id":"env-1","payload":{"event_id":"event-1","team_id":"team","event":{"user":"human","channel":"channel","text":"hello","ts":"1.2"}}}).to_string().into())).await.unwrap();
                let ack = ws.next().await.unwrap().unwrap();
                let ack: serde_json::Value = serde_json::from_slice(&ack.into_data()).unwrap();
                assert_eq!(ack, json!({"envelope_id":"env-1"}));
                quiet_poll_complete.notified().await;
                ws.send(tokio_tungstenite::tungstenite::Message::Text(json!({"type":"events_api","envelope_id":"env-2","payload":{"event_id":"event-2"}}).to_string().into())).await.unwrap();
                assert!(
                    matches!(
                        ws.next().await,
                        None | Some(Err(_))
                            | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
                    ),
                    "revoking the socket credential closes it"
                );
            } else {
                // A long heartbeat interval: the bridge sends one heartbeat at once, and the
                // gateway asks for the next when it wants it (op 1), so no heartbeat waits on
                // the wall clock.
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    json!({"op":10,"d":{"heartbeat_interval":120000}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                let identify = ws.next().await.unwrap().unwrap();
                let identify: serde_json::Value =
                    serde_json::from_slice(&identify.into_data()).unwrap();
                assert_eq!(identify["op"], 2);
                assert_eq!(identify["d"]["token"], token);
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    json!({"op":0,"s":1,"t":"READY","d":{"session_id":"session-1"}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                let first = ws.next().await.unwrap().unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&first.into_data()).unwrap()["op"],
                    1
                );
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    json!({"op":11,"d":null}).to_string().into(),
                ))
                .await
                .unwrap();
                ws.send(tokio_tungstenite::tungstenite::Message::Text(json!({"op":0,"s":2,"t":"MESSAGE_CREATE","d":{"id":"message-1","content":"hello"}}).to_string().into())).await.unwrap();
                delivered.notified().await;
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    json!({"op":1,"d":null}).to_string().into(),
                ))
                .await
                .unwrap();
                let next = ws.next().await.unwrap().unwrap();
                let next: serde_json::Value = serde_json::from_slice(&next.into_data()).unwrap();
                assert_eq!(next["op"], 1);
                assert_eq!(next["d"], 2);
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    json!({"op":11,"d":null}).to_string().into(),
                ))
                .await
                .unwrap();
                heartbeat_observed.notify_one();
                // The original connection is still alive when the bridge asks to rewind.
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = tokio_rustls::TlsAcceptor::from(Arc::new(certificate.server_config()))
                    .accept(tcp)
                    .await
                    .unwrap();
                let mut resumed = tokio_tungstenite::accept_async(tls).await.unwrap();
                resumed
                    .send(tokio_tungstenite::tungstenite::Message::Text(
                        json!({"op":10,"d":{"heartbeat_interval":120000}})
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
                let resume: serde_json::Value =
                    serde_json::from_slice(&resumed.next().await.unwrap().unwrap().into_data())
                        .unwrap();
                assert_eq!(resume["op"], 6);
                assert_eq!(resume["d"]["session_id"], "session-1");
                assert_eq!(resume["d"]["seq"], 1);
                for sequence in [2, 3] {
                    resumed.send(tokio_tungstenite::tungstenite::Message::Text(json!({"op":0,"s":sequence,"t":"MESSAGE_CREATE","d":{"id":format!("message-{sequence}"),"content":"replayed"}}).to_string().into())).await.unwrap();
                }
                loop {
                    match resumed.next().await {
                        None
                        | Some(Err(_))
                        | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) => break,
                        Some(Ok(message)) => {
                            assert_eq!(
                                serde_json::from_slice::<serde_json::Value>(&message.into_data())
                                    .unwrap()["op"],
                                1
                            );
                            let _ = resumed
                                .send(tokio_tungstenite::tungstenite::Message::Text(
                                    json!({"op":11,"d":null}).to_string().into(),
                                ))
                                .await;
                        }
                    }
                }
            }
        };
        let client = async {
            let answer = gate
                .call(call(
                    &creator,
                    &cell,
                    &p,
                    &profile,
                    &request,
                    UseEffect::Internal,
                    &env,
                ))
                .await;
            let (status, mut body) = output(&answer, token.as_bytes());
            assert_eq!(status, 200);
            let mut event: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if platform == "discord" {
                // The session's position comes before any message, so a quiet session resumes.
                assert!(event["event"].is_null());
                assert_eq!(event["cursor"], json!({"session":"session-1","sequence":1}));
                let next = Request::Socket {
                    acknowledge: None,
                    resume: serde_json::from_value(event["cursor"].clone()).unwrap(),
                };
                let answer = gate
                    .call(call(
                        &creator,
                        &cell,
                        &p,
                        &profile,
                        &next,
                        UseEffect::Internal,
                        &env,
                    ))
                    .await;
                body = output(&answer, token.as_bytes()).1;
                event = serde_json::from_slice(&body).unwrap();
            }
            if platform == "slack" {
                assert_eq!(event["acknowledge"], "env-1");
                let replay = gate
                    .call(call(
                        &creator,
                        &cell,
                        &p,
                        &profile,
                        &request,
                        UseEffect::Internal,
                        &env,
                    ))
                    .await;
                assert_eq!(
                    *output(&replay, token.as_bytes()).1,
                    *body,
                    "unacknowledged event must not disappear"
                );
                let ack = Request::Socket {
                    acknowledge: Some("env-1".into()),
                    resume: None,
                };
                let next = gate
                    .call(call(
                        &creator,
                        &cell,
                        &p,
                        &profile,
                        &ack,
                        UseEffect::Internal,
                        &env,
                    ))
                    .await;
                let quiet: serde_json::Value =
                    serde_json::from_slice(&output(&next, token.as_bytes()).1).unwrap();
                assert!(quiet["event"].is_null());
                assert!(quiet["acknowledge"].is_null());
                quiet_poll_complete.notify_one();
                let next = gate
                    .call(call(
                        &creator,
                        &cell,
                        &p,
                        &profile,
                        &ack,
                        UseEffect::Internal,
                        &env,
                    ))
                    .await;
                let next: serde_json::Value =
                    serde_json::from_slice(&output(&next, token.as_bytes()).1).unwrap();
                assert_eq!(next["acknowledge"], "env-2");
            } else {
                assert_eq!(event["cursor"]["session"], "session-1");
                assert_eq!(event["cursor"]["sequence"], 2);
                delivered.notify_one();
                heartbeat_observed.notified().await;
                for (committed, expected) in [(1, 2), (2, 3)] {
                    let rewind = Request::Socket {
                        acknowledge: None,
                        resume: Some(rtk_custodian::adapter::platform::Cursor {
                            session: "session-1".into(),
                            sequence: committed,
                        }),
                    };
                    let answer = gate
                        .call(call(
                            &creator,
                            &cell,
                            &p,
                            &profile,
                            &rewind,
                            UseEffect::Internal,
                            &env,
                        ))
                        .await;
                    let replay: serde_json::Value =
                        serde_json::from_slice(&output(&answer, token.as_bytes()).1).unwrap();
                    assert_eq!(replay["cursor"]["sequence"], expected);
                }
            }
            if platform == "slack" {
                c.revoke(p.handle).await.unwrap();
            } else {
                c.burn(p.handle).await.unwrap();
            }
            let answer = gate
                .call(call(
                    &creator,
                    &cell,
                    &p,
                    &profile,
                    &request,
                    UseEffect::Internal,
                    &env,
                ))
                .await;
            assert!(matches!(answer.result, UseResult::Refused(_)));
        };
        // A hang guard only: the quiet Slack poll alone waits out its fifteen seconds.
        tokio::time::timeout(std::time::Duration::from_secs(180), async {
            tokio::join!(server, client);
        })
        .await
        .expect("the socket sessions finish");
        gate.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_new_journaled_duplicate_tolerant_attempt_can_repeat_an_ambiguous_post() {
    for platform in ["slack", "sms"] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fake = Fake::start(&ca, {
            let count = count.clone();
            move |_| {
                if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    Reply::Json(429, json!({"error":"ratelimited"}))
                } else {
                    Reply::Json(200, json!({"ok":true,"ts":"posted"}))
                }
            }
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let c = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: platform.into(),
            account: "sender".into(),
            gateway: fake.origin.clone(),
            gateway_pin: fake.pin,
        };
        let request = Request::Post {
            thread: None,
            target: "recipient".into(),
            text: "hello".into(),
            files: vec![],
        };
        let value = random32();
        // Header credentials must be printable; the value still originates only in custody.
        let value = data_encoding::HEXLOWER.encode(&value);
        let (creator, cell, p) = install(
            &c,
            &env,
            &profile,
            fake.destination(),
            &request,
            value.as_bytes(),
        )
        .await;
        let mut use_call = call(&creator, &cell, &p, &profile, &request, effect(), &env);
        let first = c.use_secret(use_call.clone()).await;
        assert!(matches!(
            first.result,
            UseResult::Refused(rtk_types::Outcome::OutcomeUnknown { .. })
        ));
        use_call.passport.statement.nonce = random32();
        use_call.passport =
            rtk_proto::Signed::sign(use_call.passport.statement, &cell.key).unwrap();
        let same = c.use_secret(use_call.clone()).await;
        assert!(matches!(
            same.result,
            UseResult::Refused(rtk_types::Outcome::OutcomeUnknown { .. })
        ));
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        use_call.passport.statement.nonce = random32();
        if let UseEffect::Journaled { attempt_id, .. } = &mut use_call.passport.statement.effect {
            *attempt_id = AttemptId::from_bytes(random16());
        }
        use_call.passport =
            rtk_proto::Signed::sign(use_call.passport.statement, &cell.key).unwrap();
        let next = c.use_secret(use_call).await;
        if platform == "slack" {
            assert_eq!(output(&next, value.as_bytes()).0, 200);
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        } else {
            assert!(matches!(
                next.result,
                UseResult::Refused(rtk_types::Outcome::OutcomeUnknown { .. })
            ));
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twilio_mms_sends_hosted_media_urls_with_custodian_basic_auth() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let secret = data_encoding::HEXLOWER.encode(&random32());
    let fake = Fake::start(&ca, {
        let secret = secret.clone();
        move |seen| {
            assert_eq!(seen.path, "/2010-04-01/Accounts/account/Messages.json");
            assert_eq!(
                seen.authorization.as_deref(),
                Some(
                    format!(
                        "Basic {}",
                        data_encoding::BASE64.encode(format!("account:{secret}").as_bytes())
                    )
                    .as_str()
                )
            );
            let fields = url::form_urlencoded::parse(&seen.body)
                .into_owned()
                .collect::<std::collections::BTreeMap<_, _>>();
            assert_eq!(fields["From"], "+15550000001");
            assert_eq!(fields["To"], "+15550000002");
            assert_eq!(fields["MediaUrl"], "https://media.example.test/attachment");
            Reply::Json(201, json!({"sid":"message-1"}))
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "twilio".into(),
        account: "account".into(),
        gateway: "+15550000001".into(),
        gateway_pin: fake.pin,
    };
    let request = Request::PostMedia {
        target: "+15550000002".into(),
        text: "a file".into(),
        urls: vec!["https://media.example.test/attachment".into()],
    };
    let (creator, cell, p) = install(
        &c,
        &env,
        &profile,
        fake.destination(),
        &request,
        secret.as_bytes(),
    )
    .await;
    let result = c
        .use_secret(call(
            &creator,
            &cell,
            &p,
            &profile,
            &request,
            effect(),
            &env,
        ))
        .await;
    assert_eq!(output(&result, secret.as_bytes()).0, 201);
    let raw = Request::Post {
        thread: None,
        target: "+15550000002".into(),
        text: "a file".into(),
        files: vec![File {
            name: "file.txt".into(),
            media_type: "text/plain".into(),
            bytes: vec![1],
        }],
    };
    let refused = c
        .use_secret(call(&creator, &cell, &p, &profile, &raw, effect(), &env))
        .await;
    assert_eq!(refusal(&refused), rtk_types::Outcome::CapabilityAbsent);
    assert_eq!(
        fake.seen().len(),
        1,
        "an unavailable raw upload must not reach the provider"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_are_file_reads_and_cannot_spend_receive_only_authority_on_posts() {
    for (platform, safe, forbidden) in [
        (
            "slack",
            "/files-pri/team/file/note.txt",
            "/api/chat.postMessage?channel=C&text=attack",
        ),
        (
            "github",
            "/repos/owner/repo/contents/note.txt",
            "/repos/owner/other/contents/note.txt",
        ),
        (
            "discord",
            "/attachments/channel/file/note.txt",
            "/api/v10/channels/channel/messages",
        ),
        (
            "teams",
            "/v3/attachments/file/views/original",
            "/v3/conversations/channel/activities",
        ),
        (
            "matrix",
            "/_matrix/client/v1/media/download/server/file",
            "/_matrix/client/v3/rooms/room/send/m.room.message/1",
        ),
        ("sms", "/v2/media/file", "/v2/messages"),
        (
            "twilio",
            "/2010-04-01/Accounts/account/Messages/message/Media/file",
            "/2010-04-01/Accounts/account/Messages.json",
        ),
        (
            "telegram",
            "/file/anything",
            "/sendMessage?chat_id=1&text=attack",
        ),
    ] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, move |seen| {
            if platform == "teams" && seen.path == "/token" {
                return Reply::Json(
                    200,
                    json!({"token_type":"Bearer","expires_in":3600,"access_token":"minted"}),
                );
            }
            assert_eq!(seen.method, "GET");
            assert_eq!(seen.path, safe);
            // Discord's files, and those at an SMS provider's media origin, are public links.
            assert_eq!(
                seen.authorization.is_some(),
                !matches!(platform, "discord" | "sms")
            );
            Reply::Raw(200, vec![], b"downloaded file".to_vec())
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let custodian = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: platform.into(),
            account: if platform == "github" {
                "owner/repo"
            } else {
                "account"
            }
            .into(),
            gateway: if platform == "teams" {
                format!("{}/token", fake.origin)
            } else {
                fake.origin.clone()
            },
            gateway_pin: fake.pin,
        };
        let request = Request::Download {
            url: format!("{}{forbidden}", fake.origin),
        };
        // High-entropy: refused uses spend nothing of it (a Tier L credential's admitted uses
        // each spend one of N_try, refused or not).
        let credential = format!("dl_{}", data_encoding::HEXLOWER.encode(&random16()));
        let (creator, cell, policy) = install(
            &custodian,
            &env,
            &profile,
            fake.destination(),
            &request,
            credential.as_bytes(),
        )
        .await;
        for path in [
            forbidden,
            "/api/chat.delete",
            "/bot/sendMessage",
            "/files/../api/chat.postMessage",
            "/files/%252e%252e/api/chat.postMessage",
        ] {
            let request = Request::Download {
                url: format!("{}{path}", fake.origin),
            };
            let answer = custodian
                .use_secret(call(
                    &creator,
                    &cell,
                    &policy,
                    &profile,
                    &request,
                    UseEffect::Internal,
                    &env,
                ))
                .await;
            assert!(
                matches!(answer.result, UseResult::Refused(_)),
                "{platform}: {path}"
            );
        }
        let mutation = Request::Post {
            thread: None,
            target: "channel".into(),
            text: "not authorized".into(),
            files: vec![],
        };
        for effect in [UseEffect::Internal, effect()] {
            let answer = custodian
                .use_secret(call(
                    &creator, &cell, &policy, &profile, &mutation, effect, &env,
                ))
                .await;
            assert!(
                matches!(answer.result, UseResult::Refused(_)),
                "download grant must not authorize send"
            );
        }
        assert!(fake.seen().is_empty());
        if platform != "telegram" {
            let request = Request::Download {
                url: format!("{}{safe}", fake.origin),
            };
            let answer = custodian
                .use_secret(call(
                    &creator,
                    &cell,
                    &policy,
                    &profile,
                    &request,
                    UseEffect::Internal,
                    &env,
                ))
                .await;
            assert_eq!(
                output(&answer, credential.as_bytes()).1.as_slice(),
                b"downloaded file"
            );
            let files = fake
                .seen()
                .iter()
                .filter(|seen| seen.path != "/token")
                .count();
            assert_eq!(files, 1);
        }
    }
}

/// B3 (§7.11 Tier L: every comparison counts against N_try, recovery N_try · 2^−H; §7.11
/// scrubbing: every match is recorded). A reveal-equivalent `receive` of a Tier L value hands
/// what the platform returned to the release's one check as received: nothing is scrubbed
/// before it, so no projection shows where the value was. A Matrix sync answers with the public
/// dictionary of the 256 values 1007, 1017, …, 3557. Without the value it is released unchanged;
/// with it, the use releases the handle as a whole, records `secret-echo-detected` and ends the
/// lineage's comparisons, so the next receive is refused before the platform sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_receive_is_checked_as_it_was_received() {
    fn dictionary(without: Option<&str>) -> Vec<u8> {
        (0..256)
            .map(|k| (1007 + 10 * k).to_string())
            .filter(|entry| Some(entry.as_str()) != without)
            .collect::<Vec<_>>()
            .join(",")
            .into_bytes()
    }
    let value = "2347";
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, move |seen| {
        assert!(
            seen.path.starts_with("/_matrix/client/v3/sync?"),
            "{}",
            seen.path
        );
        let without = seen.path.ends_with("since=s1").then_some(value);
        Reply::Raw(200, vec![], dictionary(without))
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let custodian = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "matrix".into(),
        account: "account".into(),
        gateway: fake.origin.clone(),
        gateway_pin: fake.pin,
    };
    let poll = |cursor: Option<&str>| Request::Poll {
        cursor: cursor.map(Into::into),
    };
    let creator = Creator::new(1);
    let cell = Cell::each_use(&custodian, env.now()).await;
    let mut clause = bound(
        "bridge-platform",
        "receive",
        "bridge-platform",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E1,
    );
    for (name, parameter) in profile.parameters(&poll(None)).unwrap() {
        let Parameter::Text(value) = parameter else {
            panic!("text parameter");
        };
        clause.parameters.insert(
            name.clone(),
            if name == "content_sha256" {
                ParameterRule::Text { max_bytes: 64 }
            } else {
                fixed(&value)
            },
        );
    }
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let receive = |cursor: Option<&str>| {
        let mut call = call(
            &creator,
            &cell,
            &p,
            &profile,
            &poll(cursor),
            UseEffect::Internal,
            &env,
        );
        call.facts.grant = Some(facts.clone());
        call
    };
    let answer = custodian.use_secret(receive(Some("s1"))).await;
    let (status, body) = Output::decode(&done(&answer)).unwrap();
    assert_eq!((status, body.to_vec()), (200, dictionary(Some(value))));
    assert!(matches!(
        answer.result,
        UseResult::Done {
            echo_detected: false,
            ..
        }
    ));
    let answer = custodian.use_secret(receive(None)).await;
    assert_eq!(done(&answer), p.handle.to_string().into_bytes());
    assert!(matches!(
        answer.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert!(answer.ledger.unwrap().statement.echo_detected);
    assert_eq!(
        refusal(&custodian.use_secret(receive(Some("s2"))).await),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry
        }
    );
    assert_eq!(fake.seen().len(), 2);
}

/// R7-B4 (§7.11 Tier L: any operation that compares an agent-supplied candidate with the whole
/// value counts against N_try and the rate; the bounds table's N_try per lineage lifetime): a
/// Tier L release is checked as a whole whatever its clause's class. A reviewed `receive` under
/// the adapter's ordinary MRA-3 class, from a Matrix sync returning the public dictionary 1007,
/// 1017, …, 3557: without the value the dictionary comes back unchanged; with it, the use
/// returns the handle as a whole, records `secret-echo-detected` and ends the lineage's
/// comparisons, so the next receive is refused `bound-violated: N_try` before the platform sees
/// it. Restoring a snapshot taken before the match changes nothing: the restored custodian
/// compares nothing more either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_tier_l_receive_is_checked_as_a_whole() {
    fn dictionary(without: Option<&str>) -> Vec<u8> {
        (0..256)
            .map(|k| (1007 + 10 * k).to_string())
            .filter(|entry| Some(entry.as_str()) != without)
            .collect::<Vec<_>>()
            .join(",")
            .into_bytes()
    }
    let value = "2347";
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, move |seen| {
        let without = seen.path.ends_with("since=s1").then_some(value);
        Reply::Raw(200, vec![], dictionary(without))
    })
    .await;
    let open = || async {
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        Custodian::open(config).await.unwrap()
    };
    let custodian = open().await;
    let profile = Profile {
        platform: "matrix".into(),
        account: "account".into(),
        gateway: fake.origin.clone(),
        gateway_pin: fake.pin,
    };
    let poll = |cursor: Option<&str>| Request::Poll {
        cursor: cursor.map(Into::into),
    };
    let creator = Creator::new(1);
    let mut clause = bound(
        "bridge-platform",
        "receive",
        "bridge-platform",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    for (name, parameter) in profile.parameters(&poll(None)).unwrap() {
        let Parameter::Text(value) = parameter else {
            panic!("text parameter");
        };
        clause.parameters.insert(
            name.clone(),
            if name == "content_sha256" {
                ParameterRule::Text { max_bytes: 64 }
            } else {
                fixed(&value)
            },
        );
    }
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reviewed_not_tested = true;
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let receive = |custodian: Custodian, cursor: Option<&'static str>| {
        let (env, creator, p, profile) = (&env, &creator, &p, &profile);
        async move {
            let cell = Cell::register(&custodian, env.now()).await;
            let call = call(
                creator,
                &cell,
                p,
                profile,
                &poll(cursor),
                UseEffect::Internal,
                env,
            );
            let answer = custodian.use_secret(call).await;
            (custodian, answer)
        }
    };
    let (custodian, clean) = receive(custodian, Some("s1")).await;
    let (status, body) = Output::decode(&done(&clean)).unwrap();
    assert_eq!((status, body.to_vec()), (200, dictionary(Some(value))));
    drop(custodian);
    let before_match = env.snapshot().await;
    let (custodian, matched) = receive(open().await, None).await;
    assert_eq!(done(&matched), p.handle.to_string().into_bytes());
    assert!(matches!(
        matched.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert!(matched.ledger.unwrap().statement.echo_detected);
    let n_try = Outcome::BoundViolated {
        parameter: rtk_types::Param::NTry,
    };
    let (custodian, after) = receive(custodian, Some("s2")).await;
    assert_eq!(refusal(&after), n_try);
    drop(custodian);
    env.restore(&before_match).await;
    let (_, restored) = receive(open().await, Some("s3")).await;
    assert_eq!(refusal(&restored), n_try);
    assert_eq!(
        fake.seen().len(),
        2,
        "the platform saw the clean and the matching receive"
    );
}

/// R7-B1 (§7.11 Tier L; §7.11 scrubbing: every match is recorded as `secret-echo-detected`):
/// toward a Tier L release every reply a use reads is kept as it arrives, before an adapter
/// reduces it to the fields it needs. A Matrix upload releases only the media upload reply's
/// `content_uri`. With the value only in a field of that reply which the adapter discards, the
/// use still returns the handle as a whole, records the echo and ends the lineage's
/// comparisons, so the next upload is refused `bound-violated: N_try` before the platform sees
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_upload_checks_the_replies_it_discards() {
    let value = "2347";
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, move |seen| {
        if seen
            .path
            .starts_with("/_matrix/media/v3/upload?filename=echo")
        {
            Reply::Json(
                200,
                json!({"content_uri": "mxc://public/file", "discarded": value}),
            )
        } else {
            Reply::Json(200, json!({"content_uri": "mxc://public/file"}))
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let custodian = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "matrix".into(),
        account: "account".into(),
        gateway: fake.origin.clone(),
        gateway_pin: fake.pin,
    };
    let upload = |name: &str| Request::Upload {
        target: "room".into(),
        file: File {
            name: name.into(),
            media_type: "text/plain".into(),
            bytes: b"public notes".to_vec(),
        },
    };
    let (creator, cell, policy) = install(
        &custodian,
        &env,
        &profile,
        fake.destination(),
        &upload("clean.txt"),
        value.as_bytes(),
    )
    .await;
    let use_once = |name: &str| {
        custodian.use_secret(call(
            &creator,
            &cell,
            &policy,
            &profile,
            &upload(name),
            effect(),
            &env,
        ))
    };
    let clean = use_once("clean.txt").await;
    let (status, body) = Output::decode(&done(&clean)).unwrap();
    assert_eq!(
        (status, body.to_vec()),
        (200, br#"{"url":"mxc://public/file"}"#.to_vec())
    );
    let echoed = use_once("echo.txt").await;
    assert_eq!(done(&echoed), policy.handle.to_string().into_bytes());
    assert!(matches!(
        echoed.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert_eq!(
        refusal(&use_once("later.txt").await),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry
        }
    );
    assert_eq!(fake.seen().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn telegram_preserves_a_retryable_metadata_status() {
    let value = "2347";
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(429, vec![], vec![])).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let custodian = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "telegram".into(),
        account: "account".into(),
        gateway: fake.origin.clone(),
        gateway_pin: fake.pin,
    };
    let download = |file_id: &str| Request::TelegramFile {
        file_id: file_id.into(),
    };
    let (creator, cell, policy) = install(
        &custodian,
        &env,
        &profile,
        fake.destination(),
        &download("clean"),
        value.as_bytes(),
    )
    .await;
    let use_once = |file_id: &str| {
        custodian.use_secret(call(
            &creator,
            &cell,
            &policy,
            &profile,
            &download(file_id),
            UseEffect::Internal,
            &env,
        ))
    };
    let limited = use_once("clean").await;
    assert_eq!(Output::decode(&done(&limited)).unwrap().0, 429);
    assert_eq!(fake.seen().len(), 1);
}

/// R7-B1, a multi-step download: a Telegram file read asks `getFile` for the file's path, keeps
/// only that path from the reply, then downloads the file. With the value only in a field of the
/// `getFile` reply that the adapter discards, the use still returns the handle as a whole,
/// records the echo and ends the lineage's comparisons, so the next download is refused
/// `bound-violated: N_try` before the platform sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_download_checks_the_metadata_it_discards() {
    let value = "2347";
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, move |seen| {
        if seen.path.contains("/getFile?file_id=") {
            let unique = if seen.path.ends_with("file_id=echo") {
                value
            } else {
                "u1"
            };
            Reply::Json(
                200,
                json!({"ok": true, "result": {
                    "file_id": "f1", "file_unique_id": unique, "file_path": "docs/note.txt"
                }}),
            )
        } else {
            Reply::Raw(200, vec![], b"public notes".to_vec())
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let custodian = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "telegram".into(),
        account: "account".into(),
        gateway: fake.origin.clone(),
        gateway_pin: fake.pin,
    };
    let download = |file_id: &str| Request::TelegramFile {
        file_id: file_id.into(),
    };
    let (creator, cell, policy) = install(
        &custodian,
        &env,
        &profile,
        fake.destination(),
        &download("clean"),
        value.as_bytes(),
    )
    .await;
    let use_once = |file_id: &str| {
        custodian.use_secret(call(
            &creator,
            &cell,
            &policy,
            &profile,
            &download(file_id),
            UseEffect::Internal,
            &env,
        ))
    };
    let clean = use_once("clean").await;
    let (status, body) = Output::decode(&done(&clean)).unwrap();
    assert_eq!((status, body.to_vec()), (200, b"public notes".to_vec()));
    let echoed = use_once("echo").await;
    assert_eq!(done(&echoed), policy.handle.to_string().into_bytes());
    assert!(matches!(
        echoed.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert_eq!(
        refusal(&use_once("later").await),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry
        }
    );
    assert_eq!(
        fake.seen().len(),
        4,
        "two downloads of two requests each reached the platform"
    );
}

/// R7-B1 and R8-B3 (§7.11 Tier L; §7.11 scrubbing: every match is recorded): a mailbox read
/// keeps every line as it arrived, one a timeout cut off included. Two Tier L passwords, each
/// for its own IMAP session. For the first, the value is in a fetched message's literal. For the
/// second, the mailbox is empty, and during IDLE the server sends a notification holding the
/// value but never ends its line, so the IDLE wait and then the wait for its completion both
/// time out and the read fails. Each read returns the handle as a whole and records the echo,
/// and the next read is refused `bound-violated: N_try` without another command reaching the
/// server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_mailbox_read_keeps_a_line_a_timeout_cut_off() {
    for (value, partial) in [("2347", false), ("8352", true)] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let cert = ca.issue_localhost();
        let pin = rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
            .unwrap()
            .0;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("imap://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let mut config = env.config();
        config.network = Some(network(&ca, &[&origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let custodian = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: "email".into(),
            account: "bridge@example.test".into(),
            gateway: origin.clone(),
            gateway_pin: pin,
        };
        let request = Request::Mailbox {
            mailbox: "INBOX".into(),
            after_uid: 0,
            uid_validity: None,
            idle: true,
        };
        let (creator, cell, policy) = install(
            &custodian,
            &env,
            &profile,
            Destination::Origin {
                origin,
                identity_pin: pin,
            },
            &request,
            value.as_bytes(),
        )
        .await;
        let server = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(b"* OK fixture\r\n").await.unwrap();
            assert_eq!(line(&mut tcp).await, b"rtk0 STARTTLS\r\n");
            tcp.write_all(b"rtk0 OK upgraded\r\n").await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()))
                .accept(tcp)
                .await
                .unwrap();
            assert_eq!(line(&mut tls).await, b"cap CAPABILITY\r\n");
            tls.write_all(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN IDLE\r\ncap OK ready\r\n")
                .await
                .unwrap();
            assert_eq!(line(&mut tls).await, b"auth AUTHENTICATE PLAIN\r\n");
            tls.write_all(b"+\r\n").await.unwrap();
            line(&mut tls).await;
            tls.write_all(b"auth OK authenticated\r\n").await.unwrap();
            assert_eq!(line(&mut tls).await, b"select SELECT \"INBOX\"\r\n");
            tls.write_all(b"* OK [UIDVALIDITY 123] stable\r\nselect OK selected\r\n")
                .await
                .unwrap();
            assert_eq!(line(&mut tls).await, b"search UID SEARCH UID 1:*\r\n");
            if partial {
                tls.write_all(b"* SEARCH\r\nsearch OK empty\r\n")
                    .await
                    .unwrap();
                assert_eq!(line(&mut tls).await, b"idle IDLE\r\n");
                tls.write_all(format!("+ waiting\r\n* 1 EXISTS {value}").as_bytes())
                    .await
                    .unwrap();
                assert_eq!(line(&mut tls).await, b"DONE\r\n");
            } else {
                tls.write_all(b"* SEARCH 7\r\nsearch OK found\r\n")
                    .await
                    .unwrap();
                assert_eq!(
                    line(&mut tls).await,
                    b"fetch UID FETCH 7 (UID BODY.PEEK[])\r\n"
                );
                let mail = format!("Subject: note\r\n\r\ncode {value}");
                tls.write_all(
                    format!(
                        "* 1 FETCH (UID 7 BODY[] {{{}}}\r\n{mail})\r\nfetch OK done\r\n",
                        mail.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
            // The connection ends without another command: the failed read drops it, and the
            // handle's burn retires a session kept for reuse.
            let mut byte = [0];
            assert!(
                matches!(tls.read(&mut byte).await, Ok(0) | Err(_)),
                "no command reaches the server after the read"
            );
        };
        let client = async {
            let read = || {
                custodian.use_secret(call(
                    &creator,
                    &cell,
                    &policy,
                    &profile,
                    &request,
                    UseEffect::Internal,
                    &env,
                ))
            };
            let echoed = read().await;
            assert_eq!(done(&echoed), policy.handle.to_string().into_bytes());
            assert!(matches!(
                echoed.result,
                UseResult::Done {
                    echo_detected: true,
                    ..
                }
            ));
            assert_eq!(
                refusal(&read().await),
                Outcome::BoundViolated {
                    parameter: rtk_types::Param::NTry
                }
            );
            custodian.burn(policy.handle).await.unwrap();
        };
        // A hang guard only: the partial line's two timeouts take six seconds.
        tokio::time::timeout(std::time::Duration::from_secs(120), async {
            tokio::join!(server, client);
        })
        .await
        .expect("the mailbox reads finish");
    }
}

/// R7-B1, a failure: toward a Tier L release a reply that fails the use is kept before the
/// adapter judges it. A Slack post answered `{"ok": false}` fails `failed`; when that error body
/// also carries the value, the use returns the handle instead, records the echo and ends the
/// lineage's comparisons, so the next post is refused before Slack sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_failure_is_checked_with_the_reply_that_caused_it() {
    let value = "2347";
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, move |seen| {
        let detail = String::from_utf8_lossy(&seen.body).contains("echo");
        let mut body = json!({"ok": false, "error": "invalid_auth"});
        if detail {
            body["detail"] = json!(value);
        }
        Reply::Json(200, body)
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let custodian = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "slack".into(),
        account: "account".into(),
        gateway: fake.origin.clone(),
        gateway_pin: fake.pin,
    };
    let post = |text: &str| Request::Post {
        thread: None,
        target: "C1".into(),
        text: text.into(),
        files: vec![],
    };
    let (creator, cell, policy) = install(
        &custodian,
        &env,
        &profile,
        fake.destination(),
        &post("hello"),
        value.as_bytes(),
    )
    .await;
    let use_once = |text: &str| {
        custodian.use_secret(call(
            &creator,
            &cell,
            &policy,
            &profile,
            &post(text),
            effect(),
            &env,
        ))
    };
    assert_eq!(refusal(&use_once("hello").await), Outcome::Failed);
    let echoed = use_once("echo").await;
    assert_eq!(done(&echoed), policy.handle.to_string().into_bytes());
    assert!(matches!(
        echoed.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert_eq!(
        refusal(&use_once("later").await),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry
        }
    );
    assert_eq!(fake.seen().len(), 2);
}

/// A Tier L token, `2347`, installed for socket uses of one platform, with a TLS gateway on
/// loopback to serve them (§7.11 Tier L; §7.11 scrubbing: every match is recorded).
struct Gateway {
    env: Env,
    custodian: Custodian,
    fake: Fake,
    listener: tokio::net::TcpListener,
    tls: tokio_rustls::TlsAcceptor,
    profile: Profile,
    creator: Creator,
    cell: Cell,
    policy: UsePolicy,
}
type GatewaySocket =
    tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>;
impl Gateway {
    async fn start(platform: &str) -> Self {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let certificate = ca.issue_localhost();
        let pin = rtk_net::tls::SpkiPin::from_certificate(&certificate.chain()[0])
            .unwrap()
            .0;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = format!("wss://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let fake = Fake::start(&ca, {
            let gateway = gateway.clone();
            move |_| {
                Reply::Json(
                    200,
                    json!({"ok": true, "url": format!("{gateway}/socket?ticket=ephemeral")}),
                )
            }
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin, &gateway], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let custodian = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: platform.into(),
            account: "workspace".into(),
            gateway,
            gateway_pin: pin,
        };
        let (creator, cell, policy) = install(
            &custodian,
            &env,
            &profile,
            fake.destination(),
            &Self::receive(),
            Self::VALUE.as_bytes(),
        )
        .await;
        Self {
            env,
            custodian,
            fake,
            listener,
            tls: tokio_rustls::TlsAcceptor::from(Arc::new(certificate.server_config())),
            profile,
            creator,
            cell,
            policy,
        }
    }

    const VALUE: &'static str = "2347";

    fn receive() -> Request {
        Request::Socket {
            acknowledge: None,
            resume: None,
        }
    }

    /// The gateway's next client, upgraded to a WebSocket; Discord's hello and the client's
    /// identification are exchanged first, when `hello` is set.
    async fn accept(&self, hello: bool) -> GatewaySocket {
        use futures::{SinkExt, StreamExt};
        let (tcp, _) = self.listener.accept().await.unwrap();
        let tls = self.tls.accept(tcp).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        if hello {
            // A long heartbeat interval: only the one sent at once is due during the test.
            ws.send(ws_text(
                json!({"op": 10, "d": {"heartbeat_interval": 120000}}),
            ))
            .await
            .unwrap();
            let identify = ws.next().await.unwrap().unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&identify.into_data()).unwrap()["op"],
                2
            );
        }
        ws
    }

    async fn use_socket(&self, request: &Request) -> UseAnswer {
        self.custodian
            .use_secret(call(
                &self.creator,
                &self.cell,
                &self.policy,
                &self.profile,
                request,
                UseEffect::Internal,
                &self.env,
            ))
            .await
    }

    /// `answer` returned the handle as a whole in place of what came back and recorded the echo,
    /// in the use's signed record too; that ended the lineage's comparisons, so the next use is
    /// refused `bound-violated: N_try` before the gateway is read again.
    async fn assert_checked(&self, answer: UseAnswer, context: &str, connections: usize) {
        if let UseResult::Refused(outcome) = &answer.result {
            panic!("{context}: the use was refused: {outcome}");
        }
        assert_eq!(
            done(&answer),
            self.policy.handle.to_string().into_bytes(),
            "{context}"
        );
        assert!(
            matches!(
                answer.result,
                UseResult::Done {
                    echo_detected: true,
                    ..
                }
            ),
            "{context}"
        );
        assert!(answer.ledger.unwrap().statement.echo_detected, "{context}");
        assert_eq!(
            refusal(&self.use_socket(&Self::receive()).await),
            Outcome::BoundViolated {
                parameter: rtk_types::Param::NTry
            },
            "{context}"
        );
        assert_eq!(
            self.fake.seen().len(),
            connections,
            "{context}: connections"
        );
    }
}

/// A Tier L socket receive under the adapter's ordinary MRA-3 class (§7.11 Tier L; §7.11
/// scrubbing: every match is recorded): after its handshake the `platform` gateway sends
/// `frames`, the last a clean event, with the value `2347` somewhere outside what the event
/// returns. The receive returns the handle as a whole and records the echo, which ends the
/// lineage's comparisons, so the next receive is refused `bound-violated: N_try` before the
/// gateway is read again.
async fn a_tier_l_receive_checks_every_frame(
    platform: &str,
    frames: Vec<tokio_tungstenite::tungstenite::Message>,
) {
    use futures::SinkExt;
    let gateway = Gateway::start(platform).await;
    let done_reading = tokio::sync::Notify::new();
    let server = async {
        let mut ws = gateway.accept(platform == "discord").await;
        for frame in frames {
            ws.send(frame).await.unwrap();
        }
        done_reading.notified().await;
        let _ = ws.close(None).await;
    };
    let uses = async {
        let echoed = gateway.use_socket(&Gateway::receive()).await;
        gateway
            .assert_checked(echoed, platform, usize::from(platform == "slack"))
            .await;
        done_reading.notify_one();
    };
    // A hang guard only.
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        tokio::join!(server, uses);
    })
    .await
    .expect("the receives finish");
}

fn ws_text(value: serde_json::Value) -> tokio_tungstenite::tungstenite::Message {
    tokio_tungstenite::tungstenite::Message::Text(value.to_string().into())
}

/// R7-B1, a socket event: toward a Tier L release an event is queued with the frame it came in.
/// A Slack Socket Mode frame carries the value only in a top-level field the adapter drops when
/// it builds the event it returns; the receive still returns the handle as a whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_socket_event_is_checked_as_its_frame_arrived() {
    a_tier_l_receive_checks_every_frame(
        "slack",
        vec![
            ws_text(json!({"type": "hello"})),
            ws_text(
                json!({"type": "events_api", "envelope_id": "env-1", "retry_reason": "2347",
                "payload": {"event_id": "event-1", "event": {"text": "public"}}}),
            ),
        ],
    )
    .await;
}

/// R8-B1: a frame that queues no event is held for the session's next use, which keeps it with
/// what it returns. The value is only in such a frame, followed by a clean event: a Slack
/// `hello`, a ping's payload, a Discord heartbeat request and acknowledgment, and a `READY`
/// dispatch. Each receive still returns the handle as a whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_socket_control_frame_is_checked_with_the_next_event() {
    use tokio_tungstenite::tungstenite::Message;
    let event = || {
        ws_text(json!({"type": "events_api", "envelope_id": "env-1",
            "payload": {"event_id": "event-1", "event": {"text": "public"}}}))
    };
    let ready = |user: &str| {
        ws_text(json!({"op": 0, "s": 1, "t": "READY",
            "d": {"session_id": "session-1", "user": {"username": user}}}))
    };
    let message = || {
        ws_text(json!({"op": 0, "s": 2, "t": "MESSAGE_CREATE",
            "d": {"id": "message-1", "content": "public"}}))
    };
    a_tier_l_receive_checks_every_frame(
        "slack",
        vec![
            ws_text(json!({"type": "hello", "debug_info": {"host": "2347"}})),
            event(),
        ],
    )
    .await;
    a_tier_l_receive_checks_every_frame(
        "slack",
        vec![
            Message::Ping(b"2347".to_vec().into()),
            ws_text(json!({"type": "hello"})),
            event(),
        ],
    )
    .await;
    a_tier_l_receive_checks_every_frame(
        "discord",
        vec![
            ws_text(json!({"op": 1, "d": null, "trace": "2347"})),
            ws_text(json!({"op": 11, "d": null})),
            ready("bridge"),
            message(),
        ],
    )
    .await;
    a_tier_l_receive_checks_every_frame(
        "discord",
        vec![
            ws_text(json!({"op": 11, "d": null, "trace": "2347"})),
            ready("bridge"),
            message(),
        ],
    )
    .await;
    a_tier_l_receive_checks_every_frame("discord", vec![ready("2347"), message()]).await;
}

/// Runs a gateway's side of a socket test beside the uses, under a hang guard.
async fn within_a_hang_guard(
    server: impl std::future::Future<Output = ()>,
    uses: impl std::future::Future<Output = ()>,
) {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        tokio::join!(server, uses);
    })
    .await
    .expect("the socket uses finish");
}

/// R9-1, an opening that fails: the control frames a socket read while it opened are checked
/// with the use that took the failure. A Discord gateway sends a ping carrying the value, then
/// a frame that is not its hello, and the opening fails; the use still returns the handle as a
/// whole and records the echo, and ends the lineage's comparisons.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_socket_ping_before_a_failed_hello_is_checked() {
    use futures::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let gateway = Gateway::start("discord").await;
    let done_reading = tokio::sync::Notify::new();
    let server = async {
        let mut ws = gateway.accept(false).await;
        ws.send(Message::Ping(Gateway::VALUE.as_bytes().to_vec().into()))
            .await
            .unwrap();
        ws.send(ws_text(json!({"op": 9, "d": false})))
            .await
            .unwrap();
        done_reading.notified().await;
        let _ = ws.close(None).await;
    };
    let uses = async {
        let answer = gateway.use_socket(&Gateway::receive()).await;
        gateway
            .assert_checked(answer, "a ping before a failed hello", 0)
            .await;
        done_reading.notify_one();
    };
    within_a_hang_guard(server, uses).await;
}

/// A `platform` gateway closes its socket, giving the value as its reason, and the one use of
/// the session is checked with that reason: the handle comes back as a whole.
async fn a_close_reason_is_checked(platform: &str) {
    use futures::SinkExt;
    use tokio_tungstenite::tungstenite::{
        Message,
        protocol::{CloseFrame, frame::coding::CloseCode},
    };
    let gateway = Gateway::start(platform).await;
    let done_reading = tokio::sync::Notify::new();
    let server = async {
        let mut ws = gateway.accept(false).await;
        if platform == "slack" {
            ws.send(ws_text(json!({"type": "hello"}))).await.unwrap();
        }
        ws.send(Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: Gateway::VALUE.into(),
        })))
        .await
        .unwrap();
        done_reading.notified().await;
    };
    let uses = async {
        let answer = gateway.use_socket(&Gateway::receive()).await;
        gateway
            .assert_checked(answer, platform, usize::from(platform == "slack"))
            .await;
        done_reading.notify_one();
    };
    within_a_hang_guard(server, uses).await;
}

/// R9-1, a close frame while a socket opens: the reason Discord's gateway gives for closing
/// before its hello is checked with the use whose opening fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_socket_close_reason_before_the_hello_is_checked() {
    a_close_reason_is_checked("discord").await;
}

/// R9-1, a close frame that ends a session: the reason Slack's gateway gives for closing, after
/// its hello, is checked with the use that takes the session's failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_socket_close_reason_ending_a_session_is_checked() {
    a_close_reason_is_checked("slack").await;
}

/// A Slack session hands over an event and then ends, so that the acknowledgment of the event
/// cannot be enqueued. What the session read since and never handed over goes with that failure
/// to the use's check: the value is in a ping it held (`ping`, whose pong shows the session read
/// it), or in the frame that ended it. The use returns the handle as a whole.
async fn an_acknowledgment_failure_is_checked(ping: bool) {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let ending = if ping {
        json!({"type": "disconnect"})
    } else {
        json!({"type": "disconnect", "reason": Gateway::VALUE})
    };
    let gateway = Gateway::start("slack").await;
    let delivered = tokio::sync::Notify::new();
    let ended = tokio::sync::Notify::new();
    let server = async {
        let mut ws = gateway.accept(false).await;
        ws.send(ws_text(json!({"type": "hello"}))).await.unwrap();
        ws.send(ws_text(
            json!({"type": "events_api", "envelope_id": "env-1",
                "payload": {"event_id": "event-1", "event": {"text": "public"}}}),
        ))
        .await
        .unwrap();
        delivered.notified().await;
        if ping {
            ws.send(Message::Ping(Gateway::VALUE.as_bytes().to_vec().into()))
                .await
                .unwrap();
            loop {
                match ws.next().await {
                    Some(Ok(Message::Pong(_))) => break,
                    Some(Ok(_)) => {}
                    other => panic!("the session answers the ping: {other:?}"),
                }
            }
        }
        // A message type the session does not know ends it, and it closes its socket.
        ws.send(ws_text(ending)).await.unwrap();
        while let Some(Ok(_)) = ws.next().await {}
        ended.notify_one();
    };
    let uses = async {
        let first = gateway.use_socket(&Gateway::receive()).await;
        let (_, event) = Output::decode(&done(&first)).unwrap();
        let event: serde_json::Value = serde_json::from_slice(&event).unwrap();
        assert_eq!(event["acknowledge"], "env-1");
        delivered.notify_one();
        ended.notified().await;
        let acknowledged = Request::Socket {
            acknowledge: Some("env-1".into()),
            resume: None,
        };
        let answer = gateway.use_socket(&acknowledged).await;
        gateway.assert_checked(answer, "acknowledgment", 1).await;
    };
    within_a_hang_guard(server, uses).await;
}

/// R9-1, an acknowledgment that cannot be enqueued: a ping the ended session held is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_socket_acknowledgment_failure_checks_the_pings_the_session_held() {
    an_acknowledgment_failure_is_checked(true).await;
}

/// R9-1, an acknowledgment that cannot be enqueued: the frame that ended the session, queued
/// with its failure, is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_socket_acknowledgment_failure_checks_the_frame_that_ended_the_session() {
    an_acknowledgment_failure_is_checked(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_attachments_use_the_creator_pinned_file_origin() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let api = Fake::start(&ca, |_| {
        panic!("file downloads do not go to the API origin")
    })
    .await;
    let files = Fake::start(&ca, |seen| {
        assert_eq!(seen.method, "GET");
        assert!(seen.path.starts_with("/user-attachments/"));
        Reply::Raw(200, vec![], b"github file".to_vec())
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[&api.origin, &files.origin],
        env.clock.clone(),
    ));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let custodian = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "github".into(),
        account: "owner/repo".into(),
        gateway: files.origin.clone(),
        gateway_pin: files.pin,
    };
    let request = Request::Download {
        url: format!("{}/user-attachments/assets/attachment", files.origin),
    };
    let (creator, cell, policy) = install(
        &custodian,
        &env,
        &profile,
        api.destination(),
        &request,
        b"test-file-credential",
    )
    .await;
    let answer = custodian
        .use_secret(call(
            &creator,
            &cell,
            &policy,
            &profile,
            &request,
            UseEffect::Internal,
            &env,
        ))
        .await;
    assert_eq!(
        output(&answer, b"test-file-credential").1.as_slice(),
        b"github file"
    );
    let request = Request::Download {
        url: format!("{}/repos/owner/repo/issues/1", files.origin),
    };
    let answer = custodian
        .use_secret(call(
            &creator,
            &cell,
            &policy,
            &profile,
            &request,
            UseEffect::Internal,
            &env,
        ))
        .await;
    assert!(matches!(answer.result, UseResult::Refused(_)));
    assert_eq!(files.seen().len(), 1);
    assert!(api.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twilio_message_lookup_uses_a_fixed_read_only_resource() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |seen| {
        assert_eq!(seen.method, "GET");
        assert_eq!(
            seen.path,
            "/2010-04-01/Accounts/account/Messages/message-17.json"
        );
        Reply::Json(200, json!({"sid":"message-17","direction":"inbound"}))
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let custodian = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "twilio".into(),
        account: "account".into(),
        gateway: "https://callback.example.test/inbound".into(),
        gateway_pin: [0; 32],
    };
    let request = Request::TwilioMessage {
        sid: "message-17".into(),
    };
    let (creator, cell, policy) = install(
        &custodian,
        &env,
        &profile,
        fake.destination(),
        &request,
        b"test-read-credential",
    )
    .await;
    let answer = custodian
        .use_secret(call(
            &creator,
            &cell,
            &policy,
            &profile,
            &request,
            UseEffect::Internal,
            &env,
        ))
        .await;
    assert_eq!(output(&answer, b"test-read-credential").0, 200);
    assert_eq!(fake.seen().len(), 1);
}

/// GitHub signs the raw body with the webhook secret, a handle of its own, and only the verdict
/// leaves custody. The tag is GitHub's published test vector.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_github_delivery_signature_is_judged_in_custody() {
    let env = Env::new();
    let mut config = env.config();
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    // GitHub's published example, whose secret is a phrase. A phrase is weak enough that the
    // custodian answers only a few questions about it in its lifetime; a real webhook's secret is
    // random, and is asked about for as long as the webhook lives.
    let phrase = b"It's a Secret to Everybody";
    assert_eq!(
        data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(phrase, b"Hello, World!")),
        "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    );
    let key = data_encoding::HEXLOWER.encode(&random32());
    let key = key.as_bytes();
    let profile = Profile {
        platform: "github".into(),
        account: "owner/repo".into(),
        gateway: "https://bridge.example.test/github".into(),
        gateway_pin: [0; 32],
    };
    let signed = |signature: &str, body: &[u8]| Request::VerifyGithub {
        signature: signature.into(),
        body: body.to_vec(),
    };
    let good = format!(
        "sha256={}",
        data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(key, b"Hello, World!"))
    );
    let good = good.as_str();
    let (creator, cell, p) = install(
        &c,
        &env,
        &profile,
        executable(),
        &signed(good, b"Hello, World!"),
        key,
    )
    .await;
    for (signature, body, valid) in [
        (good, b"Hello, World!".as_slice(), true),
        (good, b"Hello, World?".as_slice(), false),
        (&good[7..], b"Hello, World!".as_slice(), false),
        (&good[..40], b"Hello, World!".as_slice(), false),
        ("", b"Hello, World!".as_slice(), false),
    ] {
        let answer = c
            .use_secret(call(
                &creator,
                &cell,
                &p,
                &profile,
                &signed(signature, body),
                UseEffect::Internal,
                &env,
            ))
            .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output(&answer, key).1).unwrap(),
            json!({"valid":valid}),
            "{signature}"
        );
    }

    // A body that no call holds comes in parts first, and is there for one use.
    let body = vec![b'e'; 3 * 1024 * 1024];
    let digest = rtk_crypto::sha256(&body);
    let good = data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(key, &body));
    let asked = Request::VerifyStagedGithub {
        signature: format!("sha256={good}"),
        body: digest,
    };
    let part = |offset: usize, part: &[u8]| {
        let call = GateCall::StageBody {
            digest,
            size: body.len().try_into().unwrap(),
            offset: offset.try_into().unwrap(),
            part: part.to_vec(),
        };
        rtk_custodian::serve::answer_gate(&c, call)
    };
    for (whole, valid) in [(true, true), (false, false)] {
        if whole {
            let mut offset = 0;
            for piece in body.chunks(STAGED_PART) {
                assert_eq!(part(offset, piece).await, GateAnswer::Done);
                offset += piece.len();
            }
            assert_ne!(part(offset, b"more").await, GateAnswer::Done);
        }
        let used = call(
            &creator,
            &cell,
            &p,
            &profile,
            &asked,
            UseEffect::Internal,
            &env,
        );
        let answer = c.use_secret(used).await;
        if valid {
            let verdict = output(&answer, key).1;
            assert_eq!(verdict.as_slice(), br#"{"valid":true}"#);
        } else {
            assert!(matches!(answer.result, UseResult::Refused(_)), "{answer:?}");
        }
    }
    // A part out of its order is refused, and so is a body larger than a provider may declare.
    assert_ne!(part(STAGED_PART, b"late").await, GateAnswer::Done);
    let huge = GateCall::StageBody {
        digest,
        size: 26 * 1024 * 1024,
        offset: 0,
        part: b"e".to_vec(),
    };
    let huge = rtk_custodian::serve::answer_gate(&c, huge).await;
    assert_eq!(huge, GateAnswer::Refused(Outcome::Malformed));
}

/// GitHub answers its rate limits with 403 as well as 429. A limited comment was not refused:
/// the attempt stays unresolved and a later journaled attempt posts it. A permission refusal,
/// also 403, is final.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_github_rate_limit_is_not_a_refusal() {
    for limited in [true, false] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, move |_| {
            Reply::Raw(
                403,
                if limited {
                    vec![("x-ratelimit-remaining", "0".into())]
                } else {
                    vec![("x-ratelimit-remaining", "4999".into())]
                },
                b"{}".to_vec(),
            )
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let c = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: "github".into(),
            account: "owner/repo".into(),
            gateway: fake.origin.clone(),
            gateway_pin: fake.pin,
        };
        let request = Request::Post {
            thread: None,
            target: "7".into(),
            text: "hello".into(),
            files: vec![],
        };
        let value = b"github-api-credential";
        let (creator, cell, p) =
            install(&c, &env, &profile, fake.destination(), &request, value).await;
        let answer = c
            .use_secret(call(
                &creator,
                &cell,
                &p,
                &profile,
                &request,
                effect(),
                &env,
            ))
            .await;
        if limited {
            assert!(matches!(refusal(&answer), Outcome::OutcomeUnknown { .. }));
        } else {
            assert_eq!(output(&answer, value).0, 403);
        }
    }
}

/// A GitHub App made at run time: its key, and what GitHub's side of it does.
struct App {
    key: rcgen::KeyPair,
    clock: Arc<rtk_env::ManualClock>,
    installed: bool,
    /// What it was registered for, and what this repository's owner accepted.
    permissions: serde_json::Value,
    minted: std::sync::atomic::AtomicUsize,
}
impl App {
    const ID: &'static str = "Iv23liTestApp";
    fn new(env: &Env, installed: bool) -> Arc<Self> {
        let permissions = json!({"contents": "write", "issues": "write", "metadata": "read"});
        Self::able_to(env, installed, permissions)
    }
    fn able_to(env: &Env, installed: bool, permissions: serde_json::Value) -> Arc<Self> {
        Arc::new(Self {
            key: rcgen::KeyPair::generate_rsa_for(
                &rcgen::PKCS_RSA_SHA256,
                rcgen::RsaKeySize::_2048,
            )
            .unwrap(),
            clock: env.clock.clone(),
            installed,
            permissions,
            minted: Default::default(),
        })
    }
    /// The key as GitHub hands it out: PKCS#1 in PEM, which PKCS#8 holds behind 26 fixed bytes.
    fn pem(&self) -> Vec<u8> {
        let der = self.key.serialize_der();
        assert_eq!(der[22], 0x04, "an OCTET STRING with the PKCS#1 key");
        let label = ["RSA PRIVATE", " KEY-----"].concat();
        let mut pem = format!("-----BEGIN {label}\n");
        for line in data_encoding::BASE64
            .encode(&der[26..])
            .as_bytes()
            .chunks(64)
        {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str(&format!("-----END {label}\n"));
        pem.into_bytes()
    }
    fn token(n: usize) -> String {
        format!("installation-{n}")
    }
    /// Whether the App signed this for itself, for a time GitHub accepts.
    fn signed(&self, seen: &Seen) -> bool {
        use rcgen::SigningKey;
        let Some(jwt) = seen
            .authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
        else {
            return false;
        };
        let Some((signed, signature)) = jwt.rsplit_once('.') else {
            return false;
        };
        let decode = |part: &str| {
            let bytes = data_encoding::BASE64URL_NOPAD.decode(part.as_bytes());
            serde_json::from_slice::<serde_json::Value>(&bytes.unwrap()).unwrap()
        };
        let (header, claims) = signed.split_once('.').unwrap();
        let claims = decode(claims);
        let now = rtk_env::Clock::now(&*self.clock).as_millis() / 1000;
        // RSASSA-PKCS1-v1_5 gives one signature for one message and key.
        data_encoding::BASE64URL_NOPAD.encode(&self.key.sign(signed.as_bytes()).unwrap())
            == signature
            && decode(header)["alg"] == "RS256"
            && claims["iss"] == Self::ID
            && claims["iat"].as_u64().unwrap() <= now
            && (now + 1..=now + 600).contains(&claims["exp"].as_u64().unwrap())
    }
    /// The three requests that lead to a token; `None` for any other.
    fn answer(&self, seen: &Seen) -> Option<Reply> {
        let reply = match (seen.method.as_str(), seen.path.as_str()) {
            ("GET", "/app") => Reply::Json(200, json!({"id": 7, "permissions": self.permissions})),
            ("GET", "/repos/owner/repo/installation") if self.installed => Reply::Json(
                200,
                json!({"id": 42, "app_id": 7, "permissions": self.permissions}),
            ),
            ("GET", "/repos/owner/repo/installation") => Reply::Json(404, json!({})),
            ("POST", "/app/installations/42/access_tokens") => {
                let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                // Never more than the bridge needs, whatever else the App may do. "metadata" is for
                // reading whether the repository is still private.
                let mut permissions = json!({"contents": "write", "issues": "write"});
                if let Some(metadata) = self.permissions.get("metadata") {
                    permissions["metadata"] = metadata.clone();
                }
                assert_eq!(
                    body,
                    json!({
                        "repositories": ["repo"],
                        "permissions": permissions,
                    })
                );
                let n = self
                    .minted
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // GitHub takes its time, and the token's hour begins with its answer.
                self.clock.advance(rtk_types::DurationMs::from_secs(2));
                Reply::Json(201, json!({"token": Self::token(n)}))
            }
            _ => return None,
        };
        Some(if self.signed(seen) {
            reply
        } else {
            Reply::Json(401, json!({}))
        })
    }
}

/// The key of a GitHub App only signs for tokens, each for the bridged repository alone. One token
/// serves until shortly before its hour is over, and one that GitHub refuses is replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_github_app_posts_with_minted_tokens_and_keeps_its_key_in_custody() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    // This custodian is on another machine, so the App may be one that manages repositories.
    let app = App::able_to(
        &env,
        true,
        json!({"administration": "write", "contents": "write", "issues": "write"}),
    );
    let revoked = Arc::new(Mutex::new(None::<String>));
    let api = Fake::start(&ca, {
        let (app, revoked) = (app.clone(), revoked.clone());
        move |seen| {
            if let Some(reply) = app.answer(seen) {
                return reply;
            }
            assert_eq!(seen.path, "/repos/owner/repo/issues/7/comments");
            if seen.authorization == *revoked.lock().unwrap() {
                return Reply::Json(401, json!({}));
            }
            // A provider that repeats the token it was sent does not get it any further.
            Reply::Json(201, json!({"id": 17, "echo": seen.authorization}))
        }
    })
    .await;
    let files = Fake::start(&ca, |seen| {
        assert_eq!(seen.authorization, Some("Bearer installation-3".into()));
        Reply::Raw(200, vec![], b"github file".to_vec())
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[&api.origin, &files.origin],
        env.clock.clone(),
    ));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "github".into(),
        account: format!("owner/repo#{}", App::ID),
        gateway: files.origin.clone(),
        gateway_pin: files.pin,
    };
    let request = Request::Post {
        thread: None,
        target: "7".into(),
        text: "hello".into(),
        files: vec![],
    };
    let key = app.pem();
    let (creator, cell, p) = install_as(
        SecretKind::SigningKey,
        &c,
        &env,
        &profile,
        api.destination(),
        &request,
        &key,
    )
    .await;
    let post = async || {
        c.use_secret(call(
            &creator,
            &cell,
            &p,
            &profile,
            &request,
            effect(),
            &env,
        ))
        .await
    };
    let comments = || -> Vec<_> {
        api.seen()
            .into_iter()
            .filter(|seen| seen.path.ends_with("/comments"))
            .map(|seen| seen.authorization.unwrap())
            .collect()
    };
    let bearer = |n| format!("Bearer {}", App::token(n));
    for _ in 0..2 {
        let answer = post().await;
        let (status, body) = output(&answer, &key);
        assert_eq!(status, 201);
        let minted = App::token(0);
        assert!(
            !body
                .windows(minted.len())
                .any(|part| part == minted.as_bytes())
        );
    }
    assert_eq!(comments(), [bearer(0), bearer(0)]);
    env.clock.advance(rtk_types::DurationMs::from_mins(56));
    assert_eq!(output(&post().await, &key).0, 201);
    assert_eq!(comments().last(), Some(&bearer(1)));
    // Nothing was taken under the refused token, so the attempt was not made.
    *revoked.lock().unwrap() = Some(bearer(1));
    assert_eq!(refusal(&post().await), Outcome::TargetUnavailable);
    assert_eq!(output(&post().await, &key).0, 201);
    assert_eq!(comments().last(), Some(&bearer(2)));
    // The key itself goes nowhere.
    assert!(
        api.seen()
            .iter()
            .all(|seen| { !format!("{:?}{:?}", seen.headers, seen.body).contains("PRIVATE") })
    );

    // Files may lie at another origin than the API. The token is still minted at the API.
    let request = Request::Download {
        url: format!("{}/user-attachments/assets/attachment", files.origin),
    };
    drop(c);
    env.closed().await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[&api.origin, &files.origin],
        env.clock.clone(),
    ));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let (creator, cell, p) = install_as(
        SecretKind::SigningKey,
        &c,
        &env,
        &profile,
        api.destination(),
        &request,
        &key,
    )
    .await;
    let answer = c
        .use_secret(call(
            &creator,
            &cell,
            &p,
            &profile,
            &request,
            UseEffect::Internal,
            &env,
        ))
        .await;
    assert_eq!(output(&answer, &key).1.as_slice(), b"github file");
}

/// §7.11, issuance: each token of a GitHub App is on durable record before GitHub is asked. One
/// whose answer got lost shows on the credential as a possible orphan until its hour is over, also
/// after a restart. The end of the credential ends its token at GitHub, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_github_apps_tokens_are_on_record_and_end_with_its_key() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let app = App::new(&env, true);
    let lose = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let ended = Arc::new(Mutex::new(Vec::new()));
    let api = Fake::start(&ca, {
        let (app, lose, ended) = (app.clone(), lose.clone(), ended.clone());
        move |seen| {
            if (seen.method.as_str(), seen.path.as_str()) == ("DELETE", "/installation/token") {
                ended
                    .lock()
                    .unwrap()
                    .push(seen.authorization.clone().unwrap());
                return Reply::Raw(204, vec![], vec![]);
            }
            match app.answer(seen) {
                Some(_)
                    if seen.path.ends_with("/access_tokens")
                        && lose.swap(false, std::sync::atomic::Ordering::SeqCst) =>
                {
                    Reply::Hangup
                }
                Some(reply) => reply,
                None => Reply::Json(201, json!({"id": 17})),
            }
        }
    })
    .await;
    let open = async || {
        let mut config = env.config();
        config.network = Some(network(&ca, &[&api.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        Custodian::open(config).await.unwrap()
    };
    let c = open().await;
    let profile = Profile {
        platform: "github".into(),
        account: format!("owner/repo#{}", App::ID),
        gateway: api.origin.clone(),
        gateway_pin: api.pin,
    };
    let request = Request::Post {
        target: "7".into(),
        thread: None,
        text: "hello".into(),
        files: vec![],
    };
    let key = app.pem();
    let (creator, cell, p) = install_as(
        SecretKind::SigningKey,
        &c,
        &env,
        &profile,
        api.destination(),
        &request,
        &key,
    )
    .await;
    let post = async |c: &Custodian| {
        c.use_secret(call(
            &creator,
            &cell,
            &p,
            &profile,
            &request,
            effect(),
            &env,
        ))
        .await
    };
    let shows = async |c: &Custodian, label: &str| {
        let panel = c.explain(p.handle).await.unwrap();
        panel
            .handle
            .labels()
            .iter()
            .any(|shown| shown.contains(label))
    };
    const ORPHAN: &str = "orphan possible";
    const LIVE: &str = "authority possibly live";
    assert!(!shows(&c, LIVE).await);
    assert_eq!(refusal(&post(&c).await), Outcome::TargetUnavailable);
    assert!(shows(&c, ORPHAN).await, "the answer got lost");
    drop(c);
    env.closed().await;
    let c = open().await;
    assert!(shows(&c, ORPHAN).await, "and a restart does not forget it");
    env.clock.advance(rtk_types::DurationMs::from_mins(61));
    assert!(!shows(&c, ORPHAN).await, "no token lives longer");
    assert!(!shows(&c, LIVE).await);

    let cell = Cell::register(&c, env.now()).await;
    let answer = c
        .use_secret(call(
            &creator,
            &cell,
            &p,
            &profile,
            &request,
            effect(),
            &env,
        ))
        .await;
    assert_eq!(output(&answer, &key).0, 201);
    assert!(shows(&c, LIVE).await);
    assert!(ended.lock().unwrap().is_empty());
    c.burn(p.handle).await.unwrap();
    assert_eq!(
        *ended.lock().unwrap(),
        [format!("Bearer {}", App::token(1))]
    );
    assert!(!shows(&c, LIVE).await, "GitHub confirmed its end");
}

/// An App that is not installed on the repository, one whose key is another's, and a credential
/// that is no key are refused, and nothing is posted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_github_app_that_github_does_not_accept_posts_nothing() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let app = App::new(&env, false);
    let api = Fake::start(&ca, {
        let app = app.clone();
        move |seen| app.answer(seen).expect("nothing is posted")
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&api.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "github".into(),
        account: format!("owner/repo#{}", App::ID),
        gateway: api.origin.clone(),
        gateway_pin: api.pin,
    };
    let request = Request::Post {
        thread: None,
        target: "7".into(),
        text: "hello".into(),
        files: vec![],
    };
    for (value, asked) in [
        (app.pem(), 2),
        (App::new(&env, true).pem(), 3),
        (b"github-api-credential".to_vec(), 3),
    ] {
        let (creator, cell, p) = install_as(
            SecretKind::SigningKey,
            &c,
            &env,
            &profile,
            api.destination(),
            &request,
            &value,
        )
        .await;
        let answer = c
            .use_secret(call(
                &creator,
                &cell,
                &p,
                &profile,
                &request,
                effect(),
                &env,
            ))
            .await;
        assert!(matches!(refusal(&answer), Outcome::SecretUseDenied { .. }));
        assert_eq!(api.seen().len(), asked);
    }
}

/// PRD §25 F2: on the agent's own host, by its creator's acknowledgment, a custodian acts for an App
/// that only writes, and not for one that could make keys or members that outlast its own key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_github_app_that_can_make_lasting_authority_needs_a_custodian_elsewhere() {
    for (more, posted) in [(None, true), (Some("administration"), false)] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let mut permissions =
            json!({"contents": "write", "issues": "write", "metadata": "read", "members": "read"});
        if let Some(more) = more {
            permissions[more] = json!("write");
        }
        let app = App::able_to(&env, true, permissions);
        let api = Fake::start(&ca, {
            let app = app.clone();
            move |seen| {
                app.answer(seen)
                    .unwrap_or_else(|| Reply::Json(201, json!({"id": 17})))
            }
        })
        .await;
        let mut config = env.config();
        config.conformance.facts.claimed = rtk_types::CustodianClass::Sc2;
        config.network = Some(network(&ca, &[&api.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let c = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: "github".into(),
            account: format!("owner/repo#{}", App::ID),
            gateway: api.origin.clone(),
            gateway_pin: api.pin,
        };
        let request = Request::Post {
            thread: None,
            target: "7".into(),
            text: "hello".into(),
            files: vec![],
        };
        let key = app.pem();
        let (creator, cell, p) = install_as(
            SecretKind::SigningKey,
            &c,
            &env,
            &profile,
            api.destination(),
            &request,
            &key,
        )
        .await;
        // Declared as a token, the key would need no acknowledgment.
        let mut token = p.clone();
        token.evidence.kind = SecretKind::Token;
        assert!(
            rtk_custodian::adapter::observed_capabilities(&token)
                .validate_kind()
                .is_err()
        );
        let answer = c
            .use_secret(call(
                &creator,
                &cell,
                &p,
                &profile,
                &request,
                effect(),
                &env,
            ))
            .await;
        if posted {
            assert_eq!(output(&answer, &key).0, 201);
        } else {
            assert_eq!(refusal(&answer), Outcome::UnsupportedForRecipient);
        }
        let minted = app.minted.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(minted, usize::from(posted));
    }
}

/// A connector that no longer accepts an access token took nothing under it: the next attempt
/// exchanges the client secret again and posts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_teams_access_token_is_minted_again() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let minted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fake = Fake::start(&ca, {
        let minted = minted.clone();
        move |seen| {
            if seen.path == "/token" {
                let n = minted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Reply::Json(
                    200,
                    json!({"token_type":"Bearer","expires_in":3600,"access_token":format!("access-{n}")}),
                );
            }
            assert_eq!(seen.path, "/teams/v3/conversations/channel/activities");
            if seen.authorization.as_deref() == Some("Bearer access-1") {
                Reply::Json(201, json!({"id":"activity"}))
            } else {
                Reply::Json(401, json!({}))
            }
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "teams".into(),
        account: "app-1/teams".into(),
        gateway: format!("{}/token", fake.origin),
        gateway_pin: fake.pin,
    };
    let request = Request::Post {
        thread: None,
        target: "channel".into(),
        text: "hello".into(),
        files: vec![],
    };
    let value = b"teams-client-credential";
    let (creator, cell, p) = install(&c, &env, &profile, fake.destination(), &request, value).await;
    let attempt = || call(&creator, &cell, &p, &profile, &request, effect(), &env);
    // Nothing was taken under the refused token, so the attempt was not made.
    assert_eq!(
        refusal(&c.use_secret(attempt()).await),
        Outcome::TargetUnavailable
    );
    assert_eq!(output(&c.use_secret(attempt()).await, value).0, 201);
}

/// Discord ends a session it will not resume with op 9 (`false`). The use says so, so the caller
/// forgets its cursor, and the next use identifies anew instead of asking for the dead session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_discord_session_that_cannot_resume_is_started_again() {
    use futures::{SinkExt, StreamExt};
    let gateway = Gateway::start("discord").await;
    let server = async {
        let mut ws = gateway.accept(false).await;
        ws.send(ws_text(json!({"op":10,"d":{"heartbeat_interval":120000}})))
            .await
            .unwrap();
        let resume: serde_json::Value =
            serde_json::from_slice(&ws.next().await.unwrap().unwrap().into_data()).unwrap();
        assert_eq!(resume["op"], 6);
        ws.send(ws_text(json!({"op":9,"d":false}))).await.unwrap();
        let mut ws = gateway.accept(true).await;
        ws.send(ws_text(
            json!({"op":0,"s":1,"t":"READY","d":{"session_id":"session-2"}}),
        ))
        .await
        .unwrap();
        ws
    };
    let uses = async {
        let dead = Request::Socket {
            acknowledge: None,
            resume: Some(rtk_custodian::adapter::platform::Cursor {
                session: "session-1".into(),
                sequence: 9,
            }),
        };
        let read = |answer: &UseAnswer| -> serde_json::Value {
            serde_json::from_slice(&Output::decode(&done(answer)).unwrap().1).unwrap()
        };
        let ended = read(&gateway.use_socket(&dead).await);
        assert_eq!(ended["invalid_session"], true);
        // A late retirement through an older generation cannot close this generation's session.
        gateway
            .custodian
            .retire(
                gateway.policy.handle,
                rtk_types::Generation(gateway.policy.generation.0 - 1),
            )
            .await
            .unwrap();
        let fresh = read(&gateway.use_socket(&Gateway::receive()).await);
        assert_eq!(fresh["cursor"], json!({"session":"session-2","sequence":1}));
    };
    // A hang guard only.
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        tokio::join!(server, uses);
    })
    .await
    .expect("the sessions finish");
}

/// Discord shows a command as failed unless it is answered over its API within three seconds. The
/// session answers at once, to the sender alone and without the bot's credential, whether or not a
/// use is waiting; a word being typed is offered no choices and is no event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_discord_command_is_answered_at_once_and_says_nothing_has_run() {
    use futures::SinkExt;
    let gateway = Gateway::start("discord").await;
    let interaction = |sequence: u64, kind: u64, id: &str| {
        ws_text(json!({"op":0,"s":sequence,"t":"INTERACTION_CREATE","d":{
            "id": id, "token": format!("token-{id}"), "type": kind,
            "data": {"name": "deploy"},
        }}))
    };
    let server = async {
        let mut ws = gateway.accept(true).await;
        for frame in [
            ws_text(json!({"op":0,"s":1,"t":"READY","d":{"session_id":"session-1"}})),
            interaction(2, 4, "typing"),
            interaction(3, 2, "command"),
        ] {
            ws.send(frame).await.unwrap();
        }
        ws
    };
    let uses = async {
        let read = |answer: &UseAnswer| -> serde_json::Value {
            serde_json::from_slice(&Output::decode(&done(answer)).unwrap().1).unwrap()
        };
        read(&gateway.use_socket(&Gateway::receive()).await);
        // Nobody asks for the command, and it is answered all the same.
        let started = std::time::Instant::now();
        while gateway.fake.seen().len() < 2 {
            assert!(started.elapsed() < std::time::Duration::from_secs(3));
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        for seen in gateway.fake.seen() {
            assert_eq!(seen.authorization, None);
            let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
            if seen.path == "/api/v10/interactions/typing/token-typing/callback" {
                assert_eq!(body, json!({"type": 8, "data": {"choices": []}}));
            } else {
                assert_eq!(
                    seen.path,
                    "/api/v10/interactions/command/token-command/callback"
                );
                assert_eq!(
                    (&body["type"], &body["data"]["flags"]),
                    (&json!(4), &json!(64))
                );
                let told = body["data"]["content"].as_str().unwrap();
                assert!(told.contains("Nothing has run") && told.contains("confirms"));
            }
        }
        let resumed = Request::Socket {
            acknowledge: None,
            resume: Some(rtk_custodian::adapter::platform::Cursor {
                session: "session-1".into(),
                sequence: 1,
            }),
        };
        let event = read(&gateway.use_socket(&resumed).await);
        assert_eq!(event["event"]["d"]["id"], "command");
    };
    // A hang guard only.
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        tokio::join!(server, uses);
    })
    .await
    .expect("the session finishes");
}

/// PRD §17.6 "Phone: voice": the custodian speaks the provider's call grammar with its key, and a
/// call's audio can only go to the origin the key's creator fixed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_telephone_call_streams_only_to_the_origin_the_creator_fixed() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let secret = data_encoding::HEXLOWER.encode(&random32());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let fake = Fake::start(&ca, {
        let (secret, seen) = (secret.clone(), seen.clone());
        move |request| {
            assert_eq!(
                request.authorization.as_deref(),
                Some(format!("Bearer {secret}").as_str())
            );
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            seen.lock().unwrap().push((request.path.clone(), body));
            Reply::Json(
                200,
                json!({"data": {"call_control_id": "v3:leg", "is_alive": false}}),
            )
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let profile = Profile {
        platform: "voice".into(),
        account: "1494404757140276705/+15550000001".into(),
        gateway: "wss://bridge.example.test".into(),
        gateway_pin: [0; 32],
    };
    let dial = |stream_url: &str| {
        Request::Phone(PhoneCommand::Dial {
            to: "+15550000002".into(),
            stream_url: stream_url.into(),
        })
    };
    let good = dial("wss://bridge.example.test/voice/media/one");
    let (creator, cell, p) = install(
        &c,
        &env,
        &profile,
        fake.destination(),
        &good,
        secret.as_bytes(),
    )
    .await;
    let run = |request: Request| {
        let used = call(&creator, &cell, &p, &profile, &request, effect(), &env);
        let c = &c;
        async move { c.use_secret(used).await }
    };
    let leg = || "v3:leg".to_owned();
    for request in [
        good,
        Request::Phone(PhoneCommand::Speak {
            resume: None,
            call: leg(),
            text: "This call is being recorded.".into(),
        }),
        Request::Phone(PhoneCommand::Reject { call: leg() }),
        Request::Phone(PhoneCommand::Hangup { call: leg() }),
    ] {
        assert_eq!(output(&run(request).await, secret.as_bytes()).0, 200);
    }
    // Another host's stream, and a text message through a telephone credential, never leave.
    for request in [
        dial("wss://elsewhere.example.test/voice/media/one"),
        Request::Post {
            thread: None,
            target: "+15550000002".into(),
            text: "hello".into(),
            files: vec![],
        },
    ] {
        assert!(matches!(run(request).await.result, UseResult::Refused(_)));
    }
    for unspeakable in [
        dial("https://bridge.example.test/voice/media/one"),
        Request::Phone(PhoneCommand::Dial {
            to: "sip:someone@example.test".into(),
            stream_url: "wss://bridge.example.test/voice/media/one".into(),
        }),
        Request::Phone(PhoneCommand::Speak {
            resume: None,
            call: leg(),
            text: "two\nlines".into(),
        }),
    ] {
        assert!(Request::decode(&unspeakable.encode().unwrap()).is_err());
    }
    let seen = seen.lock().unwrap();
    let paths: Vec<_> = seen.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/v2/calls",
            "/v2/calls/v3%3Aleg/actions/speak",
            "/v2/calls/v3%3Aleg/actions/reject",
            "/v2/calls/v3%3Aleg/actions/hangup",
        ]
    );
    let dialed = &seen[0].1;
    assert_eq!(dialed["connection_id"], "1494404757140276705");
    assert_eq!(dialed["from"], "+15550000001");
    assert_eq!(dialed["to"], "+15550000002");
    assert_eq!(
        dialed["stream_url"],
        "wss://bridge.example.test/voice/media/one"
    );
    assert_eq!(dialed["stream_bidirectional_mode"], "rtp");
    // Each command has a key of its own, by which the provider drops a repeat.
    let keys: std::collections::BTreeSet<_> = seen
        .iter()
        .map(|(_, body)| body["command_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys.len(), 4);
}

/// A Slack or GitHub post with a file is several things there, and each is taken back by a request of
/// its own. While one of them remains the deletion is not done, and what is already gone does not
/// stop the rest (PRD §17.6 "Burn").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_takes_back_the_files_of_a_post_or_is_unfinished() {
    for platform in ["slack", "github"] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let origin = Arc::new(Mutex::new(String::new()));
        // What stands on the platform, and whether it stumbles over the next file.
        let standing = Arc::new(Mutex::new(std::collections::BTreeSet::<String>::new()));
        let stumbles = Arc::new(Mutex::new(true));
        let fake = Fake::start(&ca, {
            let (origin, standing, stumbles) = (origin.clone(), standing.clone(), stumbles.clone());
            move |seen| {
                let body: serde_json::Value =
                    serde_json::from_slice(&seen.body).unwrap_or_default();
                let mut standing = standing.lock().unwrap();
                let mut slack_gone = |name: &str, error: &str| {
                    if standing.remove(name) {
                        Reply::Json(200, json!({"ok": true}))
                    } else {
                        Reply::Json(200, json!({"ok": false, "error": error}))
                    }
                };
                match (seen.method.as_str(), seen.path.as_str()) {
                    (_, "/upload") => Reply::Raw(200, vec![], b"ok".to_vec()),
                    (_, "/api/files.getUploadURLExternal") => Reply::Json(
                        200,
                        json!({"ok": true, "file_id": "F1", "upload_url": format!("{}/upload", origin.lock().unwrap())}),
                    ),
                    (_, "/api/files.completeUploadExternal") => {
                        standing.insert("F1".into());
                        Reply::Json(200, json!({"ok": true}))
                    }
                    (_, "/api/chat.postMessage") => {
                        standing.insert("1.2".into());
                        Reply::Json(200, json!({"ok": true, "ts": "1.2"}))
                    }
                    (_, "/api/chat.delete") => {
                        slack_gone(body["ts"].as_str().unwrap(), "message_not_found")
                    }
                    (_, "/api/files.delete") => {
                        if std::mem::take(&mut *stumbles.lock().unwrap()) {
                            return Reply::Json(200, json!({"ok": false, "error": "internal_error"}));
                        }
                        slack_gone(body["file"].as_str().unwrap(), "file_deleted")
                    }
                    ("PUT", path) if path.contains("/contents/.ratatoskr/attachments/") => {
                        standing.insert(path.into());
                        Reply::Json(
                            201,
                            json!({"content": {"html_url": "https://github.example/file", "sha": "b10b"}}),
                        )
                    }
                    ("POST", "/repos/owner/repo/issues/channel/comments") => {
                        standing.insert("/repos/owner/repo/issues/comments/17".into());
                        Reply::Json(201, json!({"id": 17}))
                    }
                    ("DELETE", path) => {
                        if path.contains("/contents/") {
                            assert_eq!(body["sha"], "b10b");
                            if std::mem::take(&mut *stumbles.lock().unwrap()) {
                                return Reply::Json(503, json!({}));
                            }
                        }
                        let there = standing.remove(path);
                        Reply::Json(if there { 200 } else { 404 }, json!({}))
                    }
                    other => panic!("unexpected provider route {other:?}"),
                }
            }
        })
        .await;
        *origin.lock().unwrap() = fake.origin.clone();
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let custodian = Custodian::open(config).await.unwrap();
        let profile = Profile {
            platform: platform.into(),
            account: if platform == "github" {
                "owner/repo"
            } else {
                "sender"
            }
            .into(),
            gateway: fake.origin.clone(),
            gateway_pin: fake.pin,
        };
        let value = data_encoding::HEXLOWER.encode(&random32());
        let post = Request::Post {
            thread: None,
            target: "channel".into(),
            text: "look".into(),
            files: vec![File {
                name: "note 1.txt".into(),
                media_type: "text/plain".into(),
                bytes: b"file".to_vec(),
            }],
        };
        let (creator, cell, policy) = install(
            &custodian,
            &env,
            &profile,
            fake.destination(),
            &post,
            value.as_bytes(),
        )
        .await;
        let ask = async |request: &Request| {
            custodian
                .use_secret(call(
                    &creator,
                    &cell,
                    &policy,
                    &profile,
                    request,
                    effect(),
                    &env,
                ))
                .await
        };
        let (status, reply) = output(&ask(&post).await, value.as_bytes());
        assert!((200..300).contains(&status));
        let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        let parts: Vec<String> = serde_json::from_value(reply["bridge_parts"].clone()).unwrap();
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!(standing.lock().unwrap().len(), 2);
        let delete = Request::Delete {
            target: "channel".into(),
            post: parts.join(" "),
        };
        // The text goes, the file does not yet: that is no success.
        let answer = ask(&delete).await;
        let done = match &answer.result {
            UseResult::Refused(_) => false,
            _ => (200..300).contains(&output(&answer, value.as_bytes()).0),
        };
        assert!(!done, "{platform}: {:?}", answer.result);
        assert_eq!(standing.lock().unwrap().len(), 1, "{platform}");
        for _ in 0..2 {
            // The rest goes, and asking once more finds everything gone.
            assert_eq!(output(&ask(&delete).await, value.as_bytes()).0, 200);
            assert!(standing.lock().unwrap().is_empty(), "{platform}");
        }
        // Nothing but the bridge's own files can be named.
        if platform == "github" {
            let before = fake.seen().len();
            let outside = Request::Delete {
                target: "channel".into(),
                post: "17 .ratatoskr/attachments/../../README.md@b10b".into(),
            };
            let answer = ask(&outside).await;
            assert!(matches!(answer.result, UseResult::Refused(_)));
            assert_eq!(
                fake.seen().len(),
                before + 1,
                "only the comment was asked for"
            );
        }
    }
}

/// Any host directly below `slack.com`: the only address that is not exact.
const ANY_SLACK_SOCKET: &str = "wss://*.slack.com";

fn slack_socket(gateway: &str) -> Profile {
    Profile {
        platform: "slack".into(),
        account: "workspace".into(),
        gateway: gateway.into(),
        gateway_pin: [0; 32],
    }
}

/// A `*` is refused when the secret is stored wherever the credential itself would go to the host,
/// for every other name and platform, and beside a pin, which names one certificate and no host.
#[tokio::test]
async fn a_policy_names_every_host_but_slacks_socket_exactly() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Json(200, json!({}))).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let receive = Gateway::receive();
    let upload = Request::Upload {
        target: "C1".into(),
        file: File {
            name: "a".into(),
            media_type: "text/plain".into(),
            bytes: b"a".to_vec(),
        },
    };
    let download = Request::Download {
        url: "https://files.slack.com/files-pri/T1-F1/a".into(),
    };
    let any = slack_socket(ANY_SLACK_SOCKET);
    let mut both = clause(&any, fake.destination(), &receive);
    let ParameterRule::Enumeration(gateways) = both.parameters.get_mut("gateway").unwrap() else {
        panic!("a fixed gateway");
    };
    gateways.insert("wss://*.example.org".into());
    let refused = [
        (
            "a file goes there",
            clause(&any, fake.destination(), &upload),
        ),
        (
            "a token goes there",
            clause(&any, fake.destination(), &download),
        ),
        (
            "the token goes to the origin",
            clause(
                &slack_socket("wss://wss-primary.slack.com"),
                Destination::Origin {
                    origin: "https://*.slack.com".into(),
                    identity_pin: [0; 32],
                },
                &receive,
            ),
        ),
        (
            "another platform",
            clause(
                &Profile {
                    platform: "discord".into(),
                    ..any.clone()
                },
                fake.destination(),
                &receive,
            ),
        ),
        (
            "a pin",
            clause(
                &Profile {
                    gateway_pin: [7; 32],
                    ..any.clone()
                },
                fake.destination(),
                &receive,
            ),
        ),
        ("a second name", both),
    ]
    .into_iter()
    .chain(
        [
            "wss://*.example.org",
            "wss://*.b.slack.com",
            "wss://*",
            "wss://*.slack.com:444",
            "wss://*.slack.com/link",
            "wss://wss-*.slack.com",
            "https://*.slack.com",
            "wss://*.SLACK.com",
        ]
        .map(|gateway| {
            let clause = clause(&slack_socket(gateway), fake.destination(), &receive);
            (gateway, clause)
        }),
    );
    let put = async |clause: UseClause| {
        let key = c.identity().custodian_key;
        let policy = policy(
            &creator,
            key,
            SecretKind::Token,
            vec![clause],
            None,
            env.now(),
        );
        let request = creator.request(&policy, IngestOrigin::Import, key, 4, env.now());
        c.put(
            &creator.context(),
            request,
            zeroize::Zeroizing::new(b"2347".to_vec()),
        )
        .await
    };
    for (what, clause) in refused {
        let answer = put(clause).await;
        assert!(
            matches!(answer, IngestAnswer::Refused(Outcome::PolicyDenied)),
            "{what}: {answer:?}"
        );
    }
    let taken = put(clause(&any, fake.destination(), &receive)).await;
    assert!(
        matches!(taken, IngestAnswer::PendingActivation { .. }),
        "{taken:?}"
    );
    assert!(fake.seen().is_empty(), "nothing was asked of the platform");
}

/// With that address in the policy, the host Slack names is one label below `slack.com` at the
/// ordinary port. Nothing listens there in this test, so the one that is good fails at the
/// connection, and every other before it. The token reached the pinned API alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slack_names_a_host_directly_below_its_own_name() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let named = Arc::new(Mutex::new(String::new()));
    let fake = Fake::start(&ca, {
        let named = named.clone();
        move |_| Reply::Json(200, json!({"ok": true, "url": *named.lock().unwrap()}))
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[
            &fake.origin,
            "wss://wss-primary.slack.com",
            // The network would allow these two, so only the rule for the name refuses them.
            "wss://a.b.slack.com",
            "wss://wss-primary.slack.com:8443",
        ],
        env.clock.clone(),
    ));
    config.reviewed_adapters.insert(reviewed("bridge-platform"));
    let c = Custodian::open(config).await.unwrap();
    let profile = slack_socket(ANY_SLACK_SOCKET);
    let receive = Gateway::receive();
    // Refusals use up a secret's attempts, so each address meets a secret of its own.
    let opened = async |url: &str| {
        *named.lock().unwrap() = url.into();
        let token = data_encoding::HEXLOWER.encode(&random32());
        let (creator, cell, policy) = install(
            &c,
            &env,
            &profile,
            fake.destination(),
            &receive,
            token.as_bytes(),
        )
        .await;
        let shown = c.explain(policy.handle).await.unwrap().handle;
        assert!(
            shown
                .labels()
                .iter()
                .any(|label| label.contains("any host directly below slack.com")),
            "{:?}",
            shown.labels()
        );
        let asked = fake.seen().len();
        let outcome = refusal(
            &c.use_secret(call(
                &creator,
                &cell,
                &policy,
                &profile,
                &receive,
                UseEffect::Internal,
                &env,
            ))
            .await,
        );
        assert_eq!(fake.seen().len(), asked + 1, "{url}: Slack was asked once");
        outcome
    };
    for url in [
        "wss://slack.com/link/?ticket=1",
        "wss://a.b.slack.com/link/?ticket=1",
        "wss://slack.com.example.org/link/?ticket=1",
        "wss://wss-primary.slack.com.example.org/link/?ticket=1",
        "wss://notslack.com/link/?ticket=1",
        "wss://.slack.com/link/?ticket=1",
        "wss://*.slack.com/link/?ticket=1",
        "wss://wss-primary.slack.com./link/?ticket=1",
        "wss://WSS-primary.slack.com/link/?ticket=1",
        "wss://127.0.0.1/link/?ticket=1",
        "wss://2130706433/link/?ticket=1",
        "wss://[::1]/link/?ticket=1",
        "wss://wss-primary.slack.com:8443/link/?ticket=1",
        "wss://somebody@wss-primary.slack.com/link/?ticket=1",
        "https://wss-primary.slack.com/link/?ticket=1",
        "ws://wss-primary.slack.com/link/?ticket=1",
    ] {
        let outcome = opened(url).await;
        assert!(
            matches!(
                outcome,
                Outcome::PolicyDenied | Outcome::SecretUseDenied { .. }
            ),
            "{url}: {outcome:?}"
        );
    }
    assert_eq!(
        opened("wss://wss-primary.slack.com/link/?ticket=1").await,
        Outcome::TargetUnavailable
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spoken_notices_use_the_bound_voice_provider() {
    for (twilio, call_leg) in [(true, false), (false, false), (true, true)] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let secret = data_encoding::HEXLOWER.encode(&random32());
        let sid = format!("AC{}", data_encoding::HEXLOWER.encode(&random16()));
        let account = if twilio {
            sid.clone()
        } else {
            "1494404757140276705".to_owned()
        };
        let profile = Profile {
            platform: "voice".into(),
            account: format!("{account}/+15550000001"),
            gateway: "https://bridge.example.test/voice".into(),
            gateway_pin: [0; 32],
        };
        let auth = if twilio {
            format!(
                "Basic {}",
                data_encoding::BASE64.encode(format!("{sid}:{secret}").as_bytes())
            )
        } else {
            format!("Bearer {secret}")
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let fake = Fake::start(&ca, {
            let seen = seen.clone();
            move |request| {
                assert_eq!(request.authorization.as_ref(), Some(&auth));
                let speech = if twilio {
                    let fields: std::collections::BTreeMap<_, _> =
                        url::form_urlencoded::parse(&request.body).collect();
                    fields.get("Twiml").unwrap().to_string()
                } else {
                    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                    body["Texml"].as_str().unwrap().to_owned()
                };
                seen.lock().unwrap().push((request.path.clone(), speech));
                Reply::Json(200, json!({"sid":"leg"}))
            }
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("bridge-platform"));
        let c = Custodian::open(config).await.unwrap();
        let stream_url = format!("wss://bridge.example.test/voice/media/{}", "b".repeat(64));
        let request = if call_leg {
            Request::Phone(PhoneCommand::Dial {
                to: "+15550000002".into(),
                stream_url: stream_url.clone(),
            })
        } else {
            let key = rtk_links::locator::LocatorKey::generate(&mut rtk_crypto::OsRng);
            let target = rtk_proto::LocatorTarget {
                space: rtk_types::SpaceId::from_bytes(random16()),
                kind: rtk_proto::LocatorKind::Message,
                seq: rtk_types::Seq(7),
                header_digest: rtk_types::HeaderDigest::from_bytes(random32()),
            };
            let reference =
                rtk_links::locator::native(&key.seal(&target, &mut rtk_crypto::OsRng).unwrap());
            use rtk_links::notify::{Event, LocalAliases, Locator, Notice, OptIns};
            let mut aliases = LocalAliases::default();
            let space = target.space;
            aliases.set_space(space, "My room".into()).unwrap();
            let locator = Locator::parse(reference.clone()).unwrap();
            let notice = Notice::build(
                &aliases,
                space,
                Event::Digest,
                17,
                locator,
                None,
                OptIns::default(),
            )
            .unwrap();
            Request::Notify {
                target: "+15550000002".into(),
                notice: notice.bytes().unwrap(),
            }
        };
        let (creator, cell, p) = install(
            &c,
            &env,
            &profile,
            fake.destination(),
            &request,
            secret.as_bytes(),
        )
        .await;
        let run = |request: &Request| {
            c.use_secret(call(&creator, &cell, &p, &profile, request, effect(), &env))
        };
        assert_eq!(output(&run(&request).await, secret.as_bytes()).0, 200);
        if call_leg {
            let speak = |resume| {
                Request::Phone(PhoneCommand::Speak {
                    call: "leg".into(),
                    text: "Mute <Say>".into(),
                    resume: Some(resume),
                })
            };
            assert_eq!(
                output(&run(&speak(stream_url.clone())).await, secret.as_bytes()).0,
                200
            );
            assert!(matches!(
                run(&speak(stream_url.replace("bridge.", "other.")))
                    .await
                    .result,
                UseResult::Refused(_)
            ));
        }
        let seen = seen.lock().unwrap();
        if twilio {
            assert_eq!(
                seen[0].0,
                format!("/2010-04-01/Accounts/{account}/Calls.json")
            );
        } else {
            assert_eq!(seen[0].0, format!("/v2/texml/calls/{account}"));
        }
        if call_leg {
            assert!(seen[0].1.contains(&stream_url));
            assert!(seen[1].1.contains("<Say>Mute &lt;Say&gt;</Say><Connect>"));
        } else {
            assert!(
                seen[0]
                    .1
                    .contains("<Say>Ratatoskr. digest in My room. Count six to twenty.")
            );
            assert!(seen[0].1.contains("</Say><Hangup/>"));
        }
    }
}
