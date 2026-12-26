//! PRD §13.7, Appendix E5. Signed secret uses through the holder and pinned HTTPS.
#![cfg(feature = "adapter-http")]
mod common;

use common::*;
use rtk_custodian::adapter::ParamMap;
use rtk_custodian::{Custodian, protocol::UseAnswer};
use rtk_links::urls::PublicLinkUrl;
use rtk_proto::{ExtKey, ExternalClass, UseEffect};
use rtk_secrets::policy::{Destination, Parameter, ParameterRule, UsePolicy};
use rtk_testkit::{TestCa, shortener::ShortenerFake};
use rtk_types::{AttemptId, EffectClass, MraClass, SecretKind};
use rtk_types::{DurationMs, LinkId};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PROBES: [&str; 5] = [
    "probe_lookup",
    "probe_visits",
    "probe_list",
    "probe_edit",
    "probe_delete",
];
const SHARED: &str = "shared-operator";

struct Author {
    creator: Creator,
    policy: UsePolicy,
    value: Zeroizing<String>,
}

struct Instance {
    env: Env,
    fake: ShortenerFake,
    holder: Custodian,
    owner: Author,
    other: Author,
    personal: Author,
    elsewhere: ShortenerFake,
}

fn effect(name: &str) -> EffectClass {
    match name {
        "probe_begin" | "probe_edit" | "probe_delete" | "create" => EffectClass::E3,
        "delete" => EffectClass::E2,
        _ => EffectClass::E1,
    }
}

impl Instance {
    async fn new() -> Self {
        let ca = TestCa::new();
        let env = Env::new();
        let fake = ShortenerFake::start(&ca, env.now()).await;
        fake.set_version("rtk-shlink-fake-1");
        let elsewhere = ShortenerFake::start(&ca, env.now()).await;
        elsewhere.set_version("rtk-shlink-fake-1");
        let mut config = env.config();
        config.network = Some(network(
            &ca,
            &[&fake.url(), &elsewhere.url()],
            env.clock.clone(),
        ));
        config.reviewed_adapters.insert(reviewed("shlink"));
        let holder = Custodian::open(config).await.unwrap();
        let author = |id, names: &[&str], hosting: &str| {
            let creator = Creator::new(id);
            let uses = names
                .iter()
                .map(|&name| {
                    let mut clause = bound(
                        "shlink",
                        name,
                        "shlink",
                        Destination::Origin {
                            origin: fake.url(),
                            identity_pin: fake.spki(),
                        },
                        MraClass::Mra3,
                        effect(name),
                    );
                    clause.parameters.insert(
                        "hosting".into(),
                        ParameterRule::Enumeration([hosting.to_owned()].into()),
                    );
                    if matches!(name, "create" | "lookup") {
                        clause.parameters.extend([
                            ("long_url".into(), ParameterRule::Text { max_bytes: 2048 }),
                            (
                                "expiry_ms".into(),
                                ParameterRule::Integer {
                                    min: 1,
                                    max: i64::MAX,
                                },
                            ),
                            (
                                "max_visits".into(),
                                ParameterRule::Integer { min: 1, max: 100 },
                            ),
                        ]);
                        if name == "lookup" {
                            clause
                                .parameters
                                .insert("slug".into(), ParameterRule::Text { max_bytes: 52 });
                        } else {
                            clause
                                .parameters
                                .insert("tags_json".into(), ParameterRule::Text { max_bytes: 32 });
                        }
                    } else if name == "delete" {
                        clause
                            .parameters
                            .insert("short_url".into(), ParameterRule::Text { max_bytes: 2048 });
                    } else if name.starts_with("probe_") && name != "probe_begin" {
                        clause
                            .parameters
                            .insert("run".into(), ParameterRule::Text { max_bytes: 52 });
                    }
                    if name == "health" {
                        clause.destination = Destination::Origin {
                            origin: elsewhere.url(),
                            identity_pin: elsewhere.spki(),
                        };
                    }
                    clause
                })
                .collect();
            let policy = policy(
                &creator,
                holder.identity().custodian_key,
                SecretKind::Token,
                uses,
                Some(40),
                env.now(),
            );
            Author {
                creator,
                policy,
                value: Zeroizing::new(data_encoding::HEXLOWER.encode(&random32())),
            }
        };
        let owner = author(
            1,
            &[
                "probe_begin",
                "probe_report",
                "create",
                "lookup",
                "delete",
                "health",
            ],
            SHARED,
        );
        let other = author(3, &[&PROBES[..], &["create"]].concat(), SHARED);
        let personal = author(4, &["create"], "principal-own-instance");
        for who in [&owner, &other, &personal] {
            import(
                &holder,
                &who.creator,
                &who.policy,
                who.value.as_bytes(),
                env.now(),
            )
            .await;
        }
        Self {
            env,
            fake,
            holder,
            owner,
            other,
            personal,
            elsewhere,
        }
    }

    async fn call(&self, who: &Author, name: &str, run: Option<&str>) -> UseAnswer {
        let mut fields = params(&[("hosting", text(SHARED))]);
        if let Some(run) = run {
            fields.insert("run".into(), text(run));
        }
        self.send(who, name, fields).await
    }

    async fn create(&self, who: &Author, hosting: &str) -> UseAnswer {
        self.send(who, "create", self.mapping(hosting)).await
    }

    fn mapping(&self, hosting: &str) -> ParamMap {
        let public = PublicLinkUrl::new(
            rtk_net::Origin::parse("https://broker.example").unwrap(),
            LinkId::from_bytes(random16()),
        )
        .unwrap();
        let expiry = self
            .env
            .now()
            .checked_add(DurationMs::from_mins(15))
            .unwrap();
        params(&[
            ("hosting", text(hosting)),
            ("long_url", text(public.as_str())),
            ("expiry_ms", Parameter::Integer(expiry.as_millis() as i64)),
            ("max_visits", Parameter::Integer(2)),
            ("tags_json", text("[]")),
        ])
    }

    async fn send(&self, who: &Author, name: &str, fields: ParamMap) -> UseAnswer {
        let effect = match effect(name) {
            class @ (EffectClass::E3 | EffectClass::E2) => UseEffect::Journaled {
                class: if class == EffectClass::E3 {
                    ExternalClass::E3
                } else {
                    ExternalClass::E2
                },
                attempt_id: AttemptId::from_bytes(random16()),
                ext_key: ExtKey(random32()),
            },
            _ => UseEffect::Internal,
        };
        let cell = Cell::register(&self.holder, self.env.now()).await;
        let use_name = format!("bound:shlink:{name}");
        let call = cell.call(
            &who.creator,
            &who.policy,
            &use_name,
            &fields,
            effect,
            None,
            self.env.now(),
        );
        let answer = self.holder.use_secret(call).await;
        let encoded = rtk_codec::to_vec(&answer).unwrap();
        for author in [&self.owner, &self.other, &self.personal] {
            assert!(
                !encoded
                    .windows(author.value.len())
                    .any(|b| b == author.value.as_bytes())
            );
        }
        assert_eq!(
            answer
                .ledger
                .as_ref()
                .unwrap()
                .verify(&self.holder.identity().statement_key)
                .unwrap()
                .use_name,
            if who.policy.clause(&use_name).is_ok() {
                use_name.as_str()
            } else {
                "unknown-use"
            }
        );
        answer
    }

    async fn begin(&self) -> String {
        let output = done(&self.call(&self.owner, "probe_begin", None).await);
        serde_json::from_slice::<Value>(&output).unwrap()["run"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn qualify(&self, fail: Option<&str>) {
        let run = self.begin().await;
        for name in PROBES {
            let output = done(&self.call(&self.other, name, Some(&run)).await);
            let isolated = Some(name) != fail;
            assert_eq!(
                serde_json::from_slice::<Value>(&output).unwrap(),
                json!({"isolated":isolated})
            );
            if !isolated {
                break;
            }
        }
        let report = done(&self.call(&self.owner, "probe_report", Some(&run)).await);
        assert_eq!(
            serde_json::from_slice::<Value>(&report).unwrap(),
            json!({
                "origin":self.fake.url(), "version":"rtk-shlink-fake-1", "checked_at_ms":START.as_millis(),
                "hosting":if fail.is_none() {SHARED} else {"personal-only"}, "passed":fail.is_none(),
                "failed_probe":fail.map_or("none", |name| name.strip_prefix("probe_").unwrap())
            })
        );
    }
}

#[tokio::test]
async fn only_the_five_separate_rights_on_the_disposable_mapping_can_qualify() {
    let instance = Instance::new().await;
    let run = instance.begin().await;
    refusal(
        &instance
            .call(&instance.other, "probe_delete", Some(&run))
            .await,
    );
    refusal(
        &instance
            .call(&instance.other, "probe_lookup", Some(&"a".repeat(52)))
            .await,
    );
    refusal(
        &instance
            .call(&instance.owner, "probe_lookup", Some(&run))
            .await,
    );
    refusal(
        &instance
            .call(&instance.owner, "probe_report", Some(&run))
            .await,
    );
    instance.qualify(None).await;
}

#[tokio::test]
async fn shared_creation_needs_the_live_listing_for_this_author_and_instance() {
    let i = Instance::new().await;
    let missing = i.create(&i.owner, SHARED).await;
    assert!(missing.before_call);
    refusal(&missing);
    refusal(&i.create(&i.owner, "principal-own-instance").await);
    done(&i.create(&i.personal, "principal-own-instance").await);
    i.qualify(None).await;
    refusal(&i.create(&i.other, SHARED).await);
    assert_ne!(i.elsewhere.url(), i.fake.url());
    refusal(&i.call(&i.owner, "health", None).await);
    let output = done(&i.create(&i.owner, SHARED).await);
    let answer: Value = serde_json::from_slice(&output).unwrap();
    assert!(
        answer["short_url"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{}/", i.fake.url()))
    );
    i.env.clock.advance(DurationMs::from_mins(60));
    let stale = i.create(&i.owner, SHARED).await;
    assert!(stale.before_call);
    refusal(&stale);
    done(&i.create(&i.personal, "principal-own-instance").await);
}

#[tokio::test]
async fn every_cross_author_permission_fails_its_own_probe_and_withdraws_a_prior_pass() {
    use rtk_testkit::shortener::CrossAuthorAccess;
    for (access, expected) in [
        (CrossAuthorAccess::Lookup, "probe_lookup"),
        (CrossAuthorAccess::Visits, "probe_visits"),
        (CrossAuthorAccess::List, "probe_list"),
        (CrossAuthorAccess::Edit, "probe_edit"),
        (CrossAuthorAccess::Delete, "probe_delete"),
    ] {
        let i = Instance::new().await;
        i.qualify(None).await;
        i.fake.allow_cross_author(access);
        i.qualify(Some(expected)).await;
        let before = i.fake.authenticated_requests();
        let answer = i.create(&i.owner, SHARED).await;
        assert!(answer.before_call);
        refusal(&answer);
        assert_eq!(i.fake.authenticated_requests(), before);
        done(&i.create(&i.personal, "principal-own-instance").await);
    }
}

#[tokio::test]
async fn a_changed_version_stops_before_the_key_and_rollback_does_not_requalify() {
    let i = Instance::new().await;
    i.qualify(None).await;
    // Owner creates and checks twice. The five probes run under the second key.
    // The public version checks carry neither key.
    assert_eq!(i.fake.authenticated_requests(), 8);
    i.fake.set_version("rtk-shlink-fake-2");
    refusal(&i.create(&i.owner, SHARED).await);
    i.fake.set_version("rtk-shlink-fake-1");
    refusal(&i.create(&i.owner, SHARED).await);
    assert_eq!(i.fake.authenticated_requests(), 8);
    i.qualify(None).await;
    done(&i.create(&i.owner, SHARED).await);
    assert_eq!(i.fake.authenticated_requests(), 17);
}

#[tokio::test]
async fn a_version_change_during_qualification_cannot_mix_two_versions() {
    let i = Instance::new().await;
    let run = i.begin().await;
    done(&i.call(&i.other, "probe_lookup", Some(&run)).await);
    i.fake.set_version("rtk-shlink-fake-2");
    refusal(&i.call(&i.other, "probe_visits", Some(&run)).await);
    let report = done(&i.call(&i.owner, "probe_report", Some(&run)).await);
    let result: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(result["passed"], false);
    assert_eq!(result["version"], "rtk-shlink-fake-1");
    assert_eq!(result["failed_probe"], "version");
    refusal(&i.create(&i.owner, SHARED).await);
    assert_eq!(i.fake.authenticated_requests(), 3);
}

#[tokio::test]
async fn shared_lookup_and_deletion_recheck_the_version_too() {
    let i = Instance::new().await;
    i.qualify(None).await;
    let mut lookup = i.mapping(SHARED);
    let created = done(&i.send(&i.owner, "create", lookup.clone()).await);
    let value: Value = serde_json::from_slice(&created).unwrap();
    let short = value["short_url"].as_str().unwrap();
    lookup.remove("tags_json");
    lookup.insert("slug".into(), text(short.rsplit('/').next().unwrap()));
    let delete = params(&[("hosting", text(SHARED)), ("short_url", text(short))]);
    for (operation, fields) in [("lookup", &lookup), ("delete", &delete)] {
        let before = i.fake.authenticated_requests();
        i.fake.set_version("rtk-shlink-fake-2");
        refusal(&i.send(&i.owner, operation, fields.clone()).await);
        assert_eq!(i.fake.authenticated_requests(), before);
        i.fake.set_version("rtk-shlink-fake-1");
        i.qualify(None).await;
        let output = done(&i.send(&i.owner, operation, fields.clone()).await);
        let result: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            result[if operation == "lookup" {
                "found"
            } else {
                "deleted"
            }],
            true
        );
    }
    let gone = done(&i.send(&i.owner, "lookup", lookup).await);
    assert_eq!(
        serde_json::from_slice::<Value>(&gone).unwrap()["found"],
        false
    );
}
