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
use serde_json::Value;
use zeroize::Zeroizing;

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
    personal: Author,
    other: Author,
}

fn effect(name: &str) -> EffectClass {
    match name {
        "create" => EffectClass::E3,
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
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.url()], env.clock.clone()));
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
        let owner = author(1, &["create", "lookup", "delete"], SHARED);
        let personal = author(4, &["create"], "principal-own-instance");
        let other = author(7, &["create", "lookup", "delete"], "unlisted");
        for who in [&owner, &personal, &other] {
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
            personal,
            other,
        }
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
                claim_generation: None,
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
        for author in [&self.owner, &self.personal] {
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
}

#[tokio::test]
async fn shared_uses_check_the_pinned_version_before_sending() {
    let i = Instance::new().await;
    let missing = i.create(&i.owner, SHARED).await;
    assert!(missing.before_call);
    assert_eq!(
        refusal(&missing).to_string(),
        "secret-use-denied: unlisted shlink version"
    );
    assert!(
        missing
            .ledger
            .as_ref()
            .unwrap()
            .verify(&i.holder.identity().statement_key)
            .unwrap()
            .stamp
            .is_none()
    );
    refusal(&i.create(&i.owner, "principal-own-instance").await);
    assert_eq!(i.fake.authenticated_requests(), 0);
    done(&i.create(&i.personal, "principal-own-instance").await);
    // An unlisted compatible endpoint can be used with a distinct private credential.
    refusal(&i.create(&i.owner, "unlisted").await);
    refusal(&i.create(&i.other, SHARED).await);
    let created = done(&i.create(&i.other, "unlisted").await);
    let released: Value = serde_json::from_slice(&created).unwrap();
    let url = released["short_url"].as_str().unwrap();
    let remove = ParamMap::from([
        ("hosting".into(), Parameter::Text("unlisted".into())),
        ("short_url".into(), Parameter::Text(url.into())),
    ]);
    done(&i.send(&i.other, "delete", remove).await);
    let version = "4.5.0";
    i.fake.set_version(version);
    let (a, b) = tokio::join!(i.create(&i.owner, SHARED), i.create(&i.owner, SHARED));
    assert_ne!(done(&a), done(&b));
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
        let denied = i.send(&i.owner, operation, fields.clone()).await;
        assert!(denied.before_call);
        assert_eq!(refusal(&denied), refusal(&missing));
        assert!(
            denied
                .ledger
                .as_ref()
                .unwrap()
                .verify(&i.holder.identity().statement_key)
                .unwrap()
                .stamp
                .is_none()
        );
        assert_eq!(i.fake.authenticated_requests(), before);
        i.fake.set_version(version);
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
