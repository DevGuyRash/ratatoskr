//! PRD §13.7, Appendix E5. Signed secret uses through the holder and pinned HTTPS.
#![cfg(feature = "adapter-http")]
mod common;

use common::*;
use rtk_custodian::{Custodian, protocol::UseAnswer};
use rtk_proto::{ExtKey, ExternalClass, UseEffect};
use rtk_secrets::policy::{Destination, ParameterRule, UsePolicy};
use rtk_testkit::{TestCa, shortener::ShortenerFake};
use rtk_types::{AttemptId, EffectClass, MraClass, SecretKind};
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
}

fn effect(name: &str) -> EffectClass {
    match name {
        "probe_begin" | "probe_edit" | "probe_delete" | "create" => EffectClass::E3,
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
        let author = |id, names: &[&str]| {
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
                        ParameterRule::Enumeration([SHARED.into()].into()),
                    );
                    if name != "probe_begin" {
                        clause
                            .parameters
                            .insert("run".into(), ParameterRule::Text { max_bytes: 52 });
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
        let owner = author(1, &["probe_begin", "probe_report"]);
        let other = author(3, &PROBES);
        for who in [&owner, &other] {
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
        }
    }

    async fn call(&self, who: &Author, name: &str, run: Option<&str>) -> UseAnswer {
        let mut fields = params(&[("hosting", text(SHARED))]);
        if let Some(run) = run {
            fields.insert("run".into(), text(run));
        }
        let effect = if effect(name) == EffectClass::E3 {
            UseEffect::Journaled {
                class: ExternalClass::E3,
                attempt_id: AttemptId::from_bytes(random16()),
                ext_key: ExtKey(random32()),
            }
        } else {
            UseEffect::Internal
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
        for author in [&self.owner, &self.other] {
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
