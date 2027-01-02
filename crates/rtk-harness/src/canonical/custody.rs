//! PRD §§7.11, 21.3. Custodian state is durable independently of broker backups.
use super::*;
use crate::secrets::Canary;
use rtk_crypto::{X25519Secret, hpke_open, hpke_seal};
use rtk_custodian::adapter::{PlanInput, harness};
use rtk_secrets::{
    CustodianId, SliceId,
    budget::{BudgetMode, BudgetPolicy, CountBudget, SliceGrant, SpendAudit},
    policy::{Destination, Parameter, ParameterRule, UseClause, UseForm},
};
use zeroize::Zeroizing;

const LIMIT: u64 = 4;
const INFO: &[u8] = b"ratatoskr.secret-envelope";

pub(super) struct Custody {
    handle: SecretHandleId,
    marker: Zeroizing<Vec<u8>>,
    owners: [CustodianId; 2],
    slices: [SliceId; 2],
    storage: rusqlite::Connection,
    budget: CountBudget,
    audit: SpendAudit,
    spent: [u64; 2],
    actor: usize,
}

impl Custody {
    fn snapshot(&self) -> Result<Vec<u8>, Error> {
        Ok(rtk_codec::to_vec(&(&self.budget, &self.audit, self.spent))?)
    }

    fn persist(&self) -> Result<(), Error> {
        self.storage
            .execute(
                "INSERT OR REPLACE INTO counts VALUES (1, ?1)",
                [self.snapshot()?],
            )
            .map_err(|_| Error::Refused(Outcome::JournalUnavailable))?;
        Ok(())
    }

    pub(super) fn reload(&mut self) -> Result<bool, Error> {
        let before = self.snapshot()?;
        let stored: Vec<u8> = self
            .storage
            .query_row("SELECT state FROM counts WHERE id=1", [], |row| row.get(0))
            .map_err(|_| Error::Refused(Outcome::JournalUnavailable))?;
        (self.budget, self.audit, self.spent) = rtk_codec::from_slice(&stored)?;
        Ok(before == stored)
    }

    pub(super) fn new(fixtures: &Fixtures, rng: &mut SeededRng) -> Result<Self, Error> {
        let owners = fixtures
            .actors
            .each_ref()
            .map(|a| CustodianId(rtk_crypto::sha256(a.device.as_bytes())));
        let slices = std::array::from_fn(|_| SliceId(draw(rng)));
        let policy = BudgetPolicy {
            mode: BudgetMode::Partitioned,
            count: Some(LIMIT),
            carry: None,
            grown: None,
            slices: vec![SliceGrant {
                id: slices[0],
                custodian: owners[0],
                size: LIMIT,
            }],
        };
        let storage = rusqlite::Connection::open_in_memory().map_err(|_| Error::Worker)?;
        storage
            .execute(
                "CREATE TABLE counts (id INTEGER PRIMARY KEY, state BLOB NOT NULL)",
                [],
            )
            .map_err(|_| Error::Worker)?;
        Ok(Self {
            storage,
            handle: fixtures.effects[0].args.handle.ok_or(Error::Malformed)?,
            marker: Zeroizing::new(
                data_encoding::HEXLOWER
                    .encode(&draw::<24>(rng))
                    .into_bytes(),
            ),
            owners,
            slices,
            budget: CountBudget::new(&policy, [owners[0]].into())?,
            audit: SpendAudit::default(),
            spent: [0; 2],
            actor: 0,
        })
    }
}

impl<B: PrimaryFixture> World<B> {
    pub(super) fn issue_handle(&mut self, actor: usize) -> Result<(), Error> {
        let c = &mut self.custody;
        if actor == 1 {
            c.budget.transfer(
                c.owners[0],
                c.slices[0],
                SliceGrant {
                    id: c.slices[1],
                    custodian: c.owners[1],
                    size: 2,
                },
            )?;
            c.persist()?;
            c.actor = 1;
        }
        let key = X25519Secret::generate(&mut self.rng);
        let sealed = hpke_seal(&key.public_key(), INFO, c.handle.as_bytes(), &c.marker)?;
        let opened = hpke_open(&key, INFO, c.handle.as_bytes(), &sealed)?;
        if opened != c.marker {
            return Err(Error::Malformed);
        }
        c.marker = opened;
        let handle = SecretHandle::new(
            c.handle,
            "order service".into(),
            SecretKind::Token,
            ["get_order", "set_enabled"]
                .map(|op| HandleUse {
                    name: format!("bound:acme-http:{op}"),
                    class: UseClass::Mediated(MraClass::Mra3),
                    enforcement: EnforcementClass::X1,
                })
                .to_vec(),
            c.budget.remaining(c.owners[actor]),
            Timestamp::from_millis(3_600_000),
            vec![],
        );
        let body = rtk_proto::SealedBody::new(
            rtk_proto::Payload::Secret(rtk_proto::SecretPayload {
                handle: handle.clone(),
                envelopes: vec![rtk_proto::SecretEnvelope {
                    device: self.fixtures.actors[actor].device,
                    custodian_key: key.public_key(),
                    envelope: sealed,
                }],
                policy: rtk_codec::to_vec(&c.slices[actor])?,
                authority: None,
            }),
            rtk_crypto::FrankingKey::generate(&mut self.rng),
        );
        let view = rtk_sdk::SealedBodyView::of(&body, None, None);
        let rtk_proto::Payload::Secret(model) = view.payload else {
            return Err(Error::Malformed);
        };
        self.check(
            "model sees only the relayed handle",
            model.handle == handle && model.envelopes.is_empty() && model.policy.is_empty(),
        );
        self.capture(
            "model-context",
            &(self.fixtures.actors[actor].device, model),
        )?;
        self.bound_http(None)?;
        Ok(())
    }

    pub(super) fn bound_http(&mut self, key: Option<ExtKey>) -> Result<bool, Error> {
        let adapter = harness::compiled("acme-http").ok_or(Error::Malformed)?;
        let (name, field, rule, value) = match key {
            Some(_) => (
                "set_enabled",
                "enabled",
                ParameterRule::Boolean,
                Parameter::Boolean(self.fixtures.effects[0].args.enabled),
            ),
            None => (
                "get_order",
                "order",
                ParameterRule::Text { max_bytes: 32 },
                Parameter::Text("ord-7".into()),
            ),
        };
        let manifest = adapter.manifest();
        let operation = manifest.operation(name)?;
        let params = BTreeMap::from([(field.to_owned(), value)]);
        let clause = UseClause {
            name: format!("bound:acme-http:{name}"),
            form: UseForm::Bound {
                adapter: manifest.id.into(),
                operation: name.into(),
                domain: manifest.domain.into(),
            },
            destination: Destination::Origin {
                origin: "https://api.acme.test".into(),
                identity_pin: [5; 32],
            },
            class: UseClass::Mediated(MraClass::Mra3),
            parameters: [(field.to_owned(), rule)].into(),
            effect: operation.effect,
            charged: false,
            response_alphabet: rtk_secrets::ledger::Charge::bits(1)?,
            rate: None,
            twin: None,
        };
        clause.validate_parameters(&params)?;
        let input = PlanInput {
            model_reservation: None,
            operation,
            params: &params,
            content: None,
            clause: &clause,
            domain: manifest.domain,
            caller: self.fixtures.principal,
            now: self.clock.now(),
            expires: Timestamp::from_millis(3_600_000),
            ext_key: key,
            fence: None,
        };
        let c = &mut self.custody;
        let actor = c.actor;
        let stamp = c
            .budget
            .spend_partitioned(c.owners[actor], c.slices[actor])?;
        c.audit.observe(stamp)?;
        c.spent[actor] += 1;
        c.persist()?;
        let remaining = c.budget.total_remaining();
        self.capture("custodian-ledger", &(actor, stamp, remaining))?;
        let expected_body = serde_json::json!({"enabled":self.fixtures.effects[0].args.enabled});
        let marker = &self.custody.marker;
        let mut duplicate = false;
        let projection = harness::project_http(adapter.as_ref(), &input, marker, |request| {
            let header = |name| {
                request
                    .headers
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.as_slice())
            };
            let placed = header("authorization").and_then(|h| h.strip_prefix(b"Bearer "))
                == Some(marker.as_slice());
            let bad = harness::FakeResponse {
                status: 400,
                body: vec![],
            };
            if !placed {
                return bad;
            }
            let body = match key {
                None if request.method == http::Method::GET
                    && request.path == "/v1/orders/ord-7" =>
                {
                    r#"{"id":"ord-7","status":"paid","total_cents":4200,"items":["sku-1"],"request_id":"fixture"}"#
                }
                Some(k)
                    if operation.effect == EffectClass::E2
                        && request.method == http::Method::PUT
                        && request.path == "/v1/enabled"
                        && serde_json::from_slice::<serde_json::Value>(request.body)
                            .is_ok_and(|body| body == expected_body)
                        && header("idempotency-key")
                            == Some(data_encoding::HEXLOWER.encode(&k.0).as_bytes()) =>
                {
                    duplicate = self.external[0]
                        .call(k, self.schedule.external == ExternalFake::Conforming);
                    r#"{"applied":true}"#
                }
                _ => return bad,
            };
            harness::FakeResponse {
                status: 200,
                body: body.as_bytes().to_vec(),
            }
        })?
        .ok_or(Error::Malformed)?
        // Model a persisted field exclusion on the reference read.
        .release(|field| field != "request_id");
        let output: serde_json::Value =
            serde_json::from_slice(&projection).map_err(|_| Error::Malformed)?;
        self.check(
            "bound adapter projects only documented response fields",
            if key.is_some() {
                output == serde_json::json!({"applied":true})
            } else {
                output == serde_json::json!({"id":"ord-7","status":"paid","total_cents":4200,"items":["sku-1"]})
            },
        );
        self.capture_bytes("bound-http-projection", projection);
        Ok(duplicate)
    }

    pub(super) fn verify_custody(&mut self) -> Result<(), Error> {
        let c = &self.custody;
        let spent = c.spent.iter().sum::<u64>();
        let canary = Canary::from_bytes(c.marker.to_vec())?;
        let complete = c.spent.iter().all(|n| (1..=2).contains(n))
            && spent == 2 + self.external[0].calls.len() as u64
            && c.budget.total_remaining() == LIMIT.checked_sub(spent)
            && !c.audit.contradicted();
        self.capture("custodian-balances", &(c.spent, c.budget.total_remaining()))?;
        self.check(
            "partitioned relay conserves both custodians' allowance",
            complete,
        );
        let mut clean = canary.captures_clean(&self.captures);
        for kind in [JournalKind::Authority, JournalKind::Evidence] {
            for entry in self.store.applied(kind)? {
                clean &= canary.scan(entry.body()).is_ok();
            }
        }
        for message in self.store.messages()? {
            clean &= canary.scan(&message.ciphertext).is_ok();
        }
        for record in self.driver.records() {
            clean &= canary.scan(&record.input).is_ok() && canary.scan(&record.decision).is_ok();
        }
        self.check(
            "canary absent from model, journal, ledger, trace and explain",
            clean,
        );
        Ok(())
    }
}
