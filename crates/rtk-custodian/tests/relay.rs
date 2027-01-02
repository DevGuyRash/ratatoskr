//! Secrets sealed to other principals (PRD §7.11 "Budgets", "Relaying a secret", "Import from
//! another device"; §4.7, §4.10): several recipients with their own slices, a recipient that uses
//! what it received without its creator, relays along a chain, and what stops each of them, all
//! decided at the custodian and not at the endpoint that asks it.
mod common;

use common::*;
use rtk_crypto::rand_core::OsRng;
use rtk_crypto::{KeyClass, SigningKey};
use rtk_custodian::protocol::{
    AcceptFacts, GenerateSpec, IngestAnswer, RelayCall, RelayNarrowing, UseCall,
};
use rtk_custodian::{Custodian, LedgerEvent, PolicyBundle};
use rtk_policy::{CapabilityClaims, CapabilityIssuer, OperationRegistry, Right};
use rtk_proto::{
    CustodianRecipient, IngestOrigin, IngestRequest, RelayRequest, RelayTarget, SecretAuthority,
    SecretPayload, Signed, UseEffect, UseResult,
};
use rtk_secrets::budget::{BudgetMode, BudgetPolicy, SliceGrant};
use rtk_secrets::policy::{
    Parameter, ParameterRule, PolicyCredential, Recipient, RelayPolicy, UseClause, UsePolicy,
};
use rtk_secrets::{CustodianId, SliceId};
use rtk_types::{
    CustodianClass, DeviceId, DurationMs, EffectClass, EnforcementClass, HasOutcome, MraClass,
    Outcome, PrincipalId, RequestId, SecretKind, Seq, Timestamp,
};
use std::collections::BTreeSet;

const SIGN: &str = "bound:jwt:sign_jwt";

fn jwt() -> UseClause {
    let mut clause = bound(
        "jwt",
        "sign_jwt",
        "jwt",
        executable(),
        MraClass::Mra1,
        EffectClass::E1,
    );
    let one = |value: &str| ParameterRule::Enumeration(BTreeSet::from([value.to_owned()]));
    clause.parameters = [
        ("iss", one("https://issuer.test")),
        ("aud", one("api.test")),
        ("kid", one("k1")),
        ("sub", ParameterRule::Text { max_bytes: 256 }),
        ("scope", ParameterRule::Text { max_bytes: 512 }),
        ("lifetime_s", ParameterRule::Integer { min: 1, max: 600 }),
    ]
    .map(|(name, rule)| (name.to_owned(), rule))
    .into();
    clause
}

fn claims() -> rtk_custodian::adapter::ParamMap {
    params(&[
        ("iss", text("https://issuer.test")),
        ("aud", text("api.test")),
        ("kid", text("k1")),
        ("sub", text("agent")),
        ("scope", text("read")),
        ("lifetime_s", Parameter::Integer(60)),
    ])
}

/// A principal with its own custodian and its own capability issuer.
struct Party {
    env: Env,
    custodian: Custodian,
    principal: PrincipalId,
    seed: [u8; 32],
}
impl Party {
    async fn new(n: u8) -> Self {
        let env = Env::new();
        let custodian = Self::open(&env).await;
        Self {
            env,
            custodian,
            principal: principal(n),
            seed: random32(),
        }
    }
    async fn open(env: &Env) -> Custodian {
        let custodian = Self::claiming(env, CustodianClass::Sc1).await;
        custodian.vouch_for_recipients();
        custodian
    }
    async fn claiming(env: &Env, class: CustodianClass) -> Custodian {
        let mut config = env.config();
        config.conformance.facts.claimed = class;
        config.reviewed_adapters = [reviewed("jwt")].into();
        Custodian::open(config).await.unwrap()
    }
    fn id(&self) -> CustodianId {
        self.custodian.identity().custodian_key.into()
    }
    fn issuer(&self) -> CapabilityIssuer {
        CapabilityIssuer::from_bytes(&self.seed)
    }
    fn recipient(&self) -> Recipient {
        Recipient {
            device: None,
            principal: self.principal,
            agent: true,
            custodian: self.id(),
        }
    }
    fn target(&self) -> CustodianRecipient {
        CustodianRecipient {
            principal: self.principal,
            device: DeviceId::from_bytes(*self.principal.as_bytes()),
            custodian_key: self.custodian.identity().custodian_key,
        }
    }
    /// What this party's endpoint supplies when it hands over a secret it received.
    fn facts(&self, creator: &Creator, relayers: &[&Party]) -> AcceptFacts {
        let mut facts = creator.facts(IngestOrigin::Generate);
        facts.recipient_root = Some(self.issuer().root().unwrap());
        facts.relay_signers = relayers
            .iter()
            .map(|party| {
                let identity = party.custodian.identity();
                (identity.custodian_key, identity.statement_key)
            })
            .collect();
        facts
    }
    /// The token this party mints itself for the policy it received.
    fn token(&self, policy: &UsePolicy, holder: [u8; 32]) -> Vec<u8> {
        let now = self.env.now();
        PolicyCredential::mint_received(
            policy.clone(),
            self.principal,
            &self.issuer(),
            holder,
            now,
            policy
                .expires
                .min(now.saturating_add(DurationMs::from_mins(60))),
            &mut OsRng,
        )
        .unwrap()
        .token()
        .to_bytes()
    }
    async fn cell(&self) -> Cell {
        Cell::register_for(&self.custodian, self.principal, self.env.now()).await
    }
    fn call(&self, cell: &Cell, policy: &UsePolicy) -> UseCall {
        UseCall {
            passport: cell.passport(policy.handle, SIGN, &claims(), UseEffect::Internal),
            token: self.token(policy, cell.key.verifying_key().to_bytes()),
            facts: gate_facts(self.env.now()),
            content: None,
            register: None,
            attempt: None,
            taken_in: None,
        }
    }
    /// This party's relay of `policy` to `child`'s recipient.
    fn relay(&self, policy: &UsePolicy, child: &UsePolicy, to: &Party) -> RelayCall {
        let holder = SigningKey::generate(&mut OsRng, KeyClass::Session)
            .verifying_key()
            .to_bytes();
        RelayCall {
            approved_by: None,
            intent: [0; 32],
            after: rtk_types::Seq(1),
            evidence: None,
            request: RelayRequest {
                handle: policy.handle,
                to: RelayTarget::Principal(to.principal),
                recipient: to.target(),
                uses: child.budget.count.map(|count| count as u32),
                narrowing: rtk_codec::to_vec(&RelayNarrowing {
                    child: child.clone(),
                })
                .unwrap(),
                request_id: RequestId::from_bytes(random16()),
            },
            caller: self.principal,
            token: self.token(policy, holder),
            holder,
            facts: gate_facts(self.env.now()),
            consent: true,
            role_membership_verified: false,
            recipient_custody: CustodianClass::Sc1,
            recipient_attested: false,
            recipient_enforcement: EnforcementClass::X1,
            recipient_is_agent: true,
        }
    }
}

fn slice(custodian: CustodianId, size: u64) -> SliceGrant {
    SliceGrant {
        id: SliceId(random16()),
        custodian,
        size,
    }
}
fn partitioned(slices: Vec<SliceGrant>) -> BudgetPolicy {
    BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Partitioned,
        count: Some(slices.iter().map(|slice| slice.size).sum()),
        slices,
    }
}
/// A policy of `creator` for `recipients`, relayable to `targets` through `depth` hops.
fn policy_for(
    creator: &Creator,
    recipients: &[(&Party, u64)],
    targets: &[&Party],
    depth: u32,
) -> UsePolicy {
    let first = recipients[0].0;
    let mut policy = policy(
        creator,
        first.custodian.identity().custodian_key,
        SecretKind::SigningKey,
        vec![jwt()],
        None,
        first.env.now(),
    );
    policy.recipients = recipients
        .iter()
        .map(|(party, _)| party.recipient())
        .collect();
    policy.budget = partitioned(
        recipients
            .iter()
            .map(|(party, uses)| slice(party.id(), *uses))
            .collect(),
    );
    policy.relay = (!targets.is_empty()).then(|| RelayPolicy {
        targets: targets
            .iter()
            .map(|party| RelayTarget::Principal(party.principal))
            .collect(),
        maximum_depth: depth,
        approvers: Default::default(),
    });
    policy
}
/// What `parent` becomes for `to` with `uses`.
fn child_of(parent: &UsePolicy, to: &Party, uses: u64) -> UsePolicy {
    let mut child = parent.clone();
    child.depth += 1;
    child.recipients = vec![to.recipient()];
    child.budget = partitioned(vec![slice(to.id(), uses)]);
    child
}

/// The creator's device and its statement of the secret's policy issuer.
fn authority(creator: &Creator, policy: &UsePolicy) -> Signed<SecretAuthority> {
    Signed::sign(
        SecretAuthority {
            forward_signature: None,
            onward: None,
            creator: creator.principal,
            device: DeviceId::from_bytes([0xCD; 16]),
            nonce: [7; 32],
            generation: policy.generation,
            after: rtk_types::Seq(0),
            space: space(),
            origin: IngestOrigin::Generate,
            root: *creator.root.as_bytes(),
        },
        &device_key(),
    )
    .unwrap()
}

/// Generate a key at the creator's own custodian, which is no recipient, sealed to `recipients`.
async fn seal(creator: &Creator, policy: &UsePolicy, recipients: &[&Party]) -> SecretPayload {
    let home = Party::new(0xEE).await;
    let mut request: IngestRequest = creator.request(
        policy,
        IngestOrigin::Generate,
        home.custodian.identity().custodian_key,
        0,
        home.env.now(),
    );
    request.recipients = recipients.iter().map(|party| party.target()).collect();
    let phone = device_key();
    let mut confirmed = creator
        .confirm_with_grants(&phone, policy, &[], home.env.now())
        .statement;
    confirmed.class = rtk_proto::CeremonyClass::SecretActivation;
    let approval = rtk_custodian::ingest::CreationApproval {
        confirmation: Signed::sign(confirmed, &phone).unwrap(),
        device_key: phone.verifying_key(),
        grants: vec![],
        delivery: Default::default(),
    };
    match home
        .custodian
        .generate_confirmed(
            &creator.context(),
            request,
            GenerateSpec::Ed25519SigningKey,
            Some(&approval),
        )
        .await
    {
        // The creator's daemon adds its statement before the message goes out.
        IngestAnswer::Sealed { mut payload, .. } => {
            payload.authority = Some(authority(creator, policy));
            payload
        }
        other => panic!("sealed, got {other:?}"),
    }
}

async fn remaining(party: &Party, policy: &UsePolicy) -> Option<u64> {
    party
        .custodian
        .explain(policy.handle)
        .await
        .unwrap()
        .handle
        .budget_remaining()
}

fn denied(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::SecretUseDenied { .. })
}

/// SEC-7.11-BUDGET-PARTITIONED, SEC-7.11-HANDLE: a secret sealed to two principals is used by
/// each through its own custodian, exactly as often as its own slice, with tokens the recipient
/// mints and the creator never sees; the recipient still uses it a day later.
#[tokio::test]
async fn each_recipient_uses_its_own_slice_without_the_creator() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let policy = policy_for(&creator, &[(&b, 2), (&c, 3)], &[], 0);
    let payload = seal(&creator, &policy, &[&b, &c]).await;
    assert_eq!(payload.envelopes.len(), 2);
    for (party, uses) in [(&b, 2), (&c, 3)] {
        party
            .custodian
            .accept(payload.clone(), party.facts(&creator, &[]))
            .await
            .unwrap();
        // Long after every token the creator signed has lapsed.
        party.env.clock.advance(DurationMs::from_mins(20 * 60));
        let cell = party.cell().await;
        for _ in 0..uses {
            done(&party.custodian.use_secret(party.call(&cell, &policy)).await);
        }
        assert_eq!(
            refusal(&party.custodian.use_secret(party.call(&cell, &policy)).await),
            Outcome::SecretBudgetExhausted
        );
    }
}

/// SEC-7.11-ZT, §4.10, §4.7: what a recipient mints can add nothing to the policy its creator
/// signed nor outlive it, and a revoked handle, creator, creating device or recipient stops it,
/// each refused by the custodian whatever the endpoint asks.
#[tokio::test]
async fn a_recipients_own_token_is_held_to_the_signed_policy_and_to_revocation() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let mut policy = policy_for(&creator, &[(&b, 50)], &[], 0);
    policy.expires = b.env.now().saturating_add(DurationMs::from_mins(30));
    let payload = seal(&creator, &policy, &[&b]).await;
    b.custodian
        .accept(payload, b.facts(&creator, &[]))
        .await
        .unwrap();
    let cell = b.cell().await;
    let use_with = async |change: &dyn Fn(&mut UseCall)| {
        let mut call = b.call(&cell, &policy);
        change(&mut call);
        b.custodian.use_secret(call).await
    };
    done(&use_with(&|_| {}).await);
    let holder = cell.key.verifying_key().to_bytes();
    let minted = |issuer: &CapabilityIssuer, claimed: PrincipalId, policy: &UsePolicy, mins| {
        let now = b.env.now();
        issuer
            .mint(
                &OperationRegistry::core(),
                now,
                &CapabilityClaims::new(
                    claimed.to_string(),
                    policy.audience().unwrap(),
                    holder,
                    [Right::new("secret:use").unwrap()],
                    now,
                    now.saturating_add(DurationMs::from_mins(mins)),
                ),
                &mut OsRng,
            )
            .unwrap()
            .to_bytes()
    };
    let mut wider = policy.clone();
    wider.uses[0]
        .parameters
        .insert("aud".into(), ParameterRule::Text { max_bytes: 256 });
    for (what, token) in [
        (
            "one for a wider policy",
            minted(&b.issuer(), b.principal, &wider, 10),
        ),
        (
            "one that outlives the policy",
            minted(&b.issuer(), b.principal, &policy, 45),
        ),
        (
            "another principal's",
            minted(&c.issuer(), b.principal, &policy, 10),
        ),
        (
            "one in the creator's name",
            minted(&b.issuer(), creator.principal, &policy, 10),
        ),
        (
            "the creator's own",
            creator.token(&policy, &cell.key.verifying_key(), b.env.now()),
        ),
    ] {
        let answer = use_with(&|call| call.token = token.clone()).await;
        assert!(
            matches!(answer.result, UseResult::Refused(_)),
            "{what} was accepted"
        );
    }
    for (whose, id) in [
        ("the creator", creator.principal.as_bytes().to_vec()),
        ("the creating device", vec![0xCD; 16]),
        ("the recipient", b.principal.as_bytes().to_vec()),
    ] {
        let answer = use_with(&|call| call.facts.revoked = vec![id.clone()]).await;
        assert!(denied(&refusal(&answer)), "{whose} was revoked");
    }
    // A feed older than its bound proves nothing about revocation (§3.9).
    let stale = use_with(&|call| {
        call.facts.revocation_as_of = Timestamp::from_millis(
            b.env.now().as_millis()
                - rtk_types::defaults::REVOCATION_FEED_FRESHNESS.as_millis()
                - 1,
        );
    })
    .await;
    assert_eq!(refusal(&stale), Outcome::PolicyInputStale);
    done(&use_with(&|_| {}).await);
    b.custodian.revoke(policy.handle).await.unwrap();
    assert!(denied(&refusal(&use_with(&|_| {}).await)));

    // The policy's own expiry ends it whoever signs.
    let mut brief = policy_for(&creator, &[(&c, 5)], &[], 0);
    brief.expires = c.env.now().saturating_add(DurationMs::from_mins(5));
    let payload = seal(&creator, &brief, &[&c]).await;
    c.custodian
        .accept(payload, c.facts(&creator, &[]))
        .await
        .unwrap();
    let cell = c.cell().await;
    let call = c.call(&cell, &brief);
    c.env.clock.advance(DurationMs::from_mins(6));
    assert!(matches!(
        c.custodian.use_secret(call).await.result,
        UseResult::Refused(_)
    ));
}

/// SEC-7.11-S1-CARRY: a custodian holds only a policy its creator signed. A carrier that puts
/// another policy beside the creator's token, or names another issuer, is refused at receipt.
#[tokio::test]
async fn a_policy_its_creator_did_not_sign_is_refused_at_receipt() {
    let creator = Creator::new(1);
    let b = Party::new(3).await;
    let policy = policy_for(&creator, &[(&b, 2)], &[], 0);
    let honest = seal(&creator, &policy, &[&b]).await;
    // The value sealed again under a wider policy, with the creator's signature of the first.
    let mut wider = policy.clone();
    wider.budget = partitioned(vec![slice(b.id(), 9_000)]);
    // Somebody else's issuer, under the creator's name.
    let mut other = Creator::new(2);
    other.principal = creator.principal;
    let forged = seal(&other, &wider, &[&b]).await;
    let mut bundle = PolicyBundle::decode(&forged.policy).unwrap();
    bundle.token = PolicyBundle::decode(&honest.policy).unwrap().token;
    let mut swapped = forged.clone();
    swapped.policy = bundle.encode().unwrap();
    for payload in [swapped, forged] {
        assert!(
            b.custodian
                .accept(payload, b.facts(&creator, &[]))
                .await
                .is_err()
        );
    }
    b.custodian
        .accept(honest, b.facts(&creator, &[]))
        .await
        .unwrap();
    assert_eq!(remaining(&b, &policy).await, Some(2));
}

/// SEC-7.11-RELAY: B relays part of its slice to C and C part of that to D, each under tokens it
/// minted itself; every hop moves uses, narrows only, and stops at the policy's depth; the
/// revocation of a relayer stops what it handed on.
#[tokio::test]
async fn relays_move_uses_along_a_chain_and_stop_at_its_depth() {
    let creator = Creator::new(1);
    let (b, c, d) = (
        Party::new(3).await,
        Party::new(4).await,
        Party::new(5).await,
    );
    let policy = policy_for(&creator, &[(&b, 10)], &[&c, &d], 2);
    let payload = seal(&creator, &policy, &[&b]).await;
    b.custodian
        .accept(payload, b.facts(&creator, &[]))
        .await
        .unwrap();
    let first = child_of(&policy, &c, 4);

    // Refused before anything moves: no consent, an SC-3 custodian, enforcement X0, more than
    // the slice, a wider child, and a principal the policy does not name.
    let refused = async |change: &dyn Fn(&mut RelayCall)| {
        let mut call = b.relay(&policy, &first, &c);
        change(&mut call);
        b.custodian.relay(call).await.unwrap_err().outcome()
    };
    assert_eq!(
        refused(&|call| call.consent = false).await,
        Outcome::DeclinedByRecipientPolicy
    );
    assert_eq!(
        refused(&|call| call.recipient_custody = CustodianClass::Sc3).await,
        Outcome::UnsupportedForRecipient
    );
    assert_eq!(
        refused(&|call| call.recipient_enforcement = EnforcementClass::X0).await,
        Outcome::UnsupportedForRecipient
    );
    assert!(denied(
        &refused(&|call| call.facts.revoked = vec![creator.principal.as_bytes().to_vec()]).await
    ));
    // More uses than the parent has is a wider policy; the daemon asks first and says so in words.
    assert!(denied(
        &b.custodian
            .relay(b.relay(&policy, &child_of(&policy, &c, 11), &c))
            .await
            .unwrap_err()
            .outcome()
    ));
    let mut wider = first.clone();
    wider.expires = policy.expires.saturating_add(DurationMs::from_mins(1));
    assert!(denied(
        &b.custodian
            .relay(b.relay(&policy, &wider, &c))
            .await
            .unwrap_err()
            .outcome()
    ));
    let stranger = Party::new(6).await;
    assert!(
        b.custodian
            .relay(b.relay(&policy, &child_of(&policy, &stranger, 1), &stranger))
            .await
            .is_err()
    );
    assert_eq!(remaining(&b, &policy).await, Some(10));

    let (to_c, moved, ledger) = b
        .custodian
        .relay(b.relay(&policy, &first, &c))
        .await
        .unwrap();
    assert_eq!((moved, remaining(&b, &policy).await), (4, Some(6)));
    assert!(matches!(
        ledger
            .verify(&b.custodian.identity().statement_key)
            .unwrap()
            .event,
        LedgerEvent::Relay { transferred: 4, .. }
    ));
    assert_eq!(
        ledger.statement.readers,
        [creator.principal, b.principal, c.principal].into()
    );
    assert_eq!(ledger.statement.destination, c.principal.to_string());
    assert_eq!(ledger.statement.scope.unwrap().principal, b.principal);
    // What the policy makes of each use is on the handle that travels, before C holds anything.
    let held = b.custodian.explain(policy.handle).await.unwrap().handle;
    let adapters: Vec<_> = held
        .labels()
        .iter()
        .filter(|label| label.contains(": adapter "))
        .collect();
    assert!(!adapters.is_empty());
    for told in adapters {
        assert!(to_c.handle.labels().contains(told), "{told}");
    }
    // Without the relayer's published statement key the chain proves nothing.
    assert!(
        c.custodian
            .accept(to_c.clone(), c.facts(&creator, &[]))
            .await
            .is_err()
    );
    c.custodian
        .accept(to_c, c.facts(&creator, &[&b]))
        .await
        .unwrap();

    let second = child_of(&first, &d, 3);
    let (to_d, ..) = c
        .custodian
        .relay(c.relay(&first, &second, &d))
        .await
        .unwrap();
    d.custodian
        .accept(to_d, d.facts(&creator, &[&b, &c]))
        .await
        .unwrap();
    assert_eq!(remaining(&c, &policy).await, Some(1));
    let cell = d.cell().await;
    for _ in 0..2 {
        done(&d.custodian.use_secret(d.call(&cell, &second)).await);
    }
    for relayer in [&b, &c] {
        let mut call = d.call(&cell, &second);
        call.facts.revoked = vec![relayer.principal.as_bytes().to_vec()];
        assert!(denied(&refusal(&d.custodian.use_secret(call).await)));
    }
    done(&d.custodian.use_secret(d.call(&cell, &second)).await);
    assert_eq!(
        refusal(&d.custodian.use_secret(d.call(&cell, &second)).await),
        Outcome::SecretBudgetExhausted
    );
    // Two hops were allowed; D is the end of the chain.
    let third = child_of(&second, &c, 1);
    assert!(denied(
        &d.custodian
            .relay(d.relay(&second, &third, &c))
            .await
            .unwrap_err()
            .outcome()
    ));
}

/// §7.11 `sequenced`, AT-T42-3: two recipients with a custodian and a store of their own share one
/// count. Both reserve the last use; the space's order decides, and each learns it from its own
/// replay.
#[tokio::test]
async fn two_custodians_race_for_the_last_use_of_one_count() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let sequencer = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let mut policy = policy_for(&creator, &[(&b, 1), (&c, 1)], &[], 0);
    policy.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(1),
        slices: vec![],
    };
    let payload = seal(&creator, &policy, &[&b, &c]).await;
    let mut calls = Vec::new();
    let mut proposals = Vec::new();
    for (party, other) in [(&b, &c), (&c, &b)] {
        let mut facts = party.facts(&creator, &[other]);
        facts.sequencer = Some(sequencer.verifying_key());
        party
            .custodian
            .accept(payload.clone(), facts)
            .await
            .unwrap();
        let cell = party.cell().await;
        let call = party.call(&cell, &policy);
        let asked = party.custodian.preflight_reserve(call.clone()).await;
        assert!(asked.unwrap().and_then(|answer| answer.reserve).is_some());
        let proposal = party.custodian.prepare_reserve(&call.passport).await;
        proposals.push(proposal.unwrap());
        calls.push(call);
    }
    let same = |at: usize| (proposals[at].statement.slot, proposals[at].statement.if_seq);
    assert_eq!(same(0), same(1), "both want the same free slot");
    let now = b.env.now();
    let page = [
        reserve_message(&proposals[1], &sequencer, 1, now),
        reserve_message(&proposals[0], &sequencer, 2, now),
    ];
    for (party, call, wins) in [(&b, &calls[0], false), (&c, &calls[1], true)] {
        let progress = party
            .custodian
            .replay_reserve(&call.passport, Seq(2), &page)
            .await
            .unwrap();
        assert_eq!(
            (progress.through, progress.winner.is_some()),
            (Seq(2), wins)
        );
        let answer = party.custodian.use_secret(call.clone()).await;
        if wins {
            done(&answer);
        } else {
            assert_eq!(refusal(&answer), Outcome::SecretBudgetUnreachable);
        }
        let again = party.custodian.prepare_reserve(&call.passport).await;
        assert!(again.is_err(), "the shared count is spent for both");
    }
}

/// §7.11 `sequenced`: a relay of a sequenced secret first wins the transferred uses in the
/// creating space's register, then hands on a partitioned slice of that size.
#[tokio::test]
async fn a_sequenced_relay_transfers_only_what_the_register_granted() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let sequencer = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let mut policy = policy_for(&creator, &[(&b, 5)], &[&c], 1);
    policy.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(5),
        slices: vec![],
    };
    let payload = seal(&creator, &policy, &[&b]).await;
    let mut facts = b.facts(&creator, &[]);
    facts.sequencer = Some(sequencer.verifying_key());
    b.custodian.accept(payload, facts).await.unwrap();
    let child = child_of(&policy, &c, 3);
    let digest = child.digest().unwrap();
    let call = b.relay(&policy, &child, &c);
    assert_eq!(
        b.custodian.relay(call.clone()).await.unwrap_err().outcome(),
        Outcome::SecretBudgetUnreachable
    );
    // A relay another check refuses reserves nothing.
    let mut declined = call.clone();
    declined.consent = false;
    assert_eq!(
        b.custodian
            .reserve_relay(&declined)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    let proposal = b.custodian.reserve_relay(&call).await.unwrap().unwrap();
    assert_eq!(proposal.statement.uses, 3);
    let page = [reserve_message(&proposal, &sequencer, 1, b.env.now())];
    let progress = b
        .custodian
        .replay_relay(policy.handle, digest, Seq(1), &page)
        .await
        .unwrap();
    assert!(progress.winner.is_some());
    assert!(b.custodian.reserve_relay(&call).await.unwrap().is_none());
    let (to_c, moved, _) = b.custodian.relay(call.clone()).await.unwrap();
    assert_eq!(moved, 3);
    // One reservation carries one relay. A retry returns the very same seal.
    assert_eq!(b.custodian.relay(call).await.unwrap().0, to_c);
    c.custodian
        .accept(to_c, c.facts(&creator, &[&b]))
        .await
        .unwrap();
    assert_eq!(remaining(&c, &policy).await, Some(3));
    // The register has two uses left, for whoever reserves them next.
    let more = b.relay(&policy, &child_of(&policy, &c, 3), &c);
    assert_eq!(
        b.custodian
            .reserve_relay(&more)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
}

/// SEC-7.11-RELAY, §3.9: two clocks never agree exactly. A transfer that a relayer dated one second
/// ahead of the recipient's clock still arrives, since its uses are already gone from the relayer.
#[tokio::test]
async fn a_relayed_share_reaches_a_recipient_whose_clock_is_a_second_behind() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let policy = policy_for(&creator, &[(&b, 10)], &[&c], 1);
    let payload = seal(&creator, &policy, &[&b]).await;
    b.custodian
        .accept(payload, b.facts(&creator, &[]))
        .await
        .unwrap();
    b.env.clock.advance(DurationMs::from_secs(1));
    let (to_c, moved, _) = b
        .custodian
        .relay(b.relay(&policy, &child_of(&policy, &c, 4), &c))
        .await
        .unwrap();
    assert_eq!((moved, remaining(&b, &policy).await), (4, Some(6)));
    c.custodian
        .accept(to_c, c.facts(&creator, &[&b]))
        .await
        .unwrap();
    assert_eq!(remaining(&c, &policy).await, Some(4));
}

/// §6.9: where the policy names who approves a relay, one of them has to have approved this one.
#[tokio::test]
async fn a_relay_waits_for_an_approver_the_policy_names() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let mut policy = policy_for(&creator, &[(&b, 10)], &[&c], 1);
    let named = principal(7);
    policy.relay.as_mut().unwrap().approvers = [named].into();
    let payload = seal(&creator, &policy, &[&b]).await;
    b.custodian
        .accept(payload, b.facts(&creator, &[]))
        .await
        .unwrap();
    let mut dropped = child_of(&policy, &c, 4);
    dropped.relay.as_mut().unwrap().approvers.clear();
    let mut unnamed = b.relay(&policy, &dropped, &c);
    unnamed.approved_by = Some(named);
    assert!(
        b.custodian.relay(unnamed).await.is_err(),
        "whoever passes it on keeps the condition in it"
    );
    let mut call = b.relay(&policy, &child_of(&policy, &c, 4), &c);
    for by in [None, Some(b.principal), Some(c.principal)] {
        call.approved_by = by;
        assert!(b.custodian.relay(call.clone()).await.is_err(), "{by:?}");
    }
    assert_eq!(remaining(&b, &policy).await, Some(10));
    call.approved_by = Some(named);
    assert_eq!(b.custodian.relay(call).await.unwrap().1, 4);
    assert_eq!(remaining(&b, &policy).await, Some(6));
}

/// SEC-7.11-RELAY: a custodian that dies after the transfer and before the child leaves it has
/// already given the uses up: they are gone after a restart, never spendable twice.
#[tokio::test]
async fn a_crash_after_the_transfer_never_returns_the_uses() {
    let creator = Creator::new(1);
    let c = Party::new(4).await;
    let dir = tempfile::tempdir().unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(START));
    let open = async || {
        Custodian::open(child_config(dir.path(), clock.clone()))
            .await
            .unwrap()
    };
    std::fs::write(dir.path().join("ca.der"), b"unused").unwrap();
    std::fs::write(dir.path().join("origin"), "https://unused.test").unwrap();
    let mut b = Party::new(3).await;
    b.custodian = open().await;
    let policy = policy_for(&creator, &[(&b, 10)], &[&c], 1);
    let payload = seal(&creator, &policy, &[&b]).await;
    b.custodian
        .accept(payload, b.facts(&creator, &[]))
        .await
        .unwrap();
    let call = b.relay(&policy, &child_of(&policy, &c, 4), &c);
    let other = Party::open(&b.env).await;
    drop(std::mem::replace(&mut b.custodian, other));
    crash_in_child(
        dir.path(),
        "relay_child",
        &ChildCall::Relay(Box::new(call.clone())),
        "custodian.relay.after_transfer",
    )
    .await;
    b.custodian = open().await;
    assert_eq!(remaining(&b, &policy).await, Some(6));
    // As in run_child, this fixture supplies the test endpoint's verified recipients.
    b.custodian.vouch_for_recipients();
    let saved = b.custodian.relay(call.clone()).await.unwrap();
    assert_eq!(saved, b.custodian.relay(call.clone()).await.unwrap());
    assert_eq!(saved.1, 4);
    c.custodian
        .accept(saved.0, c.facts(&creator, &[&b]))
        .await
        .unwrap();
    assert_eq!(remaining(&c, &policy).await, Some(4));
    let mut different = call;
    different.request.uses = Some(3);
    assert!(b.custodian.relay(different).await.is_err());
    assert_eq!(remaining(&b, &policy).await, Some(6));
}

/// The child half of the crash test above; it does nothing without a prepared directory.
#[tokio::test]
async fn relay_child() {
    run_child().await;
}

/// §7.11 zero-trust table ("breached gate"): whom a value is sealed to is the endpoint's word, so a
/// custodian that stands apart from its endpoint seals to nobody else, whatever class it states
/// and whether that is in force or withheld. What it may still do for itself is unchanged.
#[tokio::test]
async fn a_custodian_apart_from_its_endpoint_seals_to_no_other_on_its_word() {
    let creator = Creator::new(1);
    let other = Party::new(4).await;
    // SC-1 and SC-2 as they state themselves, and an installation whose record no longer covers
    // its build, which states SC-3.
    for (claimed, stands_apart) in [
        (CustodianClass::Sc1, false),
        (CustodianClass::Sc2, false),
        (CustodianClass::Sc3, true),
    ] {
        let env = Env::new();
        let installed = Party {
            custodian: Party::claiming(&env, claimed).await,
            env,
            principal: principal(3),
            seed: random32(),
        };
        if stands_apart {
            installed.custodian.stand_apart();
        }
        releases_nothing(&creator, &installed, &other, stands_apart).await;
    }
}
async fn releases_nothing(
    creator: &Creator,
    installed: &Party,
    other: &Party,
    installed_service: bool,
) {
    let policy = policy_for(creator, &[(installed, 2)], &[other], 1);
    let relay = installed.relay(&policy, &child_of(&policy, other, 1), other);
    let owner = Creator::new(3);
    let generate = async |creator: &Creator, recipient: &Party| {
        let policy = policy_for(creator, &[(recipient, 2)], &[], 0);
        let mut request = creator.request(
            &policy,
            IngestOrigin::Generate,
            installed.custodian.identity().custodian_key,
            0,
            installed.env.now(),
        );
        request.recipients = vec![recipient.target()];
        installed
            .custodian
            .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
            .await
    };
    for established in [true, false] {
        installed.custodian.establish_conformance(established);
        assert_eq!(
            installed
                .custodian
                .relay(relay.clone())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::CapabilityAbsent
        );
        assert_eq!(
            installed
                .custodian
                .reserve_relay(&relay)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::CapabilityAbsent
        );
        assert!(matches!(
            generate(creator, other).await,
            IngestAnswer::Refused(Outcome::CapabilityAbsent)
        ));
        if installed_service {
            // Sharing the custodian does not prove the other principal consented.
            assert!(matches!(
                generate(creator, installed).await,
                IngestAnswer::Refused(Outcome::CapabilityAbsent)
            ));
        }
        assert!(matches!(
            generate(&owner, installed).await,
            IngestAnswer::Sealed { .. }
        ));
    }
}

/// SEC-7.11-REVOKE-BURN: a generation that is over for one holder is deleted from its custody and
/// not used again, however often it is delivered; the handle stays open to a later generation,
/// which a revocation or a burn would refuse for good. Telling the custodian twice records nothing
/// twice.
#[tokio::test]
async fn a_retired_generation_is_gone_and_only_a_later_one_comes_in() {
    let creator = Creator::new(1);
    let b = Party::new(3).await;
    let first = policy_for(&creator, &[(&b, 2)], &[], 0);
    let payload = seal(&creator, &first, &[&b]).await;
    let facts = || b.facts(&creator, &[]);
    b.custodian.accept(payload.clone(), facts()).await.unwrap();
    let cell = b.cell().await;
    done(&b.custodian.use_secret(b.call(&cell, &first)).await);

    for _ in 0..2 {
        b.custodian
            .retire(first.handle, first.generation)
            .await
            .unwrap();
        let _ = b.custodian.accept(payload.clone(), facts()).await;
        let held = b.custodian.explain(first.handle).await.unwrap();
        assert!(held.burned && !held.revoked, "its envelope is deleted");
        refusal(&b.custodian.use_secret(b.call(&cell, &first)).await);
    }

    let mut second = first.clone();
    second.generation = rtk_types::Generation(2);
    // A generated value is independent of the one before it, and so is its lineage (R-IND′).
    second.lineage = rtk_types::LineageId::from_bytes(random16());
    let renewed = seal(&creator, &second, &[&b]).await;
    b.custodian.accept(renewed, facts()).await.unwrap();
    // The end of the first generation, told late, does not touch the second.
    b.custodian
        .retire(first.handle, first.generation)
        .await
        .unwrap();
    done(&b.custodian.use_secret(b.call(&cell, &second)).await);

    // Its creator's end is for good, and asking for it again records nothing more.
    b.custodian.revoke(second.handle).await.unwrap();
    let recorded = b.custodian.ledger(second.handle, 0).await.unwrap().len();
    b.custodian.revoke(second.handle).await.unwrap();
    let ledger = b.custodian.ledger(second.handle, 0).await.unwrap();
    assert_eq!(ledger.len(), recorded);
    let mut third = second.clone();
    third.generation = rtk_types::Generation(3);
    third.lineage = rtk_types::LineageId::from_bytes(random16());
    let late = seal(&creator, &third, &[&b]).await;
    assert!(b.custodian.accept(late, facts()).await.is_err());
    // One that never came here is its daemon's to keep out: the custodian knows of nothing to end.
    let never = policy_for(&creator, &[(&b, 1)], &[], 0);
    let unknown = b.custodian.revoke(never.handle).await.unwrap_err();
    assert_eq!(unknown.outcome, Outcome::NotFound);
}

/// §8.4. Expiry after a real use removes custody but keeps the signed spend.
#[tokio::test]
async fn a_used_expired_generation_stays_erased_on_reopen() {
    let creator = Creator::new(1);
    let mut holder = Party::new(3).await;
    let mut policy = policy_for(&creator, &[(&holder, 2)], &[], 0);
    policy.expires = holder.env.now().saturating_add(DurationMs::from_mins(10));
    let payload = seal(&creator, &policy, &[&holder]).await;
    holder
        .custodian
        .accept(payload, holder.facts(&creator, &[]))
        .await
        .unwrap();
    let cell = holder.cell().await;
    done(
        &holder
            .custodian
            .use_secret(holder.call(&cell, &policy))
            .await,
    );
    holder.env.clock.advance(DurationMs::from_mins(10));
    holder
        .custodian
        .retire(policy.handle, policy.generation)
        .await
        .unwrap();
    drop(holder.custodian);
    holder.custodian = Party::open(&holder.env).await;
    let held = holder.custodian.explain(policy.handle).await.unwrap();
    assert!(held.burned && !held.revoked);
    let ledger = holder.custodian.ledger(policy.handle, 0).await.unwrap();
    assert_eq!(
        ledger
            .iter()
            .filter(|entry| entry.statement.stamp.is_some())
            .count(),
        1
    );
}

/// SEC-7.11-BUDGET-RESTORE: a custodian that had a secret and lost its store with what was spent of
/// it gets no counted share again, and an uncounted secret comes back without leakage budget.
#[tokio::test]
async fn a_secret_handed_over_again_after_a_loss_brings_no_budget_back() {
    let creator = Creator::new(1);
    let b = Party::new(3).await;
    let again = || AcceptFacts {
        held_before: true,
        ..b.facts(&creator, &[])
    };
    let counted = policy_for(&creator, &[(&b, 2)], &[], 0);
    let payload = seal(&creator, &counted, &[&b]).await;
    // This custodian's store holds nothing of it, and its daemon knows that it did.
    assert_eq!(
        b.custodian
            .accept(payload.clone(), again())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    b.custodian
        .accept(payload.clone(), b.facts(&creator, &[]))
        .await
        .unwrap();
    // Held, it may be handed over as often as its daemon likes.
    b.custodian.accept(payload, again()).await.unwrap();

    let mut uncounted = policy_for(&creator, &[(&b, 1)], &[], 0);
    uncounted.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::None,
        count: None,
        slices: Vec::new(),
    };
    let payload = seal(&creator, &uncounted, &[&b]).await;
    b.custodian.accept(payload, again()).await.unwrap();
    assert_eq!(b.custodian.explain(uncounted.handle).await.unwrap().cap, 0);
}

/// Import `value` at a custodian of the creator's that is no recipient, sealed to `to`.
async fn import_for(
    creator: &Creator,
    policy: &UsePolicy,
    value: &[u8],
    to: &Party,
) -> SecretPayload {
    let home = Party::new(0xEE).await;
    let mut request = creator.request(
        policy,
        IngestOrigin::ImportFromDevice,
        home.custodian.identity().custodian_key,
        value.len(),
        home.env.now(),
    );
    request.recipients = vec![to.target()];
    let value = zeroize::Zeroizing::new(value.to_vec());
    let answer = home.custodian.put(&creator.context(), request, value).await;
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{answer:?}"
    );
    let device = device_key();
    sealed(
        home.custodian
            .activate(
                &creator.context(),
                policy.handle,
                &creator.confirm(&device, policy.handle, policy.generation, home.env.now()),
                &device.verifying_key(),
                &[],
            )
            .await,
    )
}

/// CI-3′, SEC-7.11 relay: a value given twice is one secret here, under the lineage it came with
/// first. The second handle can be passed on too, and what goes along leaves the one budget.
#[tokio::test]
async fn a_value_held_twice_is_relayed_from_its_one_leakage_budget() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let value = random32();
    let policies = [(); 2].map(|()| policy_for(&creator, &[(&b, 3)], &[&c], 1));
    assert_ne!(policies[0].lineage, policies[1].lineage);
    for policy in &policies {
        let payload = import_for(&creator, policy, &value, &b).await;
        b.custodian
            .accept(payload, b.facts(&creator, &[]))
            .await
            .unwrap();
    }
    let second = &policies[1];
    let whole = b.custodian.explain(second.handle).await.unwrap();
    assert_eq!(whole.remaining_bits, f64::from(whole.cap));

    let child = child_of(second, &c, 1);
    let call = b.relay(second, &child, &c);
    let (payload, _, _) = b.custodian.relay(call).await.unwrap();
    c.custodian
        .accept(payload, c.facts(&creator, &[&b]))
        .await
        .unwrap();
    let given = c.custodian.explain(second.handle).await.unwrap();
    for policy in &policies {
        let kept = b.custodian.explain(policy.handle).await.unwrap();
        assert!(kept.remaining_bits < whole.remaining_bits);
        assert!(kept.remaining_bits + given.remaining_bits <= f64::from(whole.cap));
    }
}

/// SEC-7.11-LEDGER, "one budget per lineage, held in slices": the custodians of one lineage together
/// never hold more than its cap. One that a rotation adds may use the secret, and gets no part of a
/// budget that is given out already; a rotation that divides it again is refused.
#[tokio::test]
async fn a_recipient_added_by_a_rotation_gets_no_second_leakage_budget() {
    let creator = Creator::new(1);
    let (b, c) = (Party::new(3).await, Party::new(4).await);
    let first = policy_for(&creator, &[(&b, 2)], &[], 0);
    b.custodian
        .accept(seal(&creator, &first, &[&b]).await, b.facts(&creator, &[]))
        .await
        .unwrap();
    let alone = b.custodian.explain(first.handle).await.unwrap();
    assert_eq!(alone.remaining_bits, f64::from(alone.cap));

    let both = policy_for(&creator, &[(&b, 2), (&c, 2)], &[], 0);
    let mut second = first.clone();
    second.generation = rtk_types::Generation(2);
    second.recipients = both.recipients;
    second.budget = both.budget;
    let divided = seal(&creator, &second, &[&b, &c]).await;
    let refused = b
        .custodian
        .accept(divided, b.facts(&creator, &[]))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome, Outcome::PolicyDenied);

    second.leak_holders = Some(first.leak_holders());
    let payload = seal(&creator, &second, &[&b, &c]).await;
    let mut held = 0.0;
    for party in [&b, &c] {
        party
            .custodian
            .accept(payload.clone(), party.facts(&creator, &[]))
            .await
            .unwrap();
        let shown = party.custodian.explain(second.handle).await.unwrap();
        assert_eq!(shown.cap, alone.cap);
        held += shown.remaining_bits;
        let cell = party.cell().await;
        done(&party.custodian.use_secret(party.call(&cell, &second)).await);
    }
    assert!(held <= f64::from(alone.cap), "{held} bits are held");
}

/// SEC-7.11-LEDGER, R-IND': a creator that calls a value generated does not win a fresh leakage
/// budget for one this custodian holds already, whatever lineage the rotation names.
#[tokio::test]
async fn a_known_value_called_generated_starts_no_lineage_of_its_own() {
    let creator = Creator::new(1);
    let b = Party::new(3).await;
    let value = random32();
    let sealed_again = async |policy: &UsePolicy| import_for(&creator, policy, &value, &b).await;
    let first = policy_for(&creator, &[(&b, 2)], &[], 0);
    let payload = sealed_again(&first).await;
    b.custodian
        .accept(payload, b.facts(&creator, &[]))
        .await
        .unwrap();
    let mut second = first.clone();
    second.generation = rtk_types::Generation(2);
    second.lineage = rtk_types::LineageId::from_bytes(random16());
    let refused = b
        .custodian
        .accept(sealed_again(&second).await, b.facts(&creator, &[]))
        .await
        .unwrap_err();
    assert!(refused.reason.contains("fingerprint"), "{refused:?}");
}

/// PRD §4.5, §7.11. The last custodian changes key before it has
/// registered anything. The relayer never makes a second transfer.
#[tokio::test]
async fn an_in_flight_relay_keeps_one_slice_across_rotation_and_late_copies() {
    let creator = Creator::new(1);
    let (carrier, user) = (Party::new(3).await, Party::new(4).await);
    let parent = policy_for(&creator, &[(&carrier, 5)], &[&user], 1);
    carrier
        .custodian
        .accept(
            seal(&creator, &parent, &[&carrier]).await,
            carrier.facts(&creator, &[]),
        )
        .await
        .unwrap();
    let mut child = child_of(&parent, &user, 2);
    let target = user.target();
    child.recipients[0].device = Some(target.device);
    use rtk_custodian::protocol::{GateAnswer, GateCall, RelayLookup};
    use rtk_custodian::serve::answer_gate;
    let call = carrier.relay(&parent, &child, &user);
    let principal = call.caller;
    let request = call.request.request_id;
    let (original, _, entry) = carrier.custodian.relay(call.clone()).await.unwrap();
    let lookup = || GateCall::RelayCopy {
        principal,
        lookup: RelayLookup::Request(request),
    };
    assert!(matches!(
        answer_gate(
            &carrier.custodian,
            GateCall::Queued {
                principal,
                sequences: vec![entry.statement.seq],
            }
        )
        .await,
        GateAnswer::Done
    ));
    assert!(matches!(
        answer_gate(&carrier.custodian, lookup()).await,
        GateAnswer::RelayCopy(Some(copy)) if copy.payload.as_ref() == Some(&original)
    ));
    let id = original.envelopes[0].delivery_id().unwrap();
    let key = device_key();
    user.custodian
        .provision_device(target.principal, target.device, key.verifying_key(), &[])
        .await
        .unwrap();
    let certify = |custodian_key| {
        Signed::sign(
            rtk_proto::CustodianKeyCertificate {
                device: target.device,
                custodian_key,
                custodian_class: CustodianClass::Sc1,
                issued_at: user.env.now(),
            },
            &key,
        )
        .unwrap()
    };
    let next = user.custodian.next_key().await.unwrap();
    user.custodian
        .rotate_key(&rtk_custodian::KeyRotation {
            unopened: Vec::new(),
            old: certify(target.custodian_key),
            new: certify(next),
            device_key: key.verifying_key(),
        })
        .await
        .unwrap();
    let accept = async |payload| {
        user.custodian
            .accept(payload, user.facts(&creator, &[&carrier]))
            .await
    };
    assert_eq!(
        accept(original.clone()).await.unwrap_err().outcome(),
        Outcome::DecryptFailed
    );
    let cell = user.cell().await;
    for left in [1, 0] {
        let mut copy = original.clone();
        copy.envelopes[0] = carrier.custodian.redeliver(id, next, None).await.unwrap();
        let held = accept(copy).await.unwrap();
        assert_eq!(held.expiry(), child.expires);
        done(&user.custodian.use_secret(user.call(&cell, &child)).await);
        accept(original.clone()).await.unwrap();
        assert_eq!(remaining(&user, &child).await, Some(left));
        assert_eq!(remaining(&carrier, &parent).await, Some(3));
    }
    carrier.custodian.burn(parent.handle).await.unwrap();
    assert!(matches!(
        answer_gate(
            &carrier.custodian,
            GateCall::Unposted {
                principal,
                after: 0
            }
        )
        .await,
        GateAnswer::Ledger(_)
    ));
    assert!(matches!(
        answer_gate(&carrier.custodian, lookup()).await,
        GateAnswer::RelayCopy(None)
    ));
    assert!(carrier.custodian.relay(call).await.is_err());
    assert_eq!(
        carrier
            .custodian
            .redeliver(id, next, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
}

/// §7.11. The local broker and gate keep answering. Only the source
/// observation is missing, stale, signed by the wrong party or swapped.
#[tokio::test]
async fn a_carried_gift_requires_the_makers_fresh_observation_even_with_a_live_local_feed() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    use rtk_custodian::serve::answer_gate;
    use rtk_proto::{SecretEnd, SecretGift, SecretProof};

    let creator = Creator::new(1);
    let b = Party::new(3).await;
    let maker = device_key();
    let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let c = &b.custodian;
    c.pin_feed(broker.verifying_key()).unwrap();
    let mut policy = policy_for(&creator, &[(&b, 5)], &[&b], 1);
    policy.carry_key = Some(Box::new(maker.verifying_key()));
    policy.recipients[0].device = Some(b.target().device);
    let mut authority = authority(&creator, &policy).statement;
    authority.onward = Some(vec![b.target().device]);
    let authority = authority.for_delivery().unwrap();
    let handle = authority.handle().unwrap();
    policy.handle = handle;
    let gift = SecretGift::new(&authority, policy.expires).unwrap();
    let mut payload = seal(&creator, &policy, &[&b]).await;
    payload.authority = Some(Signed::sign(authority, &maker).unwrap());
    let proof = SecretProof {
        via: DeviceId::from_bytes(random16()),
        gift,
        subject: rtk_proto::tagged_digest("ratatoskr.secret.carried", &payload).unwrap(),
        binding: SecretProof::binding(&payload.policy).unwrap(),
        as_of: b.env.now(),
        end: None,
    };
    let local = rtk_types::SpaceId::from_bytes(random16());
    let mut facts = b.facts(&creator, &[]);
    facts.space = local;
    assert_eq!(
        c.accept(payload.clone(), facts.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let sign = |p| Box::new(Signed::sign(p, &maker).unwrap());
    let mut swapped = proof.clone();
    swapped.binding = random32();
    facts.standing = Some(sign(swapped.clone()));
    assert_eq!(
        c.accept(payload.clone(), facts.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    facts.standing = Some(sign(proof.clone()));
    c.accept(payload, facts).await.unwrap();

    let cell = b.cell().await;
    let call = || {
        let mut call = b.call(&cell, &policy);
        call.passport.statement.space = local;
        call.passport = Signed::sign(call.passport.statement, &cell.key).unwrap();
        call
    };
    let refresh = async || {
        let GateAnswer::Feed(query) = answer_gate(c, GateCall::Feed { handle }).await else {
            panic!("missing challenge");
        };
        assert_eq!(query.spaces, [local]);
        assert_eq!(
            answer_gate(
                c,
                SignedSpace::default().page(handle, query, &broker, b.env.now())
            )
            .await,
            GateAnswer::Done
        );
    };
    refresh().await;
    done(&c.use_secret(call()).await);
    b.env.clock.advance(policy.revocation_freshness);
    b.env.clock.advance(DurationMs::from_secs(1));
    refresh().await;
    // No update, then replay, then a different gift signed by the same maker.
    assert_eq!(
        refusal(&c.use_secret(call()).await),
        Outcome::PolicyInputStale
    );
    let observe = async |p| answer_gate(c, GateCall::Standing(p)).await;
    assert_eq!(
        observe(sign(proof.clone())).await,
        GateAnswer::Refused(Outcome::PolicyInputStale)
    );
    swapped.as_of = b.env.now();
    assert_eq!(
        observe(sign(swapped)).await,
        GateAnswer::Refused(Outcome::SignatureInvalid)
    );
    let mut fresh = proof.clone();
    fresh.as_of = b.env.now();
    let mut rotated = fresh.clone();
    rotated.gift.generation.0 += 1;
    assert_eq!(
        observe(sign(rotated)).await,
        GateAnswer::Refused(Outcome::SignatureInvalid)
    );
    assert_eq!(
        observe(Box::new(
            Signed::sign(fresh.clone(), &device_key()).unwrap()
        ))
        .await,
        GateAnswer::Refused(Outcome::SignatureInvalid)
    );
    assert_eq!(
        refusal(&c.use_secret(call()).await),
        Outcome::PolicyInputStale
    );
    assert_eq!(remaining(&b, &policy).await, Some(4));
    // Another carrier brings the maker's word. What it brings late is as old as it says.
    let mut late = proof.clone();
    late.via = DeviceId::from_bytes(random16());
    assert_eq!(
        observe(sign(late)).await,
        GateAnswer::Refused(Outcome::PolicyInputStale)
    );
    fresh.via = DeviceId::from_bytes(random16());
    assert_eq!(observe(sign(fresh.clone())).await, GateAnswer::Done);
    done(&c.use_secret(call()).await);
    let mut ended = fresh.clone();
    ended.end = Some(SecretEnd::Revoked { burned: false });
    // An end through one carrier holds against a live word through any other.
    ended.via = proof.via;
    assert_eq!(observe(sign(ended)).await, GateAnswer::Done);
    assert!(matches!(
        observe(sign(fresh)).await,
        GateAnswer::Refused(Outcome::SecretUseDenied { .. })
    ));
    assert!(denied(&refusal(&c.use_secret(call()).await)));
    assert_eq!(remaining(&b, &policy).await, Some(3));
}

/// §7.11 "rotate": the next generation of a carried gift can come through another space. The one
/// before it stays where it was taken in, and nobody but its creator moves it.
#[tokio::test]
async fn a_rotated_gift_is_taken_from_another_space() {
    use rtk_proto::{SecretGift, SecretProof};

    let creator = Creator::new(1);
    let b = Party::new(3).await;
    let maker = device_key();
    let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let c = &b.custodian;
    c.pin_feed(broker.verifying_key()).unwrap();
    let mut policy = policy_for(&creator, &[(&b, 5)], &[&b], 1);
    policy.carry_key = Some(Box::new(maker.verifying_key()));
    policy.recipients[0].device = Some(b.target().device);
    let mut source = authority(&creator, &policy).statement;
    source.onward = Some(vec![b.target().device]);
    policy.handle = source.handle().unwrap();
    let carried = async |generation: u64, policy: &mut UsePolicy| {
        let mut stated = source.clone();
        stated.generation = rtk_types::Generation(generation);
        let stated = stated.for_delivery().unwrap();
        policy.generation = stated.generation;
        let gift = SecretGift::new(&stated, policy.expires).unwrap();
        let mut payload = seal(&creator, policy, &[&b]).await;
        payload.authority = Some(Signed::sign(stated, &maker).unwrap());
        let proof = SecretProof {
            via: DeviceId::from_bytes(random16()),
            gift,
            subject: SecretProof::subject(&payload).unwrap(),
            binding: SecretProof::binding(&payload.policy).unwrap(),
            as_of: b.env.now(),
            end: None,
        };
        let mut facts = b.facts(&creator, &[]);
        facts.space = rtk_types::SpaceId::from_bytes(random16());
        facts.standing = Some(Box::new(Signed::sign(proof, &maker).unwrap()));
        (payload, facts)
    };
    let (payload, facts) = carried(1, &mut policy).await;
    c.accept(payload.clone(), facts.clone()).await.unwrap();
    let mut elsewhere = facts;
    elsewhere.space = rtk_types::SpaceId::from_bytes(random16());
    assert_eq!(
        c.accept(payload, elsewhere).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let (payload, facts) = carried(2, &mut policy).await;
    let space = facts.space;
    c.accept(payload, facts).await.unwrap();
    let held = c.explain(policy.handle).await.unwrap();
    assert_eq!(held.policy.generation, rtk_types::Generation(2));
    // Its feed is that of the space the new generation came through.
    let rtk_custodian::protocol::GateAnswer::Feed(query) = rtk_custodian::serve::answer_gate(
        c,
        rtk_custodian::protocol::GateCall::Feed {
            handle: policy.handle,
        },
    )
    .await
    else {
        panic!("missing challenge");
    };
    assert_eq!(query.spaces, [space]);
}

#[tokio::test]
async fn saved_relay_and_redelivery_recheck_destination_after_restart() {
    use rtk_custodian::protocol::{GateAnswer, GateCall, RelayLookup};
    use rtk_custodian::serve::answer_gate;
    let creator = Creator::new(1);
    let (carrier, user) = (Party::new(3).await, Party::new(4).await);
    let mut parent = policy_for(&creator, &[(&carrier, 5)], &[&user], 1);
    parent.uses[0].destination = rtk_secrets::policy::Destination::Origin {
        origin: "https://issuer.test".into(),
        identity_pin: [3; 32],
    };
    carrier
        .custodian
        .accept(
            seal(&creator, &parent, &[&carrier]).await,
            carrier.facts(&creator, &[]),
        )
        .await
        .unwrap();
    let mut child = child_of(&parent, &user, 2);
    child.recipients[0].device = Some(user.target().device);
    let call = carrier.relay(&parent, &child, &user);
    let (payload, _, _) = carrier.custodian.relay(call.clone()).await.unwrap();
    let id = payload.envelopes[0].delivery_id().unwrap();
    let next = user.custodian.next_key().await.unwrap();
    carrier.custodian.redeliver(id, next, None).await.unwrap();
    drop(carrier.custodian);
    carrier.env.closed().await;
    std::fs::write(
        carrier.env.dir.path().join("custody-policy.json"),
        r#"{"minting":["https://issuer.test"]}"#,
    )
    .unwrap();
    let home = Party::open(&carrier.env).await;
    let copy = answer_gate(
        &home,
        GateCall::RelayCopy {
            principal: call.caller,
            lookup: RelayLookup::Request(call.request.request_id),
        },
    )
    .await;
    let retried = home.relay(call).await;
    let delivered = home.redeliver(id, next, None).await;
    assert_eq!(delivered.unwrap_err().outcome, Outcome::PolicyDenied);
    assert_eq!(retried.unwrap_err().outcome, Outcome::PolicyDenied);
    assert_eq!(copy, GateAnswer::Refused(Outcome::PolicyDenied));
    assert_eq!(
        home.explain(parent.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(3)
    );
}
