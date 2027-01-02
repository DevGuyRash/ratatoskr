#![allow(dead_code)]
use rtk_secrets::{budget::*, custody::*, machine::*, policy::*, *};
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};
pub fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}
pub fn now() -> Timestamp {
    Timestamp::from_millis(1_000)
}
pub fn destination() -> Destination {
    Destination::Origin {
        origin: "https://api.example.test".into(),
        identity_pin: [7; 32],
    }
}
pub fn policy() -> UsePolicy {
    UsePolicy {
        handle: SecretHandleId::from_bytes([1; 16]),
        lineage: LineageId::from_bytes([1; 16]),
        creator: principal(1),
        generation: Generation(1),
        evidence: CapabilityEvidence {
            kind: SecretKind::Token,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        },
        recipients: vec![Recipient {
            device: None,
            principal: principal(2),
            agent: true,
            custodian: CustodianId([1; 32]),
        }],
        uses: vec![UseClause {
            name: "bound:acme:get".into(),
            form: UseForm::Bound {
                adapter: "acme".into(),
                operation: "get".into(),
                domain: "acme".into(),
            },
            destination: destination(),
            class: UseClass::Mediated(MraClass::Mra3),
            parameters: BTreeMap::new(),
            effect: EffectClass::E1,
            charged: false,
            response_alphabet: ledger::Charge::bits(1).unwrap(),
            rate: Some(Rate {
                count: 10,
                per: DurationMs::from_mins(1),
            }),
            twin: None,
        }],
        relay: Some(RelayPolicy {
            targets: vec![rtk_proto::RelayTarget::Principal(principal(3))],
            maximum_depth: 3,
            approvers: Default::default(),
        }),
        depth: 0,
        budget: BudgetPolicy {
            carry: None,
            grown: None,
            mode: BudgetMode::Partitioned,
            count: Some(100),
            slices: vec![SliceGrant {
                id: SliceId([1; 16]),
                custodian: CustodianId([1; 32]),
                size: 100,
            }],
        },
        expires: Timestamp::from_millis(3_601_000),
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: None,
        carry_key: None,
        leak_holders: None,
        revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
    }
}
pub fn ledger() -> ledger::LeakageLedger {
    let mut l = ledger::LeakageLedger::new(LineageId::from_bytes([1; 16]), 128, 80, None).unwrap();
    l.allocate(SliceId([1; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    l
}
pub fn adapter<'a>() -> AdapterAdmission<'a> {
    AdapterAdmission {
        reviewed: true,
        reflection: &EMPTY_REFLECTION,
        grammar_valid: true,
        parameters_safe: true,
        safe_idempotent_read: true,
        key_bound: false,
        crypto_output: Some(CryptoOutput::PublicSignature),
        signing_authority: Some(("git commits".into(), "build account".into())),
        reads_own_verifier: false,
        entire_object_gate_built: true,
        twin: None,
        issuer_can_mint_twin: false,
        compares_every_call: true,
        issuer_expiring_credentials: false,
        whole_value_candidate: false,
        closed_release: false,
    }
}
pub static OBSERVED: std::sync::LazyLock<CapabilityEvidence> =
    std::sync::LazyLock::new(|| policy().evidence);
pub fn context<'a>(dest: &'a Destination, a: &'a AdapterAdmission<'a>) -> UseContext<'a> {
    UseContext {
        observed_capabilities: &OBSERVED,
        operation_effect: EffectClass::E1,
        custody: Custody {
            class: CustodianClass::Sc2,
            basis: ClassBasis::Declared,
        },
        enforcement: EnforcementClass::X1,
        custodian: CustodianId([1; 32]),
        ledger_owner: CustodianId([1; 32]),
        destination: dest,
        network_policy_allowed: true,
        adapter: Some(a),
        contained: None,
        decryption: None,
        authority_allowed: true,
        approvals_satisfied: true,
        andon_clear: true,
        journal_acknowledged: true,
        revocation_as_of: now(),
        grant: None,
        veiled_cell_available: true,
        surface_reviewed: false,
        count_slice: SliceId([1; 16]),
        register: None,
        count_epoch: 0,
        leak_slice: SliceId([1; 16]),
        release: ReleaseId([1; 16]),
        gate_minted_lifetime: defaults::GATE_MINTED_AUTHORITY_LIFETIME,
    }
}
pub fn request(
    p: &UsePolicy,
    key: &rtk_crypto::SigningKey,
    nonce: u8,
) -> rtk_proto::Signed<rtk_proto::UseRequest> {
    rtk_proto::Signed::sign(
        rtk_proto::UseRequest {
            handle: p.handle,
            use_name: p.uses[0].name.clone(),
            parameters: rtk_codec::to_vec(&BTreeMap::<String, Parameter>::new()).unwrap(),
            space: SpaceId::from_bytes([1; 16]),
            request_id: RequestId::from_bytes([nonce; 16]),
            effect: rtk_proto::UseEffect::Internal,
            clause: p.uses[0].name.clone(),
            nonce: [nonce; 32],
            cell_key: key.verifying_key(),
            attestation: vec![1, 2, 3],
            on_behalf_of: None,
        },
        key,
    )
    .unwrap()
}
pub fn attestation(key: &rtk_crypto::SigningKey) -> passport::CellAttestation {
    passport::CellAttestation {
        caller: principal(2),
        key: key.verifying_key(),
        attestation_digest: rtk_crypto::sha256(&[1, 2, 3]),
        valid_until: Timestamp::from_millis(100_000),
        verified: true,
    }
}
static RELAY_SIGNERS: std::sync::LazyLock<BTreeMap<CustodianId, rtk_crypto::VerifyingKey>> =
    std::sync::LazyLock::new(BTreeMap::new);
pub fn verification(key: &rtk_crypto::SigningKey) -> PolicyVerification<'static> {
    PolicyVerification {
        caller_is_agent: true,
        relay_signers: &RELAY_SIGNERS,
        now: now(),
        caller: principal(2),
        holder: key.verifying_key().to_bytes(),
        space: SpaceId::from_bytes([1; 16]),
        relay: false,
        revoked: &[],
        revocation_as_of: now(),
    }
}
pub fn recipient_path() -> RecipientPath {
    RecipientPath {
        mode: CarryMode::S2Bound,
        agent: true,
        enforcement: EnforcementClass::X1,
        custody: Custody {
            class: CustodianClass::Sc2,
            basis: ClassBasis::Declared,
        },
        veiled: false,
        signed_same_host_ack: false,
        require_attested: false,
    }
}
pub fn set() -> epoch::VerifierSet {
    epoch::VerifierSet {
        id: ConfigId([1; 32]),
        members: BTreeSet::from([principal(1)]),
        independent: BTreeSet::new(),
        threshold: 1,
        bootstrap: true,
    }
}

pub fn anchor_snapshot(
    anchor: &mut epoch::AnchorGuard,
    verifier: &mut epoch::VerifierState,
    sealed_record: &[u8],
    n: u8,
) {
    let digest = rtk_crypto::sha256(sealed_record);
    let command = anchor.commit_command(digest, verifier.epoch()).unwrap();
    let proof = epoch::QuorumEvidence {
        epoch: verifier.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    let authorization = verifier
        .authorize(AuthorizationId([n; 16]), command, None, Some(&proof))
        .unwrap();
    let before = anchor.head().clone();
    assert_eq!(
        anchor
            .commit(before.fencing, digest, verifier, &authorization, None)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetUnreachable
    );
    assert_eq!(anchor.head(), &before);
    anchor
        .commit(
            before.fencing,
            digest,
            verifier,
            &authorization,
            Some(&proof),
        )
        .unwrap();
    assert!(
        anchor
            .commit(
                before.fencing,
                digest,
                verifier,
                &authorization,
                Some(&proof)
            )
            .is_err()
    );
}

static EMPTY_REFLECTION: std::sync::LazyLock<twin::ReflectionBook> =
    std::sync::LazyLock::new(twin::ReflectionBook::default);
pub fn twin_gate(mismatch: bool) -> twin::TwinGate {
    use twin::*;
    let mut gate = TwinGate::arm(
        TwinMetadata {
            primary: policy().lineage,
            twin: LineageId::from_bytes([2; 16]),
            twin_version: VersionId([2; 16]),
            same_principal: true,
            same_issuer_scope: true,
            distinct_fingerprints: true,
            independent_minting: true,
        },
        "acme".into(),
        "get".into(),
        policy().creator,
        ProjectionSchema {
            fields: BTreeMap::from([(
                "status".into(),
                FieldRule::Compared {
                    bound: CollisionBound::NearUniform { bits: 1 },
                },
            )]),
            max_field_bytes: 16,
        },
    )
    .unwrap();
    if mismatch {
        let mut second =
            ledger::LeakageLedger::new(LineageId::from_bytes([2; 16]), 128, 80, None).unwrap();
        second
            .allocate(SliceId([2; 16]), CustodianId([1; 32]), 48)
            .unwrap();
        let mut ledgers = BTreeMap::from([(policy().lineage, ledger()), (second.id(), second)]);
        let charge = TwinCharge {
            release: ReleaseId([1; 16]),
            primary_slice: SliceId([1; 16]),
            twin_slice: SliceId([2; 16]),
            custodian: CustodianId([1; 32]),
        };
        gate.prepare(&charge, &mut ledgers).unwrap();
        let primary = Projection {
            fields: BTreeMap::from([("status".into(), b"yes".as_slice())]),
        };
        let twin = Projection {
            fields: BTreeMap::from([("status".into(), b"no".as_slice())]),
        };
        let mut reflection = ReflectionBook::default();
        assert_eq!(
            gate.compare(
                &primary,
                &twin,
                &BTreeMap::new(),
                &charge,
                &mut ledgers,
                &mut reflection
            )
            .unwrap(),
            TwinDecision::Reissue
        );
        assert!(matches!(
            gate.compare(
                &primary,
                &twin,
                &BTreeMap::new(),
                &charge,
                &mut ledgers,
                &mut reflection
            )
            .unwrap(),
            TwinDecision::Quarantined { .. }
        ));
    }
    gate
}
pub fn reflection_quarantine() -> twin::ReflectionBook {
    let mut book = twin::ReflectionBook::default();
    book.record_suspected("acme", "status", principal(1));
    book.record_suspected("acme", "status", principal(2));
    assert_eq!(
        book.review(
            "acme",
            "status",
            twin::Baseline::ValueRotationChanged,
            true,
            &BTreeSet::from([principal(1), principal(2)])
        ),
        twin::Escalation::AdapterQuarantined
    );
    book
}
