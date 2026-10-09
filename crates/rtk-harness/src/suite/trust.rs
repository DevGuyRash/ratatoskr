//! Signed succession, independent witnesses and logged operator statements.
use super::*;
use rtk_kt::*;
use rtk_proto::BrokerId;

fn independence(n: u8) -> IndependenceStatement {
    IndependenceStatement {
        controlling_entity: format!("operator-{n}"),
        administrators: vec![format!("admin-{n}")],
        hosting_account: format!("hosting-{n}"),
        state_backend: format!("state-{n}"),
        infrastructure: vec![format!("infrastructure-{n}")],
    }
}
pub(super) fn run(results: &mut Results, rng: &mut SeededRng, now: Timestamp) -> Result<(), Error> {
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(rng, KeyClass::Device))
        .collect();
    let anchor = rtk_delivery::Anchor {
        seq: Seq(1),
        hash: [8; 32],
    };
    let statement = rtk_delivery::SuccessionStatement {
        space: space(),
        new_broker: BrokerId([9; 32]),
        generation: Generation(2),
        anchor,
    };
    let policy = rtk_delivery::SuccessionPolicy {
        space: space(),
        generation: Generation(1),
        eligible_brokers: BTreeSet::from([statement.new_broker]),
        quorum: rtk_delivery::SuccessionQuorum::Admins {
            principals: BTreeSet::from([p(1), p(2), p(3)]),
            k: 2,
        },
        devices: keys
            .iter()
            .enumerate()
            .map(|(n, k)| {
                (
                    d(n as u8),
                    rtk_delivery::SuccessionSigner {
                        principal: p(n as u64 + 1),
                        key: k.verifying_key(),
                        verified_anchor: anchor,
                    },
                )
            })
            .collect(),
    };
    let votes = keys
        .iter()
        .enumerate()
        .map(|(n, k)| {
            Ok(rtk_delivery::SuccessionVote {
                device: d(n as u8),
                statement: Signed::sign(statement.clone(), k)?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let mut partitioned = true;
    for mask in 0..8 {
        let (left, right): (Vec<_>, Vec<_>) = votes
            .iter()
            .enumerate()
            .partition(|(n, _)| mask & (1 << n) != 0);
        let left = left.into_iter().map(|(_, v)| v.clone()).collect::<Vec<_>>();
        let right = right
            .into_iter()
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>();
        let winners =
            usize::from(rtk_delivery::verify_succession(&statement, &left, &policy).is_ok())
                + usize::from(rtk_delivery::verify_succession(&statement, &right, &policy).is_ok());
        partitioned &= winners == 1;
    }
    let mut wrong_anchor = statement.clone();
    wrong_anchor.anchor.hash[0] ^= 1;
    results.entry("H-FED-1").or_default().extend([
        check(
            "only one disjoint partition gathers a verified quorum",
            partitioned,
        ),
        check(
            "repeated signer cannot create quorum",
            rtk_delivery::verify_succession(
                &statement,
                &[votes[0].clone(), votes[0].clone()],
                &policy,
            )
            .is_err(),
        ),
        check(
            "quorum signatures bind anchor",
            rtk_delivery::verify_succession(&wrong_anchor, &votes, &policy).is_err(),
        ),
    ]);
    results.entry("H-FED-1").or_default().push(check(
        "post-anchor work is revalidated",
        rtk_delivery::reconcile_after_anchor(Seq(2), anchor, Some(EffectClass::E1), false, false)
            == rtk_delivery::AnchorReconciliation::RevalidateE1
            && rtk_delivery::reconcile_after_anchor(
                Seq(1),
                anchor,
                Some(EffectClass::E1),
                false,
                false,
            ) == rtk_delivery::AnchorReconciliation::Retain,
    ));
    let distinct = vec![independence(1), independence(2)];
    let mut shared = distinct.clone();
    shared[1].controlling_entity = shared[0].controlling_entity.clone();
    let mut labels = label_input(now);
    labels.kt.independent_witnesses = count_independent(&shared, &[independence(0)]) as u64;
    results.entry("H-ADM-9").or_default().extend([
        check(
            "independent operators count separately",
            count_independent(&distinct, &[independence(0)]) == 2,
        ),
        check(
            "shared operators collapse before labeling",
            labels.kt.independent_witnesses == 1
                && rtk_labels::labels::evaluate(&labels, now).label
                    != ConfidentialityLabel::HostConfidential,
        ),
        check(
            "host operator is excluded",
            count_independent(&distinct, &[independence(1)]) == 1,
        ),
    ]);
    let broker_key = SigningKey::generate(rng, KeyClass::Broker);
    let statement = sign_operator_statement(
        OperatorStatement {
            operator: "operator".into(),
            jurisdiction: "US".into(),
            independence: independence(0),
            client_ip_retention: "none".into(),
            session_log_retention: "7d".into(),
            audit_log_retention: "90d".into(),
            delivery_record_retention: "7d".into(),
            link_webhook_log_retention: "none".into(),
            join_request_retention: "1d".into(),
            call_metadata_retention: "none".into(),
            roles: BTreeSet::from([OperatorRole::Gateway]),
            at_rest_encryption: "volume encryption".into(),
            backup_retention_ms: Some(DurationMs::from_days(7).as_millis()),
            legal_demand_policy: "publish permitted requests".into(),
            transparency_report_cadence: "quarterly".into(),
            gateway_configs: vec![],
        },
        &broker_key,
    )?;
    let log_key = TransparencySigningKey::generate("rehearsal-log", NoteRole::Log, rng)?;
    let mut tree = ct_merkle::mem_backed_tree::MemoryBackedTree::<sha2::Sha256, Vec<u8>>::new();
    tree.push(statement.statement.digest()?.to_vec());
    let mut root = [0; 32];
    root.copy_from_slice(tree.root().as_bytes());
    let origin = "rehearsal.invalid/release";
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: origin.into(),
            size: 1,
            root,
        },
        &log_key,
    )?;
    let mut witnesses = Vec::new();
    for n in [1, 2] {
        let name = format!("witness-{n}");
        let key = TransparencySigningKey::generate(&name, NoteRole::Witness, rng)?;
        let declaration = SigningKey::generate(rng, KeyClass::Witness);
        witnesses.push(
            WitnessRecord {
                name: name.clone(),
                public_key: key.public_key(),
                declared_operator: format!("operator-{n}"),
                declared_infrastructure: format!("infrastructure-{n}"),
                cosigning_endpoint: format!("https://{name}.invalid"),
                independence: independence(n),
                declaration_key: declaration.verifying_key(),
                declaration_signature: None,
            }
            .sign_declaration(&declaration)?,
        );
        note = note.with_signature(
            Cosignature::sign(&key, &note, now)?.to_note_signature(&key.public_key()),
        )?;
    }
    let policy = WitnessPolicy::new(2, witnesses, independence(0))?;
    let fresh = evaluate_freshness(
        &note,
        None,
        &[],
        &policy,
        now,
        DurationMs::from_hours(1),
        origin,
        &log_key.public_key(),
    )?;
    let proof = tree.prove_inclusion(0).as_bytes().to_vec();
    let accepted = verify_operator_statement(
        &statement,
        &broker_key.verifying_key(),
        &fresh,
        0,
        &proof,
        origin,
        now,
    )
    .is_ok();
    let mut changed = statement.clone();
    changed.statement.audit_log_retention = "forever".into();
    let tampered = verify_operator_statement(
        &changed,
        &broker_key.verifying_key(),
        &fresh,
        0,
        &proof,
        origin,
        now,
    )
    .is_err();
    let changed = sign_operator_statement(changed.statement, &broker_key)?;
    results.insert(
        "H-ADV-9",
        vec![
            check("logged witnessed operator statement accepted", accepted),
            check("tampered operator statement rejected", tampered),
            check(
                "signed but unlogged operator change flagged",
                verify_operator_statement(
                    &changed,
                    &broker_key.verifying_key(),
                    &fresh,
                    0,
                    &proof,
                    origin,
                    now,
                )
                .is_err(),
            ),
            check(
                "unchecked head never authenticates statement",
                verify_operator_statement(
                    &statement,
                    &broker_key.verifying_key(),
                    &KtFreshness::Unchecked,
                    0,
                    &proof,
                    origin,
                    now,
                )
                .is_err(),
            ),
        ],
    );
    Ok(())
}
