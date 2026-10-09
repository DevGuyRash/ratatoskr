// Regression from the round-7 verifier: repairing one dead-end group must also
// repair a group whose greedy pairing leaves a non-deny rule unpaired.
use rtk_policy::{merge_narrowings, validate_narrowing};
use rtk_proto::{
    ConsentAction::*, ConsentDecision::*, ConsentManifest, ConsentRule, ConsentScope,
    ConsentScope::*, ConsentSubject, ConsentSubject::*,
};
use rtk_types::{PrincipalId, SpaceId, ThreadId, Timestamp};

fn rule(
    subject: ConsentSubject,
    action: rtk_proto::ConsentAction,
    decision: rtk_proto::ConsentDecision,
    scope: ConsentScope,
    expiry: u64,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        action,
        decision,
        None,
        scope,
        Some(Timestamp::from_millis(expiry)),
        false,
        None,
        None,
    )
    .unwrap()
}
fn m(version: u64, base: Option<u64>, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: PrincipalId::from_bytes([9; 16]),
        version,
        base_version: base,
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}
fn p1() -> ConsentSubject {
    Principal(PrincipalId::from_bytes([1; 16]))
}

fn g2() -> (Vec<ConsentRule>, Vec<ConsentRule>) {
    let r = rule(Anyone, Contact, Allow, Global, 760);
    let s = rule(Anyone, Contact, Ask, Global, 600);
    let mm = rule(Anyone, Contact, Ask, Global, 600);
    let n = rule(p1(), Contact, Allow, Global, 700);
    let p = rule(Anyone, Contact, Deny, Global, 600);
    (vec![r, s], vec![mm, n, p])
}
fn g1() -> (Vec<ConsentRule>, Vec<ConsentRule>, Vec<ConsentRule>) {
    let s1 = SpaceId::from_bytes([1; 16]);
    let t1 = ThreadId::from_bytes([1; 16]);
    let allow = rule(Anyone, Mention, Allow, Space(s1), 1_000);
    let ask = rule(Anyone, Mention, Ask, Thread(s1, t1), 500);
    let revoked = rule(Anyone, Mention, Deny, Space(s1), 1_000);
    (vec![allow, ask.clone()], vec![revoked, ask], vec![])
}
fn unrelated_deny(n: u8) -> ConsentRule {
    rule(
        Principal(PrincipalId::from_bytes([n; 16])),
        Observation,
        Deny,
        Global,
        5_000,
    )
}

#[test]
fn g2_beside_a_dead_end_merges() {
    let (b2, l2) = g2();
    let (b1, l1, _) = g1();
    let base = m(1, None, [b1.clone(), b2.clone()].concat());
    let left = m(2, Some(1), [l1, l2].concat());
    let mut rr = [b1, b2].concat();
    rr.push(unrelated_deny(7));
    let right = m(2, Some(1), rr);
    assert!(validate_narrowing(&base, &left).is_ok() && validate_narrowing(&base, &right).is_ok());
    assert!(
        merge_narrowings(&base, &left, &right).is_ok(),
        "(left, right)"
    );
    assert!(
        merge_narrowings(&base, &right, &left).is_ok(),
        "(right, left)"
    );
}
