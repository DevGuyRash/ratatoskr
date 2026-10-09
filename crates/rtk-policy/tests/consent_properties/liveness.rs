use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
};
use rtk_types::{OrgId, PrincipalId, SpaceId, ThreadId, Timestamp, WakeLevel};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, a: u64, b: u64) -> bool {
        self.below(b) < a
    }
}
fn p(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}
fn s(n: u8) -> SpaceId {
    SpaceId::from_bytes([n; 16])
}
fn t(n: u8) -> ThreadId {
    ThreadId::from_bytes([n; 16])
}
fn org() -> OrgId {
    OrgId::from_bytes([1; 16])
}
fn man(version: u64, base: Option<u64>, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: p(9),
        version,
        base_version: base,
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}
fn rule(
    sb: ConsentSubject,
    a: ConsentAction,
    d: ConsentDecision,
    c: Option<WakeLevel>,
    sc: ConsentScope,
    e: Option<u64>,
) -> ConsentRule {
    ConsentRule::new(
        sb,
        a,
        d,
        c,
        sc,
        e.map(Timestamp::from_millis),
        false,
        None,
        None,
    )
    .unwrap()
}
const LEVELS: [WakeLevel; 4] = [
    WakeLevel::None,
    WakeLevel::Normal,
    WakeLevel::Urgent,
    WakeLevel::Interrupt,
];
const ACTIONS: [ConsentAction; 3] = [
    ConsentAction::Contact,
    ConsentAction::Wake,
    ConsentAction::Mention,
];

fn subject(rng: &mut Rng) -> ConsentSubject {
    match rng.below(5) {
        0 | 1 => ConsentSubject::Anyone,
        2 => ConsentSubject::Org(org()),
        3 => ConsentSubject::Principal(p(1)),
        _ => ConsentSubject::Principal(p(2)),
    }
}
fn scope(rng: &mut Rng) -> ConsentScope {
    match rng.below(5) {
        0 | 1 => ConsentScope::Global,
        2 => ConsentScope::Space(s(1)),
        3 => ConsentScope::Thread(s(1), t(1)),
        _ => ConsentScope::Space(s(2)),
    }
}
fn expiry(rng: &mut Rng) -> u64 {
    10_000 + rng.below(1_000_000)
}
fn ceiling(rng: &mut Rng) -> Option<WakeLevel> {
    if rng.chance(1, 2) {
        None
    } else {
        Some(LEVELS[rng.below(4) as usize])
    }
}
fn random_rule(rng: &mut Rng, action: ConsentAction) -> ConsentRule {
    let d = match rng.below(4) {
        0 | 1 => ConsentDecision::Allow,
        2 => ConsentDecision::Ask,
        _ => ConsentDecision::Deny,
    };
    let e = if d == ConsentDecision::Allow || rng.chance(3, 4) {
        Some(expiry(rng))
    } else {
        None
    };
    // A ceiling only bounds an allow; deny and ask ignore it, so real manifests do not carry one.
    let c = if d == ConsentDecision::Allow {
        ceiling(rng)
    } else {
        None
    };
    rule(subject(rng), action, d, c, scope(rng), e)
}
fn narrower_subject(old: &ConsentSubject, rng: &mut Rng) -> ConsentSubject {
    if *old == ConsentSubject::Anyone {
        match rng.below(3) {
            0 => ConsentSubject::Org(org()),
            1 => ConsentSubject::Principal(p(1)),
            _ => ConsentSubject::Principal(p(2)),
        }
    } else {
        old.clone()
    }
}
fn narrower_scope(old: ConsentScope, rng: &mut Rng) -> ConsentScope {
    match old {
        ConsentScope::Global => match rng.below(3) {
            0 => ConsentScope::Space(s(1)),
            1 => ConsentScope::Thread(s(1), t(1)),
            _ => ConsentScope::Space(s(2)),
        },
        ConsentScope::Space(x) if x == s(1) => ConsentScope::Thread(s(1), t(1)),
        other => other,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    TempDenyOverAllow,
    OverlappingSibling,
    Unrelated,
}

fn base(rng: &mut Rng) -> (Shape, ConsentManifest) {
    let action = ACTIONS[rng.below(3) as usize];
    let shape = match rng.below(3) {
        0 => Shape::TempDenyOverAllow,
        1 => Shape::OverlappingSibling,
        _ => Shape::Unrelated,
    };
    let mut rules = Vec::new();
    match shape {
        Shape::TempDenyOverAllow => {
            let e = expiry(rng);
            let a = rule(
                subject(rng),
                action,
                ConsentDecision::Allow,
                ceiling(rng),
                scope(rng),
                Some(e),
            );
            let d = rule(
                a.subject().clone(),
                action,
                ConsentDecision::Deny,
                None,
                a.scope(),
                Some(1 + rng.below(e)),
            );
            rules.push(a);
            rules.push(d);
        }
        Shape::OverlappingSibling => {
            let e = expiry(rng);
            let broad = rule(
                ConsentSubject::Anyone,
                action,
                ConsentDecision::Allow,
                None,
                if rng.chance(1, 2) {
                    ConsentScope::Global
                } else {
                    ConsentScope::Space(s(1))
                },
                Some(e),
            );
            let d = match rng.below(3) {
                0 => ConsentDecision::Allow,
                1 => ConsentDecision::Ask,
                _ => ConsentDecision::Deny,
            };
            let mut sub = broad.subject().clone();
            let mut sc = broad.scope();
            if rng.chance(1, 2) {
                sub = narrower_subject(&sub, rng);
            }
            if sub == *broad.subject() || rng.chance(1, 2) {
                sc = narrower_scope(sc, rng);
            }
            let cap = if d == ConsentDecision::Allow {
                ceiling(rng)
            } else {
                None
            };
            let narrow = rule(sub, action, d, cap, sc, Some(1 + rng.below(e)));
            rules.push(broad);
            rules.push(narrow);
        }
        Shape::Unrelated => {}
    }
    let extra = if shape == Shape::Unrelated {
        2 + rng.below(2)
    } else {
        rng.below(2)
    };
    for _ in 0..extra {
        let extra_action = if rng.chance(3, 4) {
            action
        } else {
            ACTIONS[rng.below(3) as usize]
        };
        rules.push(random_rule(rng, extra_action));
    }
    for i in (1..rules.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        rules.swap(i, j);
    }
    (shape, man(1, None, rules))
}

// The seeded realistic workloads come from the round-5 verifier's liveness probe.
// Kinds 1-4 preserve each rule's domain; the general property also generates kind 5.
fn narrow(r: &ConsentRule, rng: &mut Rng) -> ConsentRule {
    let (mut decision, mut ceiling, mut expiry) =
        (r.decision(), r.ceiling(), r.expiry().map(|t| t.as_millis()));
    match rng.below(3) {
        0 => {
            decision = match decision {
                ConsentDecision::Allow if rng.chance(1, 2) => ConsentDecision::Ask,
                _ => ConsentDecision::Deny,
            }
        }
        1 => {
            let limit = ceiling.map_or(4, |c| LEVELS.iter().position(|l| *l == c).unwrap());
            if limit > 0 {
                ceiling = Some(LEVELS[rng.below(limit as u64) as usize]);
            }
        }
        _ if decision == ConsentDecision::Allow => {
            let old = expiry.unwrap();
            if old > 1 {
                expiry = Some(old / 2 + rng.below(old / 2));
            }
        }
        _ => {}
    }
    rule(
        r.subject().clone(),
        r.action(),
        decision,
        ceiling,
        r.scope(),
        expiry,
    )
}

fn side(base: &ConsentManifest, rng: &mut Rng, added: ConsentRule) -> ConsentManifest {
    let mut rules: Vec<_> = base
        .rules
        .iter()
        .map(|r| {
            if rng.chance(1, 2) {
                r.clone()
            } else {
                narrow(r, rng)
            }
        })
        .collect();
    if rng.chance(2, 3) {
        rules.push(added);
    }
    for i in (1..rules.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        rules.swap(i, j);
    }
    man(2, Some(1), rules)
}

fn valid1(a: &ConsentRule, b: &ConsentRule) -> bool {
    validate_narrowing(
        &man(1, None, vec![a.clone()]),
        &man(2, Some(1), vec![b.clone()]),
    )
    .is_ok()
}
fn same_key(a: &ConsentRule, b: &ConsentRule) -> bool {
    a.subject() == b.subject()
        && a.action() == b.action()
        && a.scope() == b.scope()
        && a.bridge() == b.bridge()
}
fn rank(d: ConsentDecision) -> u8 {
    match d {
        ConsentDecision::Allow => 0,
        ConsentDecision::Ask => 1,
        ConsentDecision::Deny => 2,
    }
}
fn assignments(base: &[ConsentRule], side: &[ConsentRule]) -> Vec<Vec<ConsentRule>> {
    fn go(
        i: usize,
        base: &[ConsentRule],
        side: &[ConsentRule],
        used: &mut [bool],
        cur: &mut Vec<ConsentRule>,
        out: &mut Vec<Vec<ConsentRule>>,
    ) {
        if out.len() == 2 {
            return;
        }
        if i == base.len() {
            if side
                .iter()
                .zip(used.iter())
                .all(|(r, u)| *u || r.decision() == ConsentDecision::Deny)
                && !out.contains(cur)
            {
                out.push(cur.clone());
            }
            return;
        }
        for j in 0..side.len() {
            if !used[j] && valid1(&base[i], &side[j]) {
                used[j] = true;
                cur.push(side[j].clone());
                go(i + 1, base, side, used, cur, out);
                cur.pop();
                used[j] = false;
            }
        }
    }
    let mut out = Vec::new();
    go(
        0,
        base,
        side,
        &mut vec![false; side.len()],
        &mut Vec::new(),
        &mut out,
    );
    out
}

/// Exhaustively enumerate small-manifest pairings, independently of the production matcher.
/// A unique assignment by rule value, with no subject/scope change, must merge element by element
/// (spec 10 §3.8, invariant 62). Ambiguous assignments and kind-5 intersections are outside this oracle.
pub(super) fn forced_elementwise_merge(
    base: &ConsentManifest,
    left: &ConsentManifest,
    right: &ConsentManifest,
) -> Option<ConsentManifest> {
    // Nested merges can accumulate more independent denies than the input generator.
    if base.rules.len() > 6 || left.rules.len() > 9 || right.rules.len() > 9 {
        return None;
    }
    let la = assignments(&base.rules, &left.rules);
    let ra = assignments(&base.rules, &right.rules);
    if la.len() != 1 || ra.len() != 1 {
        return None;
    }
    let mut rules = Vec::new();
    for (old, (l, r)) in base.rules.iter().zip(la[0].iter().zip(&ra[0])) {
        if !same_key(old, l)
            || !same_key(old, r)
            || l.derivative().is_some()
            || r.derivative().is_some()
        {
            return None;
        }
        let decision = if rank(l.decision()) >= rank(r.decision()) {
            l.decision()
        } else {
            r.decision()
        };
        let ceiling = match (l.ceiling(), r.ceiling()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let expiry = match (l.expiry(), r.expiry()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        rules.push(
            ConsentRule::new(
                l.subject().clone(),
                l.action(),
                decision,
                ceiling,
                l.scope(),
                expiry,
                l.reveal() && r.reveal(),
                l.bridge().cloned(),
                None,
            )
            .ok()?,
        );
    }
    for d in left
        .rules
        .iter()
        .chain(&right.rules)
        .filter(|r| r.decision() == ConsentDecision::Deny)
    {
        if !rules.contains(d) {
            rules.push(d.clone());
        }
    }
    let merged = man(3, Some(1), rules);
    validate_narrowing(base, &merged).is_ok().then_some(merged)
}

fn assert_merge(
    base: &ConsentManifest,
    left: &ConsentManifest,
    right: &ConsentManifest,
    expected: &ConsentManifest,
) {
    for (l, r) in [(left, right), (right, left)] {
        let merged = merge_narrowings(base, l, r).unwrap_or_else(|error| {
            panic!("forced pairing refused: {error:?}; base={base:?} left={l:?} right={r:?}")
        });
        assert!(validate_narrowing(base, &merged).is_ok());
        // Equality of rule sets proves the same decisions at every expiry and in every world.
        assert!(
            expected
                .rules
                .iter()
                .all(|rule| merged.rules.contains(rule))
                && merged
                    .rules
                    .iter()
                    .all(|rule| expected.rules.contains(rule)),
            "incorrect elementwise merge: {merged:?}; expected {expected:?}"
        );
    }
}

#[test]
fn realistic_forced_narrowings_must_merge() {
    let mut checked = [0; 3];
    for seed in [0x5EED_0000, 0x5EED_0001, 0x5EED_0002] {
        let mut rng = Rng(seed);
        for _ in 0..2_000 {
            let (shape, b) = base(&mut rng);
            let (l, r) = (
                side(
                    &b,
                    &mut rng,
                    rule(
                        ConsentSubject::Principal(p(7)),
                        ConsentAction::Contact,
                        ConsentDecision::Deny,
                        None,
                        ConsentScope::Global,
                        None,
                    ),
                ),
                side(
                    &b,
                    &mut rng,
                    rule(
                        ConsentSubject::Principal(p(8)),
                        ConsentAction::Contact,
                        ConsentDecision::Deny,
                        None,
                        ConsentScope::Global,
                        None,
                    ),
                ),
            );
            assert!(validate_narrowing(&b, &l).is_ok() && validate_narrowing(&b, &r).is_ok());
            if let Some(expected) = forced_elementwise_merge(&b, &l, &r) {
                checked[shape as usize] += 1;
                assert_merge(&b, &l, &r, &expected);
            }
        }
    }
    assert!(
        checked.iter().all(|&n| n > 100),
        "insufficient forced pairings per base shape: {checked:?}"
    );
}

#[test]
fn acceptance_46_on_realistic_bases() {
    let mut rng = Rng(0xACCE_0046);
    let mut checked = [0; 3];
    for _ in 0..2_000 {
        let (shape, mut b) = base(&mut rng);
        if !b
            .rules
            .iter()
            .any(|r| r.action() == ConsentAction::Wake && r.decision() == ConsentDecision::Allow)
        {
            let at = rng.below(b.rules.len() as u64 + 1) as usize;
            b.rules.insert(
                at,
                rule(
                    subject(&mut rng),
                    ConsentAction::Wake,
                    ConsentDecision::Allow,
                    ceiling(&mut rng),
                    scope(&mut rng),
                    Some(expiry(&mut rng)),
                ),
            );
        }
        let targets: Vec<_> = (0..b.rules.len())
            .filter(|&i| {
                b.rules[i].action() == ConsentAction::Wake
                    && b.rules[i].decision() == ConsentDecision::Allow
            })
            .collect();
        let target = targets[rng.below(targets.len() as u64) as usize];
        let lower = |level, deny| {
            let old = &b.rules[target];
            let mut rules = b.rules.clone();
            rules[target] = rule(
                old.subject().clone(),
                old.action(),
                old.decision(),
                Some(old.ceiling().map_or(level, |c| c.min(level))),
                old.scope(),
                old.expiry().map(|t| t.as_millis()),
            );
            rules.push(rule(
                ConsentSubject::Principal(p(deny)),
                ConsentAction::Contact,
                ConsentDecision::Deny,
                None,
                ConsentScope::Global,
                None,
            ));
            man(2, Some(1), rules)
        };
        let (left, right) = (lower(WakeLevel::Normal, 7), lower(WakeLevel::None, 8));
        assert!(validate_narrowing(&b, &left).is_ok() && validate_narrowing(&b, &right).is_ok());
        if let Some(expected) = forced_elementwise_merge(&b, &left, &right) {
            checked[shape as usize] += 1;
            assert_merge(&b, &left, &right, &expected);
        }
    }
    assert!(
        checked.iter().all(|&n| n > 100),
        "insufficient forced pairings per base shape: {checked:?}"
    );
}
