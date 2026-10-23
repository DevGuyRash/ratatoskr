//! Role edits (PRD §12.2): every edit records its editor, a diff and a reason; removing a right
//! or a holder tightens, adding one loosens, and both together split. A capability carries the
//! authority generation it was minted under, so replacement authority can tell old tokens from
//! new ones exactly.
use rtk_crypto::SeededRng;
use rtk_policy::{
    CapabilityClaims, CapabilityIssuer, OperationRegistry, OperationRequest, Right, RoleEditKind,
    RoleState, role_edit_record, verify_capability,
};
use rtk_types::{DurationMs, Generation, PrincipalId, SpaceId, Timestamp};
use std::collections::BTreeSet;

fn rights(names: &[&str]) -> BTreeSet<Right> {
    names
        .iter()
        .map(|name| Right::new(*name).unwrap())
        .collect()
}

fn principal(byte: u8) -> PrincipalId {
    PrincipalId::from_bytes([byte; 16])
}

/// One role version, owned.
struct Version {
    version: u64,
    rights: BTreeSet<Right>,
    constraints: BTreeSet<rtk_policy::Constraint>,
    holders: BTreeSet<PrincipalId>,
}

impl Version {
    fn new(version: u64, names: &[&str], holders: &[PrincipalId]) -> Self {
        Self {
            version,
            rights: rights(names),
            constraints: BTreeSet::new(),
            holders: holders.iter().copied().collect(),
        }
    }

    fn state(&self) -> RoleState<'_> {
        RoleState {
            version: self.version,
            rights: &self.rights,
            constraints: &self.constraints,
            holders: &self.holders,
        }
    }
}

#[test]
fn an_edit_records_editor_diff_and_reason_and_splits_by_direction() {
    let editor = principal(1);
    let (bob, carol) = (principal(2), principal(3));
    let at = Timestamp::from_millis(5_000);
    let old = Version::new(4, &["call:start", "send"], &[bob]);
    let cases = [
        (Version::new(5, &["send"], &[bob]), RoleEditKind::Tightening),
        (
            Version::new(5, &["call:start", "send"], &[]),
            RoleEditKind::Tightening,
        ),
        (
            Version::new(5, &["call:start", "send"], &[bob, carol]),
            RoleEditKind::Loosening,
        ),
        (
            Version::new(5, &["call:join", "send"], &[bob]),
            RoleEditKind::Mixed,
        ),
        (
            Version::new(5, &["call:start", "send"], &[bob]),
            RoleEditKind::Noop,
        ),
    ];
    for (new, kind) in &cases {
        let record = role_edit_record(
            Some(old.state()),
            new.state(),
            editor,
            "quarterly review",
            at,
            vec![],
        )
        .unwrap();
        assert_eq!(record.kind(), *kind, "{record:?}");
        assert_eq!(record.editor, editor);
        assert_eq!(record.reason, "quarterly review");
        assert_eq!((record.from_version, record.to_version), (4, 5));
        assert_eq!(record.edited_at, at);
        assert_eq!(
            record.applies_to_existing(),
            matches!(kind, RoleEditKind::Tightening | RoleEditKind::Mixed)
        );
    }
    let swapped = role_edit_record(
        Some(old.state()),
        Version::new(5, &["call:join", "send"], &[carol]).state(),
        editor,
        "swap",
        at,
        vec![],
    )
    .unwrap();
    assert_eq!(swapped.removed_rights, rights(&["call:start"]));
    assert_eq!(swapped.added_rights, rights(&["call:join"]));
    assert_eq!(swapped.removed_holders, [bob].into());
    assert_eq!(swapped.added_holders, [carol].into());

    // Creation is version 1 from nothing; every holder and right is added.
    let created = role_edit_record(
        None,
        Version::new(1, &["send"], &[bob]).state(),
        editor,
        "new role",
        at,
        vec![],
    )
    .unwrap();
    assert_eq!(created.from_version, 0);
    assert_eq!(created.added_holders, [bob].into());
    assert_eq!(created.kind(), RoleEditKind::Loosening);

    // The reason is mandatory and bounded, and the version is exactly the next one.
    let next = Version::new(5, &["send"], &[bob]);
    for reason in ["".to_owned(), "   ".to_owned(), "r".repeat(1025)] {
        assert!(
            role_edit_record(Some(old.state()), next.state(), editor, &reason, at, vec![]).is_err()
        );
    }
    for version in [4, 6] {
        assert!(
            role_edit_record(
                Some(old.state()),
                Version::new(version, &["send"], &[bob]).state(),
                editor,
                "skip",
                at,
                vec![]
            )
            .is_err()
        );
    }
}

#[test]
fn a_capability_carries_the_authority_generation_it_was_minted_under() {
    let registry = OperationRegistry::core();
    let issuer = CapabilityIssuer::from_bytes(&[41; 32]);
    let root = issuer.root().unwrap();
    let now = Timestamp::from_millis(1_000_000);
    let holder = [42; 32];
    let space = SpaceId::from_bytes([43; 16]);
    let mut operation = OperationRequest::new("send", Vec::new());
    operation.space = Some(space);
    let audience = "space:test";
    let verify = |generation: Generation| {
        let mut claims = CapabilityClaims::new(
            "space:test",
            audience,
            holder,
            rights(&["send"]),
            now,
            now.saturating_add(DurationMs::from_mins(10)),
        );
        claims.authority_generation = generation;
        let token = issuer
            .mint(&registry, now, &claims, &mut SeededRng::from_u64(44))
            .unwrap();
        verify_capability(
            &registry,
            &token,
            root,
            now,
            &operation,
            audience,
            holder,
            &[],
            now,
        )
        .unwrap()
        .authority_generation
    };
    // A token that names no generation is of the first one.
    assert_eq!(verify(Generation(1)), Generation(1));
    assert_eq!(verify(Generation(3)), Generation(3));
}
