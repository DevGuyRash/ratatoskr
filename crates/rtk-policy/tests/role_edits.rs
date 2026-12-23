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
    parents: Vec<String>,
    expires: Option<Timestamp>,
}

impl Version {
    fn new(version: u64, names: &[&str], holders: &[PrincipalId]) -> Self {
        Self {
            version,
            rights: rights(names),
            constraints: BTreeSet::new(),
            holders: holders.iter().copied().collect(),
            parents: Vec::new(),
            expires: None,
        }
    }

    fn state(&self) -> RoleState<'_> {
        RoleState {
            version: self.version,
            rights: &self.rights,
            constraints: &self.constraints,
            holders: &self.holders,
            parents: &self.parents,
            expires: self.expires,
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

    // A parent or an expiry decides who may do what as much as a right does, so the diff names
    // a change of one, and the edit is never a no-op.
    let inheriting = Version {
        parents: vec!["callers".into()],
        ..Version::new(5, &["call:start", "send"], &[bob])
    };
    let expiring = |version, at| Version {
        expires: Some(Timestamp::from_millis(at)),
        ..Version::new(version, &["call:start", "send"], &[bob])
    };
    let diff = |old: &Version, new: &Version| {
        role_edit_record(
            Some(old.state()),
            new.state(),
            editor,
            "inherit",
            at,
            vec![],
        )
        .unwrap()
    };
    let gained = diff(&old, &inheriting);
    assert_eq!(gained.added_parents, ["callers".to_owned()].into());
    assert!(gained.applies_to_existing());
    let lost = diff(
        &inheriting,
        &Version::new(6, &["call:start", "send"], &[bob]),
    );
    assert_eq!(lost.removed_parents, ["callers".to_owned()].into());
    assert!(lost.applies_to_existing());
    let bounded = diff(&old, &expiring(5, 9_000));
    assert_eq!(bounded.kind(), RoleEditKind::Tightening);
    let change = bounded.expiry.unwrap();
    assert_eq!(
        (change.from, change.to),
        (None, Some(Timestamp::from_millis(9_000)))
    );
    assert_eq!(
        diff(&expiring(4, 9_000), &expiring(5, 12_000)).kind(),
        RoleEditKind::Loosening
    );
    assert_eq!(
        diff(
            &expiring(4, 9_000),
            &Version::new(5, &["call:start", "send"], &[bob])
        )
        .kind(),
        RoleEditKind::Loosening
    );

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
