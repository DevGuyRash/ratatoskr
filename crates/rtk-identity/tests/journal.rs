//! Replaying a principal's identity journal (§4.6, §4.11, §12.9, F1): every statement, veto
//! and recovery event at its sequencer's time, through the identity crate's own evaluators.
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::*;
use rtk_proto::{
    Admitter, ControllerSetChange, ControllerStatement, ControllerStatementBody,
    CustodianKeyCertificate, DeviceCertificate, KeyMaterial, Signed, SignedControllerStatement,
};
use rtk_types::{
    ClientClass, CustodianClass, DeviceId, DurationMs, KeyCustody, OrgId, PrincipalId, Timestamp,
};

const HOUR: u64 = 3_600_000;
const WINDOW: DurationMs = DurationMs::from_hours(72);

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}

struct Principal {
    id: PrincipalId,
    org: OrgId,
    controllers: Vec<SigningKey>,
    recovery: SigningKey,
    device: SigningKey,
    devices: DeviceSet,
    root_key: SigningKey,
    root: OrgRoot,
    authority: SigningKey,
    certificate: IdentityAuthorityKeyCertificate,
}

impl Principal {
    fn new() -> Self {
        Self::founded(at(1))
    }

    /// One whose first device was certified by a clock that said `now`.
    fn founded(now: Timestamp) -> Self {
        let mut rng = SeededRng::from_u64(4100);
        let id = PrincipalId::from_bytes([41; 16]);
        let org = OrgId::from_bytes([42; 16]);
        let device = SigningKey::generate(&mut rng, KeyClass::Device);
        let recovery = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
        let device_id = DeviceId::from_bytes([43; 16]);
        let devices = DeviceSet::from_initial(
            Signed::sign(
                DeviceCertificate {
                    principal: id,
                    device: device_id,
                    device_key: device.verifying_key(),
                    client_class: ClientClass::Native,
                    key_custody: KeyCustody::PrincipalHeld,
                    admitted_by: Admitter::Device(device_id),
                    issued_at: now,
                },
                &device,
            )
            .unwrap(),
            &device.verifying_key(),
            Some(recovery.verifying_key()),
        )
        .unwrap();
        let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
        let authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
        let certificate = IdentityAuthorityKeyCertificate::sign(
            org,
            authority.verifying_key(),
            at(1),
            at(10_000 * HOUR),
            &root_key,
        )
        .unwrap();
        let signers = OrgSigners::new(vec![authority.verifying_key()], 1).unwrap();
        Self {
            id,
            org,
            controllers: (0..2)
                .map(|_| SigningKey::generate(&mut rng, KeyClass::Controller))
                .collect(),
            recovery,
            device,
            devices,
            root: OrgRoot::new(org, root_key.verifying_key())
                .pinned(0, Some(signers))
                .unwrap(),
            root_key,
            authority,
            certificate,
        }
    }

    /// The org's root after a rotation, and its key. The authority's key is certified again.
    fn rotated(&self) -> (OrgRoot, SigningKey) {
        let next = SigningKey::generate(&mut SeededRng::from_u64(4101), KeyClass::OrgRoot);
        let signers = self.root.signers().unwrap().clone();
        let again = IdentityAuthorityKeyCertificate::sign(
            self.org,
            self.authority.verifying_key(),
            self.certificate.issued_at,
            self.certificate.expiry,
            &next,
        )
        .unwrap();
        let mut rotation = SignedOrgRootRotation::sign(
            OrgRootRotation {
                org: self.org,
                old_root: self.root_key.verifying_key(),
                new_root: next.verifying_key(),
                generation: 1,
                issued_at: at(50 * HOUR),
                agreed_by: signers.clone(),
                signers,
                authorities: vec![again],
            },
            &self.root_key,
            &next,
        )
        .unwrap();
        rotation.add_signer(&self.authority).unwrap();
        let mut root = self.root.clone();
        root.apply_rotation(&rotation, at(50 * HOUR)).unwrap();
        (root, next)
    }

    /// Assert that what was journaled at `journaled` holds under the root it was said under, after a
    /// rotation, and after the next root was stolen later, and not if that theft came first.
    fn keeps_across_roots(&self, journaled: u64, holds: impl Fn(&Self) -> bool) {
        let mut p = Self::new();
        assert!(holds(&p), "under the root it was said under");
        let (rotated, key) = self.rotated();
        p.root = rotated.clone();
        assert!(holds(&p), "after a rotation");
        for (since, expected) in [(journaled + 1, true), (journaled, false)] {
            let declared = RootCompromiseStatement {
                org: p.org,
                root: key.verifying_key(),
                compromised_since: at(since),
            };
            p.root = rotated.clone();
            p.root
                .apply_compromise(&Signed::sign(declared, &key).unwrap())
                .unwrap();
            assert_eq!(holds(&p), expected, "stolen since {since}");
        }
    }

    fn set(&self, n: usize) -> ControllerSet {
        ControllerSet::new(
            1,
            self.controllers[..n]
                .iter()
                .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
                .collect(),
            1,
            if n > 1 { 2 } else { 1 },
        )
        .unwrap()
    }

    /// A set change adding a fresh key, signed by `signers` at `signed_at`.
    fn change(
        &self,
        seed: u64,
        signers: &[&SigningKey],
        signed_at: u64,
    ) -> SignedControllerStatement {
        let added = SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Controller);
        SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: self.id,
                body: ControllerStatementBody::ControllerChange {
                    base_version: 1,
                    change: ControllerSetChange::AddKey(KeyMaterial::Ed25519(
                        added.verifying_key(),
                    )),
                    proposed_at: at(signed_at),
                },
                signed_at: at(signed_at),
            },
            signers,
        )
        .unwrap()
    }

    fn veto(&self, change: &SignedControllerStatement, signer: &SigningKey) -> IdentityEvent {
        IdentityEvent::ControllerVeto(
            SignedControllerStatement::sign_ed25519(
                ControllerStatement {
                    principal: self.id,
                    body: ControllerStatementBody::Veto {
                        change: change.digest().unwrap(),
                    },
                    signed_at: at(1),
                },
                &[signer],
            )
            .unwrap(),
        )
    }

    fn replay(
        &self,
        set: &ControllerSet,
        entries: &[(u64, IdentityEvent)],
        suspect: &[(rtk_proto::ControllerKeyId, Timestamp)],
        now: u64,
    ) -> IdentityState {
        self.replay_with(&self.devices, set, entries, suspect, now)
    }

    fn replay_with(
        &self,
        devices: &DeviceSet,
        set: &ControllerSet,
        entries: &[(u64, IdentityEvent)],
        suspect: &[(rtk_proto::ControllerKeyId, Timestamp)],
        now: u64,
    ) -> IdentityState {
        let entries: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, (sequenced_at, event))| JournaledIdentity {
                position: index as u64 + 1,
                sequenced_at: at(*sequenced_at),
                event: event.clone(),
            })
            .collect();
        replay_identity(
            &entries,
            &IdentityContext {
                owner: self.id,
                initial_set: set,
                device_set: devices,
                root: Some(&self.root),
                bindings: &[],
                kt_head_at: at(now),
                kt_max_staleness: DurationMs::from_hours(1),
                windows: &WINDOW.into(),
                suspect,
                recorded: &[],
                verifier: None,
            },
            at(now),
        )
        .unwrap()
    }

    /// The recovery events alone, as decided for a principal with no controller set.
    fn recoveries(
        &self,
        devices: &DeviceSet,
        entries: &[(u64, IdentityEvent)],
        now: u64,
    ) -> Vec<RecoveryState> {
        let entries: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, (sequenced_at, event))| JournaledIdentity {
                position: index as u64 + 1,
                sequenced_at: at(*sequenced_at),
                event: event.clone(),
            })
            .collect();
        replay_recoveries(
            &entries,
            self.id,
            devices,
            Some(&self.root),
            WINDOW,
            at(now),
        )
        .unwrap()
        .into_iter()
        .map(|record| record.state)
        .collect()
    }
}

fn state(state: &IdentityState, statement: &SignedControllerStatement) -> StatementState {
    let digest = statement.digest().unwrap();
    state
        .statements
        .iter()
        .find(|record| record.digest == digest)
        .unwrap()
        .state
        .clone()
}

#[test]
fn the_window_runs_from_the_sequencers_time_never_from_the_signers() {
    let p = Principal::new();
    let set = p.set(2);
    // Signed long before it reached the journal: its own timestamp opens nothing.
    let change = p.change(1, &[&p.controllers[0]], 1);
    let sequenced = 1_000 * HOUR;
    let entries = [(sequenced, IdentityEvent::Statement(change.clone()))];
    let before = p.replay(&set, &entries, &[], sequenced + 71 * HOUR);
    assert!(
        matches!(state(&before, &change), StatementState::Pending(pending)
        if pending.window_ends == at(sequenced + 72 * HOUR))
    );
    assert_eq!(before.controller_set.as_ref(), Some(&set));
    let after = p.replay(&set, &entries, &[], sequenced + 72 * HOUR);
    assert_eq!(
        state(&after, &change),
        StatementState::Applied {
            at: at(sequenced + 72 * HOUR)
        }
    );
    assert_eq!(after.controller_set.as_ref().unwrap().version(), 2);
    assert_eq!(
        after.history.last().unwrap().sequenced_at,
        at(sequenced + 72 * HOUR)
    );
    portable(&p, &set, &entries, sequenced + 73 * HOUR);
    // A journal entry sequenced after the replay's instant is not yet in effect.
    let early = p.replay(&set, &entries, &[], sequenced - 1);
    assert!(early.statements.is_empty());
}

/// PRD §3.9: a deployment may choose another window from 24 hours up. What was sequenced before that
/// keeps the window it was made under, also for whoever reads the journal later.
#[test]
fn a_new_window_counts_only_for_what_is_sequenced_after_it() {
    let p = Principal::new();
    let set = p.set(2);
    let windows = rtk_proto::ObjectionWindows::default()
        .changed_to(DurationMs::from_hours(24), at(100 * HOUR))
        .unwrap();
    assert!(windows.extends(&rtk_proto::ObjectionWindows::default()) && windows.is_valid());
    let later = windows
        .changed_to(DurationMs::from_hours(48), at(500 * HOUR))
        .unwrap();
    assert!(later.extends(&windows) && !windows.extends(&later));
    assert!(!rtk_proto::ObjectionWindows::from(DurationMs::from_hours(23)).is_valid());

    for (sequenced, window) in [(90, 72), (100, 24), (300, 24)] {
        let change = p.change(1, &[&p.controllers[0]], 1);
        let entries = [JournaledIdentity {
            position: 1,
            sequenced_at: at(sequenced * HOUR),
            event: IdentityEvent::Statement(change.clone()),
        }];
        let replay = |now: u64| {
            replay_identity(
                &entries,
                &IdentityContext {
                    owner: p.id,
                    initial_set: &set,
                    device_set: &p.devices,
                    root: Some(&p.root),
                    bindings: &[],
                    kt_head_at: at(now),
                    kt_max_staleness: DurationMs::from_hours(1),
                    windows: &later,
                    suspect: &[],
                    recorded: &[],
                    verifier: None,
                },
                at(now),
            )
            .unwrap()
        };
        let ends = (sequenced + window) * HOUR;
        assert!(matches!(
            state(&replay(ends - 1), &change),
            StatementState::Pending(pending) if pending.window_ends == at(ends)
        ));
        assert_eq!(
            state(&replay(ends), &change),
            StatementState::Applied { at: at(ends) }
        );
    }
}

#[test]
fn changes_vetoing_each_other_deadlock_until_the_authority_reestablishes_the_set() {
    let p = Principal::new();
    let set = p.set(2);
    let thief = p.change(2, &[&p.controllers[0]], 10);
    let holder = p.change(3, &[&p.controllers[1]], 10);
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(thief.clone())),
        (11 * HOUR, IdentityEvent::Statement(holder.clone())),
        (12 * HOUR, p.veto(&thief, &p.controllers[1])),
        (13 * HOUR, p.veto(&holder, &p.controllers[0])),
    ];
    // Mid-window, and after both windows closed, neither change takes effect.
    for now in [20 * HOUR, 200 * HOUR] {
        let contested = p.replay(&set, &entries, &[], now);
        assert_eq!(state(&contested, &thief), StatementState::Deadlocked);
        assert_eq!(state(&contested, &holder), StatementState::Deadlocked);
    }
    let contested = p.replay(&set, &entries, &[], 200 * HOUR);
    assert_eq!(state(&contested, &thief), StatementState::Deadlocked);
    assert_eq!(state(&contested, &holder), StatementState::Deadlocked);
    assert!(contested.contested());
    assert_eq!(
        contested.controller_set.as_ref(),
        Some(&set),
        "neither change takes effect"
    );
    // A fresh proposal made while the set is contested does not take effect either, however
    // long its window runs unvetoed.
    let fresh = p.change(9, &[&p.controllers[1]], 100);
    let mut later = entries.to_vec();
    later.push((100 * HOUR, IdentityEvent::Statement(fresh.clone())));
    let bypass = p.replay(&set, &later, &[], 300 * HOUR);
    assert_eq!(
        state(&bypass, &fresh),
        StatementState::Refused(IdentityError::PolicyDenied)
    );
    assert_eq!(bypass.controller_set.as_ref(), Some(&set));
    assert!(bypass.contested());

    // Only the identity authority's re-identification resolves it, as a re-establishment that
    // itself runs an objection window.
    let reestablished = ControllerSet::new(
        2,
        vec![KeyMaterial::Ed25519(p.controllers[1].verifying_key())],
        1,
        1,
    )
    .unwrap();
    let announcement = Signed::sign(
        RecoveryAnnouncement {
            principal: p.id,
            kind: RecoveryEventKind::ControllerSetReestablished,
            signer: AnnouncementSigner::Authority,
            device: None,
            approving_device: None,
            removed_device: None,
            replacement: None,
            org: Some(p.org),
            controller_set: Some(reestablished.clone()),
            proposed_at: at(20 * HOUR),
        },
        &p.authority,
    )
    .unwrap();
    let mut entries = entries.to_vec();
    entries.push((
        20 * HOUR,
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement: announcement.clone(),
            authority: Some(p.certificate.clone()),
            certificate: None,
            controllers: None,
            code: None,
        }),
    ));
    let open = p.replay(&set, &entries, &[], 21 * HOUR);
    assert!(open.high_risk_withheld_until().is_some());
    assert_eq!(open.controller_set.as_ref(), Some(&set));
    assert!(open.contested());
    let resolved = p.replay(&set, &entries, &[], 20 * HOUR + 72 * HOUR);
    assert_eq!(resolved.controller_set.as_ref(), Some(&reestablished));
    assert!(!resolved.contested());
    portable(&p, &set, &entries, 93 * HOUR);
    // Once re-established, the set changes again in the ordinary way.
    let next = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p.id,
            body: ControllerStatementBody::ControllerChange {
                base_version: 2,
                change: ControllerSetChange::AddKey(KeyMaterial::Ed25519(
                    p.controllers[0].verifying_key(),
                )),
                proposed_at: at(100 * HOUR),
            },
            signed_at: at(100 * HOUR),
        },
        &[&p.controllers[1]],
    )
    .unwrap();
    let mut after = entries.clone();
    after.push((100 * HOUR, IdentityEvent::Statement(next.clone())));
    let changed = p.replay(&set, &after, &[], 200 * HOUR);
    assert!(matches!(
        state(&changed, &next),
        StatementState::Applied { .. }
    ));
    assert_eq!(changed.controller_set.as_ref().unwrap().version(), 3);
    // A re-establishment signed by an authority key the root did not certify is refused.
    let uncertified =
        SigningKey::generate(&mut SeededRng::from_u64(4198), KeyClass::IdentityAuthority);
    let forged = Signed::sign(announcement.statement.clone(), &uncertified).unwrap();
    entries.pop();
    entries.push((
        20 * HOUR,
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement: forged,
            authority: Some(p.certificate.clone()),
            certificate: None,
            controllers: None,
            code: None,
        }),
    ));
    let refused = p.replay(&set, &entries, &[], 20 * HOUR + 72 * HOUR);
    assert!(matches!(
        refused.recoveries[0].state,
        RecoveryState::Refused(_)
    ));
    assert_eq!(refused.controller_set.as_ref(), Some(&set));
}

#[test]
fn only_the_identity_authority_vetoes_a_one_key_sets_change() {
    let p = Principal::new();
    let set = p.set(1);
    let change = p.change(4, &[&p.controllers[0]], 10);
    let device_veto = IdentityEvent::Record(IdentityRecord::DeviceVeto(
        Signed::sign(
            DeviceControllerVeto {
                signer: p.device.verifying_key(),
                principal: p.id,
                change: change.digest().unwrap(),
            },
            &p.device,
        )
        .unwrap(),
    ));
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (11 * HOUR, device_veto),
    ];
    let matured = p.replay(&set, &entries, &[], 100 * HOUR);
    assert!(matches!(
        state(&matured, &change),
        StatementState::Applied { .. }
    ));
    let authority_veto = IdentityEvent::Record(IdentityRecord::AuthorityVeto {
        veto: Signed::sign(
            IdentityAuthorityVeto {
                principal: p.id,
                change: change.digest().unwrap(),
            },
            &p.authority,
        )
        .unwrap(),
        authority: p.certificate.clone(),
    });
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (11 * HOUR, authority_veto),
    ];
    let vetoed = p.replay(&set, &entries, &[], 100 * HOUR);
    assert_eq!(state(&vetoed, &change), StatementState::Vetoed);
    assert_eq!(vetoed.controller_set.as_ref(), Some(&set));
}

/// §4.5, §18.6: what the org said under a root it left since still counts when the journal is read
/// again: its veto stops the change, and the set it manages stays managed.
#[test]
fn a_root_changed_since_takes_back_no_veto() {
    let p = Principal::new();
    let set = p.set(1);
    let change = p.change(4, &[&p.controllers[0]], 10);
    let veto = IdentityEvent::Record(IdentityRecord::AuthorityVeto {
        veto: Signed::sign(
            IdentityAuthorityVeto {
                principal: p.id,
                change: change.digest().unwrap(),
            },
            &p.authority,
        )
        .unwrap(),
        authority: p.certificate.clone(),
    });
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (11 * HOUR, veto),
    ];
    p.keeps_across_roots(11 * HOUR, |p| {
        state(&p.replay(&set, &entries, &[], 100 * HOUR), &change) == StatementState::Vetoed
    });

    let custody = SignedOrgCustody {
        custody: Signed::sign(
            OrgControllerCustody {
                principal: p.id,
                keys: Vec::new(),
                at: at(11 * HOUR),
            },
            &p.authority,
        )
        .unwrap(),
        authority: p.certificate.clone(),
    };
    custody.verify(p.id, &p.rotated().0).unwrap();
}

/// §18.6 A reader starting with only the replacement root must apply the
/// objection in its original window, even if re-signed long after it closed.
#[test]
fn a_new_reader_uses_a_recertified_veto_only_at_its_receipt() {
    let mut p = Principal::new();
    let set = p.set(1);
    let change = p.change(4, &[&p.controllers[0]], 10);
    let record = IdentityRecord::AuthorityVeto {
        veto: Signed::sign(
            IdentityAuthorityVeto {
                principal: p.id,
                change: change.digest().unwrap(),
            },
            &p.authority,
        )
        .unwrap(),
        authority: p.certificate.clone(),
    };
    let original = IdentityEvent::Record(record.clone());
    let mut rng = SeededRng::from_u64(4150);
    let root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    p.root = OrgRoot::new(p.org, root.verifying_key());
    let certificate = IdentityAuthorityKeyCertificate::sign(
        p.org,
        key.verifying_key(),
        at(1),
        at(10_000 * HOUR),
        &root,
    )
    .unwrap();
    let decision = CarriedDecision {
        at: IdentitySequenced {
            principal: p.id,
            position: 2,
            sequenced_at: at(11 * HOUR),
            event: original.to_authority().unwrap().dedup_key().unwrap().0,
        },
        record,
    }
    .reissue(&key, &certificate)
    .unwrap();
    for matches_receipt in [false, true] {
        let mut carried = decision.clone();
        if !matches_receipt {
            carried.at.event[0] ^= 1;
        }
        let entries = [
            JournaledIdentity {
                position: 1,
                sequenced_at: at(10 * HOUR),
                event: IdentityEvent::Statement(change.clone()),
            },
            JournaledIdentity {
                position: 2,
                sequenced_at: at(11 * HOUR),
                event: original.clone(),
            },
            JournaledIdentity {
                position: 3,
                sequenced_at: at(99 * HOUR),
                event: IdentityEvent::Record(IdentityRecord::Recertified {
                    principal: p.id,
                    decision: rtk_codec::to_vec(&carried).unwrap(),
                }),
            },
        ];
        // Decode the handover exactly as a broker reader would, under
        // the bounded identity-record codec.
        let wire = entries[2].event.to_authority().unwrap();
        assert_eq!(
            IdentityEvent::from_authority(&wire).unwrap().as_ref(),
            Some(&entries[2].event)
        );
        let current = recertified(&entries, p.id, |cert, time| {
            p.root.vouched(cert, time).is_ok()
        });
        let replay = p.replay(
            &set,
            &[
                (10 * HOUR, current[0].event.clone()),
                (11 * HOUR, current[1].event.clone()),
            ],
            &[],
            100 * HOUR,
        );
        assert_eq!(
            state(&replay, &change) == StatementState::Vetoed,
            matches_receipt
        );
    }
}

/// §4.6, §18.6: a principal the org re-issued has ended, and a set it re-established is in force,
/// whatever root the org has when the journal is read again.
#[test]
fn a_root_changed_since_takes_back_no_announcement_of_the_authority() {
    let p = Principal::new();
    let announced = |kind, controller_set| {
        let announcement = RecoveryAnnouncement {
            principal: p.id,
            kind,
            signer: AnnouncementSigner::Authority,
            device: None,
            approving_device: None,
            removed_device: None,
            replacement: None,
            org: Some(p.org),
            controller_set,
            proposed_at: at(20 * HOUR),
        };
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement: Signed::sign(announcement, &p.authority).unwrap(),
            authority: Some(p.certificate.clone()),
            certificate: None,
            controllers: None,
            code: None,
        })
    };
    // Named with no device, this is what ends the principal.
    let reissued = [(
        20 * HOUR,
        announced(RecoveryEventKind::IdentityReissued, None),
    )];
    p.keeps_across_roots(20 * HOUR, |p| {
        p.recoveries(&p.devices, &reissued, 100 * HOUR)
            == [RecoveryState::Applied { at: at(92 * HOUR) }]
    });

    let set = p.set(2);
    let thief = p.change(2, &[&p.controllers[0]], 10);
    let holder = p.change(3, &[&p.controllers[1]], 10);
    let again = ControllerSet::new(
        2,
        vec![KeyMaterial::Ed25519(p.controllers[1].verifying_key())],
        1,
        1,
    )
    .unwrap();
    let contested = [
        (10 * HOUR, IdentityEvent::Statement(thief.clone())),
        (11 * HOUR, IdentityEvent::Statement(holder.clone())),
        (12 * HOUR, p.veto(&thief, &p.controllers[1])),
        (13 * HOUR, p.veto(&holder, &p.controllers[0])),
        (
            20 * HOUR,
            announced(
                RecoveryEventKind::ControllerSetReestablished,
                Some(again.clone()),
            ),
        ),
    ];
    p.keeps_across_roots(20 * HOUR, |p| {
        let read = p.replay(&set, &contested, &[], 100 * HOUR);
        read.controller_set.as_ref() == Some(&again) && !read.contested()
    });
}

#[test]
fn a_device_or_the_recovery_signer_vetoes_within_the_window_only() {
    let p = Principal::new();
    let set = p.set(2);
    let change = p.change(5, &[&p.controllers[0]], 10);
    let recovery_veto = |sequenced_at| {
        (
            sequenced_at,
            IdentityEvent::Record(IdentityRecord::RecoveryVeto(
                Signed::sign(
                    RecoveryControllerVeto {
                        role: None,
                        principal: p.id,
                        change: change.digest().unwrap(),
                    },
                    &p.recovery,
                )
                .unwrap(),
            )),
        )
    };
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        recovery_veto(50 * HOUR),
    ];
    assert_eq!(
        state(&p.replay(&set, &entries, &[], 100 * HOUR), &change),
        StatementState::Vetoed
    );
    // A veto sequenced after the window closed comes too late.
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        recovery_veto(83 * HOUR),
    ];
    let late = p.replay(&set, &entries, &[], 100 * HOUR);
    assert!(matches!(
        state(&late, &change),
        StatementState::Applied { .. }
    ));
    // A veto signed by a device key that is not in the principal's device set stops nothing.
    let stranger = SigningKey::generate(&mut SeededRng::from_u64(4199), KeyClass::Device);
    let forged = IdentityEvent::Record(IdentityRecord::DeviceVeto(
        Signed::sign(
            DeviceControllerVeto {
                signer: stranger.verifying_key(),
                principal: p.id,
                change: change.digest().unwrap(),
            },
            &stranger,
        )
        .unwrap(),
    ));
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (11 * HOUR, forged),
    ];
    assert!(matches!(
        state(&p.replay(&set, &entries, &[], 100 * HOUR), &change),
        StatementState::Applied { .. }
    ));
}

#[test]
fn statements_a_key_signed_inside_its_compromise_range_are_suspect() {
    let p = Principal::new();
    let set = p.set(2);
    let key = KeyMaterial::Ed25519(p.controllers[0].verifying_key())
        .id()
        .unwrap();
    let before = p.change(6, &[&p.controllers[0], &p.controllers[1]], 10);
    let after = p.change(7, &[&p.controllers[0], &p.controllers[1]], 30);
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(before.clone())),
        (30 * HOUR, IdentityEvent::Statement(after.clone())),
    ];
    let state_now = p.replay(&set, &entries, &[(key, at(20 * HOUR))], 40 * HOUR);
    assert!(matches!(
        state(&state_now, &before),
        StatementState::Applied { .. }
    ));
    assert_eq!(state(&state_now, &after), StatementState::Suspect);
    // The suspect change has no effect: the set stays at its last version before the range.
    assert_eq!(state_now.controller_set.as_ref().unwrap().version(), 2);
    assert_eq!(state_now.history.len(), 2);
}

#[test]
fn another_principals_entries_are_refused() {
    let p = Principal::new();
    let set = p.set(2);
    let mut foreign = p.change(8, &[&p.controllers[0], &p.controllers[1]], 10);
    foreign.statement.principal = PrincipalId::from_bytes([99; 16]);
    let replayed = p.replay(
        &set,
        &[(10 * HOUR, IdentityEvent::Statement(foreign.clone()))],
        &[],
        20 * HOUR,
    );
    assert!(matches!(
        state(&replayed, &foreign),
        StatementState::Refused(_)
    ));
    assert_eq!(replayed.controller_set.as_ref(), Some(&set));
}

#[test]
fn a_replacement_applies_after_an_unvetoed_window_and_never_after_a_veto() {
    let p = Principal::new();
    let set = p.set(2);
    // The surviving device approves a replacement and announces it (§4.6, first loss case).
    let replacement = SigningKey::generate(&mut SeededRng::from_u64(4150), KeyClass::Device);
    let replacement_id = DeviceId::from_bytes([44; 16]);
    let surviving = DeviceId::from_bytes([43; 16]);
    let mut devices = p.devices.clone();
    let issued = Signed::sign(
        DeviceCertificate {
            principal: p.id,
            device: replacement_id,
            device_key: replacement.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(surviving),
            issued_at: at(2),
        },
        &p.device,
    )
    .unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&issued, &replacement).unwrap();
    devices
        .admit_certificate(issued, &p.device.verifying_key(), &evidence, at(3))
        .unwrap();
    let announcement = Signed::sign(
        RecoveryAnnouncement {
            principal: p.id,
            kind: RecoveryEventKind::NewDevice,
            signer: AnnouncementSigner::Device(surviving),
            device: Some(replacement_id),
            approving_device: Some(surviving),
            removed_device: None,
            replacement: None,
            org: Some(p.org),
            controller_set: None,
            proposed_at: at(5 * HOUR),
        },
        &p.device,
    )
    .unwrap();
    let event = IdentityEvent::Record(IdentityRecord::Recovery {
        announcement,
        authority: None,
        certificate: None,
        controllers: None,
        code: None,
    });
    let entries = [(10 * HOUR, event.clone())];
    let open = p.replay_with(&devices, &set, &entries, &[], 11 * HOUR);
    assert_eq!(
        open.recoveries[0].state,
        RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }
    );
    assert_eq!(open.high_risk_withheld_until(), Some(at(82 * HOUR)));
    let applied = p.replay_with(&devices, &set, &entries, &[], 82 * HOUR);
    assert_eq!(
        applied.recoveries[0].state,
        RecoveryState::Applied { at: at(82 * HOUR) }
    );
    assert_eq!(applied.high_risk_withheld_until(), None);
    // A principal without a controller set has its recovery windows decided the same way.
    assert_eq!(
        p.recoveries(&devices, &entries, 11 * HOUR),
        vec![RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }]
    );
    assert_eq!(
        p.recoveries(&devices, &entries, 82 * HOUR),
        vec![RecoveryState::Applied { at: at(82 * HOUR) }]
    );
    // The approving device rotating its key later (§4.5) leaves the announcement its previous
    // key signed standing: the window stays open, and so does the withholding.
    let mut rotated = devices.clone();
    rotated
        .apply_device_key_rotation(
            rtk_identity::DeviceKeyRotation::sign(
                p.id,
                surviving,
                &p.device,
                &SigningKey::generate(&mut SeededRng::from_u64(4151), KeyClass::Device),
                at(20 * HOUR),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        p.replay_with(&rotated, &set, &entries, &[], 21 * HOUR)
            .recoveries[0]
            .state,
        RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }
    );
    assert_eq!(
        p.recoveries(&rotated, &entries, 21 * HOUR),
        vec![RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }]
    );
    // A rotation journaled after the announcement takes effect where the journal sequenced it,
    // whatever earlier time its signer put in it (§4.11): the announcement the previous key
    // signed stands, and so do the window and the withholding.
    let backdated = rtk_identity::DeviceKeyRotation::sign(
        p.id,
        surviving,
        &p.device,
        &SigningKey::generate(&mut SeededRng::from_u64(4152), KeyClass::Device),
        at(9 * HOUR),
    )
    .unwrap();
    let mut rotated = devices.clone();
    rotated
        .apply_device_key_rotation(backdated.clone())
        .unwrap();
    let journaled = [
        (10 * HOUR, event.clone()),
        (
            11 * HOUR,
            IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
                principal: p.id,
                rotation: backdated,
            })),
        ),
    ];
    let state = p.replay_with(&rotated, &set, &journaled, &[], 21 * HOUR);
    assert_eq!(
        state.recoveries[0].state,
        RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }
    );
    assert_eq!(state.high_risk_withheld_until(), Some(at(82 * HOUR)));
    assert_eq!(
        p.recoveries(&rotated, &journaled, 21 * HOUR),
        vec![RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }]
    );
    // A rotation journaled before an announcement is in force for it: the new key signs it.
    let next = SigningKey::generate(&mut SeededRng::from_u64(4153), KeyClass::Device);
    let earlier =
        rtk_identity::DeviceKeyRotation::sign(p.id, surviving, &p.device, &next, at(8 * HOUR))
            .unwrap();
    let mut rotated = devices.clone();
    rotated.apply_device_key_rotation(earlier.clone()).unwrap();
    let signed_by = |key: &SigningKey| {
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement: Signed::sign(
                RecoveryAnnouncement {
                    principal: p.id,
                    kind: RecoveryEventKind::NewDevice,
                    signer: AnnouncementSigner::Device(surviving),
                    device: Some(replacement_id),
                    approving_device: Some(surviving),
                    removed_device: None,
                    replacement: None,
                    org: Some(p.org),
                    controller_set: None,
                    proposed_at: at(9 * HOUR),
                },
                key,
            )
            .unwrap(),
            authority: None,
            certificate: None,
            controllers: None,
            code: None,
        })
    };
    let rotation = IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
        principal: p.id,
        rotation: earlier,
    }));
    let after = [(9 * HOUR, rotation.clone()), (10 * HOUR, signed_by(&next))];
    assert_eq!(
        p.recoveries(&rotated, &after, 11 * HOUR),
        vec![RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }]
    );
    let stale = [(9 * HOUR, rotation), (10 * HOUR, signed_by(&p.device))];
    assert!(matches!(
        p.recoveries(&rotated, &stale, 11 * HOUR).as_slice(),
        [RecoveryState::Refused(IdentityError::SignatureInvalid)]
    ));

    // The surviving device vetoes it inside the window: it never applies.
    let digest = open.recoveries[0].event.as_ref().unwrap().digest().unwrap();
    let veto = IdentityEvent::Record(IdentityRecord::DeviceVeto(
        Signed::sign(
            DeviceControllerVeto {
                signer: p.device.verifying_key(),
                principal: p.id,
                change: digest,
            },
            &p.device,
        )
        .unwrap(),
    ));
    let entries = [(10 * HOUR, event), (20 * HOUR, veto)];
    let vetoed = p.replay_with(&devices, &set, &entries, &[], 200 * HOUR);
    assert_eq!(vetoed.recoveries[0].state, RecoveryState::Vetoed);
    assert_eq!(
        p.recoveries(&devices, &entries, 200 * HOUR),
        vec![RecoveryState::Vetoed]
    );
    assert_eq!(
        vetoed.vetoed_recovery_devices().collect::<Vec<_>>(),
        vec![replacement_id]
    );
}

/// Lifecycle changes sequenced in the same instant as what they bear on are decided by journal
/// position (§4.11): a key rotation, a removal and a recovery-signer rotation are in force for
/// what the journal holds after them, and for nothing before them, in either order.
#[test]
fn journal_position_decides_lifecycle_changes_sequenced_in_the_same_instant() {
    let p = Principal::new();
    let set = p.set(2);
    let surviving = DeviceId::from_bytes([43; 16]);
    let replacement = SigningKey::generate(&mut SeededRng::from_u64(4195), KeyClass::Device);
    let replacement_id = DeviceId::from_bytes([46; 16]);
    let mut devices = p.devices.clone();
    let issued = Signed::sign(
        DeviceCertificate {
            principal: p.id,
            device: replacement_id,
            device_key: replacement.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(surviving),
            issued_at: at(2),
        },
        &p.device,
    )
    .unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&issued, &replacement).unwrap();
    devices
        .admit_certificate(issued, &p.device.verifying_key(), &evidence, at(3))
        .unwrap();
    let announced_by = |key: &SigningKey| {
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement: Signed::sign(
                RecoveryAnnouncement {
                    principal: p.id,
                    kind: RecoveryEventKind::NewDevice,
                    signer: AnnouncementSigner::Device(surviving),
                    device: Some(replacement_id),
                    approving_device: Some(surviving),
                    removed_device: None,
                    replacement: None,
                    org: Some(p.org),
                    controller_set: None,
                    proposed_at: at(9 * HOUR),
                },
                key,
            )
            .unwrap(),
            authority: None,
            certificate: None,
            controllers: None,
            code: None,
        })
    };
    // The approving device rotates its key in the same instant as the announcement.
    let next = SigningKey::generate(&mut SeededRng::from_u64(4196), KeyClass::Device);
    let rotation =
        rtk_identity::DeviceKeyRotation::sign(p.id, surviving, &p.device, &next, at(10 * HOUR))
            .unwrap();
    let mut rotated = devices.clone();
    rotated.apply_device_key_rotation(rotation.clone()).unwrap();
    let rotated_event =
        IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
            principal: p.id,
            rotation,
        }));
    let open = RecoveryState::WindowOpen {
        until: at(82 * HOUR),
    };
    let rotation_first = [
        (10 * HOUR, rotated_event.clone()),
        (10 * HOUR, announced_by(&next)),
    ];
    let announcement_first = [
        (10 * HOUR, announced_by(&p.device)),
        (10 * HOUR, rotated_event.clone()),
    ];
    for entries in [&rotation_first, &announcement_first] {
        assert_eq!(
            p.replay_with(&rotated, &set, entries, &[], 11 * HOUR)
                .recoveries[0]
                .state,
            open
        );
        assert_eq!(
            p.recoveries(&rotated, entries, 11 * HOUR),
            vec![open.clone()]
        );
    }
    // The key the rotation replaced signs nothing after it.
    assert!(matches!(
        p.recoveries(
            &rotated,
            &[
                (10 * HOUR, rotated_event),
                (10 * HOUR, announced_by(&p.device))
            ],
            11 * HOUR
        )
        .as_slice(),
        [RecoveryState::Refused(IdentityError::SignatureInvalid)]
    ));

    // A second device is removed in the same instant as its veto of a one-key change.
    let change = p.change(20, &[&p.controllers[0]], 10);
    let digest = change.digest().unwrap();
    let mut devices = p.devices.clone();
    let (second, second_key) = second_device(&p, &mut devices);
    let removal = Signed::sign(
        DeviceSetRemoval {
            ground: None,
            principal: p.id,
            device: second,
            removed_at: at(11 * HOUR),
        },
        &p.device,
    )
    .unwrap();
    let mut removed = devices.clone();
    removed
        .remove(removal.clone(), &p.device.verifying_key())
        .unwrap();
    let removed_event =
        IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal,
            signer: p.device.verifying_key(),
        }));
    let device_veto = IdentityEvent::Record(IdentityRecord::DeviceVeto(
        Signed::sign(
            DeviceControllerVeto {
                signer: second_key.verifying_key(),
                principal: p.id,
                change: digest,
            },
            &second_key,
        )
        .unwrap(),
    ));
    let proposed = (10 * HOUR, IdentityEvent::Statement(change.clone()));
    assert_eq!(
        state(
            &p.replay_with(
                &removed,
                &set,
                &[
                    proposed.clone(),
                    (11 * HOUR, device_veto.clone()),
                    (11 * HOUR, removed_event.clone())
                ],
                &[],
                200 * HOUR
            ),
            &change
        ),
        StatementState::Vetoed
    );
    assert!(matches!(
        state(
            &p.replay_with(
                &removed,
                &set,
                &[
                    proposed.clone(),
                    (11 * HOUR, removed_event),
                    (11 * HOUR, device_veto)
                ],
                &[],
                200 * HOUR
            ),
            &change
        ),
        StatementState::Applied { .. }
    ));

    // The recovery signer is rotated in the same instant as a veto.
    let fresh = SigningKey::generate(&mut SeededRng::from_u64(4197), KeyClass::RecoverySigner);
    let recovery_rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: p.id,
        new_key: fresh.verifying_key(),
        rotated_at: at(11 * HOUR),
        old_key: None,
    };
    let signed_rotation = Signed::sign(recovery_rotation.clone(), &p.recovery).unwrap();
    let device_signature = p
        .device
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &recovery_rotation)
        .unwrap();
    let mut recovered = p.devices.clone();
    recovered
        .rotate_recovery_key(
            signed_rotation.clone(),
            device_signature,
            &p.device.verifying_key(),
        )
        .unwrap();
    let recovery_rotated = IdentityEvent::Record(IdentityRecord::DeviceSet(
        DeviceSetChange::RecoveryRotated {
            rotation: signed_rotation,
            device_signature,
            signer: p.device.verifying_key(),
        },
    ));
    let recovery_veto = |key: &SigningKey| {
        IdentityEvent::Record(IdentityRecord::RecoveryVeto(
            Signed::sign(
                RecoveryControllerVeto {
                    role: None,
                    principal: p.id,
                    change: digest,
                },
                key,
            )
            .unwrap(),
        ))
    };
    let decided = |entries: &[(u64, IdentityEvent)]| {
        state(
            &p.replay_with(&recovered, &set, entries, &[], 200 * HOUR),
            &change,
        )
    };
    // The signer in force where each veto is journaled vetoes; the other does not.
    assert_eq!(
        decided(&[
            proposed.clone(),
            (11 * HOUR, recovery_veto(&p.recovery)),
            (11 * HOUR, recovery_rotated.clone())
        ]),
        StatementState::Vetoed
    );
    assert_eq!(
        decided(&[
            proposed.clone(),
            (11 * HOUR, recovery_rotated.clone()),
            (11 * HOUR, recovery_veto(&fresh))
        ]),
        StatementState::Vetoed
    );
    assert!(matches!(
        decided(&[
            proposed,
            (11 * HOUR, recovery_rotated),
            (11 * HOUR, recovery_veto(&p.recovery))
        ]),
        StatementState::Applied { .. }
    ));
}

/// A second device of the principal, admitted by its first device.
fn second_device(p: &Principal, devices: &mut DeviceSet) -> (DeviceId, SigningKey) {
    let key = SigningKey::generate(&mut SeededRng::from_u64(4160), KeyClass::Device);
    let id = DeviceId::from_bytes([45; 16]);
    let issued = Signed::sign(
        DeviceCertificate {
            principal: p.id,
            device: id,
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(DeviceId::from_bytes([43; 16])),
            issued_at: at(2),
        },
        &p.device,
    )
    .unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&issued, &key).unwrap();
    devices
        .admit_certificate(issued, &p.device.verifying_key(), &evidence, at(3))
        .unwrap();
    (id, key)
}

#[test]
fn a_veto_stands_after_its_device_is_removed_or_the_recovery_signer_rotates() {
    let p = Principal::new();
    let set = p.set(2);
    let change = p.change(10, &[&p.controllers[0]], 10);
    let digest = change.digest().unwrap();

    // The second device vetoes at hour 11; at hour 13 the first device removes it.
    let mut devices = p.devices.clone();
    let (second, second_key) = second_device(&p, &mut devices);
    let device_veto = IdentityEvent::Record(IdentityRecord::DeviceVeto(
        Signed::sign(
            DeviceControllerVeto {
                signer: second_key.verifying_key(),
                principal: p.id,
                change: digest,
            },
            &second_key,
        )
        .unwrap(),
    ));
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (11 * HOUR, device_veto.clone()),
    ];
    assert_eq!(
        state(
            &p.replay_with(&devices, &set, &entries, &[], 100 * HOUR),
            &change
        ),
        StatementState::Vetoed
    );
    let removal = |removed_at: u64| {
        Signed::sign(
            DeviceSetRemoval {
                ground: None,
                principal: p.id,
                device: second,
                removed_at: at(removed_at),
            },
            &p.device,
        )
        .unwrap()
    };
    let removed = |removal: &Signed<DeviceSetRemoval>| {
        let mut devices = devices.clone();
        devices
            .remove(removal.clone(), &p.device.verifying_key())
            .unwrap();
        devices
    };
    let journaled = |removal: &Signed<DeviceSetRemoval>| {
        IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal: removal.clone(),
            signer: p.device.verifying_key(),
        }))
    };
    let later = removal(13 * HOUR);
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (11 * HOUR, device_veto.clone()),
        (13 * HOUR, journaled(&later)),
    ];
    for now in [20 * HOUR, 200 * HOUR] {
        assert_eq!(
            state(
                &p.replay_with(&removed(&later), &set, &entries, &[], now),
                &change
            ),
            StatementState::Vetoed
        );
    }
    // A removal journaled after the veto takes effect where the journal sequenced it, whatever
    // earlier time its signer put in it (§4.11): the veto stands.
    let backdated = removal(10 * HOUR + 1);
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (11 * HOUR, device_veto),
        (13 * HOUR, journaled(&backdated)),
    ];
    assert_eq!(
        state(
            &p.replay_with(&removed(&backdated), &set, &entries, &[], 200 * HOUR),
            &change
        ),
        StatementState::Vetoed
    );
    // A device removed before it vetoed stops nothing.
    let entries = [
        (10 * HOUR, IdentityEvent::Statement(change.clone())),
        (13 * HOUR, journaled(&later)),
        (
            14 * HOUR,
            IdentityEvent::Record(IdentityRecord::DeviceVeto(
                Signed::sign(
                    DeviceControllerVeto {
                        signer: second_key.verifying_key(),
                        principal: p.id,
                        change: digest,
                    },
                    &second_key,
                )
                .unwrap(),
            )),
        ),
    ];
    assert!(matches!(
        state(
            &p.replay_with(&removed(&later), &set, &entries, &[], 200 * HOUR),
            &change
        ),
        StatementState::Applied { .. }
    ));

    // The recovery signer vetoes at hour 11.
    let devices = p.devices.clone();
    let recovery_veto = IdentityEvent::Record(IdentityRecord::RecoveryVeto(
        Signed::sign(
            RecoveryControllerVeto {
                role: None,
                principal: p.id,
                change: digest,
            },
            &p.recovery,
        )
        .unwrap(),
    ));
    let next = SigningKey::generate(&mut SeededRng::from_u64(4161), KeyClass::RecoverySigner);
    // Rotated at hour 13, or rotated with a claimed time before the veto, journaled at hour 13
    // either way: the veto the previous signer made stands (§4.11).
    for rotated_at in [13 * HOUR, 10 * HOUR + 1] {
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: p.id,
            new_key: next.verifying_key(),
            rotated_at: at(rotated_at),
            old_key: None,
        };
        let signed = Signed::sign(rotation.clone(), &p.recovery).unwrap();
        let device_signature = p
            .device
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap();
        let mut devices = devices.clone();
        devices
            .rotate_recovery_key(signed.clone(), device_signature, &p.device.verifying_key())
            .unwrap();
        let entries = [
            (10 * HOUR, IdentityEvent::Statement(change.clone())),
            (11 * HOUR, recovery_veto.clone()),
            (
                13 * HOUR,
                IdentityEvent::Record(IdentityRecord::DeviceSet(
                    DeviceSetChange::RecoveryRotated {
                        rotation: signed,
                        device_signature,
                        signer: p.device.verifying_key(),
                    },
                )),
            ),
        ];
        for now in [20 * HOUR, 200 * HOUR] {
            assert_eq!(
                state(&p.replay_with(&devices, &set, &entries, &[], now), &change),
                StatementState::Vetoed
            );
        }
    }
}

#[test]
fn a_change_signed_through_a_live_binding_keeps_its_effect_after_the_binding_ends() {
    let p = Principal::new();
    let external = SigningKey::generate(&mut SeededRng::from_u64(4170), KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(p.controllers[0].verifying_key()),
            key.clone(),
        ],
        1,
        2,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p.id,
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: at(1),
                expiry: at(100 * HOUR),
                status_sources: vec![],
            }),
        },
        &[&p.controllers[0], &p.controllers[1]],
    )
    .unwrap();
    let binding = ExternalRoleBinding::new_verified_ed25519(
        p.id,
        BindingRole::Controller,
        IdentityAttestation::sign_ed25519(
            p.id,
            key.clone(),
            at(1),
            at(100 * HOUR),
            &p.controllers[0],
            &external,
            None,
        )
        .unwrap(),
        // The two native keys put the binding in force at once (F1).
        &ControllerSet::new(
            1,
            vec![
                KeyMaterial::Ed25519(p.controllers[0].verifying_key()),
                KeyMaterial::Ed25519(p.controllers[1].verifying_key()),
            ],
            1,
            2,
        )
        .unwrap(),
        &[],
        &authorization,
        &external.verifying_key(),
        at(2),
        None,
        at(2),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    // The external key alone proposes a change at hour 10; its window ends unvetoed at 82.
    let change = p.change(11, &[&external], 10);
    let entries = [(10 * HOUR, IdentityEvent::Statement(change.clone()))];
    let replay = |bindings: &[ExternalRoleBinding], now: u64| {
        let entries: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, (sequenced_at, event))| JournaledIdentity {
                position: index as u64 + 1,
                sequenced_at: at(*sequenced_at),
                event: event.clone(),
            })
            .collect();
        replay_identity(
            &entries,
            &IdentityContext {
                owner: p.id,
                initial_set: &set,
                device_set: &p.devices,
                root: Some(&p.root),
                bindings,
                kt_head_at: at(now),
                kt_max_staleness: DurationMs::from_hours(1),
                windows: &WINDOW.into(),
                suspect: &[],
                recorded: &[],
                verifier: None,
            },
            at(now),
        )
        .unwrap()
    };
    let applied = replay(std::slice::from_ref(&binding), 90 * HOUR);
    assert!(matches!(
        state(&applied, &change),
        StatementState::Applied { .. }
    ));
    assert_eq!(applied.controller_set.as_ref().unwrap().version(), 2);
    // After the binding's ordinary expiry, and after an ordinary revocation, the change it
    // signed while live stands.
    let expired = replay(std::slice::from_ref(&binding), 200 * HOUR);
    assert_eq!(expired.controller_set.as_ref().unwrap().version(), 2);
    let mut revoked = binding.clone();
    revoked
        .record_journaled_revocation(
            &binding.revocation_statement(None).unwrap(),
            JournalPoint::first_at(at(95 * HOUR)),
        )
        .unwrap();
    let after_revocation = replay(&[revoked], 200 * HOUR);
    assert!(matches!(
        state(&after_revocation, &change),
        StatementState::Applied { .. }
    ));
    assert_eq!(
        after_revocation.controller_set.as_ref().unwrap().version(),
        2
    );
    // A statement it signs after the revocation is refused.
    let late = p.change(12, &[&external], 96);
    let mut revoked = binding.clone();
    revoked
        .record_journaled_revocation(
            &binding.revocation_statement(None).unwrap(),
            JournalPoint::first_at(at(95 * HOUR)),
        )
        .unwrap();
    let entries = [(96 * HOUR, IdentityEvent::Statement(late.clone()))];
    let replayed = replay_identity(
        &[JournaledIdentity {
            position: 1,
            sequenced_at: at(entries[0].0),
            event: entries[0].1.clone(),
        }],
        &IdentityContext {
            owner: p.id,
            initial_set: &set,
            device_set: &p.devices,
            root: Some(&p.root),
            bindings: &[revoked],
            kt_head_at: at(200 * HOUR),
            kt_max_staleness: DurationMs::from_hours(1),
            windows: &WINDOW.into(),
            suspect: &[],
            recorded: &[],
            verifier: None,
        },
        at(200 * HOUR),
    )
    .unwrap();
    assert!(matches!(
        state(&replayed, &late),
        StatementState::Refused(_)
    ));
}

#[test]
fn a_journaled_binding_revocation_takes_effect_only_with_its_proof_at_its_position() {
    let p = Principal::new();
    let external = SigningKey::generate(&mut SeededRng::from_u64(4180), KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let natives = p.set(2);
    let both = [&p.controllers[0], &p.controllers[1]];
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p.id,
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: at(1),
                expiry: at(100 * HOUR),
                status_sources: vec![],
            }),
        },
        &both,
    )
    .unwrap();
    let binding = ExternalRoleBinding::new_verified_ed25519(
        p.id,
        BindingRole::Controller,
        IdentityAttestation::sign_ed25519(
            p.id,
            key.clone(),
            at(1),
            at(100 * HOUR),
            &p.controllers[0],
            &external,
            None,
        )
        .unwrap(),
        &natives,
        &[],
        &authorization,
        &external.verifying_key(),
        at(2),
        None,
        at(2),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    let revocation = binding.revocation_statement(Some(at(5 * HOUR))).unwrap();
    let decide = |devices: &DeviceSet,
                  bindings: &[ExternalRoleBinding],
                  entries: &[(u64, IdentityEvent)]| {
        let entries: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, (sequenced_at, event))| JournaledIdentity {
                position: index as u64 + 1,
                sequenced_at: at(*sequenced_at),
                event: event.clone(),
            })
            .collect();
        replay_identity(
            &entries,
            &IdentityContext {
                owner: p.id,
                initial_set: &natives,
                device_set: devices,
                root: Some(&p.root),
                bindings,
                kt_head_at: at(20 * HOUR),
                kt_max_staleness: DurationMs::from_hours(1),
                windows: &WINDOW.into(),
                suspect: &[],
                recorded: &[],
                verifier: None,
            },
            at(20 * HOUR),
        )
        .unwrap()
        .revocations
        .into_iter()
        .map(|record| record.state)
        .collect::<Vec<_>>()
    };
    let revoked = |proof: BindingRevocationProof, revocation: &BindingRevocation| {
        IdentityEvent::Record(IdentityRecord::BindingRevocation {
            proof,
            revocation: revocation.clone(),
        })
    };
    let by_controllers = |signers: &[&SigningKey]| BindingRevocationProof::Controllers {
        statement: revocation.clone(),
        signatures: signers
            .iter()
            .map(|key| {
                (
                    KeyMaterial::Ed25519(key.verifying_key()).id().unwrap(),
                    rtk_proto::ControllerSignature::Ed25519(
                        key.sign(BINDING_REVOCATION, &revocation).unwrap(),
                    ),
                )
            })
            .collect(),
    };
    let held = std::slice::from_ref(&binding);

    // The controller set in force signs it at its change threshold: it revokes the binding.
    assert_eq!(
        decide(
            &p.devices,
            held,
            &[(10 * HOUR, revoked(by_controllers(&both), &revocation))]
        ),
        vec![RevocationState::Authorized]
    );
    // Its journal receipt alone, or one key below the threshold, authorizes nothing.
    for signers in [&both[..0], &both[..1]] {
        assert_eq!(
            decide(
                &p.devices,
                held,
                &[(10 * HOUR, revoked(by_controllers(signers), &revocation))]
            ),
            vec![RevocationState::Refused(IdentityError::PolicyDenied)]
        );
    }
    // A revocation declaring an earlier compromise than its proof covers is refused.
    let earlier = BindingRevocation {
        compromised_since: Some(at(HOUR)),
        ..revocation.clone()
    };
    assert_eq!(
        decide(
            &p.devices,
            held,
            &[(10 * HOUR, revoked(by_controllers(&both), &earlier))]
        ),
        vec![RevocationState::Refused(IdentityError::PolicyDenied)]
    );
    // A binding not held here is decided once it is.
    assert_eq!(
        decide(
            &p.devices,
            &[],
            &[(10 * HOUR, revoked(by_controllers(&both), &revocation))]
        ),
        vec![RevocationState::Unbound]
    );

    // A device and the recovery signer, as the device set stood at the revocation's position.
    let mut devices = p.devices.clone();
    let (second, second_key) = second_device(&p, &mut devices);
    let by_device = BindingRevocationProof::DeviceAndRecovery {
        statement: revocation.clone(),
        device_signature: second_key
            .sign(DEVICE_BINDING_REVOCATION, &revocation)
            .unwrap(),
        recovery_signature: p
            .recovery
            .sign(RECOVERY_BINDING_REVOCATION, &revocation)
            .unwrap(),
    };
    assert_eq!(
        decide(
            &devices,
            held,
            &[(10 * HOUR, revoked(by_device.clone(), &revocation))]
        ),
        vec![RevocationState::Authorized]
    );
    let removal = Signed::sign(
        DeviceSetRemoval {
            ground: None,
            principal: p.id,
            device: second,
            removed_at: at(4 * HOUR),
        },
        &p.device,
    )
    .unwrap();
    let mut removed = devices.clone();
    removed
        .remove(removal.clone(), &p.device.verifying_key())
        .unwrap();
    let journaled = IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal,
        signer: p.device.verifying_key(),
    }));
    // Removed before it: its signature counts for nothing. Removed after it, whatever time the
    // removal claims: it stands. Journal position decides, also between entries sequenced in
    // the same instant.
    for (removed_at, revoked_at) in [(9, 10), (10, 10)] {
        assert_eq!(
            decide(
                &removed,
                held,
                &[
                    (removed_at * HOUR, journaled.clone()),
                    (revoked_at * HOUR, revoked(by_device.clone(), &revocation))
                ]
            ),
            vec![RevocationState::Refused(IdentityError::SignatureInvalid)]
        );
    }
    for (revoked_at, removed_at) in [(10, 11), (10, 10)] {
        assert_eq!(
            decide(
                &removed,
                held,
                &[
                    (revoked_at * HOUR, revoked(by_device.clone(), &revocation)),
                    (removed_at * HOUR, journaled.clone())
                ]
            ),
            vec![RevocationState::Authorized]
        );
    }
}

/// A role binding for `key`, authorized by both of the principal's native controllers.
fn bound(p: &Principal, external: &SigningKey) -> ExternalRoleBinding {
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let both = [&p.controllers[0], &p.controllers[1]];
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p.id,
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: at(1),
                expiry: at(100 * HOUR),
                status_sources: vec![],
            }),
        },
        &both,
    )
    .unwrap();
    ExternalRoleBinding::new_verified_ed25519(
        p.id,
        BindingRole::Controller,
        IdentityAttestation::sign_ed25519(
            p.id,
            key,
            at(1),
            at(100 * HOUR),
            &p.controllers[0],
            external,
            None,
        )
        .unwrap(),
        &p.set(2),
        &[],
        &authorization,
        &external.verifying_key(),
        at(2),
        None,
        at(2),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap()
}

#[test]
fn a_revocation_takes_effect_before_the_next_entry_of_the_journal_is_decided() {
    let p = Principal::new();
    // Two bound external keys; the first is also a controller, in a set whose change threshold
    // is two of three.
    let first = SigningKey::generate(&mut SeededRng::from_u64(4190), KeyClass::Controller);
    let second = SigningKey::generate(&mut SeededRng::from_u64(4191), KeyClass::Controller);
    let first_binding = bound(&p, &first);
    let second_binding = bound(&p, &second);
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(p.controllers[0].verifying_key()),
            KeyMaterial::Ed25519(p.controllers[1].verifying_key()),
            KeyMaterial::ExternalEd25519(first.verifying_key()),
        ],
        1,
        2,
    )
    .unwrap();
    let revoke = |binding: &ExternalRoleBinding, signers: &[(&SigningKey, bool)]| {
        let revocation = binding.revocation_statement(None).unwrap();
        IdentityEvent::Record(IdentityRecord::BindingRevocation {
            proof: BindingRevocationProof::Controllers {
                statement: revocation.clone(),
                signatures: signers
                    .iter()
                    .map(|(key, external)| {
                        let material = if *external {
                            KeyMaterial::ExternalEd25519(key.verifying_key())
                        } else {
                            KeyMaterial::Ed25519(key.verifying_key())
                        };
                        (
                            material.id().unwrap(),
                            rtk_proto::ControllerSignature::Ed25519(
                                key.sign(BINDING_REVOCATION, &revocation).unwrap(),
                            ),
                        )
                    })
                    .collect(),
            },
            revocation,
        })
    };
    let decide = |entries: &[(u64, IdentityEvent)]| {
        let entries: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, (sequenced_at, event))| JournaledIdentity {
                position: index as u64 + 1,
                sequenced_at: at(*sequenced_at),
                event: event.clone(),
            })
            .collect();
        replay_identity(
            &entries,
            &IdentityContext {
                owner: p.id,
                initial_set: &set,
                device_set: &p.devices,
                root: Some(&p.root),
                bindings: &[first_binding.clone(), second_binding.clone()],
                kt_head_at: at(20 * HOUR),
                kt_max_staleness: DurationMs::from_hours(1),
                windows: &WINDOW.into(),
                suspect: &[],
                recorded: &[],
                verifier: None,
            },
            at(20 * HOUR),
        )
        .unwrap()
        .revocations
        .into_iter()
        .map(|record| record.state)
        .collect::<Vec<_>>()
    };
    let working = (&p.controllers[0], false);
    let offline = (&p.controllers[1], false);
    let external = (&first, true);
    // The first key and the working key revoke the first key's binding; then the same two sign
    // the second binding's revocation. Only the working key still holds authority there, below
    // the threshold, in the same page of the journal as in the same instant.
    for (first_at, second_at) in [(10, 11), (10, 10)] {
        assert_eq!(
            decide(&[
                (
                    first_at * HOUR,
                    revoke(&first_binding, &[working, external])
                ),
                (
                    second_at * HOUR,
                    revoke(&second_binding, &[working, external])
                ),
            ]),
            vec![
                RevocationState::Authorized,
                RevocationState::Refused(IdentityError::PolicyDenied)
            ]
        );
    }
    // Before the first key's binding is revoked, its signature counts; the native keys keep
    // theirs after it.
    assert_eq!(
        decide(&[
            (10 * HOUR, revoke(&second_binding, &[working, external])),
            (11 * HOUR, revoke(&first_binding, &[working, offline])),
            (12 * HOUR, revoke(&second_binding, &[working, offline])),
        ]),
        vec![
            RevocationState::Authorized,
            RevocationState::Authorized,
            RevocationState::Authorized
        ]
    );
}

#[test]
fn a_binding_revocation_is_in_force_from_its_journal_position_also_in_the_same_instant() {
    let p = Principal::new();
    let external = SigningKey::generate(&mut SeededRng::from_u64(4192), KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let binding = bound(&p, &external);
    // The working key and the bound external key: one opens an objection window, two change
    // the set at once.
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(p.controllers[0].verifying_key()),
            key.clone(),
        ],
        1,
        2,
    )
    .unwrap();
    let revocation = binding.revocation_statement(None).unwrap();
    let signed = |signer: &SigningKey, material: KeyMaterial| {
        (
            material.id().unwrap(),
            rtk_proto::ControllerSignature::Ed25519(
                signer.sign(BINDING_REVOCATION, &revocation).unwrap(),
            ),
        )
    };
    let revoked = IdentityEvent::Record(IdentityRecord::BindingRevocation {
        proof: BindingRevocationProof::Controllers {
            statement: revocation.clone(),
            signatures: vec![
                signed(
                    &p.controllers[0],
                    KeyMaterial::Ed25519(p.controllers[0].verifying_key()),
                ),
                signed(&external, key.clone()),
            ],
        },
        revocation: revocation.clone(),
    });
    // The external key alone proposes a change; unvetoed, it takes effect when its window ends.
    let change = p.change(11, &[&external], 10);
    let proposed = IdentityEvent::Statement(change.clone());
    // Every entry is sequenced in the same instant, hour 10; the replay runs at hour 90.
    let replay = |events: &[IdentityEvent], bindings: &[ExternalRoleBinding], recorded: &[u64]| {
        let entries: Vec<_> = events
            .iter()
            .enumerate()
            .map(|(index, event)| JournaledIdentity {
                position: index as u64 + 1,
                sequenced_at: at(10 * HOUR),
                event: event.clone(),
            })
            .collect();
        replay_identity(
            &entries,
            &IdentityContext {
                owner: p.id,
                initial_set: &set,
                device_set: &p.devices,
                root: Some(&p.root),
                bindings,
                kt_head_at: at(90 * HOUR),
                kt_max_staleness: DurationMs::from_hours(1),
                windows: &WINDOW.into(),
                suspect: &[],
                recorded,
                verifier: None,
            },
            at(90 * HOUR),
        )
        .unwrap()
    };
    // Proposed, then the binding revoked: the change was signed while the binding held, and
    // takes effect, also where the revocation is already recorded at its position.
    let mut recorded = binding.clone();
    recorded
        .record_journaled_revocation(
            &revocation,
            JournalPoint {
                at: at(10 * HOUR),
                position: 2,
            },
        )
        .unwrap();
    for (bindings, held) in [
        (std::slice::from_ref(&binding), &[][..]),
        (std::slice::from_ref(&recorded), &[2][..]),
    ] {
        let replayed = replay(&[proposed.clone(), revoked.clone()], bindings, held);
        assert_eq!(replayed.revocations[0].state, RevocationState::Authorized);
        assert!(matches!(
            state(&replayed, &change),
            StatementState::Applied { .. }
        ));
        assert_eq!(replayed.controller_set.unwrap().version(), 2);
    }
    // Revoked, then proposed: the external key's signature counts for nothing.
    let replayed = replay(
        &[revoked.clone(), proposed.clone()],
        std::slice::from_ref(&binding),
        &[],
    );
    assert_eq!(replayed.revocations[0].state, RevocationState::Authorized);
    assert_eq!(
        state(&replayed, &change),
        StatementState::Refused(IdentityError::PolicyDenied)
    );
    assert_eq!(replayed.controller_set.unwrap().version(), 1);
    // A revocation known only by its time holds for every statement of that time.
    let mut by_time = binding.clone();
    by_time
        .record_journaled_revocation(&revocation, JournalPoint::first_at(at(10 * HOUR)))
        .unwrap();
    let replayed = replay(
        &[proposed.clone(), revoked.clone()],
        std::slice::from_ref(&by_time),
        &[2],
    );
    assert_eq!(
        state(&replayed, &change),
        StatementState::Refused(IdentityError::PolicyDenied)
    );
}

#[test]
fn a_binding_counts_only_for_what_the_journal_holds_after_its_grant() {
    let p = Principal::new();
    let external = SigningKey::generate(&mut SeededRng::from_u64(4193), KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    // The external key holds its binding from hour 20 on, though its signed validity starts at
    // hour 1.
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p.id,
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: at(1),
                expiry: at(100 * HOUR),
                status_sources: vec![],
            }),
        },
        &[&p.controllers[0], &p.controllers[1]],
    )
    .unwrap();
    let granted = |grant: Option<JournalPoint>| {
        ExternalRoleBinding::new_verified_ed25519(
            p.id,
            BindingRole::Controller,
            IdentityAttestation::sign_ed25519(
                p.id,
                key.clone(),
                at(1),
                at(100 * HOUR),
                &p.controllers[0],
                &external,
                None,
            )
            .unwrap(),
            &p.set(2),
            &[],
            &authorization,
            &external.verifying_key(),
            at(20 * HOUR),
            grant,
            at(20 * HOUR),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap()
    };
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(p.controllers[0].verifying_key()),
            key.clone(),
        ],
        1,
        2,
    )
    .unwrap();
    // The external key alone proposes a change at hour 10, before its grant, and another at
    // hour 30, after it.
    let early = p.change(12, &[&external], 10);
    let late = p.change(13, &[&external], 30);
    let replay = |binding: &ExternalRoleBinding| {
        replay_identity(
            &[
                JournaledIdentity {
                    position: 1,
                    sequenced_at: at(10 * HOUR),
                    event: IdentityEvent::Statement(early.clone()),
                },
                JournaledIdentity {
                    position: 4,
                    sequenced_at: at(30 * HOUR),
                    event: IdentityEvent::Statement(late.clone()),
                },
            ],
            &IdentityContext {
                owner: p.id,
                initial_set: &set,
                device_set: &p.devices,
                root: Some(&p.root),
                bindings: std::slice::from_ref(binding),
                kt_head_at: at(31 * HOUR),
                kt_max_staleness: DurationMs::from_hours(1),
                windows: &WINDOW.into(),
                suspect: &[],
                recorded: &[],
                verifier: None,
            },
            at(31 * HOUR),
        )
        .unwrap()
    };
    let decided = replay(&granted(Some(JournalPoint {
        at: at(20 * HOUR),
        position: 3,
    })));
    assert_eq!(
        state(&decided, &early),
        StatementState::Refused(IdentityError::PolicyDenied)
    );
    assert!(matches!(state(&decided, &late), StatementState::Pending(_)));
    // A binding decided by time alone counts from its signed validity, as before.
    assert!(matches!(
        state(&replay(&granted(None)), &early),
        StatementState::Pending(_)
    ));
}

/// An expulsion takes a member out of every space, so only an identity authority that the org's
/// root certifies now makes one (§4.7).
#[test]
fn only_a_certified_authority_of_the_org_expels() {
    let p = Principal::new();
    let statement = Expulsion {
        device: None,
        principal: p.id,
        org: p.org,
        at: at(5 * HOUR),
    };
    let expulsion = Signed::sign(statement.clone(), &p.authority).unwrap();
    let verify = |expulsion: &Signed<Expulsion>, certificate: &IdentityAuthorityKeyCertificate| {
        Expulsion::verify(expulsion, certificate, &p.root, at(5 * HOUR))
    };
    assert_eq!(verify(&expulsion, &p.certificate), Ok(()));

    let mut rng = SeededRng::from_u64(4700);
    let thief = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let forged = Signed::sign(statement.clone(), &thief).unwrap();
    assert_eq!(
        verify(&forged, &p.certificate),
        Err(IdentityError::SignatureInvalid)
    );
    // A root of the thief's own certifies the thief for the same org.
    let own_root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let certificate = |org, until| {
        IdentityAuthorityKeyCertificate::sign(org, thief.verifying_key(), at(1), until, &own_root)
            .unwrap()
    };
    assert_eq!(
        verify(&forged, &certificate(p.org, at(10_000 * HOUR))),
        Err(IdentityError::SignatureInvalid)
    );
    // Another org's authority says it about somebody of this one.
    let other = OrgId::from_bytes([44; 16]);
    let foreign = Signed::sign(
        Expulsion {
            org: other,
            ..statement
        },
        &thief,
    )
    .unwrap();
    assert_eq!(
        verify(&foreign, &certificate(other, at(10_000 * HOUR))),
        Err(IdentityError::PolicyDenied)
    );
    // The certificate ran out since, or the root was given up.
    assert_eq!(
        Expulsion::verify(&expulsion, &p.certificate, &p.root, at(10_000 * HOUR)),
        Err(IdentityError::NotAdmitted)
    );
    let replaced = OrgRoot::new(p.org, own_root.verifying_key());
    assert_eq!(
        Expulsion::verify(&expulsion, &p.certificate, &replaced, at(5 * HOUR)),
        Err(IdentityError::SignatureInvalid)
    );
}

/// A person's own device that the recovery signer admits, with the controller keys made on it.
struct Recovered {
    device: DeviceId,
    key: SigningKey,
    controllers: Vec<SigningKey>,
    certificate: Signed<DeviceCertificate>,
    /// How it used its code up.
    spent: SpentCode,
    /// The device set with the device in it and the next code in force.
    devices: DeviceSet,
    /// When everything here was signed.
    signed_at: Timestamp,
}

impl Recovered {
    fn new(p: &Principal) -> Self {
        let next = SigningKey::generate(&mut SeededRng::from_u64(4539), KeyClass::RecoverySigner);
        Self::with(p, &p.devices, [&p.recovery, &next], 60, 9)
    }

    /// The device `id` that `code` admits to `devices` at `hour`, giving way to `next`.
    fn with(
        p: &Principal,
        devices: &DeviceSet,
        [code, next]: [&SigningKey; 2],
        id: u8,
        hour: u64,
    ) -> Self {
        let mut rng = SeededRng::from_u64(4540 + u64::from(id));
        let signed_at = at(hour * HOUR);
        let device = DeviceId::from_bytes([id; 16]);
        let key = SigningKey::generate(&mut rng, KeyClass::Device);
        let certificate = Signed::sign(
            DeviceCertificate {
                principal: p.id,
                device,
                device_key: key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::RecoverySigner(p.id),
                issued_at: signed_at,
            },
            code,
        )
        .unwrap();
        let mut devices = devices.clone();
        let evidence = rtk_identity::DeviceProof::direct(&certificate, &key).unwrap();
        devices
            .admit_certificate(
                certificate.clone(),
                &code.verifying_key(),
                &evidence,
                signed_at,
            )
            .unwrap();
        let (rotation, device_signature) = next_code(p, code, next, &key, hour * HOUR);
        devices
            .rotate_recovery_key(rotation.clone(), device_signature, &key.verifying_key())
            .unwrap();
        Self {
            device,
            key,
            spent: SpentCode {
                signer: code.verifying_key(),
                rotation,
                device_signature,
            },
            controllers: (0..2)
                .map(|_| SigningKey::generate(&mut rng, KeyClass::Controller))
                .collect(),
            certificate,
            devices,
            signed_at,
        }
    }

    fn set(&self) -> ControllerSet {
        let keys = self.controllers.iter();
        ControllerSet::new(
            1,
            keys.map(|key| KeyMaterial::Ed25519(key.verifying_key()))
                .collect(),
            1,
            2,
        )
        .unwrap()
    }

    /// The controllers it brings, as `signer` names them.
    fn named(&self, p: &Principal, signer: &SigningKey) -> RecoveredControllers {
        let holding = |key: &SigningKey| {
            let holding = ControllerHolding {
                principal: p.id,
                device: self.device,
                key: key.verifying_key(),
            };
            Signed::sign(holding, key).unwrap()
        };
        RecoveredControllers {
            named: Signed::sign(
                ControllerRecovery {
                    principal: p.id,
                    device: self.device,
                    set: self.set(),
                    at: self.signed_at,
                },
                signer,
            )
            .unwrap(),
            standing: Signed::sign(
                DeviceStanding {
                    principal: p.id,
                    device: self.device,
                    host: HostMark::new(p.id, Some(b"another machine"), None),
                    serves_agents: false,
                    controllers: self.controllers.iter().map(holding).collect(),
                    classes: None,
                    at: self.signed_at,
                },
                &self.key,
            )
            .unwrap(),
        }
    }

    fn announced(&self, controllers: Option<RecoveredControllers>) -> IdentityEvent {
        let announcement = Signed::sign(
            RecoveryAnnouncement::recovered_with(&self.certificate.statement, self.set()),
            &self.key,
        )
        .unwrap();
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement,
            authority: None,
            certificate: Some(self.certificate.clone()),
            controllers,
            code: Some(self.spent.clone()),
        })
    }
}

impl Recovered {
    /// The same announcement in other bytes, as anybody who read it can journal it.
    fn copied(&self, p: &Principal) -> IdentityEvent {
        let IdentityEvent::Record(IdentityRecord::Recovery {
            announcement,
            controllers,
            ..
        }) = self.announced(Some(self.named(p, &p.recovery)))
        else {
            unreachable!()
        };
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement,
            authority: None,
            certificate: None,
            controllers,
            code: None,
        })
    }
}

/// §4.6, §12.9: somebody whose only controller was a security key and who lost it comes back with the
/// recovery code: until the window closed the key decides as before, and then the keys of the new
/// device do and the lost one no longer.
#[test]
fn a_recovery_takes_the_place_of_a_lost_security_key() {
    let p = Principal::new();
    let lost = KeyMaterial::Passkey {
        credential_id: vec![7; 16],
        cose_key: vec![9; 77],
    };
    let set = ControllerSet::new(1, vec![lost.clone()], 1, 1).unwrap();
    let new = Recovered::new(&p);
    let entries = [(10 * HOUR, new.announced(Some(new.named(&p, &p.recovery))))];
    let open = p.replay_with(&new.devices, &set, &entries, &[], 82 * HOUR - 1);
    assert_eq!(open.controller_set.unwrap().keys(), [lost]);
    let closed = p.replay_with(&new.devices, &set, &entries, &[], 82 * HOUR);
    assert_eq!(closed.controller_set.unwrap().keys(), new.set().keys());
}

/// A recovery brings the controllers made on the new device once nobody objected for 72 hours of
/// the journal's time, whatever the holder of the lost keys changed meanwhile (§4.6, §12.9).
#[test]
fn a_recovery_brings_the_controllers_of_the_new_device_after_its_window() {
    let p = Principal::new();
    let set = p.set(2);
    let new = Recovered::new(&p);
    // Whoever has the lost keys makes one of their own a controller at once, with both of them.
    let grabbed = p.change(4601, &[&p.controllers[0], &p.controllers[1]], 20 * HOUR);
    let entries = [
        (10 * HOUR, new.announced(Some(new.named(&p, &p.recovery)))),
        (20 * HOUR, IdentityEvent::Statement(grabbed)),
    ];
    let open = p.replay_with(&new.devices, &set, &entries, &[], 82 * HOUR - 1);
    assert_eq!(open.high_risk_withheld_until(), Some(at(82 * HOUR)));
    assert_eq!(open.controller_set.as_ref().unwrap().version(), 2);
    assert!(open.controller_set.unwrap().keys().starts_with(set.keys()));

    let closed = p.replay_with(&new.devices, &set, &entries, &[], 82 * HOUR);
    let taken = closed.controller_set.as_ref().unwrap();
    assert_eq!(taken.keys(), new.set().keys());
    assert_eq!((taken.version(), taken.change_threshold()), (3, 2));
    assert_eq!(closed.high_risk_withheld_until(), None);

    // The lost keys sign nothing afterwards, and the new ones change the set at once.
    let change = |signers: &[&SigningKey]| {
        SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: p.id,
                body: ControllerStatementBody::ControllerChange {
                    base_version: 3,
                    change: ControllerSetChange::AddKey(KeyMaterial::Ed25519(
                        p.recovery.verifying_key(),
                    )),
                    proposed_at: at(90 * HOUR),
                },
                signed_at: at(90 * HOUR),
            },
            signers,
        )
        .unwrap()
    };
    let lost = change(&[&p.controllers[0], &p.controllers[1]]);
    let own = change(&[&new.controllers[0], &new.controllers[1]]);
    let mut entries = entries.to_vec();
    entries.push((90 * HOUR, IdentityEvent::Statement(lost.clone())));
    entries.push((90 * HOUR, IdentityEvent::Statement(own.clone())));
    let after = p.replay_with(&new.devices, &set, &entries, &[], 91 * HOUR);
    assert!(matches!(state(&after, &lost), StatementState::Refused(_)));
    assert!(matches!(
        state(&after, &own),
        StatementState::Applied { .. }
    ));

    // The announcement is journaled again, in other bytes, within the window as well as a year later,
    // and somebody objects to the copy. That begins nothing and takes nothing back.
    let copy = new.copied(&p);
    let objection = |hour: u64| {
        let copied = recovery_event(
            p.id,
            RecoveryEventKind::RecoveredWithRecoveryKey,
            Some(new.device),
            None,
            at(9 * HOUR),
            at(hour * HOUR),
            WINDOW,
        );
        object(&p, copied.unwrap().digest().unwrap(), &p.device)
    };
    let early = [
        entries[0].clone(),
        (71 * HOUR, copy.clone()),
        (100 * HOUR, objection(71)),
    ];
    for now in [83, 101, 300] {
        let seen = p.replay_with(&new.devices, &set, &early, &[], now * HOUR);
        assert!(matches!(
            seen.recoveries[0].state,
            RecoveryState::Applied { .. }
        ));
        assert_eq!(seen.high_risk_withheld_until(), None);
        assert_eq!(seen.controller_set.unwrap().keys(), new.set().keys());
    }
    entries.push((9_000 * HOUR, copy));
    entries.push((9_001 * HOUR, objection(9_000)));
    let again = p.replay_with(&new.devices, &set, &entries, &[], 9_100 * HOUR);
    assert_eq!(again.vetoed_recovery_devices().count(), 0);
    assert_eq!(again.controller_set.unwrap().version(), 4);
}

/// `signer` objects to the recovery `digest`.
fn object(p: &Principal, digest: [u8; 32], signer: &SigningKey) -> IdentityEvent {
    let objection = DeviceControllerVeto {
        signer: signer.verifying_key(),
        principal: p.id,
        change: digest,
    };
    IdentityEvent::Record(IdentityRecord::DeviceVeto(
        Signed::sign(objection, signer).unwrap(),
    ))
}

/// The first device of a person whose clock ran ahead when it was certified may object at once, and
/// not only when that day has come (§4.6).
#[test]
fn a_first_device_that_was_certified_ahead_may_object_to_a_recovery() {
    let p = Principal::founded(at(900 * HOUR));
    let new = Recovered::new(&p);
    let announced = new.announced(Some(new.named(&p, &p.recovery)));
    let mut entries = vec![(10 * HOUR, announced)];
    let seen = p.replay_with(&new.devices, &p.set(2), &entries, &[], 11 * HOUR);
    let digest = seen.recoveries[0].event.as_ref().unwrap().digest().unwrap();
    entries.push((20 * HOUR, object(&p, digest, &p.device)));
    for now in [21, 200] {
        assert_eq!(
            p.recoveries(&new.devices, &entries, now * HOUR),
            [RecoveryState::Vetoed]
        );
    }
}

/// What a device or the identity authority only states, again whenever it changes, counts by its
/// place in the journal (§4.11). A clock that ran ahead and was set right leaves such entries behind.
/// They hold up nothing, now or when their day comes, and end no window early.
#[test]
fn what_is_only_stated_counts_by_its_place_whatever_its_date() {
    let p = Principal::new();
    let set = p.set(2);
    let device = DeviceId::from_bytes([43; 16]);
    let standing = |serves_agents| {
        IdentityEvent::Record(IdentityRecord::DeviceStanding(
            Signed::sign(
                DeviceStanding {
                    principal: p.id,
                    device,
                    host: HostMark::new(p.id, Some(b"a machine"), None),
                    serves_agents,
                    controllers: Vec::new(),
                    classes: None,
                    at: at(1),
                },
                &p.device,
            )
            .unwrap(),
        ))
    };
    let posture = IdentityEvent::Record(IdentityRecord::Posture {
        status: None,
        principal: p.id,
        declaration: Vec::new(),
    });
    let change = p.change(1, &[&p.controllers[0]], 20);
    let mut entries = vec![
        (500 * HOUR, standing(true)),
        (20 * HOUR, IdentityEvent::Statement(change.clone())),
        (600 * HOUR, posture.clone()),
        (30 * HOUR, standing(false)),
        (31 * HOUR, posture),
    ];
    let latest = |entries: &[(u64, IdentityEvent)], now: u64| {
        let entries: Vec<_> = (1..)
            .zip(entries)
            .map(|(position, (sequenced_at, event))| JournaledIdentity {
                position,
                sequenced_at: at(*sequenced_at),
                event: event.clone(),
            })
            .collect();
        let root = Some(&p.root);
        let records = replay_custody(&entries, p.id, &p.devices, root, WINDOW, at(now)).unwrap();
        records.latest(device).unwrap().serves_agents
    };
    assert!(latest(&entries[..1], 21 * HOUR), "it counts before its day");
    for now in [40, 550, 700] {
        assert!(!latest(&entries, now * HOUR), "the last one holds");
    }
    let pending = p.replay(&set, &entries, &[], 91 * HOUR);
    assert!(matches!(
        state(&pending, &change),
        StatementState::Pending(_)
    ));
    for now in [92, 550, 700] {
        assert_eq!(
            state(&p.replay(&set, &entries, &[], now * HOUR), &change),
            StatementState::Applied { at: at(92 * HOUR) }
        );
    }
    entries.push((91 * HOUR, p.veto(&change, &p.controllers[1])));
    for now in [91, 92, 550, 700] {
        let vetoed = p.replay(&set, &entries, &[], now * HOUR);
        assert!(!matches!(
            state(&vetoed, &change),
            StatementState::Applied { .. }
        ));
        assert_eq!(vetoed.controller_set.as_ref(), Some(&set));
    }
}

#[test]
fn an_objection_after_a_clock_correction_counts_by_position() {
    let p = Principal::new();
    let change = p.change(1, &[&p.controllers[0]], 20);
    let entries = [
        (500 * HOUR, IdentityEvent::Statement(change.clone())),
        (20 * HOUR, p.veto(&change, &p.controllers[1])),
    ];
    for now in [40, 600] {
        let replay = p.replay(&p.set(2), &entries, &[], now * HOUR);
        assert_eq!(state(&replay, &change), StatementState::Vetoed);
    }
}

/// Who was in the set immediately before a recovery may object to it until the window ends, also
/// after a device of that recovery removed it. Who was removed before has no voice, and neither has
/// whom the recovery brought (§4.6).
#[test]
fn whoever_was_there_before_a_recovery_may_object_to_it() {
    let p = Principal::new();
    let set = p.set(2);
    let new = Recovered::new(&p);
    let first = DeviceId::from_bytes([43; 16]);
    // The recovered device links another one of its own and removes the first at once.
    let linked_key = SigningKey::generate(&mut SeededRng::from_u64(4603), KeyClass::Device);
    let link = Signed::sign(
        DeviceCertificate {
            device: DeviceId::from_bytes([61; 16]),
            device_key: linked_key.verifying_key(),
            admitted_by: Admitter::Device(new.device),
            ..new.certificate.statement.clone()
        },
        &new.key,
    )
    .unwrap();
    let mut devices = new.devices.clone();
    let evidence = rtk_identity::DeviceProof::direct(&link, &linked_key).unwrap();
    devices
        .admit_certificate(link, &new.key.verifying_key(), &evidence, at(11 * HOUR))
        .unwrap();
    let removal = Signed::sign(
        DeviceSetRemoval {
            ground: None,
            principal: p.id,
            device: first,
            removed_at: at(11 * HOUR),
        },
        &new.key,
    )
    .unwrap();
    devices
        .remove(removal.clone(), &new.key.verifying_key())
        .unwrap();
    let silenced = IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal,
        signer: new.key.verifying_key(),
    }));
    let announced = new.announced(Some(new.named(&p, &p.recovery)));
    let begun = [
        (10 * HOUR, announced.clone()),
        (11 * HOUR, silenced.clone()),
    ];
    let begun_devices = devices.clone();
    let seen = p.replay_with(&devices, &set, &begun, &[], 12 * HOUR);
    let digest = seen.recoveries[0].event.as_ref().unwrap().digest().unwrap();
    let by = |signer: &SigningKey| object(&p, digest, signer);
    let stopped = |more: &[(u64, IdentityEvent)]| {
        let entries = [&begun[..], more].concat();
        let state = p.replay_with(&devices, &set, &entries, &[], 200 * HOUR);
        state.controller_set.unwrap().keys() == set.keys()
    };
    assert!(stopped(&[(82 * HOUR - 1, by(&p.device))]));
    assert!(!stopped(&[(82 * HOUR, by(&p.device))]));
    assert!(!stopped(&[
        (20 * HOUR, by(&new.key)),
        (20 * HOUR, by(&linked_key))
    ]));

    // It signs with a key it had at any time from the recovery to the objection, however often it
    // rotated in between: the objection may be on its way that long (§4.5).
    let mut devices = new.devices.clone();
    let mut entries = vec![(10 * HOUR, announced.clone())];
    let [second, third] = [4604, 4605]
        .map(|seed| SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Device));
    for (key, next, hour) in [(&p.device, &second, 12), (&second, &third, 14)] {
        let rotation =
            rtk_identity::DeviceKeyRotation::sign(p.id, first, key, next, at(hour * HOUR)).unwrap();
        devices.apply_device_key_rotation(rotation.clone()).unwrap();
        let change = DeviceSetChange::KeyRotated {
            principal: p.id,
            rotation,
        };
        entries.push((
            hour * HOUR,
            IdentityEvent::Record(IdentityRecord::DeviceSet(change)),
        ));
    }
    for key in [&p.device, &second, &third] {
        let entries = [&entries[..], &[(20 * HOUR, by(key))]].concat();
        let state = p.replay_with(&devices, &set, &entries, &[], 200 * HOUR);
        assert_eq!(state.controller_set.unwrap().keys(), set.keys());
    }
    let state = p.replay_with(&devices, &set, &entries, &[], 200 * HOUR);
    assert_eq!(state.controller_set.unwrap().keys(), new.set().keys());

    // The recovered device cannot silence it by having its removal journaled first: that counts only
    // where the recovery brings its signer.
    let before = [
        (5 * HOUR, silenced),
        (10 * HOUR, announced),
        (20 * HOUR, by(&p.device)),
    ];
    let state = p.replay_with(&begun_devices, &set, &before, &[], 200 * HOUR);
    assert_eq!(state.controller_set.unwrap().keys(), set.keys());

    // Where a device that was there removed it before the recovery, it has no voice in that.
    let other = DeviceId::from_bytes([62; 16]);
    let certificate = DeviceCertificate {
        device: other,
        device_key: linked_key.verifying_key(),
        admitted_by: Admitter::Device(first),
        issued_at: at(4 * HOUR),
        ..new.certificate.statement.clone()
    };
    let certificate = Signed::sign(certificate, &p.device).unwrap();
    let mut devices = p.devices.clone();
    let evidence = rtk_identity::DeviceProof::direct(&certificate, &linked_key).unwrap();
    devices
        .admit_certificate(
            certificate,
            &p.device.verifying_key(),
            &evidence,
            at(4 * HOUR),
        )
        .unwrap();
    let removal = DeviceSetRemoval {
        ground: None,
        principal: p.id,
        device: first,
        removed_at: at(5 * HOUR),
    };
    let removal = Signed::sign(removal, &linked_key).unwrap();
    let signer = linked_key.verifying_key();
    devices.remove(removal.clone(), &signer).unwrap();
    let next = SigningKey::generate(&mut SeededRng::from_u64(4539), KeyClass::RecoverySigner);
    let new = Recovered::with(&p, &devices, [&p.recovery, &next], 60, 9);
    let removed = DeviceSetChange::Removed { removal, signer };
    let mut entries = vec![
        (
            5 * HOUR,
            IdentityEvent::Record(IdentityRecord::DeviceSet(removed)),
        ),
        (10 * HOUR, new.announced(Some(new.named(&p, &p.recovery)))),
    ];
    let seen = p.replay_with(&new.devices, &set, &entries, &[], 12 * HOUR);
    let digest = seen.recoveries[0].event.as_ref().unwrap().digest().unwrap();
    entries.push((20 * HOUR, object(&p, digest, &p.device)));
    let state = p.replay_with(&new.devices, &set, &entries, &[], 200 * HOUR);
    assert_eq!(state.controller_set.unwrap().keys(), new.set().keys());
}

/// The controllers stay as they are where somebody objected, where the new device was removed in
/// time, where the org manages them, and where the recovery signer did not name the keys. The
/// recovery opens its window all the same.
#[test]
fn a_recovery_brings_no_controllers_without_every_condition() {
    let p = Principal::new();
    let set = p.set(2);
    let new = Recovered::new(&p);
    let announced = (10 * HOUR, new.announced(Some(new.named(&p, &p.recovery))));
    let unchanged = |devices: &DeviceSet, entries: &[(u64, IdentityEvent)]| {
        let open = p.replay_with(devices, &set, entries, &[], 11 * HOUR);
        assert_eq!(open.high_risk_withheld_until(), Some(at(82 * HOUR)));
        let closed = p.replay_with(devices, &set, entries, &[], 200 * HOUR);
        assert_eq!(closed.controller_set.as_ref(), Some(&set));
        closed
    };

    let open = p.replay_with(
        &new.devices,
        &set,
        std::slice::from_ref(&announced),
        &[],
        11 * HOUR,
    );
    let veto = DeviceControllerVeto {
        signer: p.device.verifying_key(),
        principal: p.id,
        change: open.recoveries[0].event.as_ref().unwrap().digest().unwrap(),
    };
    let veto = IdentityEvent::Record(IdentityRecord::DeviceVeto(
        Signed::sign(veto, &p.device).unwrap(),
    ));
    let objected = unchanged(
        &new.devices,
        &[announced.clone(), (12 * HOUR, veto.clone())],
    );
    assert_eq!(objected.recoveries[0].state, RecoveryState::Vetoed);
    // An objection after the window comes too late.
    let late = [announced.clone(), (82 * HOUR, veto)];
    let late = p.replay_with(&new.devices, &set, &late, &[], 200 * HOUR);
    assert_eq!(late.controller_set.unwrap().keys(), new.set().keys());

    let removal = Signed::sign(
        DeviceSetRemoval {
            ground: None,
            principal: p.id,
            device: new.device,
            removed_at: at(12 * HOUR),
        },
        &p.device,
    )
    .unwrap();
    let mut without = new.devices.clone();
    without
        .remove(removal.clone(), &p.device.verifying_key())
        .unwrap();
    let removed = IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal,
        signer: p.device.verifying_key(),
    }));
    unchanged(&without, &[announced.clone(), (12 * HOUR, removed.clone())]);
    // Removed once it had taken over, it leaves the set it brought.
    let later = [announced.clone(), (90 * HOUR, removed)];
    let later = p.replay_with(&without, &set, &later, &[], 200 * HOUR);
    assert_eq!(later.controller_set.unwrap().keys(), new.set().keys());

    let managed = OrgControllerCustody {
        principal: p.id,
        keys: vec![(set.keys()[0].id().unwrap(), OrgHolder::ApprovalService)],
        at: at(5 * HOUR),
    };
    let managed = IdentityEvent::Record(IdentityRecord::OrgCustody(SignedOrgCustody {
        custody: Signed::sign(managed, &p.authority).unwrap(),
        authority: p.certificate.clone(),
    }));
    unchanged(&new.devices, &[(5 * HOUR, managed), announced]);

    let stranger = SigningKey::generate(&mut SeededRng::from_u64(4602), KeyClass::RecoverySigner);
    let strange = new.announced(Some(new.named(&p, &stranger)));
    unchanged(&new.devices, &[(10 * HOUR, strange)]);
    // One whose controllers were taken out on the way is no announcement, and does not keep the
    // whole one from being the first.
    let stripped = (9 * HOUR, new.announced(None));
    let whole = (10 * HOUR, new.announced(Some(new.named(&p, &p.recovery))));
    let seen = p.replay_with(&new.devices, &set, &[stripped, whole], &[], 82 * HOUR);
    assert!(matches!(
        seen.recoveries[0].state,
        RecoveryState::Refused(_)
    ));
    assert_eq!(seen.controller_set.unwrap().keys(), new.set().keys());
}

/// The new device decides from the end of the window on and not before, and the lost one no more.
/// A device a stolen code brought says nothing about the person's keys once somebody objected.
#[test]
fn a_recovered_device_decides_once_its_controllers_are_in_force() {
    let p = Principal::new();
    let set = p.set(2);
    let new = Recovered::new(&p);
    let (position, sequenced_at) = (1, at(10 * HOUR));
    let announced = JournaledIdentity {
        position,
        sequenced_at,
        event: new.announced(Some(new.named(&p, &p.recovery))),
    };
    let custody = |entries: &[JournaledIdentity], now: u64| {
        let root = Some(&p.root);
        replay_custody(entries, p.id, &new.devices, root, WINDOW, at(now)).unwrap()
    };
    let active = new.devices.active_devices().collect();
    let records = custody(std::slice::from_ref(&announced), 11 * HOUR);
    assert!(!records.decides(new.device, &set, &active));
    assert!(records.decides(new.device, &new.set(), &active));

    let entries = [(10 * HOUR, announced.event.clone())];
    let open = p.replay_with(&new.devices, &set, &entries, &[], 11 * HOUR);
    let veto = DeviceControllerVeto {
        signer: p.device.verifying_key(),
        principal: p.id,
        change: open.recoveries[0].event.as_ref().unwrap().digest().unwrap(),
    };
    let veto = JournaledIdentity {
        position: 2,
        sequenced_at: at(12 * HOUR),
        event: IdentityEvent::Record(IdentityRecord::DeviceVeto(
            Signed::sign(veto, &p.device).unwrap(),
        )),
    };
    let records = custody(&[announced, veto], 200 * HOUR);
    assert!(!records.had_separate_device());
    assert!(!records.decides(new.device, &new.set(), &active));
}

/// Secrets are sealed to the custodians the journal names. A device that a stolen code brought names
/// none once somebody objected, whether it stated its custodian before the recovery, during its window
/// or after the objection, and neither does a device it linked. An objection that does not count takes
/// nothing from it, and none takes anything from the person's other devices (§4.6, §7.11).
#[test]
fn a_device_whose_recovery_met_an_objection_names_no_custodian() {
    let p = Principal::new();
    let new = Recovered::new(&p);
    let first = DeviceId::from_bytes([43; 16]);
    let linked = DeviceId::from_bytes([61; 16]);
    let linked_key = SigningKey::generate(&mut SeededRng::from_u64(4614), KeyClass::Device);
    let link = Signed::sign(
        DeviceCertificate {
            device: linked,
            device_key: linked_key.verifying_key(),
            admitted_by: Admitter::Device(new.device),
            ..new.certificate.statement.clone()
        },
        &new.key,
    )
    .unwrap();
    let mut devices = new.devices.clone();
    let evidence = rtk_identity::DeviceProof::direct(&link, &linked_key).unwrap();
    devices
        .admit_certificate(link, &new.key.verifying_key(), &evidence, at(11 * HOUR))
        .unwrap();
    let custodian = |device: DeviceId, key: &SigningKey| {
        let certificate = CustodianKeyCertificate {
            device,
            custodian_key: rtk_crypto::X25519Public::from_bytes([8; 32]),
            custodian_class: CustodianClass::Sc2,
            issued_at: at(2),
        };
        let statement = DeviceCustodian {
            principal: p.id,
            certificate: Signed::sign(certificate, key).unwrap(),
            statement_key: key.verifying_key(),
            earlier: Vec::new(),
            conformance: [9; 32],
            apart: None,
        };
        IdentityEvent::Record(IdentityRecord::Custodian(
            Signed::sign(statement, key).unwrap(),
        ))
    };
    let named = |entries: &[(u64, IdentityEvent)], now: u64| -> Vec<DeviceId> {
        let entries: Vec<_> = (1..)
            .zip(entries)
            .map(|(position, (hour, event))| JournaledIdentity {
                position,
                sequenced_at: at(hour * HOUR),
                event: event.clone(),
            })
            .collect();
        let root = Some(&p.root);
        let records =
            replay_custody(&entries, p.id, &devices, root, WINDOW, at(now * HOUR)).unwrap();
        records.custodians.into_keys().collect()
    };
    let announced = new.announced(Some(new.named(&p, &p.recovery)));
    let entries = [(10 * HOUR, announced.clone())];
    let seen = p.replay_with(&devices, &p.set(2), &entries, &[], 11 * HOUR);
    let digest = seen.recoveries[0].event.as_ref().unwrap().digest().unwrap();
    let own = (5, custodian(first, &p.device));
    let recovery = (10, announced);
    let stated = |hour| {
        [
            (hour, custodian(new.device, &new.key)),
            (hour, custodian(linked, &linked_key)),
        ]
    };
    let objection = |hour, signer: &SigningKey| (hour, object(&p, digest, signer));

    let [thief, theirs] = stated(12);
    let undisputed = [own.clone(), recovery.clone(), thief, theirs];
    assert_eq!(named(&undisputed, 13), [first, new.device, linked]);
    // It counts from the objection on, and not before that is in the journal.
    let mut objected = undisputed.to_vec();
    objected.push(objection(20, &p.device));
    assert_eq!(named(&objected, 19), [first, new.device, linked]);
    for now in [20, 200] {
        assert_eq!(named(&objected, now), [first]);
    }
    let [thief, theirs] = stated(9);
    let before = [
        own.clone(),
        thief,
        theirs,
        recovery.clone(),
        objection(20, &p.device),
    ];
    let [thief, theirs] = stated(21);
    let after = [own, recovery, objection(20, &p.device), thief, theirs];
    for entries in [&before, &after] {
        for now in [22, 200] {
            assert_eq!(named(entries, now), [first]);
        }
    }
    // Too late, or by whom the recovery itself brought.
    for vain in [objection(82, &p.device), objection(20, &new.key)] {
        let mut entries = undisputed.to_vec();
        entries.push(vain);
        assert_eq!(named(&entries, 200), [first, new.device, linked]);
    }
}

/// A change of the code from `old` to `new`, which the device with `key` agrees to.
fn next_code(
    p: &Principal,
    old: &SigningKey,
    new: &SigningKey,
    key: &SigningKey,
    rotated_at: u64,
) -> (Signed<RecoveryKeyRotation>, rtk_crypto::Signature) {
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: p.id,
        new_key: new.verifying_key(),
        rotated_at: at(rotated_at),
        old_key: None,
    };
    let agreed = key
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
        .unwrap();
    (Signed::sign(rotation, old).unwrap(), agreed)
}

/// A person whose phone decides, whose daemon serves their agents, and who recovered with their code
/// on a new device: to that, somebody objected.
struct Contested {
    p: Principal,
    set: ControllerSet,
    phone: DeviceId,
    phone_key: SigningKey,
    new: Recovered,
    /// The code in force since the recovery, and the one after it.
    codes: [SigningKey; 2],
    /// The set with all three devices and the change of the code.
    devices: DeviceSet,
    entries: Vec<(u64, IdentityEvent)>,
}

impl Contested {
    /// `by` objects at hour 20: the phone, or the daemon.
    fn new(by_phone: bool) -> Self {
        let mut p = Principal::new();
        let mut rng = SeededRng::from_u64(4610);
        let phone = DeviceId::from_bytes([62; 16]);
        let phone_key = SigningKey::generate(&mut rng, KeyClass::Device);
        let link = Signed::sign(
            DeviceCertificate {
                principal: p.id,
                device: phone,
                device_key: phone_key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(DeviceId::from_bytes([43; 16])),
                issued_at: at(2),
            },
            &p.device,
        )
        .unwrap();
        let evidence = rtk_identity::DeviceProof::direct(&link, &phone_key).unwrap();
        p.devices
            .admit_certificate(link, &p.device.verifying_key(), &evidence, at(3))
            .unwrap();
        let set = p.set(2);
        let holding = |key: &SigningKey| {
            let holding = ControllerHolding {
                principal: p.id,
                device: phone,
                key: key.verifying_key(),
            };
            Signed::sign(holding, key).unwrap()
        };
        let standing = DeviceStanding {
            principal: p.id,
            device: phone,
            host: HostMark::new(p.id, Some(b"the phone"), None),
            serves_agents: false,
            controllers: p.controllers.iter().map(holding).collect(),
            classes: None,
            at: at(4),
        };
        let standing = IdentityRecord::DeviceStanding(Signed::sign(standing, &phone_key).unwrap());

        let codes = [(); 2].map(|()| SigningKey::generate(&mut rng, KeyClass::RecoverySigner));
        let new = Recovered::with(&p, &p.devices, [&p.recovery, &codes[0]], 60, 9);
        let devices = new.devices.clone();
        let mut entries = vec![
            (5, IdentityEvent::Record(standing)),
            (10 * HOUR, new.announced(Some(new.named(&p, &p.recovery)))),
            (
                10 * HOUR,
                IdentityEvent::Record(IdentityRecord::DeviceSet(
                    DeviceSetChange::RecoveryRotated {
                        rotation: new.spent.rotation.clone(),
                        device_signature: new.spent.device_signature,
                        signer: new.key.verifying_key(),
                    },
                )),
            ),
        ];
        let seen = p.replay_with(&devices, &set, &entries, &[], 11 * HOUR);
        let digest = seen.recoveries[0].event.as_ref().unwrap().digest().unwrap();
        let signer = if by_phone { &phone_key } else { &p.device };
        entries.push((20 * HOUR, object(&p, digest, signer)));
        Self {
            p,
            set,
            phone,
            phone_key,
            new,
            codes,
            devices,
            entries,
        }
    }

    fn removal(&self, device: DeviceId, signer: &SigningKey) -> Signed<DeviceSetRemoval> {
        let removal = DeviceSetRemoval {
            ground: None,
            principal: self.p.id,
            device,
            removed_at: at(30 * HOUR + 1),
        };
        Signed::sign(removal, signer).unwrap()
    }

    /// The device with `device` and whoever has `code` remove the phone together.
    fn settlement(&self, device: &SigningKey, code: &SigningKey) -> RecoverySettlement {
        let (rotation, device_signature) =
            next_code(&self.p, code, &self.codes[1], device, 30 * HOUR);
        RecoverySettlement {
            removal: self.removal(self.phone, device),
            signer: device.verifying_key(),
            consent: Signed::sign(
                DeviceSetRecoveryRemoval {
                    role: None,
                    principal: self.p.id,
                    device: self.phone,
                    removed_at: at(30 * HOUR),
                },
                code,
            )
            .unwrap(),
            rotation,
            device_signature,
        }
    }

    /// Another recovery with `code` at hour 40, 72 hours and some later: whether it took over, and
    /// what became of it.
    fn recovered_again(
        &self,
        devices: &DeviceSet,
        code: &SigningKey,
        entries: &[(u64, IdentityEvent)],
    ) -> (bool, RecoveryState) {
        let next = SigningKey::generate(&mut SeededRng::from_u64(4612), KeyClass::RecoverySigner);
        let again = Recovered::with(&self.p, devices, [code, &next], 63, 39);
        let mut entries = entries.to_vec();
        entries.push((40 * HOUR, again.announced(Some(again.named(&self.p, code)))));
        let state = self
            .p
            .replay_with(&again.devices, &self.set, &entries, &[], 200 * HOUR);
        (
            state.controller_set.unwrap().keys() == again.set().keys(),
            state.recoveries.last().unwrap().state.clone(),
        )
    }
}

/// While an objection is not settled no recovery takes the controllers over, so whoever has the code
/// cannot simply start again. A device that no recovery brought and the code settle it together, and
/// remove the phone that objected; the person then recovers again (§4.6, §4.11).
#[test]
fn a_device_and_the_code_together_settle_a_contested_recovery() {
    let c = Contested::new(true);
    let held =
        c.p.replay_with(&c.devices, &c.set, &c.entries, &[], 200 * HOUR);
    assert_eq!(held.controller_set.as_ref(), Some(&c.set));
    assert_eq!(held.contested_recovery().unwrap().device, c.new.device);
    // It is the code of the recovery that met the objection, so the next one meets it too.
    let (took, state) = c.recovered_again(&c.devices, &c.codes[0], &c.entries);
    assert!(!took && state == RecoveryState::Vetoed);

    // Neither alone, and not whom the recovery brought.
    let code = c.codes[0].verifying_key();
    let check = |settlement: &RecoverySettlement| settlement.check(&c.devices, &code);
    let stranger = |class| SigningKey::generate(&mut SeededRng::from_u64(4611), class);
    assert!(check(&c.settlement(&c.p.device, &stranger(KeyClass::RecoverySigner))).is_err());
    assert!(check(&c.settlement(&stranger(KeyClass::Device), &c.codes[0])).is_err());
    assert!(check(&c.settlement(&c.new.key, &c.codes[0])).is_err());
    assert!(check(&c.settlement(&c.p.device, &c.p.recovery)).is_err());
    // What the code agreed to for one device says nothing about another.
    let whole = c.settlement(&c.p.device, &c.codes[0]);
    let mut other = whole.clone();
    other.removal = c.removal(c.new.device, &c.p.device);
    assert!(check(&other).is_err());
    assert_eq!(check(&whole), Ok(()));

    let mut settled = c.devices.clone();
    settled
        .rotate_recovery_key(
            whole.rotation.clone(),
            whole.device_signature,
            &whole.signer,
        )
        .unwrap();
    settled
        .remove(whole.removal.clone(), &whole.signer)
        .unwrap();
    let mut entries = c.entries.clone();
    entries.push((
        30 * HOUR,
        IdentityEvent::Record(IdentityRecord::Settlement(Box::new(whole))),
    ));
    let after = c.p.replay_with(&settled, &c.set, &entries, &[], 31 * HOUR);
    assert!(after.contested_recovery().is_none());
    assert_eq!(after.controller_set.as_ref(), Some(&c.set));
    // The recovery that was objected to stays without controllers. The next one brings them.
    let (took, _) = c.recovered_again(&settled, &c.codes[1], &entries);
    assert!(took);
}

/// Whoever holds a stolen code gets no further with the code that a contested recovery brought: what
/// was objected to there counts for the next device as well, whom that links, and in whatever order
/// the journal holds the two (§4.6).
#[test]
fn an_objection_reaches_every_recovery_with_the_code_it_was_made_against() {
    let c = Contested::new(true);
    let next = SigningKey::generate(&mut SeededRng::from_u64(4613), KeyClass::RecoverySigner);
    let again = Recovered::with(&c.p, &c.devices, [&c.codes[0], &next], 63, 10);
    let recovered = again.announced(Some(again.named(&c.p, &c.codes[0])));
    let gone = c.removal(DeviceId::from_bytes([43; 16]), &again.key);
    let removal = IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal: gone,
        signer: again.key.verifying_key(),
    }));
    // Before the objection and after it.
    for (hour, at_index) in [(15, 3), (22, 4)] {
        let mut entries = c.entries.clone();
        entries.insert(at_index, (hour * HOUR, recovered.clone()));
        entries.push((23 * HOUR, removal.clone()));
        let seen =
            c.p.replay_with(&again.devices, &c.set, &entries, &[], 200 * HOUR);
        assert!(
            seen.recoveries
                .iter()
                .all(|record| record.state == RecoveryState::Vetoed)
        );
        assert_eq!(seen.vetoed_recovery_devices().count(), 2);
        assert_eq!(seen.controller_set.as_ref(), Some(&c.set));
        assert_eq!(void(&c, &again.devices, &entries), [6]);
    }

    // Announced ahead of the recovery that brings its code, nobody could see it: it begins nothing.
    let mut entries = c.entries.clone();
    entries.insert(1, (10 * HOUR, recovered));
    let seen =
        c.p.replay_with(&again.devices, &c.set, &entries, &[], 200 * HOUR);
    assert!(matches!(
        seen.recoveries[0].state,
        RecoveryState::Refused(_)
    ));
    assert_eq!(seen.recoveries[1].state, RecoveryState::Vetoed);
    assert_eq!(seen.controller_set.as_ref(), Some(&c.set));
}

/// The 72 hours begin where everybody can see the recovery: with the certificate that the chain holds
/// and the code that admitted it. An announcement without them, or with others under the same device
/// ID, begins nothing and stands in nobody's way (§4.6).
#[test]
fn a_recovery_that_nobody_could_see_begins_no_window() {
    let p = Principal::new();
    let set = p.set(2);
    let new = Recovered::new(&p);
    let whole = new.announced(Some(new.named(&p, &p.recovery)));
    let invented = [4614, 4615]
        .map(|seed| SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::RecoverySigner));
    let [code, next] = invented.each_ref();
    let mut elsewhere = p.devices.clone();
    let (rotation, agreed) = next_code(&p, &p.recovery, code, &p.device, 8 * HOUR);
    elsewhere
        .rotate_recovery_key(rotation, agreed, &p.device.verifying_key())
        .unwrap();
    let fake = Recovered::with(&p, &elsewhere, [code, next], 60, 9);
    let mut other = whole.clone();
    if let IdentityEvent::Record(IdentityRecord::Recovery { code, .. }) = &mut other {
        *code = Some(fake.spent.clone());
    }
    for hidden in [
        new.copied(&p),
        other,
        fake.announced(Some(fake.named(&p, code))),
    ] {
        let entries = [(10 * HOUR, hidden), (90 * HOUR, whole.clone())];
        let open = p.replay_with(&new.devices, &set, &entries, &[], 91 * HOUR);
        assert!(matches!(
            open.recoveries[0].state,
            RecoveryState::Refused(_)
        ));
        assert_eq!(open.high_risk_withheld_until(), Some(at(162 * HOUR)));
        assert_eq!(open.controller_set.as_ref(), Some(&set));
        // The objection to the real one counts.
        let digest = open.recoveries[1].event.as_ref().unwrap().digest().unwrap();
        let entries = [&entries[..], &[(100 * HOUR, object(&p, digest, &p.device))]].concat();
        let closed = p.replay_with(&new.devices, &set, &entries, &[], 200 * HOUR);
        assert_eq!(closed.recoveries[1].state, RecoveryState::Vetoed);
        assert_eq!(closed.controller_set.as_ref(), Some(&set));
    }
}

/// A code that a contested recovery brought was replaced before it became void. Whoever kept it cannot
/// take the good one along by naming it in a change that no reader takes (§4.6).
#[test]
fn a_void_code_takes_no_good_one_with_it() {
    let c = Contested::new(false);
    let agrees = &c.p.device;
    let mut devices = c.devices.clone();
    let mut entries = c.entries.clone();
    let change = |rotation, device_signature, signer: &SigningKey| {
        IdentityEvent::Record(IdentityRecord::DeviceSet(
            DeviceSetChange::RecoveryRotated {
                rotation,
                device_signature,
                signer: signer.verifying_key(),
            },
        ))
    };
    let (rotation, agreed) = next_code(&c.p, &c.codes[0], &c.codes[1], agrees, 25 * HOUR);
    devices
        .rotate_recovery_key(rotation.clone(), agreed, &agrees.verifying_key())
        .unwrap();
    entries.push((25 * HOUR, change(rotation.clone(), agreed, agrees)));
    let removal = c.removal(c.new.device, &c.phone_key);
    devices
        .remove(removal.clone(), &c.phone_key.verifying_key())
        .unwrap();
    entries.push((
        30 * HOUR,
        IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal,
            signer: c.phone_key.verifying_key(),
        })),
    ));
    let (again, _) = next_code(&c.p, &c.codes[0], &c.codes[1], agrees, 31 * HOUR);
    entries.push((31 * HOUR, change(again, agreed, agrees)));
    // Nor by repeating the person's own change in other bytes, which takes no code at all.
    entries.push((32 * HOUR, change(rotation, agreed, &c.phone_key)));

    let state = c.p.replay_with(&devices, &c.set, &entries, &[], 200 * HOUR);
    assert_eq!(state.void_codes, [c.codes[0].verifying_key()]);
    let (took, state) = c.recovered_again(&devices, &c.codes[1], &entries);
    assert!(took);
    assert!(matches!(state, RecoveryState::Applied { .. }), "{state:?}");
}

/// The device that holds the controllers in force settles it by removing the recovered one. The code
/// this recovery brought is void then, so a thief cannot start again with it.
#[test]
fn the_deciding_device_settles_a_contested_recovery() {
    let c = Contested::new(false);
    for (signer, settles) in [(&c.phone_key, true), (&c.p.device, false)] {
        let removal = c.removal(c.new.device, signer);
        let mut devices = c.devices.clone();
        devices
            .remove(removal.clone(), &signer.verifying_key())
            .unwrap();
        let mut entries = c.entries.clone();
        entries.push((
            30 * HOUR,
            IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
                removal,
                signer: signer.verifying_key(),
            })),
        ));
        let state = c.p.replay_with(&devices, &c.set, &entries, &[], 200 * HOUR);
        assert_eq!(state.contested_recovery().is_none(), settles);
        assert_eq!(
            state.void_codes.contains(&c.codes[0].verifying_key()),
            settles
        );
        let (took, state) = c.recovered_again(&devices, &c.codes[0], &entries);
        assert!(!took);
        assert_eq!(matches!(state, RecoveryState::Refused(_)), settles);
        assert_eq!(state == RecoveryState::Vetoed, !settles);
        // Nor does a code count that a void one handed over to.
        let agrees = &c.p.device;
        let (rotation, device_signature) =
            next_code(&c.p, &c.codes[0], &c.codes[1], agrees, 31 * HOUR);
        devices
            .rotate_recovery_key(rotation.clone(), device_signature, &agrees.verifying_key())
            .unwrap();
        entries.push((
            31 * HOUR,
            IdentityEvent::Record(IdentityRecord::DeviceSet(
                DeviceSetChange::RecoveryRotated {
                    rotation,
                    device_signature,
                    signer: agrees.verifying_key(),
                },
            )),
        ));
        let (took, state) = c.recovered_again(&devices, &c.codes[1], &entries);
        assert!(!took);
        assert_eq!(matches!(state, RecoveryState::Refused(_)), settles);
    }
}

/// The positions of `entries` whose changes count for nothing, seen at hour 30.
fn void(c: &Contested, devices: &DeviceSet, entries: &[(u64, IdentityEvent)]) -> Vec<u64> {
    let entries: Vec<_> = entries
        .iter()
        .enumerate()
        .map(|(index, (sequenced_at, event))| JournaledIdentity {
            position: index as u64 + 1,
            sequenced_at: at(*sequenced_at),
            event: event.clone(),
        })
        .collect();
    let index = JournalIndex::of(&entries);
    let mut contested = ContestedDevices::default();
    Objections::of(&index, c.p.id, WINDOW.into())
        .read(
            entries.len() - 1,
            true,
            &mut devices.clone(),
            &mut contested,
        )
        .unwrap();
    let void = entries.iter().filter(|entry| match &entry.event {
        IdentityEvent::Record(IdentityRecord::DeviceSet(change)) => {
            contested.void(change, entry.position, devices)
        }
        _ => false,
    });
    void.map(|entry| entry.position).collect()
}

/// From the objection on, whom the recovery brought removes, links and replaces nothing. What it did
/// before stands (§4.6).
#[test]
fn a_contested_recovery_changes_no_device_any_more() {
    let c = Contested::new(true);
    let first = DeviceId::from_bytes([43; 16]);
    let removed = |signer: &SigningKey| {
        IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal: c.removal(first, signer),
            signer: signer.verifying_key(),
        }))
    };
    let void = |entries: &[(u64, IdentityEvent)]| void(&c, &c.devices, entries);
    let mut after = c.entries.clone();
    after.push((21 * HOUR, removed(&c.new.key)));
    after.push((22 * HOUR, removed(&c.phone_key)));
    assert_eq!(void(&after), [5]);
    let mut before = c.entries.clone();
    before.insert(3, (19 * HOUR, removed(&c.new.key)));
    assert_eq!(void(&before), [] as [u64; 0]);
}

/// PRD §19: a recovery that brings no controllers is written and read as recoveries were before
/// they could bring any, on its way to the authority and in the journal.
#[test]
fn a_recovery_reads_with_and_without_controllers() {
    let p = Principal::new();
    let new = Recovered::new(&p);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: p.id,
        new_key: p.recovery.verifying_key(),
        rotated_at: at(9 * HOUR),
        old_key: None,
    };
    for controllers in [None, Some(new.named(&p, &p.recovery))] {
        let IdentityEvent::Record(record) = new.announced(controllers.clone()) else {
            unreachable!()
        };
        let bytes = rtk_codec::to_vec(&record).unwrap();
        assert_eq!(
            rtk_codec::from_slice::<IdentityRecord>(&bytes).unwrap(),
            record
        );
        let IdentityRecord::Recovery { announcement, .. } = record else {
            unreachable!()
        };
        let admission = RecoveryAdmission {
            certificate: new.certificate.clone(),
            rotation: Signed::sign(rotation.clone(), &p.recovery).unwrap(),
            device_signature: new
                .key
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            announcement,
            controllers,
        };
        let bytes = rtk_codec::to_vec(&admission).unwrap();
        assert_eq!(
            rtk_codec::from_slice::<RecoveryAdmission>(&bytes).unwrap(),
            admission
        );
    }
}

/// §4.6. After the deciding phone ended the contested recovery, the spent
/// authority of that recovery cannot be used to remove the phone in turn.
#[test]
fn a_void_code_can_neither_remove_the_decider_nor_hand_over() {
    let c = Contested::new(false);
    let mut entries = c.entries.clone();
    entries.push((
        30 * HOUR,
        IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal: c.removal(c.new.device, &c.phone_key),
            signer: c.phone_key.verifying_key(),
        })),
    ));
    let mut late = c.settlement(&c.p.device, &c.codes[0]);
    (late.rotation, late.device_signature) =
        next_code(&c.p, &c.codes[0], &c.codes[1], &c.p.device, 31 * HOUR);
    entries.push((
        32 * HOUR,
        IdentityEvent::Record(IdentityRecord::Settlement(Box::new(late))),
    ));
    let (set, _) = followed(&c.p, &c.p.devices, &c.set, &entries);
    assert!(!set.device(c.new.device).unwrap().is_active());
    assert!(set.device(c.phone).unwrap().is_active());
    assert_eq!(set.recovery_key(), Some(c.codes[0].verifying_key()));
}

/// The devices of `p` that everybody derives from `entries`, beginning with `devices`, and whether
/// somebody objected to a recovery.
fn followed(
    p: &Principal,
    devices: &DeviceSet,
    controllers: &ControllerSet,
    entries: &[(u64, IdentityEvent)],
) -> (DeviceSet, bool) {
    use rtk_identity::history::{ChainEntry, History};
    let entries: Vec<_> = (1..)
        .zip(entries)
        .map(|(position, (when, event))| JournaledIdentity {
            position,
            sequenced_at: at(*when),
            event: event.clone(),
        })
        .collect();
    let DeviceSetEntryKind::Certificate(first) = &devices.entries()[0].kind else {
        panic!("a set begins with a certificate");
    };
    let first = ChainEntry {
        proof: rtk_identity::DeviceProof::Enrollment,
        certificate: first.clone(),
        signer: p.device.verifying_key(),
    };
    let index = JournalIndex::of(&entries);
    let mut contested = ContestedDevices::default();
    let history = History::new(
        devices.clone(),
        first,
        WINDOW.into(),
        at(200 * HOUR),
        false,
        &index,
    )
    .follow(&entries, &mut contested, Some(controllers), Some(&p.root))
    .unwrap();
    (history.set, !contested.is_empty())
}

/// §4.6: the 72 hours to object to a recovery run between the recovery and the objection. An entry that
/// the server dated a year ahead, before the recovery or while the hours run, neither ends nor
/// stretches them, and its clock may have been set back in between.
#[test]
fn an_entry_dated_a_year_ahead_moves_no_window_to_object() {
    let p = Principal::new();
    let set = p.set(2);
    let new = Recovered::new(&p);
    let recovered = new.announced(Some(new.named(&p, &p.recovery)));
    let seen = p.replay_with(
        &new.devices,
        &set,
        &[(10 * HOUR, recovered.clone())],
        &[],
        11 * HOUR,
    );
    let digest = seen.recoveries[0].event.as_ref().unwrap().digest().unwrap();
    let first = DeviceId::from_bytes([43; 16]);
    let desk = SigningKey::generate(&mut SeededRng::from_u64(4621), KeyClass::Device);
    let certificate = DeviceCertificate {
        device: DeviceId::from_bytes([64; 16]),
        device_key: desk.verifying_key(),
        admitted_by: Admitter::Device(first),
        issued_at: at(HOUR),
        ..new.certificate.statement.clone()
    };
    let linked = {
        let certificate = Signed::sign(certificate, &p.device).unwrap();
        DeviceSetChange::Admitted {
            proof: rtk_identity::DeviceProof::direct(&certificate, &desk).unwrap(),
            certificate,
            signer: p.device.verifying_key(),
        }
    };
    let ahead = IdentityEvent::Record(IdentityRecord::DeviceSet(linked));
    let ahead = (365 * 24 * HOUR, ahead);
    // The device linked by it objects like any other, for whoever counts devices and controllers.
    let recovery = (10 * HOUR, recovered.clone());
    let objected = (12 * HOUR, object(&p, digest, &desk));
    // Read after the server corrected its clock, while the last receipt is still ahead.
    let open = p.replay_with(
        &new.devices,
        &set,
        &[recovery.clone(), ahead.clone()],
        &[],
        11 * HOUR,
    );
    assert_eq!(
        open.recoveries[0].state,
        RecoveryState::WindowOpen {
            until: at(82 * HOUR)
        }
    );
    let entries = [ahead.clone(), recovery, objected];
    let (devices, contested) = followed(&p, &p.devices, &set, &entries);
    assert!(contested);
    let state = p.replay_with(&devices, &set, &entries, &[], 83 * HOUR);
    assert!(state.contested_recovery().is_some());
    for (last, counts) in [(82 * HOUR - 1, true), (82 * HOUR, false)] {
        // The recovered device removes the first one: that stands where nobody objected.
        let objected = (last, object(&p, digest, &p.device));
        let removal = DeviceSetRemoval {
            ground: None,
            principal: p.id,
            device: first,
            removed_at: at(83 * HOUR),
        };
        let removed = DeviceSetChange::Removed {
            removal: Signed::sign(removal, &new.key).unwrap(),
            signer: new.key.verifying_key(),
        };
        let removed = IdentityEvent::Record(IdentityRecord::DeviceSet(removed));
        let recovered = (10 * HOUR, recovered.clone());
        let removed = (83 * HOUR, removed);
        let [before, during] = [[&ahead, &recovered], [&recovered, &ahead]];
        for begun in [&[&recovered][..], &during, &before] {
            let entries = begun.iter().copied().chain([&objected, &removed]);
            let entries: Vec<_> = entries.cloned().collect();
            let (devices, contested) = followed(&p, &p.devices, &set, &entries);
            assert_eq!(contested, counts);
            assert_eq!(devices.device(first).unwrap().is_active(), counts);
        }
    }
}

/// §4.6: whoever writes the deciding device's key beside a removal that it never signed ends no
/// contested recovery with it.
#[test]
fn a_removal_that_nobody_signed_settles_nothing() {
    let c = Contested::new(false);
    let mut entries = c.entries.clone();
    let forged = |signed_by: &SigningKey| {
        IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal: c.removal(c.new.device, signed_by),
            signer: c.phone_key.verifying_key(),
        }))
    };
    entries.push((30 * HOUR, forged(&c.new.key)));
    let state =
        c.p.replay_with(&c.devices, &c.set, &entries, &[], 31 * HOUR);
    assert!(state.contested_recovery().is_some());
    assert!(state.void_codes.is_empty());
}

/// §4.5. A carried history and a locally held one have the same rotation reserve.
#[test]
fn device_lists_allow_one_extra_key_per_device() {
    use rtk_identity::history::DeviceLists;
    assert!(!DeviceLists::too_long(3, 1, 0, 4097));
    assert!(!DeviceLists::too_long(1024, 4096, 4096, 5120));
    assert!(DeviceLists::too_long(1024, 4096, 4096, 5121));
    assert!(DeviceLists::too_long(1025, 0, 0, 0));
}

/// §4.6: before anybody objected, the recovered device let in another one, and that one put the next
/// code in force. The deciding phone ends the recovery, and this code with it: the thief cannot remove
/// the phone with it and the person's computer.
#[test]
fn a_code_that_a_contested_device_let_others_put_in_force_ends_with_it() {
    let c = Contested::new(false);
    let change = |change| IdentityEvent::Record(IdentityRecord::DeviceSet(change));
    let accomplice = SigningKey::generate(&mut SeededRng::from_u64(4631), KeyClass::Device);
    let certificate = DeviceCertificate {
        device: DeviceId::from_bytes([65; 16]),
        device_key: accomplice.verifying_key(),
        admitted_by: Admitter::Device(c.new.device),
        issued_at: at(11 * HOUR),
        ..c.new.certificate.statement.clone()
    };
    let linked = {
        let certificate = Signed::sign(certificate, &c.new.key).unwrap();
        DeviceSetChange::Admitted {
            proof: rtk_identity::DeviceProof::direct(&certificate, &accomplice).unwrap(),
            certificate,
            signer: c.new.key.verifying_key(),
        }
    };
    let (rotation, device_signature) =
        next_code(&c.p, &c.codes[0], &c.codes[1], &accomplice, 12 * HOUR);
    let changed = DeviceSetChange::RecoveryRotated {
        rotation,
        device_signature,
        signer: accomplice.verifying_key(),
    };
    let ended = DeviceSetChange::Removed {
        removal: c.removal(c.new.device, &c.phone_key),
        signer: c.phone_key.verifying_key(),
    };
    let last = SigningKey::generate(&mut SeededRng::from_u64(4632), KeyClass::RecoverySigner);
    let mut settlement = c.settlement(&c.p.device, &c.codes[1]);
    (settlement.rotation, settlement.device_signature) =
        next_code(&c.p, &c.codes[1], &last, &c.p.device, 31 * HOUR);
    let objected = c.entries.len() - 1;
    let mut entries = c.entries.clone();
    entries.splice(
        objected..objected,
        [(11 * HOUR, change(linked)), (12 * HOUR, change(changed))],
    );
    entries.push((30 * HOUR, change(ended)));
    entries.push((
        31 * HOUR,
        IdentityEvent::Record(IdentityRecord::Settlement(Box::new(settlement))),
    ));
    let (set, contested) = followed(&c.p, &c.p.devices, &c.set, &entries);
    assert!(contested);
    assert!(set.device(c.phone).unwrap().is_active());
    assert_eq!(set.recovery_key(), Some(c.codes[1].verifying_key()));
}

/// §4.6, §4.11: a settlement that stands before the recovery waits for a code that comes in force only
/// after it. The phone goes there, so it was still there when the recovery was announced and may object
/// to it: for whoever counts devices, and for whoever asks who holds the controllers.
#[test]
fn a_device_that_a_waiting_settlement_removes_later_may_object_before() {
    let c = Contested::new(true);
    let last = SigningKey::generate(&mut SeededRng::from_u64(4641), KeyClass::RecoverySigner);
    let mut settlement = c.settlement(&c.p.device, &c.codes[1]);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        new_key: last.verifying_key(),
        old_key: Some(c.codes[1].verifying_key()),
        ..settlement.rotation.statement
    };
    settlement.device_signature = (c.p.device)
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
        .unwrap();
    settlement.rotation = Signed::sign(rotation, &c.codes[1]).unwrap();
    let (rotation, device_signature) =
        next_code(&c.p, &c.codes[0], &c.codes[1], &c.p.device, 11 * HOUR);
    let changed = DeviceSetChange::RecoveryRotated {
        rotation,
        device_signature,
        signer: c.p.device.verifying_key(),
    };
    let changed = IdentityEvent::Record(IdentityRecord::DeviceSet(changed));
    let mut entries = c.entries.clone();
    let recovered = entries.iter().position(|(_, event)| {
        matches!(
            event,
            IdentityEvent::Record(IdentityRecord::Recovery { .. })
        )
    });
    let recovered = recovered.unwrap();
    entries.insert(entries.len() - 1, (11 * HOUR, changed));
    let settlement = IdentityRecord::Settlement(Box::new(settlement));
    let before = (entries[recovered].0, IdentityEvent::Record(settlement));
    entries.insert(recovered, before);
    let (devices, contested) = followed(&c.p, &c.p.devices, &c.set, &entries);
    assert!(!devices.device(c.phone).unwrap().is_active());
    assert_eq!(devices.recovery_key(), Some(last.verifying_key()));
    assert!(contested);
    let state = c.p.replay_with(&devices, &c.set, &entries, &[], 31 * HOUR);
    assert!(state.contested_recovery().is_some());
}

#[test]
fn order_review_early_removal_keeps_its_decision_position() {
    let p = Principal::new();
    let mut rng = SeededRng::from_u64(31_150);
    let parent = SigningKey::generate(&mut rng, KeyClass::Device);
    let child = SigningKey::generate(&mut rng, KeyClass::Device);
    let [first, desk, phone] = [43, 64, 65].map(|n| DeviceId::from_bytes([n; 16]));
    let link = |device, key: &SigningKey, by, signer: &SigningKey| {
        let cert = DeviceCertificate {
            principal: p.id,
            device,
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(by),
            issued_at: at(2),
        };
        {
            let certificate = Signed::sign(cert, signer).unwrap();
            DeviceSetChange::Admitted {
                proof: rtk_identity::DeviceProof::direct(&certificate, key).unwrap(),
                certificate,
                signer: signer.verifying_key(),
            }
        }
    };
    let removal = DeviceSetRemoval {
        ground: None,
        principal: p.id,
        device: phone,
        removed_at: at(4),
    };
    let remove = DeviceSetChange::Removed {
        removal: Signed::sign(removal, &p.device).unwrap(),
        signer: p.device.verifying_key(),
    };
    let change = |c| IdentityEvent::Record(IdentityRecord::DeviceSet(c));
    let entries = [
        (3, change(link(phone, &child, desk, &parent))),
        (4, change(remove)),
        (5, change(link(desk, &parent, first, &p.device))),
    ];
    let (devices, _) = followed(&p, &p.devices, &p.set(2), &entries);
    assert!(!devices.device(phone).unwrap().is_active());
    // What was in force immediately before the third entry?
    let point = JournalPoint {
        position: 3,
        at: at(5),
    };
    assert!(
        !devices
            .active_device_keys_at(point)
            .any(|key| key == child.verifying_key())
    );
}

/// §4.6. A receipt predating its announcement starts neither admission nor
/// the objection window. The later valid receipt starts the full 72 hours.
#[test]
fn a_premature_receipt_cannot_spend_a_code() {
    use rtk_identity::history::{ChainEntry, History};
    let p = Principal::new();
    let new = Recovered::new(&p);
    let event = new.announced(Some(new.named(&p, &p.recovery)));
    let entries = [
        JournaledIdentity {
            position: 1,
            sequenced_at: at(1),
            event: event.clone(),
        },
        JournaledIdentity {
            position: 2,
            sequenced_at: at(90 * HOUR),
            event,
        },
    ];
    let DeviceSetEntryKind::Certificate(first) = &p.devices.entries()[0].kind else {
        panic!()
    };
    let index = JournalIndex::of(&entries);
    let initial = History::new(
        p.devices.clone(),
        ChainEntry {
            proof: rtk_identity::DeviceProof::Enrollment,
            certificate: first.clone(),
            signer: p.device.verifying_key(),
        },
        WINDOW.into(),
        at(91 * HOUR),
        false,
        &index,
    );
    let read = |n| {
        initial
            .follow(&entries[..n], &mut ContestedDevices::default(), None, None)
            .unwrap()
    };
    assert!(read(1).set.device(new.device).is_none());
    let full = read(2);
    assert!(full.set.device(new.device).is_some());
    assert!(full.applied.iter().all(|(position, _)| *position == 2));
    let held = p.replay_with(
        &full.set,
        &p.set(2),
        &[
            (1, entries[0].event.clone()),
            (90 * HOUR, entries[1].event.clone()),
        ],
        &[],
        91 * HOUR,
    );
    assert_eq!(held.high_risk_withheld_until(), Some(at(162 * HOUR)));
}

/// §4.5. Histories within the former 4096-device bound still have to fit
/// the current limits for both the devices and their rotations.
#[test]
fn device_lists_reject_the_former_larger_reserve() {
    use rtk_identity::history::DeviceLists;
    assert!(DeviceLists::too_long(4096, 4096, 4096, 5120));
    assert!(DeviceLists::too_long(1024, 4096, 4096, 8192));
    assert!(DeviceLists::too_long(4096, 4096, 4096, 8193));
    assert!(DeviceLists::too_long(4097, 0, 0, 0));
}

/// An independent reader has the original enrollment and the pinned org, but no journal.
fn standalone(
    p: &Principal,
    initial: &ControllerSet,
    rotation: Signed<RecoveryKeyRotation>,
) -> Result<DeviceSet, IdentityError> {
    let credential = PrincipalCredential {
        agent_of: None,
        may_add_agents: false,
        principal_id: p.id,
        kind: PrincipalKind::Human,
        org: p.org,
        controller_set: Some(initial.clone()),
        issued_at: at(1),
        expiry: at(10_000 * HOUR),
        handle: None,
        reissued: false,
        home_nonce: None,
        enrollment_passkey: None,
        external_roles: vec![],
        objection_windows: Default::default(),
        recovery_receipts: vec![],
    };
    let mut set = p
        .devices
        .clone()
        .with_enrolled_controllers(&credential)?
        .with_history_root(&p.root);
    let signature = p
        .device
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation.statement)
        .unwrap();
    set.rotate_recovery_key(rotation, signature, &p.device.verifying_key())?;
    Ok(set)
}

fn handover_request(p: &Principal, now: u64) -> CodeChangeRequest {
    CodeChangeRequest {
        principal: p.id,
        device: DeviceId::from_bytes([43; 16]),
        signer: p.recovery.verifying_key(),
        not_before: at(now),
    }
}

fn portable(p: &Principal, initial: &ControllerSet, entries: &[(u64, IdentityEvent)], now: u64) {
    let mut log = entries.to_vec();
    let set = p.replay(initial, entries, &[], now).controller_set.unwrap();
    let status = ControllerStatus {
        principal: p.id,
        set,
        deciding: None,
        authority: p.certificate.clone(),
        at: at(now),
    };
    log.push((
        now,
        IdentityEvent::Record(IdentityRecord::Posture {
            principal: p.id,
            status: Some(Box::new(Signed::sign(status, &p.authority).unwrap())),
            declaration: vec![],
        }),
    ));
    let current = p.replay(initial, &log, &[], now);
    let next = RecoveryCode::generate(&mut SeededRng::from_u64(7791));
    let change = ControllerHandover::propose(
        &handover_request(p, now),
        &current,
        &next,
        &p.controllers.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let independent = standalone(p, initial, change.clone()).unwrap();
    assert_eq!(independent.recovery_key(), Some(next.verifying_key()));
    // Both new signers cooperate. Neither can change the issuer's word.
    let mut forged = change.statement;
    forged
        .controllers
        .as_mut()
        .unwrap()
        .status
        .as_mut()
        .unwrap()
        .statement
        .deciding = Some(DeviceId::from_bytes([55; 16]));
    let signature = next.sign(&forged).unwrap();
    assert!(
        standalone(
            p,
            initial,
            Signed {
                statement: forged,
                signature
            }
        )
        .is_err()
    );
}

#[test]
fn a_detached_controller_contributes_to_the_handover_only_with_its_grant() {
    let p = Principal::new();
    let initial = p.set(2);
    let external = SigningKey::generate(&mut SeededRng::from_u64(7792), KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let signers = [&p.controllers[0], &p.controllers[1]];
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p.id,
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: BindingRole::Controller,
                key: material.clone(),
                validity_start: at(1),
                expiry: at(100 * HOUR),
                status_sources: vec![],
            }),
        },
        &signers,
    )
    .unwrap();
    let change = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p.id,
            signed_at: at(10),
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::AddKey(material.clone()),
                proposed_at: at(10),
            },
        },
        &signers,
    )
    .unwrap();
    let binding = bound(&p, &external);
    let evidence = binding.attestation().evidence(None, None);
    let mut state = p.replay(
        &initial,
        &[
            (2, IdentityEvent::Statement(authorization.clone())),
            (10, IdentityEvent::Statement(change)),
        ],
        &[],
        20,
    );
    state.bindings.push(binding);
    let next = RecoveryCode::generate(&mut SeededRng::from_u64(7793));
    let (mut proof, bare) = ControllerHandover::prepare(
        &handover_request(&p, 20),
        &state,
        &next,
        &[&p.controllers[0]],
    )
    .unwrap();
    let signature = external
        .sign(CONTROLLER_HANDOVER, &(&proof.set, &bare))
        .unwrap();
    proof.signatures.push((
        material.id().unwrap(),
        ControllerSignature::Ed25519(signature),
    ));
    assert!(proof.clone().finish(bare.clone(), &next, &state).is_err());
    proof.grants.push(ControllerGrant {
        authorization,
        evidence,
        status: None,
    });
    let change = proof.finish(bare, &next, &state).unwrap();
    assert_eq!(
        standalone(&p, &initial, change.clone())
            .unwrap()
            .recovery_key(),
        Some(next.verifying_key())
    );
    let mut false_claim = change.statement;
    false_claim.controllers.as_mut().unwrap().grants.clear();
    let signature = next.sign(&false_claim).unwrap();
    assert!(
        standalone(
            &p,
            &initial,
            Signed {
                statement: false_claim,
                signature
            }
        )
        .is_err()
    );
}
