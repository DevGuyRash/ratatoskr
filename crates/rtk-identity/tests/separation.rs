//! Where controller keys are, decided from what was signed about them (PRD §12.9, §25 F1).
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::{
    ControllerHolding, CustodyBasis, CustodyRecords, DeviceStanding, HostMark,
    OrgControllerCustody, OrgHolder, controller_custody, controller_set_class,
};
use rtk_proto::{ControllerSet, KeyMaterial, Signed};
use rtk_types::{ControllerSeparation, DeviceId, PrincipalId, Timestamp};
use std::collections::BTreeSet;

const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([1; 16]);
const AGENT: DeviceId = DeviceId::from_bytes([2; 16]);
const PHONE: DeviceId = DeviceId::from_bytes([3; 16]);

fn key(seed: u64) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Controller)
}
fn host(machine: &str, boot: &str) -> HostMark {
    HostMark::new(PRINCIPAL, Some(machine.as_bytes()), Some(boot.as_bytes()))
}
fn standing(
    device: DeviceId,
    host: HostMark,
    agents: bool,
    keys: &[&SigningKey],
) -> DeviceStanding {
    DeviceStanding {
        principal: PRINCIPAL,
        device,
        host,
        serves_agents: agents,
        controllers: keys
            .iter()
            .map(|key| {
                Signed::sign(
                    ControllerHolding {
                        principal: PRINCIPAL,
                        device,
                        key: key.verifying_key(),
                    },
                    *key,
                )
                .unwrap()
            })
            .collect(),
        classes: None,
        at: Timestamp::from_millis(1),
    }
}
fn set(keys: &[&SigningKey]) -> ControllerSet {
    ControllerSet::new(
        1,
        keys.iter()
            .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
            .collect(),
        1,
        2,
    )
    .unwrap()
}
fn records(standings: Vec<DeviceStanding>) -> CustodyRecords {
    let mut records = CustodyRecords::default();
    for standing in standings {
        records.state(standing);
    }
    records
}
fn both() -> BTreeSet<DeviceId> {
    [AGENT, PHONE].into()
}
fn bases(set: &ControllerSet, device: DeviceId, records: &CustodyRecords) -> Vec<CustodyBasis> {
    controller_custody(set, device, &both(), records)
        .into_iter()
        .map(|key| key.basis)
        .collect()
}

#[test]
fn a_key_is_as_separate_as_the_machines_and_devices_that_hold_it() {
    let (a, b) = (key(1), key(2));
    let set = set(&[&a, &b]);
    let laptop = host("laptop", "boot-1");
    let phone = host("phone", "boot-2");
    let agent = |keys: &[&SigningKey]| standing(AGENT, laptop, true, keys);
    let person = |host, keys: &[&SigningKey]| standing(PHONE, host, false, keys);

    // Where the agent runs, reachable; and nothing said is nothing earned.
    assert_eq!(
        bases(&set, AGENT, &records(vec![agent(&[&a, &b])])),
        vec![CustodyBasis::AgentMachine { device: AGENT }; 2]
    );
    assert_eq!(
        bases(&set, AGENT, &records(vec![agent(&[])])),
        vec![CustodyBasis::Unstated; 2]
    );
    assert_eq!(
        bases(&set, AGENT, &records(vec![person(phone, &[&a, &b])])),
        vec![CustodyBasis::Unstated; 2],
        "the agent's own device must state where it runs"
    );
    // On another machine that serves no agent, for both devices.
    let apart = records(vec![agent(&[]), person(phone, &[&a, &b])]);
    assert_eq!(
        bases(&set, AGENT, &apart),
        vec![CustodyBasis::OtherMachine { device: PHONE }; 2]
    );
    assert_eq!(bases(&set, PHONE, &apart), vec![CustodyBasis::OwnDevice; 2]);
    // The same machine seen twice, by either mark, also after the kernel restarted.
    for (first, later) in [
        (host("laptop", "x"), laptop),
        (host("container", "boot-1"), laptop),
        (host("container", "boot-1"), host("laptop", "boot-9")),
    ] {
        let records = records(vec![
            agent(&[]),
            person(first, &[&a, &b]),
            standing(AGENT, later, true, &[]),
        ]);
        assert_eq!(
            bases(&set, AGENT, &records),
            vec![CustodyBasis::SameMachine { device: PHONE }; 2]
        );
    }
    // A machine that says nothing of itself leaves only the device's word.
    assert_eq!(
        bases(
            &set,
            AGENT,
            &records(vec![agent(&[]), person(HostMark::default(), &[&a, &b])])
        ),
        vec![CustodyBasis::StatedByDevice { device: PHONE }; 2]
    );
    // A key an agent's machine ever held may have been copied there, whatever it states now.
    let moved = records(vec![agent(&[&a]), agent(&[]), person(phone, &[&a, &b])]);
    assert_eq!(
        bases(&set, AGENT, &moved),
        vec![
            CustodyBasis::AgentMachine { device: AGENT },
            CustodyBasis::OtherMachine { device: PHONE }
        ]
    );
    let class = |records: &CustodyRecords| {
        let infos: Vec<_> = controller_custody(&set, AGENT, &both(), records)
            .iter()
            .map(rtk_identity::KeyCustodyClass::info)
            .collect();
        controller_set_class(&infos, set.use_threshold()).unwrap()
    };
    assert_eq!(class(&apart), ControllerSeparation::Cc1);
    assert_eq!(class(&moved), ControllerSeparation::Cc3);
}

/// A further daemon that the person let in is still a place where agents run. Whoever can use its key
/// can sign any statement for it, and none makes it decide in the person's name, or takes from the
/// person's own device what was true of it.
#[test]
fn no_statement_makes_a_further_daemon_the_persons_device() {
    let further = DeviceId::from_bytes([4; 16]);
    let (a, b, other) = (key(1), key(2), key(3));
    let set = set(&[&a, &b]);
    let active: BTreeSet<_> = [AGENT, PHONE, further].into();
    let phone = host("phone", "boot-2");
    let joined = || {
        vec![
            standing(AGENT, host("server", "boot-1"), true, &[]),
            standing(PHONE, phone, false, &[&a, &b]),
        ]
    };
    let decide = |said: Vec<DeviceStanding>| {
        let records = records(said);
        assert!(records.had_separate_device());
        [AGENT, PHONE, further].map(|device| records.decides(device, &set, &active))
    };
    let persons_alone = [false, true, false];
    assert_eq!(decide(joined()), persons_alone);
    for lie in [
        // It serves no agent, on a machine of its own, with or without a key it made itself.
        vec![standing(further, host("laptop", "boot-3"), false, &[])],
        vec![standing(
            further,
            host("laptop", "boot-3"),
            false,
            &[&other],
        )],
        // It says so after it served agents.
        vec![
            standing(further, host("laptop", "boot-3"), true, &[]),
            standing(further, host("laptop", "boot-3"), false, &[]),
        ],
        // The founding daemon says that agents have left it.
        vec![standing(AGENT, host("server", "boot-1"), false, &[])],
    ] {
        assert_eq!(decide([joined(), lie].concat()), persons_alone);
    }
    // It claims to be the person's own machine. Then that is no safe place to decide, and still no
    // other device decides, nor is there no separate device any more.
    let claimed = [joined(), vec![standing(further, phone, true, &[])]].concat();
    assert_eq!(decide(claimed.clone()), [false; 3]);
    // It is still the one the controllers were given to, and removed as that.
    let claimed = records(claimed);
    assert!(claimed.holds_controllers(PHONE, &set));
    assert!(!claimed.holds_controllers(AGENT, &set) && !claimed.holds_controllers(further, &set));
    // A device on the machine where agents were known to run was never apart from them.
    let beside = records(vec![
        standing(AGENT, phone, true, &[]),
        standing(PHONE, phone, false, &[&a, &b]),
    ]);
    assert!(!beside.had_separate_device());
    assert!(!beside.decides(PHONE, &set, &active));
}

#[test]
fn an_authenticator_and_the_organizations_services_are_their_own_grounds() {
    let approval = key(3);
    let mut records = records(vec![standing(AGENT, host("server", "b"), true, &[])]);
    let managed = set(&[&approval, &key(4)]);
    records.org = Some(OrgControllerCustody {
        principal: PRINCIPAL,
        keys: vec![(managed.keys()[0].id().unwrap(), OrgHolder::ApprovalService)],
        at: Timestamp::from_millis(1),
    });
    assert_eq!(
        bases(&managed, AGENT, &records),
        vec![
            CustodyBasis::StatedByOrg(OrgHolder::ApprovalService),
            CustodyBasis::Unstated
        ]
    );
    let passkey = ControllerSet::new(
        1,
        vec![KeyMaterial::Passkey {
            credential_id: vec![1],
            cose_key: vec![2],
        }],
        1,
        1,
    )
    .unwrap();
    let held = controller_custody(&passkey, AGENT, &both(), &records);
    assert_eq!(held[0].basis, CustodyBasis::Authenticator);
    assert_eq!(held[0].basis.separation(), ControllerSeparation::Cc2);
}

#[test]
fn a_standing_counts_only_under_its_devices_key_and_every_key_it_names() {
    let device = SigningKey::generate(&mut SeededRng::from_u64(9), KeyClass::Device);
    let controller = key(5);
    let honest = standing(PHONE, host("phone", "b"), false, &[&controller]);
    let verify = |standing: DeviceStanding, principal| {
        DeviceStanding::verify(
            &Signed::sign(standing, &device).unwrap(),
            principal,
            &device.verifying_key(),
        )
        .is_ok()
    };
    assert!(verify(honest.clone(), PRINCIPAL));
    assert!(!verify(honest.clone(), PrincipalId::from_bytes([7; 16])));
    // A key another device signed for, and one that signed for nobody, are not held here.
    let mut borrowed = standing(PHONE, host("phone", "b"), false, &[]);
    borrowed.controllers = standing(AGENT, host("laptop", "b"), true, &[&controller]).controllers;
    assert!(!verify(borrowed, PRINCIPAL));
    let mut forged = honest;
    forged.controllers[0].statement.key = key(6).verifying_key();
    assert!(!verify(forged, PRINCIPAL));
}

#[test]
fn a_person_had_a_separate_device_once_one_was_ever_on_another_machine() {
    let laptop = host("laptop", "boot-1");
    let agent = standing(AGENT, laptop, true, &[]);
    assert!(!records(vec![agent.clone()]).had_separate_device());
    let near = standing(PHONE, host("container", "boot-1"), false, &[]);
    assert!(!records(vec![agent.clone(), near]).had_separate_device());
    let far = standing(PHONE, host("phone", "boot-2"), false, &[]);
    assert!(records(vec![agent, far]).had_separate_device());
}
