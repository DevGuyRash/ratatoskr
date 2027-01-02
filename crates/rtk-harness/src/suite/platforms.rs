//! §17.5, §23.3 NG-21. Simulated placement inputs exercise the same classification
//! and access decisions as live receipts, without issuing a receipt or native attestation.
use super::*;
use rtk_labels::platform::{self, Basis, InstallType, Platform};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    DeviceCertificate, Proposal, rendered_digest,
};
use rtk_types::{
    ClientClass, ControllerSeparation as Cc, CustodianClass as Sc, EnforcementClass as X,
    KeyCustody,
};

pub(super) fn targets() -> impl Iterator<Item = (Platform, &'static str)> {
    [Platform::Linux, Platform::MacOs, Platform::Windows]
        .into_iter()
        .flat_map(|os| ["x86-64", "AArch64"].map(|arch| (os, arch)))
}

pub(crate) fn matrix(seed: u64) -> Result<Checks, Error> {
    let mut rng = SeededRng::from_u64(seed);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let now = Timestamp::from_millis(1_000);
    let cert = Signed::sign(
        DeviceCertificate {
            principal: p(1),
            device: d(1),
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(d(1)),
            issued_at: now,
        },
        &key,
    )?;
    let devices = rtk_identity::DeviceSet::from_initial(cert, &key.verifying_key(), None)?;
    let (evidence, mut path) = super::access::recipient();
    let mut checks = Vec::new();
    for (os, arch) in targets() {
        for install in [
            InstallType::User,
            InstallType::System,
            InstallType::Container,
        ] {
            for sc in [Sc::Sc1, Sc::Sc2, Sc::Sc3] {
                for x in [X::X0, X::X1, X::X2] {
                    for cc in [Cc::Cc1, Cc::Cc2, Cc::Cc3] {
                        let name = format!("simulated/{os:?}/{arch}/{install:?}/{sc}/{x}/{cc}");
                        let classes = platform::classify(os, install, sc, x, cc);
                        // Independent expectations from the shipped constructions in §17.5.
                        let expected_x = match (os, install, x) {
                            (_, _, X::X0) => X::X0,
                            (Platform::Linux, _, X::X2)
                            | (Platform::MacOs, InstallType::User | InstallType::System, X::X2)
                            | (Platform::Windows, InstallType::System, X::X2) => X::X2,
                            _ => X::X1,
                        };
                        let expected_sc = match (os, install, sc, x) {
                            (_, _, Sc::Sc1, _) => Sc::Sc1,
                            (
                                Platform::Linux | Platform::MacOs | Platform::Windows,
                                InstallType::System,
                                Sc::Sc2,
                                _,
                            )
                            | (Platform::Linux, InstallType::Container, Sc::Sc2, _)
                            | (Platform::Linux, InstallType::User, _, X::X2) => Sc::Sc2,
                            _ => Sc::Sc3,
                        };
                        let expected_cc = if cc == Cc::Cc1 { Cc::Cc1 } else { Cc::Cc3 };
                        path.custody.class = classes.sc.class;
                        path.enforcement = classes.x.class;
                        let recipient = rtk_secrets::custody::check_recipient(&evidence, path);
                        let s2 = if expected_sc == Sc::Sc3 || expected_x == X::X0 {
                            refused(recipient, Outcome::UnsupportedForRecipient)
                        } else {
                            recipient.is_ok()
                        };
                        let proposal = Proposal {
                            id: rtk_policy::proposal_id(name.as_bytes()),
                            class: CeremonyClass::HumanApproval,
                            principal: p(1),
                            decision: name.as_bytes().to_vec(),
                            created_at: now,
                            expiry: now.saturating_add(DurationMs::from_mins(1)),
                        };
                        let confirmation = Signed::sign(
                            CeremonyConfirmation {
                                proposal: proposal.id,
                                class: proposal.class,
                                decision: CeremonyDecision::Confirm,
                                rendered: rendered_digest(&proposal, &name)?,
                                device: d(1),
                                confirmed_at: now,
                                channel: match classes.cc.class {
                                    Cc::Cc1 => CeremonyChannel::SeparateDevice,
                                    // A touch is judged with the person's controllers, which
                                    // this check of the platform's class does not have.
                                    Cc::Cc2 | Cc::Cc3 => CeremonyChannel::SharedShell,
                                },
                            },
                            &key,
                        )?;
                        let approval = rtk_identity::require_human_separation(
                            Some(&confirmation),
                            Some(&devices),
                            &proposal,
                            &name,
                        );
                        let separated = if expected_cc == Cc::Cc1 {
                            matches!(approval, Ok(Cc::Cc1))
                        } else {
                            refused(approval, Outcome::SeparationRequired)
                        };
                        let passed = classes.row.is_some_and(|row| {
                            row.tier_one && row.platform == os && row.install == install
                        }) && classes.sc.class == expected_sc
                            && classes.x.class == expected_x
                            && classes.cc.class == expected_cc
                            && [classes.sc.basis, classes.x.basis, classes.cc.basis]
                                .iter()
                                .all(|b| *b == Basis::Declared)
                            && s2
                            && separated;
                        checks.push((name, passed));
                    }
                }
            }
        }
    }
    Ok(checks)
}
