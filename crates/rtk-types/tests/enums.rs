//! Shared enums use the PRD's exact strings, and their defaults and orderings are the PRD's.

use proptest::prelude::*;
use rtk_types::{
    BurnClass, BurnTrigger, ClientClass, Confidentiality, ConfidentialityLabel,
    ControllerSeparation, CustodianClass, DelegateClass, Discoverability, DurationMs, E3Stance,
    EffectClass, EnforcementClass, EvidenceStatus, KeyCustody, Kind, LinkLevel, MraClass, OpClass,
    OperatingParty, ReachClass, RetentionClass, SecretKind, Timestamp, UseClass, WakeLevel,
    WakeTier,
};
use std::fmt::Display;
use std::str::FromStr;

/// Asserts that `all` displays as exactly `expected`, and that each string parses back and
/// survives JSON.
fn assert_strings<T>(all: &[T], expected: &[&str])
where
    T: Display
        + FromStr
        + PartialEq
        + std::fmt::Debug
        + serde::Serialize
        + serde::de::DeserializeOwned,
    T::Err: std::fmt::Debug,
{
    let shown: Vec<String> = all.iter().map(ToString::to_string).collect();
    assert_eq!(shown, expected);
    for (value, text) in all.iter().zip(expected) {
        assert_eq!(&text.parse::<T>().unwrap(), value);
        let json = serde_json::to_string(value).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), value);
    }
}

#[test]
fn header_enums_use_the_prd_strings() {
    assert_strings(
        OpClass::ALL,
        &["none", "inform", "act", "spend", "control", "membership"],
    );
    assert_strings(EffectClass::ALL, &["E1", "E2", "E3"]);
    assert_strings(E3Stance::ALL, &["at-most-once", "at-least-once"]);
    assert_strings(WakeLevel::ALL, &["none", "normal", "urgent", "interrupt"]);
    assert_strings(Discoverability::ALL, &["listed", "unlisted", "private"]);
    assert_strings(Confidentiality::ALL, &["sealed", "transparent"]);
}

#[test]
fn class_enums_use_the_prd_strings() {
    assert_strings(EnforcementClass::ALL, &["X0", "X1", "X2"]);
    assert_strings(CustodianClass::ALL, &["SC-1", "SC-2", "SC-3"]);
    assert_strings(ControllerSeparation::ALL, &["CC-1", "CC-2", "CC-3"]);
    assert_strings(DelegateClass::ALL, &["D1", "D2", "D3", "GD"]);
    assert_strings(WakeTier::ALL, &["A", "B", "C", "D", "E", "F", "G"]);
    assert_strings(ReachClass::ALL, &["R0", "R1", "R2", "R3"]);
    assert_strings(LinkLevel::ALL, &["L0", "L1", "L2", "L3"]);
    assert_strings(
        MraClass::ALL,
        &["MRA-1", "MRA-2", "MRA-3", "MRA-4", "MRA-5"],
    );
    assert_strings(ClientClass::ALL, &["native", "host-trusting"]);
    assert_strings(
        SecretKind::ALL,
        &[
            "token",
            "password",
            "login",
            "ssh-key",
            "signing-key",
            "mac-key",
            "decryption-key",
            "certificate",
            "opaque",
        ],
    );
    assert_strings(
        ConfidentialityLabel::ALL,
        &["host-confidential", "sealed", "open-sealed", "transparent"],
    );
    assert_strings(
        EvidenceStatus::ALL,
        &[
            "unimplemented",
            "implemented-unproven",
            "unreviewed",
            "rehearsed",
            "implementation-tested",
            "interop-tested",
            "reviewed",
            "operationally-tested",
        ],
    );
}

#[test]
fn defaults_are_the_prd_defaults() {
    assert_eq!(Discoverability::default(), Discoverability::Private);
    assert_eq!(Confidentiality::default(), Confidentiality::Sealed);
    assert_eq!(E3Stance::default(), E3Stance::AtMostOnce);
    assert_eq!(WakeLevel::default(), WakeLevel::None);
}

#[test]
fn wake_levels_order_from_none_to_interrupt() {
    assert!(WakeLevel::None < WakeLevel::Normal);
    assert!(WakeLevel::Normal < WakeLevel::Urgent);
    assert!(WakeLevel::Urgent < WakeLevel::Interrupt);
    // The dispatched level is the minimum of the inputs (§11.2).
    let dispatched = [WakeLevel::Urgent, WakeLevel::Normal, WakeLevel::Interrupt]
        .into_iter()
        .min();
    assert_eq!(dispatched, Some(WakeLevel::Normal));
}

#[test]
fn core_kinds_are_exactly_the_prd_list() {
    let shown: Vec<String> = Kind::CORE.iter().map(ToString::to_string).collect();
    assert_eq!(
        shown,
        [
            "text",
            "request",
            "result",
            "progress",
            "notice",
            "defect-report",
            "interrupt",
            "control",
            "checkpoint",
            "receipt",
            "report",
            "reaction",
            "approval-request",
            "approval",
            "introduction",
            "join-request",
            "secret",
            "state",
            "external",
        ]
    );
    for kind in Kind::CORE {
        assert_eq!(kind.to_string().parse::<Kind>().unwrap(), kind);
    }
}

#[test]
fn extension_kinds_are_namespaced_and_unknown_bare_kinds_are_rejected() {
    let kind: Kind = "acme.deploy-report".parse().unwrap();
    let Kind::Extension(ext) = &kind else {
        panic!("not an extension kind: {kind:?}");
    };
    assert_eq!(ext.namespace(), "acme");
    assert_eq!(kind.to_string(), "acme.deploy-report");
    assert_eq!(
        serde_json::from_str::<Kind>("\"acme.ci.build\"")
            .unwrap()
            .to_string(),
        "acme.ci.build"
    );

    for bad in [
        "deploy", "Text", "acme.", ".acme", "acme..x", "Acme.x", "acme.-x", "acme x.y", "",
    ] {
        assert!(bad.parse::<Kind>().is_err(), "{bad:?} parsed");
    }
    assert!(format!("a.{}", "b".repeat(200)).parse::<Kind>().is_err());
}

#[test]
fn use_classes_show_the_mra_class_or_veiled() {
    assert_eq!(UseClass::Mediated(MraClass::Mra2).to_string(), "MRA-2");
    assert_eq!("veiled".parse::<UseClass>().unwrap(), UseClass::Veiled);
    assert_eq!(
        "MRA-4".parse::<UseClass>().unwrap(),
        UseClass::Mediated(MraClass::Mra4)
    );
    assert!("MRA-6".parse::<UseClass>().is_err());
}

#[test]
fn key_custody_names_a_third_party_holder() {
    assert_eq!(KeyCustody::PrincipalHeld.to_string(), "principal-held");
    let operated: KeyCustody = "operated-by Acme Gateway Ops".parse().unwrap();
    let party: OperatingParty = "Acme Gateway Ops".parse().unwrap();
    assert_eq!(operated, KeyCustody::OperatedBy(party.clone()));
    assert_eq!(operated.to_string(), "operated-by Acme Gateway Ops");
    for bad in [
        "operated-by ",
        "operated-by  padded",
        "operated-by line\nbreak",
        "operated-by",
        "held",
    ] {
        assert!(bad.parse::<KeyCustody>().is_err(), "{bad:?} parsed");
    }
    // A party exists only through parsing, so every custody value built in code serializes
    // to a string that parses back.
    for bad in ["", " padded", "line\nbreak", &"x".repeat(129)] {
        assert!(bad.parse::<OperatingParty>().is_err(), "{bad:?} parsed");
    }
    let built = KeyCustody::OperatedBy(party);
    let json = serde_json::to_string(&built).unwrap();
    assert_eq!(serde_json::from_str::<KeyCustody>(&json).unwrap(), built);
}

#[test]
fn burn_class_is_a_normalized_set_of_triggers() {
    let class = BurnClass::new([
        BurnTrigger::AfterAck,
        BurnTrigger::ViewOnce,
        BurnTrigger::AfterAck,
    ]);
    assert_eq!(
        class,
        BurnClass::new([BurnTrigger::ViewOnce, BurnTrigger::AfterAck])
    );
    assert_eq!(class.triggers().len(), 2);
    assert!(!class.is_none());
    assert!(BurnClass::none().is_none());

    let json = serde_json::to_string(&class).unwrap();
    assert_eq!(json, r#"["view-once","after-ack"]"#);
    assert_eq!(serde_json::from_str::<BurnClass>(&json).unwrap(), class);
    // A decoded class has one encoding: unsorted or repeated triggers are rejected.
    for non_canonical in [
        r#"["after-ack","view-once"]"#,
        r#"["view-once","after-ack","after-ack"]"#,
        r#"["view-once","view-once"]"#,
    ] {
        assert!(
            serde_json::from_str::<BurnClass>(non_canonical).is_err(),
            "{non_canonical} decoded"
        );
    }
    let err = BurnClass::try_from(vec![BurnTrigger::AfterAck, BurnTrigger::ViewOnce]).unwrap_err();
    assert_eq!(err.what(), "BurnClass");

    assert!(BurnTrigger::ViewOnce.is_per_principal());
    assert!(BurnTrigger::AfterNReads { n: 3 }.is_per_principal());
    assert!(!BurnTrigger::AfterAck.is_per_principal());
    assert!(
        BurnTrigger::AtTime {
            at: Timestamp::from_millis(5)
        }
        .is_time_based()
    );
    assert!(
        BurnTrigger::AfterDuration {
            after: DurationMs::from_hours(1)
        }
        .is_time_based()
    );
    assert!(!BurnTrigger::OnDisputeClose.is_time_based());
}

#[test]
fn retention_class_keeps_the_floor_at_or_below_the_ceiling() {
    let day = DurationMs::from_days(1);
    assert!(RetentionClass::new(day, Some(DurationMs::from_days(90))).is_some());
    assert!(RetentionClass::new(day, None).is_some());
    assert!(
        RetentionClass::new(DurationMs::from_days(91), Some(DurationMs::from_days(90))).is_none()
    );

    let class = RetentionClass::new(day, Some(day)).unwrap();
    let json = serde_json::to_string(&class).unwrap();
    assert_eq!(
        serde_json::from_str::<RetentionClass>(&json).unwrap(),
        class
    );
    assert!(
        serde_json::from_str::<RetentionClass>(r#"{"floor":10,"ceiling":5}"#).is_err(),
        "a floor above the ceiling must not deserialize"
    );
}

proptest! {
    #[test]
    fn kind_parsing_never_panics_and_is_canonical(text in "[a-z.\\-A-Z0-9 ]{0,40}") {
        if let Ok(kind) = text.parse::<Kind>() {
            prop_assert_eq!(kind.to_string(), text);
        }
    }

    #[test]
    fn key_custody_parsing_never_panics_and_is_canonical(text in "operated-by .{0,140}|.{0,20}") {
        if let Ok(custody) = text.parse::<KeyCustody>() {
            prop_assert_eq!(custody.to_string(), text);
        }
    }
}
