//! PRD §17.5. Which Linux installation journeys run before the proof can count.
#[path = "support/install_parts.rs"]
mod install_parts;

#[test]
fn a_typo_never_selects_a_partial_run() {
    for names in [&["wakign"][..], &["journey", "wakign"]] {
        assert!(install_parts::select(names).unwrap_err().contains("wakign"));
    }
}

#[test]
fn the_full_proof_requires_the_wake_and_restart_journey() {
    assert!(install_parts::select(&[]).unwrap().contains(&"waking"));
    assert_eq!(
        install_parts::select(&["waking", "waking"]).unwrap(),
        ["waking"]
    );
}

#[test]
fn the_partner_bridge_has_its_own_guest() {
    assert_eq!(
        install_parts::select(&["partner-bridge"]).unwrap(),
        ["partner-bridge"]
    );
}
