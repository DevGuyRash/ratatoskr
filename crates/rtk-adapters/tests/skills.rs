use rtk_adapters::skills::{TIER_E_SKILL, install_tier_e_skill};
use std::fs;

#[test]
fn skill_install_is_atomic_idempotent_and_preserves_user_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = install_tier_e_skill(dir.path()).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), TIER_E_SKILL);
    assert_eq!(install_tier_e_skill(dir.path()).unwrap(), path);
    fs::write(&path, "user instructions").unwrap();
    assert!(install_tier_e_skill(dir.path()).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "user instructions");
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn existing_fifo_is_refused_without_opening_a_blocking_stream() {
    let dir = tempfile::tempdir().unwrap();
    let skill = dir.path().join("ratatoskr-inbox");
    fs::create_dir(&skill).unwrap();
    nix::unistd::mkfifo(&skill.join("SKILL.md"), nix::sys::stat::Mode::S_IRUSR).unwrap();
    assert!(install_tier_e_skill(dir.path()).is_err());
}
