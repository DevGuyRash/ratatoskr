use std::fs;

use rtk_adapters::activation::{
    ActivationAdapter, ActivationCommand, ActivationRequest, Briefing, ProcessLauncher,
};
use rtk_adapters::file_drop::{DropPayload, FileDrop, SignedDropMessage, text_drop_message};
use rtk_adapters::hooks::{
    INBOX_FETCH_COMMAND, install_claude_hooks, install_codex_notify, uninstall_claude_hooks,
    uninstall_codex_notify,
};
use rtk_adapters::profile::{
    AdapterProfile, AssistantClassification, AssistantKind, ClassificationStatus,
};
use rtk_adapters::pty::{
    BRACKETED_PASTE_BEGIN, BRACKETED_PASTE_END, InjectionReceipt, ScreenPattern, ScreenState,
    TierCDecision, TierCEnvelope, TierCListing, TierCWrapper, frame_quoted_message,
    strip_terminal_controls,
};
use rtk_crypto::{KeyClass, SeededRng, Signature, SigningKey, sha256};
use rtk_types::{
    EnforcementClass, HasOutcome, HeaderDigest, MessageRef, ReachClass, Seq, SpaceId, Timestamp,
    WakeLevel,
};

fn message_ref() -> MessageRef {
    MessageRef {
        space: SpaceId::from_bytes([7; 16]),
        seq: Seq(3),
        header_digest: HeaderDigest::from_bytes([9; 32]),
    }
}

#[test]
fn hook_install_uninstall_round_trip_is_idempotent() {
    let home = tempfile::tempdir().unwrap();

    assert!(install_claude_hooks(home.path()).unwrap().changed);
    assert!(!install_claude_hooks(home.path()).unwrap().changed);
    let settings = fs::read_to_string(home.path().join(".claude/settings.json")).unwrap();
    assert_eq!(settings.matches(INBOX_FETCH_COMMAND).count(), 3);
    assert!(uninstall_claude_hooks(home.path()).unwrap().changed);
    assert!(!uninstall_claude_hooks(home.path()).unwrap().changed);
    assert!(
        !fs::read_to_string(home.path().join(".claude/settings.json"))
            .unwrap()
            .contains(INBOX_FETCH_COMMAND)
    );

    assert!(install_codex_notify(home.path()).unwrap().changed);
    assert!(!install_codex_notify(home.path()).unwrap().changed);
    let codex = fs::read_to_string(home.path().join(".codex/config.toml")).unwrap();
    assert!(codex.contains("notify"));
    assert!(codex.contains("rtk"));
    assert!(uninstall_codex_notify(home.path()).unwrap().changed);
    assert!(!uninstall_codex_notify(home.path()).unwrap().changed);
}

#[test]
fn file_drop_is_framed_secret_safe_and_write_protected() {
    let root = tempfile::tempdir().unwrap();
    let drop = FileDrop::open(root.path().join("inbox")).unwrap();
    let message = text_drop_message(message_ref(), "hello\nworld")
        .unwrap()
        .with_flags(true, true);
    let receipt = drop.write_verified(&message).unwrap();
    let round_trip = FileDrop::read(&receipt.path).unwrap();
    assert_eq!(round_trip, message);
    assert_eq!(round_trip.payload.render(), "hello\nworld");
    assert_eq!(drop.records().unwrap(), vec![receipt.path.clone()]);
    assert!(
        !drop
            .write_verified(&message)
            .unwrap()
            .path
            .as_os_str()
            .is_empty()
    );
    let mut rng = SeededRng::from_u64(7);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let signed = SignedDropMessage::sign(message.clone(), &device).unwrap();
    assert_eq!(drop.write_signed(&signed).unwrap().message, message.message);
    let mut invalid_signed = signed.clone();
    invalid_signed.signature = Signature::from_bytes(&[0; 64]);
    assert!(matches!(
        drop.write_signed(&invalid_signed),
        Err(rtk_adapters::AdapterError::ListingSignatureInvalid)
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(drop.root()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(receipt.path).unwrap().permissions().mode() & 0o777,
            0o440
        );
        fs::set_permissions(drop.root(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            FileDrop::open(drop.root()),
            Err(rtk_adapters::AdapterError::PermissionDenied)
        ));
        fs::set_permissions(drop.root(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    let secret = rtk_adapters::file_drop::secret_drop_message(
        message_ref(),
        rtk_types::SecretHandle::new(
            rtk_types::SecretHandleId::from_bytes([4; 16]),
            "deploy".to_owned(),
            rtk_types::SecretKind::Token,
            Vec::new(),
            None,
            Timestamp::from_millis(100),
            Vec::new(),
        ),
        rtk_types::UseClass::Veiled,
    )
    .unwrap();
    assert!(matches!(secret.payload, DropPayload::Secret { .. }));
    assert!(!secret.payload.render().contains("value"));
}

#[derive(Default)]
struct FakeLauncher {
    launches: usize,
}

impl ProcessLauncher for FakeLauncher {
    type Handle = usize;

    fn launch(
        &mut self,
        _command: &ActivationCommand,
        briefing: &Briefing,
    ) -> Result<Self::Handle, rtk_adapters::AdapterError> {
        assert!(briefing.render().unwrap().contains("Secret handles:"));
        self.launches += 1;
        Ok(self.launches)
    }
}

#[test]
fn activation_requires_validation_and_obeys_cap() {
    let command = ActivationCommand::new("claude", Vec::<String>::new()).unwrap();
    let request = |validated| ActivationRequest {
        command: command.clone(),
        briefing: Briefing::empty(),
        validated,
    };
    let mut adapter = ActivationAdapter::new(FakeLauncher::default(), 1);
    assert_eq!(
        adapter.activate(request(false)).unwrap_err().outcome(),
        rtk_types::Outcome::SignatureInvalid
    );
    assert_eq!(adapter.activate(request(true)).unwrap().handle, 1);
    assert_eq!(adapter.active_slots(), 1);
    assert_eq!(
        adapter.activate(request(true)).unwrap_err().outcome(),
        rtk_types::Outcome::Overloaded
    );
    adapter.finish();
    assert_eq!(adapter.active_slots(), 0);
    assert!(adapter.activate(request(true)).is_ok());
}

#[test]
fn a1_unexamined_floor_is_explicit() {
    let classification = AssistantClassification::unexamined(AssistantKind::Muse);
    let report = classification.floor_report();
    assert_eq!(report.wake_status, "not yet examined");
    assert_eq!(report.floor.enforcement_class, EnforcementClass::X0);
    assert_eq!(report.floor.reach_class, ReachClass::R0);
    assert!(!report.floor.wake_registered);
    assert!(matches!(
        classification.wake,
        ClassificationStatus::Unexamined
    ));
    let unlisted = AssistantKind::parse_name("new-harness").unwrap();
    assert!(unlisted.is_a1_assistant());
    assert_eq!(
        AdapterProfile::tier_c(ReachClass::R3).wake_tier,
        rtk_types::WakeTier::C
    );
}

#[test]
fn whole_screen_matching_and_sanitized_framing_are_fail_closed() {
    let pattern = ScreenPattern::from_template("READY {{name}}>", 32).unwrap();
    assert!(pattern.matches("READY agent>").is_some());
    assert!(pattern.matches("noise READY agent>").is_none());
    assert!(pattern.matches("READY agent> extra").is_none());
    assert_eq!(strip_terminal_controls("a\x1b[31mred\x1b[0m\n✓"), "ared\n✓");
    let framed = frame_quoted_message("hi\x1b[31m there");
    assert!(framed.starts_with(BRACKETED_PASTE_BEGIN.as_bytes()));
    assert!(framed.ends_with(format!("{}\r", BRACKETED_PASTE_END).as_bytes()));
    let middle = &framed[BRACKETED_PASTE_BEGIN.len()..framed.len() - BRACKETED_PASTE_END.len() - 1];
    assert!(!middle.contains(&0x1b));
}

fn signed_wrapper() -> (TierCWrapper, tempfile::NamedTempFile) {
    let artifact = tempfile::NamedTempFile::new().unwrap();
    fs::write(artifact.path(), b"fake harness").unwrap();
    let envelope = TierCEnvelope::new("C", "token", "default").unwrap();
    let pattern = ScreenPattern::literal("READY\n").unwrap();
    let mut rng = SeededRng::from_u64(42);
    let signer = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let listing = TierCListing::sign(
        "fake",
        "1.0.0",
        sha256(b"fake harness"),
        envelope.clone(),
        pattern,
        Timestamp::from_millis(1),
        &signer,
    )
    .unwrap();
    let wrapper = TierCWrapper::new(listing, artifact.path(), envelope, WakeLevel::Normal).unwrap();
    (wrapper, artifact)
}

#[test]
fn screen_parser_never_panics_on_arbitrary_input() {
    use proptest::prelude::*;
    proptest!(|(template in "[ -~]{0,256}", screen in "[ -~\\n]{0,256}")| {
        let pattern = ScreenPattern::from_template(template, 64);
        if let Ok(pattern) = pattern {
            let _ = pattern.matches(&screen);
        }
    });
}

#[test]
fn tier_c_injects_only_at_idle_and_queues_refusals() {
    let (mut wrapper, _artifact) = signed_wrapper();
    let injected = wrapper.decide_for_screen("READY\n", "hello").unwrap();
    assert!(matches!(
        injected,
        TierCDecision::Injected {
            receipt: InjectionReceipt::WrittenToPty,
            ..
        }
    ));
    assert!(matches!(
        wrapper
            .decide(ScreenState::PartialInput, "READY\n", "later")
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper
            .decide(ScreenState::PermissionPrompt, "READY\n", "later2")
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper
            .decide(ScreenState::ConfirmationPrompt, "READY\n", "later3")
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper
            .decide(ScreenState::Streaming, "READY\n", "later4")
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper.decide_for_screen("different\n", "later5").unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert_eq!(wrapper.pending_len(), 5);
    assert_eq!(wrapper.pop_pending().as_deref(), Some("later"));
}

#[test]
fn tier_c_rejects_digest_mismatch_bad_signature_and_interrupt() {
    let (wrapper, artifact) = signed_wrapper();
    let listing = wrapper.listing().clone();
    fs::write(artifact.path(), b"changed harness").unwrap();
    assert!(matches!(
        TierCWrapper::new(
            listing.clone(),
            artifact.path(),
            wrapper.envelope().clone(),
            WakeLevel::Normal
        ),
        Err(rtk_adapters::AdapterError::ArtifactDigestMismatch)
    ));
    let mut bad_listing = listing;
    bad_listing.signatures[0].signature = Signature::from_bytes(&[0; 64]);
    assert!(matches!(
        bad_listing.verify(),
        Err(rtk_adapters::AdapterError::ListingSignatureInvalid)
    ));
    let mut rng = SeededRng::from_u64(44);
    let signer_a = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let signer_b = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let threshold_listing = TierCListing::sign_threshold(
        "fake",
        "1.0.0",
        sha256(b"threshold artifact"),
        TierCEnvelope::new("C", "token", "default").unwrap(),
        ScreenPattern::literal("READY\n").unwrap(),
        Timestamp::from_millis(2),
        2,
        &[&signer_a, &signer_b],
    )
    .unwrap();
    threshold_listing.verify().unwrap();
    let (wrapper, artifact) = signed_wrapper();
    assert!(matches!(
        TierCWrapper::new(
            wrapper.listing().clone(),
            artifact.path(),
            wrapper.envelope().clone(),
            WakeLevel::Interrupt
        ),
        Err(rtk_adapters::AdapterError::InterruptNotSupported)
    ));
}

#[test]
fn tier_e_data_never_claims_wake() {
    assert_eq!(
        rtk_adapters::skills::tier_e_skill().wake_tier,
        rtk_types::WakeTier::E
    );
    assert!(
        rtk_adapters::skills::tier_e_mcp_tools()
            .iter()
            .all(|tool| !tool.can_wake)
    );
}

#[cfg(feature = "pty")]
#[cfg(unix)]
#[test]
fn pty_fake_tui_receives_only_idle_injection() {
    let script = tempfile::NamedTempFile::new().unwrap();
    let script_body = b"printf 'READY\\n'\nread line\nprintf 'DONE\\n'\n";
    fs::write(script.path(), script_body).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(script.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let envelope = TierCEnvelope::new("C", "token", "default").unwrap();
    let mut rng = SeededRng::from_u64(43);
    let signer = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let listing = TierCListing::sign(
        "sh",
        "1.0.0",
        sha256(&fs::read("/bin/sh").unwrap()),
        envelope.clone(),
        ScreenPattern::literal("READY\n").unwrap(),
        Timestamp::from_millis(1),
        &signer,
    )
    .unwrap();
    let wrapper = TierCWrapper::new(listing, "/bin/sh", envelope, WakeLevel::Normal).unwrap();
    let mut session = wrapper
        .launch("/bin/sh", &[script.path().display().to_string()])
        .unwrap();
    let mut screen = String::new();
    for _ in 0..50 {
        screen.push_str(&session.read_available().unwrap());
        if screen.contains("READY") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(screen.contains("READY"));
    let no_write = session.inject_if_idle("PARTIAL", "blocked").unwrap();
    assert!(matches!(no_write, TierCDecision::Fallback { .. }));
    let write = session.inject_if_idle("READY\n", "hello").unwrap();
    assert!(matches!(write, TierCDecision::Injected { .. }));
    let _ = session.kill();
}
