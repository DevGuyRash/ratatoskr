use std::path::PathBuf;

/// Resolves a test executable through PATH and returns only executable regular files.
#[allow(dead_code)]
pub fn program(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join(name))
        .find(|candidate| program_is_executable(candidate))
}

#[allow(dead_code)]
pub fn python3(test: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let candidates = std::env::split_paths(&path).map(|directory| directory.join("python3"));
    for candidate in candidates {
        if !program_is_executable(&candidate) {
            continue;
        }
        let canonical = std::fs::canonicalize(&candidate).ok();
        let Some(canonical) = canonical else {
            continue;
        };
        if !canonical
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("python"))
        {
            continue;
        }
        let valid = std::process::Command::new(&canonical)
            .args(["-c", "import sys; assert sys.version_info >= (3, 8)"])
            .output()
            .is_ok_and(|output| output.status.success());
        if valid {
            return Some(canonical);
        }
    }
    eprintln!("skipping {test}: a working `python3` was not found on PATH");
    None
}

#[allow(dead_code)]
fn program_is_executable(candidate: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::metadata(candidate) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[allow(dead_code)]
pub fn require_program(name: &str, test: &str) -> Option<PathBuf> {
    let program = program(name);
    if program.is_none() {
        eprintln!("skipping {test}: `{name}` was not found on PATH");
    }
    program
}

use std::collections::BTreeSet;

use rtk_crypto::{ContentCommitment, FrankingKey, FrankingTag, KeyClass, SeededRng, SigningKey};
use rtk_proto::*;
use rtk_types::*;

pub fn dispatch(payload: Payload, level: WakeLevel) -> DispatchableMessage {
    let mut rng = SeededRng::from_u64(42);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let broker = SigningKey::generate(&mut rng, KeyClass::Broker);
    let handle = match &payload {
        Payload::Secret(secret) => Some(secret.handle.clone()),
        _ => None,
    };
    let kind = payload.kind();
    let body = SealedBody::new(payload, FrankingKey::from_bytes([14; 32]));
    let (size_bucket, plaintext) = body.to_plaintext(&[]).unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let request_id = RequestId::from_bytes([3; 16]);
    let mut header = PublicHeader {
        space,
        thread: ThreadId::from_bytes([2; 16]),
        sender_device: DeviceId::from_bytes([4; 16]),
        kind,
        op_class: OpClass::Inform,
        request_id,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space, &request_id),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket,
        audience: Audience::ThreadSubscribers,
        wake_requested: level,
        wake_targets: if level == WakeLevel::None {
            BTreeSet::new()
        } else {
            BTreeSet::from([
                PrincipalId::from_bytes([5; 16]),
                PrincipalId::from_bytes([6; 16]),
            ])
        },
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: None,
        idempotency_key: IdempotencyKey([13; 16]),
        content_commitment: ContentCommitment([0; 32]),
        policy_generation: Generation(0),
        capability_ref: None,
        prev_link: ChainLink::GENESIS,
    };
    header.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &header.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let signed = Signed::sign(header, &device).unwrap();
    let aad = signed.aad().unwrap();
    let annotation = Signed::sign(
        DeliveryAnnotation {
            space,
            seq: Seq(42),
            generation: Generation(0),
            delivered_at: Timestamp::from_millis(1),
            wake_granted: level,
            header_digest: signed.digest().unwrap(),
            epoch: 9,
            franking_tag: FrankingTag([0; 32]),
        },
        &broker,
    )
    .unwrap();
    let opened = UnvalidatedMessage::new(annotation, signed, Vec::new())
        .open(
            &broker.verifying_key(),
            &device.verifying_key(),
            &aad,
            &plaintext,
        )
        .unwrap();
    let admission = AdmissionChecked::attest(&opened);
    let honesty = HeaderHonest::check(&opened, None, false).unwrap();
    let request = RequestChecked::not_a_request(&opened).unwrap();
    let consent = ConsentApplied::attest(&opened);
    let validated = ValidatedMessage::new(opened, admission, honesty, request, consent).unwrap();
    let gates = GatesPassed::attest(&validated, level);
    DispatchableMessage::new(validated, gates, handle, None).unwrap()
}

pub fn text(text: &str, level: WakeLevel) -> DispatchableMessage {
    dispatch(
        Payload::Text(TextPayload {
            text: text.to_owned(),
            supersedes: None,
        }),
        level,
    )
}
