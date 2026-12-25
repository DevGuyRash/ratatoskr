//! The error-watcher template that ships with the daemon (PRD §11.8): what its module counts as
//! the same error, and when it reports one.
mod common;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use common::*;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use rtk_wasm::*;
use std::path::PathBuf;

fn extensions() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rtkd-core/extensions")
}

/// The module that ships is the one its source describes. `RTK_BLESS_GOLDEN=1` writes it.
#[test]
fn the_shipped_module_is_assembled_from_its_source() {
    let built = wat::parse_file(extensions().join("error-watcher.wat")).unwrap();
    let shipped = extensions().join("error-watcher.wasm");
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::write(&shipped, &built).unwrap();
    }
    assert!(
        std::fs::read(shipped).unwrap() == built,
        "error-watcher.wasm differs from error-watcher.wat"
    );
}

/// The arguments of one watch request, in the canonical encoding a request carries.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn observed(target: &str, observed: &str) -> InvocationInput {
    #[derive(serde::Serialize)]
    struct Arguments<'a> {
        target: &'a str,
        steps: Vec<&'a str>,
        observed: &'a str,
        expected: &'a str,
        severity: rtk_proto::Severity,
    }
    InvocationInput::Endpoint {
        header: None,
        plaintext: zeroize::Zeroizing::new(
            rtk_codec::to_vec(&Arguments {
                target,
                steps: vec!["build", "run"],
                observed,
                expected: "it passes",
                severity: rtk_proto::Severity::High,
            })
            .unwrap(),
        ),
    }
}

/// It reads plaintext and has output, so it runs in a confined process, as it does under the daemon.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_is_reported_when_new_and_again_each_time_its_count_doubles_from_four() {
    if !isolate_test(
        "an_error_is_reported_when_new_and_again_each_time_its_count_doubles_from_four",
    )
    .await
    {
        return;
    }
    // The confined process can open no file.
    let source = include_str!("../../rtkd-core/extensions/error-watcher.wat");
    let host = network_host();
    let capabilities = [Capability::Plaintext, Capability::Output, Capability::State];
    let mut manifest = manifest(capabilities.clone());
    manifest.state = Some(StateSchema {
        name: "test.example.counts".parse().unwrap(),
        max_bytes: 4096,
    });
    manifest.output_destinations = ["defect-report".to_owned()].into();
    let instance = ExtensionInstance::install(
        rtk_types::RegistrationId::from_bytes([4; 16]),
        compiled(&*host, manifest, source),
        isolated_placement(),
        Budgets::default(),
        HostServices::default(),
    )
    .unwrap();
    authorize(&instance, capabilities);
    instance
        .acknowledge_declaration(instance.declaration().unwrap())
        .unwrap();
    // The count this occurrence reached, and the fingerprint and count it reported, if any.
    let see = |target: &str, text: &str| {
        let input = observed(target, text);
        let InvocationInput::Endpoint { plaintext, .. } = &input else {
            unreachable!()
        };
        let body = plaintext.to_vec();
        let result = instance.invoke(scope(), input).unwrap();
        assert!(result.output.len() <= 1);
        let report = result.output.first().map(|output| {
            assert_eq!(output.bytes[16..], body[..]);
            let word = |at: usize| u64::from_le_bytes(output.bytes[at..at + 8].try_into().unwrap());
            (word(0), word(8))
        });
        (result.value, report)
    };
    let (count, first) = see("build", "error E0308 at main.rs:10 after 12 s");
    assert_eq!(count, 1);
    let (fingerprint, occurrences) = first.expect("a new error is reported");
    assert_eq!(occurrences, 1);
    for count in 2..=16 {
        let (seen, report) = see(
            "build",
            &format!("error E0308 at main.rs:{} after {count} s", count * 97),
        );
        assert_eq!(seen, count);
        let doubled = [4, 8, 16].contains(&count);
        let expected = doubled.then_some((fingerprint, u64::try_from(count).unwrap()));
        assert_eq!(report, expected, "occurrence {count}");
    }
    // Another code, another target, or the same text split differently is another error.
    for (target, text) in [
        ("build", "error E0499 at main.rs:10 after 12 s"),
        ("deploy", "error E0308 at main.rs:10 after 12 s"),
        ("builderror", " E0308 at main.rs:10 after 12 s"),
    ] {
        let (count, report) = see(target, text);
        assert_eq!(count, 1, "{target}: {text}");
        assert_ne!(report.unwrap().0, fingerprint);
    }
}
