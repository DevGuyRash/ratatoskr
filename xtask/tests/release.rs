//! DEC-B1, §7.8 and §22.8 on what a release ships: the notice set, the packages and the fixtures
//! that must never be in them.
use std::path::Path;
use xtask::{
    installer,
    inventory::Metadata,
    notices,
    package::{self, program},
    workspace,
};

fn dependency(root: &Path, name: &str, files: &[(&str, &str)]) -> serde_json::Value {
    let directory = root.join(name);
    for (file, text) in files {
        let path = directory.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::create_dir_all(&directory).unwrap();
    serde_json::json!({
        "name": name, "version": "1.2.3", "manifest_path": directory.join("Cargo.toml"),
        "source": "registry", "license": "MIT", "repository": format!("https://example.invalid/{name}"),
        "authors": ["Fixture Author"], "links": null, "targets": []
    })
}

fn metadata(packages: Vec<serde_json::Value>) -> Metadata {
    serde_json::from_value(serde_json::json!({ "packages": packages })).unwrap()
}

#[test]
fn every_dependency_needs_a_license_text_of_its_own_or_a_supplied_one() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let supplement = root.join("supplement");
    std::fs::create_dir(&supplement).unwrap();
    let list = |text: &str| std::fs::write(supplement.join("sources.toml"), text).unwrap();
    list("text = []\n");
    let graph = metadata(vec![
        dependency(
            root,
            "own",
            &[("LICENSE-MIT", "own text"), ("NOTICE", "own notice")],
        ),
        dependency(root, "nested", &[("deps/c/MIT.LICENSE", "own text")]),
        // Neither a source file named after licensing nor a bare notice is a license.
        dependency(
            root,
            "silent",
            &[("src/copying.rs", "code"), ("NOTICE", "a notice")],
        ),
        dependency(root, "empty", &[("LICENSE", " \n")]),
    ]);
    let missing = notices::render(&graph, &supplement).unwrap_err();
    assert!(
        missing.contains("silent@1.2.3 (MIT)")
            && missing.contains("https://example.invalid/silent")
            && missing.contains("empty@1.2.3")
            && !missing.contains("own@")
            && !missing.contains("nested@"),
        "{missing}"
    );

    std::fs::write(supplement.join("supplied.txt"), "supplied text").unwrap();
    let supplied = "[[text]]\nfile = 'supplied.txt'\nsource = 'https://example.invalid/LICENSE'\n";
    list(&format!(
        "{supplied}packages = ['silent@1.2.3', 'empty@1.2.3']\n"
    ));
    let text = notices::render(&graph, &supplement).unwrap();
    for expected in ["own text", "own notice", "a notice", "supplied text"] {
        assert_eq!(text.matches(expected).count(), 1, "{expected}: {text}");
    }
    assert!(text.contains("from https://example.invalid/LICENSE"));
    assert!(text.contains("https://static.crates.io/crates/silent/silent-1.2.3.crate"));

    // A bump leaves the old entry behind and the new version uncovered.
    list(&format!(
        "{supplied}packages = ['silent@1.2.2', 'empty@1.2.3']\n"
    ));
    let stale = notices::render(&graph, &supplement).unwrap_err();
    assert!(
        stale.contains("silent@1.2.2 is not a locked package")
            && stale.contains("silent@1.2.3 (MIT)"),
        "{stale}"
    );
}

#[test]
fn a_shipped_program_never_contains_a_test_fixture() {
    let daemon = program("rtkd", "rtkd");
    let found = package::fixtures(
        &daemon,
        "rtk-custodian v0.1.0 (/x)|adapter-aws,adapter-reference (*)\n\
         rtk-mls v0.1.0 (/x)|test-support\nrtk-harness v0.1.0 (/x)|\nserde v1.0.0|derive\n",
    );
    assert_eq!(
        found,
        [
            "rtkd: rtk-custodian with adapter-reference",
            "rtkd: rtk-harness",
            "rtkd: rtk-mls with test-support"
        ]
    );
    for program in [
        &daemon,
        &program("rtk", "rtk-cli"),
        &program("rtk-broker", "rtk-broker"),
    ] {
        let found = package::fixtures(
            program,
            "rtk-env v0.1.0 (/x)|test-clock (*)\nrtk-env v0.1.0 (/x)|test-clock\n",
        );
        assert_eq!(
            found,
            [format!("{}: rtk-env with test-clock", program.name)]
        );
    }
    // The CLI's rehearsal exception covers only the rehearsal features.
    let found = package::fixtures(
        &program("rtk", "rtk-cli"),
        "rtk-harness v0.1.0 (/x)|\nrtk-custodian v0.1.0 (/x)|adapter-reference,cell-test-backend\n",
    );
    assert_eq!(found, ["rtk: rtk-custodian with cell-test-backend"]);
}

#[test]
fn release_numbers_grow_with_the_version() {
    let number = |version| package::release_number(version).unwrap();
    assert!(number("0.1.0") < number("0.1.1"));
    assert!(number("0.1.999") < number("0.2.0"));
    assert!(number("0.999.999") < number("1.0.0"));
    for version in ["1.0", "1.0.0-rc.1", "1.0.1000", ""] {
        assert!(package::release_number(version).is_err(), "{version}");
    }
}

/// A system install pins `release-trust`, and every tier-one system has one (§17.5).
#[test]
fn the_package_brings_what_a_system_install_pins() {
    let component = package::COMPONENTS
        .iter()
        .find(|component| component.name == "ratatoskr")
        .unwrap();
    assert!(component.channels.contains(&"release-trust"));
}

/// The programs look for `share` beside `bin`, and only root may write where root runs them.
#[cfg(unix)]
#[test]
fn the_macos_installer_puts_a_component_where_its_programs_find_the_rest() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (usr, root) = (dir.path().join("usr"), dir.path().join("root"));
    for (file, text) in [
        ("bin/rtk", "program"),
        ("share/ratatoskr/channels/rtkd.rce", "pin"),
    ] {
        let path = usr.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    installer::lay_out("ratatoskr", &usr, &root).unwrap();
    let installed = root.join("Library/Ratatoskr/ratatoskr");
    assert_eq!(
        std::fs::read(installed.join("bin/rtk")).unwrap(),
        b"program"
    );
    let channel = installed.join("share/ratatoskr/channels/rtkd.rce");
    assert_eq!(std::fs::read(channel).unwrap(), b"pin");
    let found = root.join("private/etc/paths.d/org.ratatoskr.ratatoskr");
    assert_eq!(
        std::fs::read_to_string(&found).unwrap(),
        "/Library/Ratatoskr/ratatoskr/bin\n"
    );
    for directory in ["Library", "Library/Ratatoskr", "private/etc/paths.d"] {
        let mode = std::fs::metadata(root.join(directory))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o755, "{directory}");
    }
}

/// The whole way on the system itself: package, installer, and what is in it again. Windows needs
/// WiX for it, which only the machines that build releases have.
#[cfg(any(target_os = "macos", windows))]
#[cfg_attr(windows, ignore = "needs WiX 5.0.2")]
#[test]
fn an_installer_holds_what_its_package_holds() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let programs = dir.path().join("programs");
    std::fs::create_dir(&programs).unwrap();
    for program in package::programs() {
        let content = format!("{} {}", program.name, notices::TITLE);
        std::fs::write(programs.join(program.file_name()), content).unwrap();
        if cfg!(windows) && program.library {
            std::fs::write(
                programs.join(format!("{}.lib", program.file_name())),
                "import",
            )
            .unwrap();
        }
    }
    let bindings = dir.path().join("bindings");
    std::fs::create_dir(&bindings).unwrap();
    std::fs::write(bindings.join("rtk.h"), "header").unwrap();
    let mut graph = xtask::inventory::metadata(&workspace::root()).unwrap();
    graph
        .packages
        .iter_mut()
        .find(|p| p.name == "rtk-gateway")
        .unwrap()
        .version = "7.8.9".into();
    let output = dir.path().join("packages");
    let components = package::COMPONENTS;
    package::all(
        &workspace::root(),
        &graph,
        components,
        &programs,
        &bindings,
        None,
        &output,
    )
    .unwrap();
    for component in components {
        let version = package::version(&graph, component).unwrap();
        let made =
            installer::make(&graph, &output.join(component.archive(version)), &output).unwrap();
        assert_eq!(
            made.file_name()
                .unwrap()
                .to_string_lossy()
                .contains("7.8.9"),
            component.name == "ratatoskr-gateway"
        );
        let opened = dir.path().join(component.name);
        let (mut open, inside) = if cfg!(windows) {
            // An administrative installation only unpacks.
            let mut open = Command::new("msiexec");
            open.arg("/a").arg(&made).arg("/qn");
            open.arg(format!("TARGETDIR={}", opened.display()));
            (open, format!("Ratatoskr Programs/{}", component.name))
        } else {
            let mut open = Command::new("/usr/sbin/pkgutil");
            open.arg("--expand-full").arg(&made).arg(&opened);
            (
                open,
                format!("Payload/Library/Ratatoskr/{}", component.name),
            )
        };
        assert!(open.status().unwrap().success());
        for program in component.programs() {
            let name = program.file_name();
            let held = [opened.join(&inside), opened.join("PFiles64").join(&inside)]
                .into_iter()
                .find(|at| at.is_dir())
                .unwrap_or_else(|| panic!("nothing unpacked for {}", component.name));
            let place = if program.library {
                assert_eq!(
                    std::fs::read(held.join("include/rtk.h")).unwrap(),
                    b"header"
                );
                "lib"
            } else {
                "bin"
            };
            assert_eq!(
                std::fs::read(held.join(place).join(name)).unwrap(),
                format!("{} {}", program.name, notices::TITLE).as_bytes()
            );
        }
    }
    assert!(installer::make(&graph, &dir.path().join("other-1.0.0.tar.gz"), &output).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn packages_carry_their_programs_notices_and_channel_and_repeat_exactly() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let programs = dir.path().join("programs");
    let channels = dir.path().join("channels");
    std::fs::create_dir(&programs).unwrap();
    std::fs::create_dir(&channels).unwrap();
    for program in package::programs() {
        let bytes = format!(
            "{} GLIBC_2.2.5\0GLIBC_2.39\0GLIBC_PRIVATE\0{}\0",
            program.name,
            notices::TITLE
        );
        std::fs::write(programs.join(program.file_name()), bytes).unwrap();
    }
    let bindings = dir.path().join("bindings");
    std::fs::create_dir(&bindings).unwrap();
    for name in ["rtk.h", "ratatoskr.py"] {
        std::fs::write(bindings.join(name), name).unwrap();
    }
    for component in package::COMPONENTS {
        for line in component.channels() {
            std::fs::write(channels.join(format!("{line}.rce")), line).unwrap();
        }
    }
    // §25 B2: a fix of the gateway raises the gateway's number alone.
    let mut graph = xtask::inventory::metadata(&workspace::root()).unwrap();
    let gateway = graph
        .packages
        .iter_mut()
        .find(|p| p.name == "rtk-gateway")
        .unwrap();
    gateway.version = "7.8.9".into();
    let build = |output: &str| {
        package::all(
            &workspace::root(),
            &graph,
            package::COMPONENTS,
            &programs,
            &bindings,
            Some(&channels),
            &dir.path().join(output),
        )
    };
    let first = build("first").unwrap().packages;
    let digests = |packages: &[package::Packaged]| {
        packages
            .iter()
            .map(|package| (package.file.clone(), package.sha256.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(digests(&first), digests(&build("second").unwrap().packages));

    for package in &first {
        let gateway = package.name.ends_with("gateway");
        assert_eq!(package.version == 7_008_009, gateway, "{}", package.file);
        assert_eq!(package.file.contains("7.8.9"), gateway, "{}", package.file);
    }

    let deb = |name: &str| first.iter().find(|package| package.name == name).unwrap();
    let shell_in = |name: &str, script: &str| {
        let output = Command::new("sh")
            .args(["-euc", script, "sh"])
            .arg(dir.path().join("first").join(&deb(name).file))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let shell = |script: &str| shell_in("ratatoskr", script);
    let control = shell("ar p \"$1\" control.tar.gz | tar -xzO ./control");
    assert!(control.contains("Depends: libc6 (>= 2.39)"), "{control}");
    let listing = shell("ar p \"$1\" data.tar.gz | tar -tzv");
    for path in [
        "./usr/bin/rtkd",
        "./usr/bin/rtk-cell-init",
        "./usr/share/doc/ratatoskr/THIRD-PARTY-NOTICES.txt",
        "./usr/share/doc/ratatoskr/RUST-STANDARD-LIBRARY-NOTICES.html",
        "./usr/share/doc/ratatoskr/LICENSE-MIT",
        "./usr/share/doc/ratatoskr/PROVENANCE.txt",
        "./usr/share/ratatoskr/agent-image/Containerfile",
        "./usr/share/ratatoskr/channels/ratatoskr.rce",
        "./usr/share/ratatoskr/channels/rtk-gateway.rce",
        "./usr/share/ratatoskr/channels/rtkd.rce",
        "./usr/share/ratatoskr/channels/rtk-cell-init.rce",
        "./usr/share/ratatoskr/channels/release-trust.rce",
    ] {
        assert!(listing.contains(path), "{path}: {listing}");
    }
    assert!(
        listing
            .lines()
            .any(|line| line.starts_with("-rwxr-xr-x") && line.ends_with("/rtkd")),
        "{listing}"
    );

    // §17.5, "Library": what another language needs comes with the library.
    let library = shell_in("ratatoskr-library", "ar p \"$1\" data.tar.gz | tar -tz");
    for path in [
        "./usr/lib/librtk_ffi.so",
        "./usr/include/rtk.h",
        "./usr/share/ratatoskr/bindings/ratatoskr.py",
        "./usr/share/doc/ratatoskr-library/THIRD-PARTY-NOTICES.txt",
    ] {
        assert!(library.contains(path), "{path}: {library}");
    }

    let list: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("first/packages.json")).unwrap())
            .unwrap();
    let commit = list["provenance"]["commit"].as_str().unwrap();
    assert!(commit.trim_end_matches("-dirty").len() == 40, "{commit}");

    // The daemon alone, as `rtkd release-update` and `rtk install --system` take it.
    let alone = first.iter().find(|package| package.name == "rtkd").unwrap();
    assert_eq!(
        std::fs::read(dir.path().join("first").join(&alone.file)).unwrap(),
        std::fs::read(programs.join("rtkd")).unwrap()
    );

    // §25 B1: a program that is fetched alone carries its notices itself.
    std::fs::write(programs.join("rtkd"), "no notices GLIBC_2.39\0").unwrap();
    assert!(build("silent").unwrap_err().contains("no notices"));
    std::fs::remove_file(programs.join("rtkd")).unwrap();
    assert!(build("third").unwrap_err().contains("rtkd"));
}

/// §22.8 on a small program: its own paths and its dependency's would both be in it.
#[test]
fn a_program_does_not_depend_on_where_it_was_built() {
    let dir = tempfile::tempdir_in(workspace::target_dir(&workspace::root())).unwrap();
    let build = |place: &str| {
        let source = dir.path().join(place);
        std::fs::create_dir_all(source.join("src")).unwrap();
        std::fs::write(
            source.join("Cargo.toml"),
            "[package]\nname='place'\nversion='1.0.0'\nedition='2024'\n[dependencies]\nitoa='=1.0.18'\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(
            source.join("src/main.rs"),
            "fn main() { let n = std::env::args().count(); println!(\"{} {}\", file!(), itoa::Buffer::new().format(100 / (n - 1))); }\n",
        )
        .unwrap();
        let cargo = xtask::supply::cargo_path();
        xtask::supply::run(
            std::process::Command::new(&cargo)
                .current_dir(&source)
                .args(["generate-lockfile", "--offline"]),
        )
        .unwrap();
        let built = xtask::supply::release_build(
            &cargo,
            &source,
            &source.join("output"),
            &[&program("place", "place")],
            None,
        )
        .unwrap();
        assert_eq!(built.len(), 1);
        std::fs::read(&built[0]).unwrap()
    };
    let first = build("a");
    assert!(
        first == build("another/and/longer/place"),
        "the two builds differ"
    );
    // §22.2: what was compiled is the checked vendor tree, which stays for a comparison.
    let vendored = dir.path().join("a/output/vendor/itoa-1.0.18/src/lib.rs");
    assert!(vendored.is_file());
    let here = dir.path().to_str().unwrap().as_bytes();
    assert!(!first.windows(here.len()).any(|window| window == here));
}
