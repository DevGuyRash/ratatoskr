//! PRD §20.1 and §7.8: the platform packages that release signers sign, one per component with its
//! own release line (§25 B2, B4): a Debian package on Linux and an archive elsewhere. The programs
//! that Ratatoskr installs and updates itself are signed on their own as well. Each carries its programs, the complete license and notice set
//! (§25 B1) and, when given, the release channel its installations pin.
//!
//! A package depends only on its inputs, so every signer who rebuilds it gets the same bytes.

use crate::{inventory::Metadata, license, notices, supply, workspace};
use serde::Serialize;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// In every package: which sources and compiler its programs came from.
const PROVENANCE: &str = "PROVENANCE.txt";

pub struct Program {
    pub name: &'static str,
    pub package: &'static str,
    /// Features beyond the package's defaults.
    pub features: &'static [&'static str],
    pub linux_only: bool,
    /// A C library instead of a program: its package carries the header and the generated bindings.
    pub library: bool,
    /// Whether `rtk install`, `rtkd release-update` or `rtk gateway install` takes this
    /// program alone, so that it needs a release line of its own.
    pub released_alone: bool,
}
pub struct Component {
    pub name: &'static str,
    /// The crate whose version its release line has (§25 B2, B4). Lines count on their own.
    pub versioned_by: &'static str,
    /// The capabilities whose evidence belongs to this component. Empty for the core, whose
    /// components serve everything that no other one names.
    pub capabilities: &'static [&'static str],
    /// The trust files it carries: a release channel for each package or program that is updated
    /// from it, and `release-trust`, which a system install pins.
    pub channels: &'static [&'static str],
    /// Those of Linux alone.
    pub linux_channels: &'static [&'static str],
    pub programs: &'static [Program],
    pub summary: &'static str,
}

pub const fn program(name: &'static str, package: &'static str) -> Program {
    Program {
        name,
        package,
        features: &[],
        linux_only: false,
        library: false,
        released_alone: false,
    }
}

pub const COMPONENTS: &[Component] = &[
    Component {
        name: "ratatoskr",
        versioned_by: "rtkd",
        capabilities: &[],
        channels: &["ratatoskr", "rtkd", "rtk-gateway", "release-trust"],
        linux_channels: &["rtk-cell-init"],
        programs: &[
            program("rtk", "rtk-cli"),
            program("rtk-mcp", "rtk-mcp"),
            // Every surface an operator can configure. `adapter-reference` is a fixture, and
            // `wasmtime` would add a JIT compiler that the default extension host does not need.
            Program {
                features: &[
                    "adapter-aws",
                    "adapter-ci",
                    "adapter-cloud",
                    "adapter-crypto",
                    "adapter-decrypt",
                    "adapter-git",
                    "adapter-llm",
                    "adapter-pkcs11",
                    "adapter-postgres",
                    "adapter-registry",
                    "adapter-ssh",
                    "postgres",
                ],
                released_alone: true,
                ..program("rtkd", "rtkd")
            },
            Program {
                features: &["cell-hypervisor"],
                linux_only: true,
                released_alone: true,
                ..program("rtk-cell-init", "rtk-custodian")
            },
        ],
        summary: "end-to-end-encrypted communication for people and agents",
    },
    Component {
        name: "ratatoskr-broker",
        versioned_by: "rtk-broker",
        capabilities: &[],
        channels: &["ratatoskr-broker"],
        linux_channels: &[],
        programs: &[program("rtk-broker", "rtk-broker")],
        summary: "standalone broker for Ratatoskr",
    },
    Component {
        name: "ratatoskr-gateway",
        versioned_by: "rtk-gateway",
        capabilities: &["reach.r1"],
        channels: &["ratatoskr-gateway"],
        linux_channels: &[],
        programs: &[Program {
            released_alone: true,
            ..program("rtk-gateway", "rtk-gateway")
        }],
        summary: "reference gateway for hosted assistants that use Ratatoskr",
    },
    Component {
        name: "ratatoskr-calls",
        versioned_by: "rtk-calls",
        capabilities: &["call.sframe"],
        channels: &["ratatoskr-calls"],
        linux_channels: &[],
        programs: &[
            program("rtk-calls-media", "rtk-calls"),
            program("rtk-forwarder", "rtk-calls"),
        ],
        summary: "call media process and forwarder for Ratatoskr",
    },
    Component {
        name: "ratatoskr-library",
        versioned_by: "rtk-ffi",
        capabilities: &[],
        channels: &["ratatoskr-library"],
        linux_channels: &[],
        programs: &[Program {
            library: true,
            ..program("rtk_ffi", "rtk-ffi")
        }],
        summary: "C library of Ratatoskr with its bindings for other languages",
    },
];

impl Component {
    /// Its archive for this system, where that is the package.
    pub fn archive(&self, version: &str) -> String {
        format!("{}.tar.gz", self.named(version))
    }
    /// Its installer for this system, which is made from the archive.
    pub fn installer(&self, version: &str) -> String {
        format!(
            "{}.{}",
            self.named(version),
            if cfg!(windows) { "msi" } else { "pkg" }
        )
    }
    fn named(&self, version: &str) -> String {
        format!(
            "{}-{}-{}-{}",
            self.name,
            version,
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    }
    /// The trust files it carries on this platform.
    pub fn channels(&self) -> impl Iterator<Item = &'static str> {
        let linux = self.linux_channels.iter();
        self.channels
            .iter()
            .chain(linux.filter(|_| cfg!(target_os = "linux")))
            .copied()
    }
    /// The programs it has on this platform.
    pub fn programs(&self) -> impl Iterator<Item = &'static Program> {
        self.programs
            .iter()
            .filter(|program| cfg!(target_os = "linux") || !program.linux_only)
    }
}
/// Every program a release ships on this platform.
pub fn programs() -> Vec<&'static Program> {
    COMPONENTS.iter().flat_map(Component::programs).collect()
}
impl Program {
    pub fn file_name(&self) -> String {
        if self.library {
            use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
            return format!("{DLL_PREFIX}{}{DLL_SUFFIX}", self.name);
        }
        format!("{}{}", self.name, std::env::consts::EXE_SUFFIX)
    }
}

/// Test fixtures in a resolved `cargo tree` (lines `name vX (…)|features`) of a shipped program.
/// `rtk` alone carries the rehearsal harness and with it the reference adapter (§21.2).
pub fn fixtures(program: &Program, tree: &str) -> Vec<String> {
    const FEATURES: &[&str] = &[
        "cell-test-backend",
        "adapter-reference",
        "test-support",
        "test-clock",
        "dev-logs",
    ];
    let mut found = Vec::new();
    for line in tree.lines() {
        let Some((package, features)) = line.split_once('|') else {
            continue;
        };
        let name = package.split_whitespace().next().unwrap_or_default();
        let features = features.trim_end_matches("(*)").trim();
        for feature in features.split(',').filter(|f| FEATURES.contains(f)) {
            if program.name != "rtk" || !matches!(feature, "adapter-reference" | "test-support") {
                found.push(format!("{}: {name} with {feature}", program.name));
            }
        }
        if name == "rtk-testkit" || (name == "rtk-harness" && program.name != "rtk") {
            found.push(format!("{}: {name}", program.name));
        }
    }
    found.sort();
    found.dedup();
    found
}

/// `packages.json`: what a build made, and from what. Two signers who built the same have the same
/// list.
#[derive(Debug, Serialize)]
pub struct Packages {
    pub provenance: Provenance,
    pub packages: Vec<Packaged>,
}
#[derive(Debug, Serialize)]
pub struct Provenance {
    /// The full commit, with `-dirty` after it when the checkout had changes.
    pub commit: String,
    pub compiler: String,
    pub lock_sha256: String,
}
impl Provenance {
    fn of(root: &Path) -> Result<Self, String> {
        let first_line = |command: &mut Command| {
            supply::run(command.current_dir(root)).map(|output| {
                let text = String::from_utf8_lossy(&output.stdout);
                text.lines().next().unwrap_or_default().to_owned()
            })
        };
        let lock = std::fs::read(root.join("Cargo.lock")).map_err(|e| e.to_string())?;
        Ok(Self {
            commit: first_line(Command::new("git").args([
                "describe",
                "--always",
                "--dirty",
                "--abbrev=40",
                "--exclude=*",
            ]))?,
            compiler: first_line(Command::new("rustc").arg("--version"))?,
            lock_sha256: supply::digest(&lock),
        })
    }
}

/// One file to sign: `rtkd release sign` takes it and its version from the list by name.
#[derive(Debug, Serialize)]
pub struct Packaged {
    /// The component, or the program that is released alone.
    pub name: &'static str,
    pub file: String,
    /// The release line's number for this version (§7.8 compares these to refuse a rollback).
    pub version: u64,
    pub sha256: String,
}

/// `major.minor.patch` as the one increasing number release statements carry.
pub fn release_number(version: &str) -> Result<u64, String> {
    let parts = version
        .split('.')
        .map(|part| part.parse::<u64>().ok().filter(|part| *part < 1000))
        .collect::<Option<Vec<_>>>();
    match parts.as_deref() {
        Some([major, minor, patch]) => Ok(major * 1_000_000 + minor * 1000 + patch),
        _ => Err(format!(
            "{version}: a release version is three numbers below 1000"
        )),
    }
}

/// The version of `component`'s own release line.
pub fn version<'a>(metadata: &'a Metadata, component: &Component) -> Result<&'a str, String> {
    metadata
        .packages
        .iter()
        .find(|package| package.source.is_none() && package.name == component.versioned_by)
        .map(|package| package.version.as_str())
        .ok_or_else(|| format!("no crate {} in the workspace", component.versioned_by))
}

/// Package `components` from the programs in `binaries`, and list the results in
/// `packages.json`. `bindings` holds what `rtk-ffi`'s generator wrote. `channels` holds each release line's `<name>.rce`; a public release needs them.
pub fn all(
    root: &Path,
    metadata: &Metadata,
    components: &[Component],
    binaries: &Path,
    bindings: &Path,
    channels: Option<&Path>,
    output: &Path,
) -> Result<Packages, String> {
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    std::fs::create_dir_all(output).map_err(|e| e.to_string())?;
    let documents = tempfile::tempdir_in(output).map_err(|e| e.to_string())?;
    license::stage(root, &workspace::packages()?, documents.path())?;
    notices::write(root, metadata, documents.path())?;
    let provenance = Provenance::of(root)?;
    let provenance_of = |component: &Component, version: &str| {
        format!(
            "{} {version}\nCommit: {}\nCompiler: {}\nCargo.lock SHA-256: {}\n\n\
             Each program carries the list of its dependencies: cargo audit bin PROGRAM reads it.\n",
            component.name, provenance.commit, provenance.compiler, provenance.lock_sha256
        )
    };

    let mut packaged = Vec::new();
    for component in components {
        let version = version(metadata, component)?;
        let number = release_number(version)?;
        std::fs::write(
            documents.path().join(PROVENANCE),
            provenance_of(component, version),
        )
        .map_err(|e| e.to_string())?;
        let staging = tempfile::tempdir_in(output).map_err(|e| e.to_string())?;
        let programs = stage(
            component,
            binaries,
            documents.path(),
            bindings,
            channels,
            staging.path(),
        )?;
        let mut tree = tempfile::tempfile_in(output).map_err(|e| e.to_string())?;
        license::tar(staging.path(), tree.try_clone().map_err(|e| e.to_string())?)?;
        let tree = gzip(&mut tree)?;

        let (file, bytes) = if cfg!(target_os = "linux") {
            let architecture = match std::env::consts::ARCH {
                "x86_64" => "amd64",
                "aarch64" => "arm64",
                other => return Err(format!("no Debian architecture for {other}")),
            };
            let control = control(component, version, architecture, &programs, output)?;
            let members = [
                ("debian-binary", b"2.0\n".as_slice()),
                ("control.tar.gz", &control),
                ("data.tar.gz", &tree),
            ];
            (
                format!("{}_{version}_{architecture}.deb", component.name),
                ar(&members),
            )
        } else {
            (component.archive(version), tree)
        };
        let mut add = |name, file: String, bytes: Vec<u8>| -> Result<(), String> {
            std::fs::write(output.join(&file), &bytes).map_err(|e| format!("{file}: {e}"))?;
            packaged.push(Packaged {
                name,
                file,
                version: number,
                sha256: supply::digest(&bytes),
            });
            Ok(())
        };
        add(component.name, file, bytes)?;
        for program in component.programs().filter(|p| p.released_alone) {
            let path = binaries.join(program.file_name());
            let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let file = format!(
                "{}-{version}-{platform}{}",
                program.name,
                std::env::consts::EXE_SUFFIX
            );
            add(program.name, file, bytes)?;
        }
    }
    let packages = Packages {
        provenance,
        packages: packaged,
    };
    let list = serde_json::to_vec_pretty(&packages).map_err(|e| e.to_string())?;
    std::fs::write(output.join("packages.json"), list).map_err(|e| e.to_string())?;
    Ok(packages)
}

/// Lay a component out as it is installed, and return its staged programs.
fn stage(
    component: &Component,
    binaries: &Path,
    documents: &Path,
    bindings: &Path,
    channels: Option<&Path>,
    staging: &Path,
) -> Result<Vec<PathBuf>, String> {
    let copy = |from: &Path, to: &Path| {
        std::fs::create_dir_all(to.parent().unwrap_or(to))
            .and_then(|()| std::fs::copy(from, to))
            .map_err(|e| format!("cannot stage {}: {e}", from.display()))
    };
    let mut staged = Vec::new();
    for shipped in component.programs() {
        let program = shipped.file_name();
        let place = if shipped.library {
            "usr/lib"
        } else {
            "usr/bin"
        };
        let target = staging.join(place).join(&program);
        copy(&binaries.join(&program), &target)?;
        let bytes = std::fs::read(&target).map_err(|e| e.to_string())?;
        crate::logging::release_binary(&bytes)?;
        // §25 B1: the package's notices do not travel with a program that is fetched alone.
        if shipped.released_alone && !contains(&bytes, notices::TITLE.as_bytes()) {
            return Err(format!(
                "{program} carries no notices; build it with cargo xtask auditable"
            ));
        }
        if shipped.library {
            stage_library(&program, binaries, bindings, staging, &copy)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        staged.push(target);
    }
    let directory = staging.join("usr/share/doc").join(component.name);
    for name in [
        "LICENSE-APACHE",
        "LICENSE-MIT",
        notices::FILE,
        notices::STANDARD_LIBRARY_FILE,
        PROVENANCE,
    ] {
        copy(&documents.join(name), &directory.join(name))?;
    }
    // The recipe of the image for confined agents belongs to the daemon that starts them.
    if component
        .programs
        .iter()
        .any(|program| program.name == "rtkd")
    {
        copy(
            &workspace::root().join("packaging/agent-image/Containerfile"),
            &staging.join("usr/share/ratatoskr/agent-image/Containerfile"),
        )?;
    }
    if let Some(channels) = channels {
        for line in component.channels() {
            let name = format!("{line}.rce");
            copy(
                &channels.join(&name),
                &staging.join("usr/share/ratatoskr/channels").join(&name),
            )?;
        }
    }
    Ok(staged)
}

/// What a program in C or another language needs beside the library (§17.5, "Library").
fn stage_library(
    library: &str,
    binaries: &Path,
    bindings: &Path,
    staging: &Path,
    copy: &dyn Fn(&Path, &Path) -> Result<u64, String>,
) -> Result<(), String> {
    copy(&bindings.join("rtk.h"), &staging.join("usr/include/rtk.h"))?;
    let kept = staging.join("usr/share/ratatoskr/bindings");
    let entries = std::fs::read_dir(bindings).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        copy(&entry.path(), &kept.join(entry.file_name()))?;
    }
    // A linker on Windows reads the import library, never the library itself.
    if cfg!(windows) {
        let import = format!("{library}.lib");
        copy(
            &binaries.join(&import),
            &staging.join("usr/lib").join(&import),
        )?;
    }
    Ok(())
}

fn contains(bytes: &[u8], text: &[u8]) -> bool {
    bytes.windows(text.len()).any(|window| window == text)
}

/// The Debian control archive. The C library is the only dependency: everything else is linked in.
fn control(
    component: &Component,
    version: &str,
    architecture: &str,
    programs: &[PathBuf],
    output: &Path,
) -> Result<Vec<u8>, String> {
    let mut glibc = (0, 0);
    for program in programs {
        let bytes = std::fs::read(program).map_err(|e| format!("{}: {e}", program.display()))?;
        glibc = glibc.max(required_glibc(&bytes));
    }
    let directory = tempfile::tempdir_in(output).map_err(|e| e.to_string())?;
    std::fs::write(
        directory.path().join("control"),
        format!(
            "Package: {}\nVersion: {version}\nArchitecture: {architecture}\n\
             Maintainer: Ratatoskr maintainers\nSection: net\nPriority: optional\n\
             Depends: libc6 (>= {}.{}), libgcc-s1\nHomepage: {}\nDescription: {}\n",
            component.name,
            glibc.0,
            glibc.1,
            env!("CARGO_PKG_REPOSITORY"),
            component.summary
        ),
    )
    .map_err(|e| e.to_string())?;
    let mut tree = tempfile::tempfile_in(output).map_err(|e| e.to_string())?;
    license::tar(
        directory.path(),
        tree.try_clone().map_err(|e| e.to_string())?,
    )?;
    gzip(&mut tree)
}

/// The newest `GLIBC_x.y` symbol version a program names.
fn required_glibc(program: &[u8]) -> (u32, u32) {
    const PREFIX: &[u8] = b"GLIBC_";
    program
        .windows(PREFIX.len())
        .enumerate()
        .filter(|(_, window)| *window == PREFIX)
        .filter_map(|(at, _)| {
            let rest = &program[at + PREFIX.len()..];
            let end = rest
                .iter()
                .position(|byte| !byte.is_ascii_digit() && *byte != b'.')?;
            let mut numbers = std::str::from_utf8(&rest[..end]).ok()?.split('.');
            Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
        })
        .max()
        .unwrap_or((2, 17))
}

fn gzip(tree: &mut File) -> Result<Vec<u8>, String> {
    use std::io::Seek;
    tree.rewind().map_err(|e| e.to_string())?;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::copy(tree, &mut encoder).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())
}

/// The `ar` container of a Debian package, without times or owners.
fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = b"!<arch>\n".to_vec();
    for (name, bytes) in members {
        // Writing to a vector cannot fail.
        let _ = writeln!(
            archive,
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
            0,
            0,
            0,
            "100644",
            bytes.len()
        );
        archive.extend_from_slice(bytes);
        if bytes.len() % 2 == 1 {
            archive.push(b'\n');
        }
    }
    archive
}
