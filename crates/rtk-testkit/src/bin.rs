//! Build-and-locate workspace binaries for tests that run real processes.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

/// Builds binary `bin` of workspace package `package` and returns its path.
///
/// The build uses `Cargo.lock` as it is (`--locked`) and the same Cargo profile, target
/// directory and target triple as the running test executable (derived from
/// [`std::env::current_exe`]), so it reuses the artifacts the test build already produced.
/// Each (package, bin) pair is built once per test process; an
/// exclusive file lock in the target directory keeps concurrently running test binaries from
/// racing on the same build.
///
/// # Panics
///
/// Panics with Cargo's output when the build fails, and when the running executable is not
/// inside a Cargo target directory (for example a doctest).
pub fn bin_path(package: &str, bin: &str) -> PathBuf {
    bin_path_with_features(package, bin, &[])
}

/// Build a real binary with the explicitly requested optional backend features. The feature
/// set is part of the cache key and the saved executable name, so concurrent fixtures cannot
/// silently reuse a binary built for a different deployment.
pub fn bin_path_with_features(package: &str, bin: &str, features: &[&str]) -> PathBuf {
    static BUILT: Mutex<BTreeMap<(String, String, String), PathBuf>> = Mutex::new(BTreeMap::new());
    let mut features = features.to_vec();
    features.sort_unstable();
    features.dedup();
    let features = features.join(",");

    let mut built = BUILT.lock().unwrap_or_else(PoisonError::into_inner);
    let key = (package.to_owned(), bin.to_owned(), features.clone());
    if let Some(path) = built.get(&key) {
        return path.clone();
    }

    let layout = Layout::of_current_exe();
    let lock_path = layout.target_dir.join("rtk-testkit-build.lock");
    let lock = File::create(&lock_path)
        .unwrap_or_else(|e| panic!("cannot create build lock {}: {e}", lock_path.display()));
    lock.lock()
        .unwrap_or_else(|e| panic!("cannot lock {}: {e}", lock_path.display()));

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "build",
            "--quiet",
            "--locked",
            "--package",
            package,
            "--bin",
            bin,
        ])
        .arg("--profile")
        .arg(&layout.profile)
        .arg("--target-dir")
        .arg(&layout.target_dir);
    if let Some(triple) = &layout.triple {
        cmd.arg("--target").arg(triple);
    }
    if !features.is_empty() {
        cmd.arg("--features").arg(&features);
    }
    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("cannot run cargo to build {package}/{bin}: {e}"));
    assert!(
        output.status.success(),
        "cargo build of {package}/{bin} failed ({}):\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let path = layout
        .profile_dir
        .join(format!("{bin}{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.is_file(),
        "cargo built {package}/{bin} but {} does not exist",
        path.display()
    );
    let path = if features.is_empty() {
        path
    } else {
        let saved = layout.profile_dir.join(format!(
            "{bin}-{}{}",
            features.replace(',', "-"),
            std::env::consts::EXE_SUFFIX
        ));
        // Publish atomically: a process still running an earlier copy keeps its file, and the
        // new copy replaces only the name ("Text file busy" otherwise).
        let staged = layout.profile_dir.join(format!(
            ".{bin}-{}-{}.staged",
            features.replace(',', "-"),
            std::process::id()
        ));
        std::fs::copy(&path, &staged).expect("stage feature-specific executable");
        std::fs::rename(&staged, &saved).expect("save feature-specific executable");
        saved
    };
    drop(lock);
    built.insert(key, path.clone());
    path
}

/// Where the running test executable lives inside a Cargo target directory.
struct Layout {
    target_dir: PathBuf,
    triple: Option<String>,
    profile: String,
    profile_dir: PathBuf,
}

impl Layout {
    fn of_current_exe() -> Self {
        let exe = std::env::current_exe().expect("current executable path");
        Self::of_exe(&exe).unwrap_or_else(|| {
            panic!(
                "{} is not inside a Cargo target directory; bin_path works only in tests built by Cargo",
                exe.display()
            )
        })
    }

    /// `<target>/[<triple>/]<profile-dir>/{deps,examples}/<exe>`, where the target directory
    /// root is the one holding Cargo's `CACHEDIR.TAG`.
    fn of_exe(exe: &Path) -> Option<Self> {
        let mut profile_dir = exe.parent()?;
        if matches!(profile_dir.file_name()?.to_str()?, "deps" | "examples") {
            profile_dir = profile_dir.parent()?;
        }
        let profile = match profile_dir.file_name()?.to_str()? {
            "debug" => "dev".to_owned(),
            other => other.to_owned(),
        };
        let above = profile_dir.parent()?;
        // Cargo also puts a cache marker in a target-triple directory. Prefer the configured
        // root when it matches this executable's layout, so child builds do not nest the
        // triple twice. An unrelated environment value never relocates a running test.
        let configured = std::env::var_os("CARGO_TARGET_DIR")
            .and_then(|path| PathBuf::from(path).canonicalize().ok())
            .filter(|root| above == root || above.parent() == Some(root.as_path()));
        let (target_dir, triple) = if let Some(root) = configured {
            let triple = (above != root)
                .then(|| {
                    above
                        .file_name()
                        .and_then(|name| name.to_str())
                        .map(str::to_owned)
                })
                .flatten();
            (root, triple)
        } else if above.join("CACHEDIR.TAG").is_file() {
            (above.to_path_buf(), None)
        } else {
            let root = above.parent()?;
            if !root.join("CACHEDIR.TAG").is_file() {
                return None;
            }
            (
                root.to_path_buf(),
                Some(above.file_name()?.to_str()?.to_owned()),
            )
        };
        Some(Self {
            target_dir,
            triple,
            profile,
            profile_dir: profile_dir.to_path_buf(),
        })
    }
}
