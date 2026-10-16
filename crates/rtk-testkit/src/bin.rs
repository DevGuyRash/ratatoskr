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
/// silently reuse a binary built for a different deployment. The saved executable is replaced
/// atomically, so another test process may be running it while this one saves it again.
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
        save_executable(&path, &saved);
        saved
    };
    drop(lock);
    built.insert(key, path.clone());
    path
}

/// Publish a copy of `built` under the name `saved` without ever opening `saved` for writing.
///
/// Every test process saves the same feature build under the same name, and processes that
/// saved it earlier may be running it, or about to exec it, while another saves it again. The
/// build lock serializes the saves, not the executions. Copying over `saved` in place fails with
/// ETXTBSY ("Text file busy") while any process runs it, and makes a concurrent exec fail or see
/// a half-written file. So the copy goes to a temporary name in the same directory, named for
/// this process, and is renamed over `saved`: the rename is atomic, a running process keeps the
/// inode it started from, and no process ever execs a file that is open for writing.
fn save_executable(built: &Path, saved: &Path) {
    let name = saved
        .file_name()
        .expect("saved executable has a file name")
        .to_string_lossy();
    let staged = saved.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    if let Err(e) = std::fs::copy(built, &staged).and_then(|_| std::fs::rename(&staged, saved)) {
        let _ = std::fs::remove_file(&staged);
        panic!("save feature-specific executable {}: {e}", saved.display());
    }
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::save_executable;
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    /// Another test process is running the saved copy when this one saves the same feature
    /// build again: the save succeeds, the new file is complete, and the running process keeps
    /// its own copy.
    #[test]
    fn saving_over_a_running_executable_replaces_it_and_leaves_the_running_process_alone() {
        // Next to the test executable, where this suite already runs programs from.
        let exe = std::env::current_exe().expect("test executable");
        let dir = tempfile::tempdir_in(exe.parent().expect("executable directory"))
            .expect("temporary directory");
        let (built, newer, saved) = (
            dir.path().join("built"),
            dir.path().join("newer"),
            dir.path().join("saved"),
        );
        std::fs::copy("/bin/sh", &built).expect("first build");
        std::fs::copy("/bin/sh", &newer).expect("second build");
        // Bytes after the last segment tell the builds apart; the loader ignores them.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&newer)
            .and_then(|mut file| file.write_all(b"\nsaved by the second process"))
            .expect("mark the second build");

        save_executable(&built, &saved);
        // Named `sh` for programs that choose what to run by their name (busybox).
        let mut running = Command::new(&saved)
            .arg0("sh")
            .args(["-c", "read line; exit 0"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("run the saved copy");
        // What breaks an in-place save: no process may write a file that another is running.
        let in_place = std::fs::copy(&newer, &saved).expect_err("a running executable is busy");
        assert_eq!(in_place.kind(), std::io::ErrorKind::ExecutableFileBusy);

        save_executable(&newer, &saved);

        assert_eq!(
            std::fs::read(&saved).expect("saved copy"),
            std::fs::read(&newer).expect("second build")
        );
        let status = Command::new(&saved)
            .arg0("sh")
            .args(["-c", "exit 7"])
            .status()
            .expect("run the replacement");
        assert_eq!(status.code(), Some(7));
        assert!(
            running.try_wait().expect("poll").is_none(),
            "the process that was running the old copy is undisturbed"
        );
        drop(running.stdin.take());
        assert!(running.wait().expect("wait").success());
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["built", "newer", "saved"], "no staging file is left");
    }
}
