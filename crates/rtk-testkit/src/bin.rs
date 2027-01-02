//! Build-and-locate workspace binaries for tests that run real processes.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

/// Launch a process that may deliberately abort at a failpoint (§15.4).
/// Disable Unix core dumps before exec so they cannot retain fixture secrets.
pub fn crash_command(executable: impl AsRef<std::ffi::OsStr>) -> Command {
    #[cfg(unix)]
    {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", r#"ulimit -c 0 && exec "$0" "$@""#])
            .arg(executable);
        command
    }
    #[cfg(not(unix))]
    Command::new(executable)
}

/// The folder for the programs built with their default features, in the profile directory.
const ORDINARY: &str = "ordinary";

/// Builds binary `bin` of workspace package `package` and returns its path.
///
/// Every program asked for this way lies in one folder under its own name, so each finds the
/// others beside itself as in an installation.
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

/// Build a real binary with the explicitly requested optional backend features. Cargo puts every
/// build of a program at one path, whatever its features. So each is saved at a place of its own,
/// also the one without extra features, and a later build with others leaves it as it was. The
/// feature set is part of the cache key and of that place, so concurrent fixtures cannot
/// silently reuse a binary built for a different deployment. The saved executable is replaced
/// atomically, so another test process may be running it while this one saves it again.
pub fn bin_path_with_features(package: &str, bin: &str, features: &[&str]) -> PathBuf {
    build(package, bin, features, true)
}

/// For cases that specifically verify the ordinary executable.
pub fn ordinary_bin(package: &str, bin: &str) -> PathBuf {
    build(package, bin, &[], false)
}

fn build(package: &str, bin: &str, features: &[&str], development: bool) -> PathBuf {
    static BUILT: Mutex<BTreeMap<(String, String, String), PathBuf>> = Mutex::new(BTreeMap::new());
    let root = test_root();
    let mut features = features.to_vec();
    let defaults = features.is_empty();
    let development = development
        && matches!(
            package,
            "rtkd" | "rtk-cli" | "rtk-broker" | "rtk-mcp" | "rtk-gateway" | "rtk-calls"
        );
    if development {
        features.push("dev-logs");
    }
    features.sort_unstable();
    features.dedup();
    let features = features.join(",");

    let key = (package.to_owned(), bin.to_owned(), features.clone());
    // Running fixtures must be able to launch cached clients during a long build of
    // a different feature set. Only cache misses wait on the target lock.
    let cached = || {
        BUILT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned()
    };
    if let Some(path) = cached() {
        return path;
    }

    let layout = Layout::of_current_exe();
    let lock_path = layout.target_dir.join("rtk-testkit-build.lock");
    let lock = File::create(&lock_path)
        .unwrap_or_else(|e| panic!("cannot create build lock {}: {e}", lock_path.display()));
    lock.lock()
        .unwrap_or_else(|e| panic!("cannot lock {}: {e}", lock_path.display()));

    if let Some(path) = cached() {
        return path;
    }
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

    let suffix = std::env::consts::EXE_SUFFIX;
    let built = layout.profile_dir.join(format!("{bin}{suffix}"));
    assert!(
        built.is_file(),
        "cargo built {package}/{bin} but {} does not exist",
        built.display()
    );
    let saved = if defaults {
        let ordinary = root.join(if development { ORDINARY } else { "plain" });
        std::fs::create_dir_all(&ordinary)
            .unwrap_or_else(|e| panic!("cannot create {}: {e}", ordinary.display()));
        ordinary.join(format!("{bin}{suffix}"))
    } else {
        let features = features.replace([',', '/'], "-");
        root.join(format!("{bin}-{features}{suffix}"))
    };
    save_executable(&built, &saved);
    BUILT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, saved.clone());
    saved
}

/// One private capture directory per harness process, outside disposable fixture state.
/// A command that clears its environment still finds it beside its saved test binary.
fn test_root() -> &'static Path {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        // A proof that runs in a guest has its program outside any Cargo target directory.
        let beside = std::env::current_exe()
            .ok()
            .and_then(|exe| Layout::of_exe(&exe))
            .map_or_else(std::env::temp_dir, |layout| layout.profile_dir);
        let root = tempfile::Builder::new()
            .prefix("rtk-test-run-")
            .tempdir_in(beside)
            .expect("test binary directory")
            .keep();
        let logs = root.join("diagnostics");
        (rtk_crypto::log::PRIVATE.directory)(&logs).expect("private test diagnostics");
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            previous(info);
            print_tails(&logs);
        }));
        root
    })
}

pub fn test_logs() -> PathBuf {
    test_root().join("diagnostics")
}

/// Every entry this test process has written to its diagnostic log. The first call starts that log:
/// make one before what is to be seen in it.
pub fn logged() -> Vec<serde_json::Value> {
    use rtk_crypto::log::{PRIVATE, Program, Step, note, read, start};
    use std::sync::{
        Once,
        atomic::{AtomicU64, Ordering},
    };
    static START: Once = Once::new();
    START.call_once(|| start(Program::Daemon, Some(test_logs()), PRIVATE));
    // The writer keeps the order, so once this entry is there all before it are. A full queue drops
    // entries, this one as well, so it is written until it arrives.
    static MARK: AtomicU64 = AtomicU64::new(0);
    let mark = MARK.fetch_add(1, Ordering::Relaxed);
    for _ in 0..1000 {
        note!(Debug, Step::Process, "log read by a test", mark);
        std::thread::sleep(std::time::Duration::from_millis(10));
        let mut rows = read(PRIVATE, &test_logs(), Default::default()).expect("test log");
        rows.retain(|row| row["pid"] == std::process::id());
        if rows.iter().any(|row| row["fields"]["mark"] == mark) {
            return rows;
        }
    }
    panic!("the diagnostic log of this test takes no entries");
}

fn print_tails(logs: &Path) {
    use std::io::Write;
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "Ratatoskr process logs: {}", logs.display());
    let Ok(rows) = rtk_crypto::log::read(rtk_crypto::log::PRIVATE, logs, Default::default()) else {
        return;
    };
    let mut by_process = BTreeMap::new();
    for row in &rows {
        by_process
            .entry(row["pid"].as_u64())
            .or_insert_with(Vec::new)
            .push(row);
    }
    for rows in by_process.values() {
        for row in &rows[rows.len().saturating_sub(5)..] {
            let _ = writeln!(stderr, "{row}");
        }
    }
}

/// Publish `built` under the name `saved` without ever opening for writing a file that a process
/// may execute.
///
/// Every test process saves the same build under the same name, and processes that
/// saved it earlier may be running it, or about to exec it, while another saves it again. The
/// build lock serializes the saves, not the executions. Copying over `saved` in place fails with
/// ETXTBSY ("Text file busy") while any process runs it, and makes a concurrent exec fail or see
/// a half-written file. So the new name is made under a temporary name in the same directory,
/// named for this process, and renamed over `saved`: the rename is atomic, and a running process
/// keeps the inode it started from.
///
/// The new name is a hard link to the built file, not a copy of it. A copy is a write, and a
/// file that is open for writing cannot be executed: a thread of this process that starts a
/// program while the copy is open forks a child that holds the open file until it execs, and
/// until then an exec of the saved file fails with ETXTBSY. A link writes nothing. Cargo and the
/// linker replace a build output by a new file and never write one in place, so a build of
/// another feature set leaves the saved file as it was. Where the file system cannot link, the
/// copy is the fallback.
///
/// When `saved` is already a link to the same file (another process saved the same unchanged
/// build), the rename does nothing and leaves the temporary name behind, so the temporary name is
/// removed afterwards if it is still there.
fn save_executable(built: &Path, saved: &Path) {
    let name = saved
        .file_name()
        .expect("saved executable has a file name")
        .to_string_lossy();
    let staged = saved.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    // What an earlier process with this ID left behind when it died.
    let _ = std::fs::remove_file(&staged);
    let made = std::fs::hard_link(built, &staged)
        .or_else(|_| std::fs::copy(built, &staged).map(drop))
        .and_then(|()| std::fs::rename(&staged, saved))
        .and_then(|()| match std::fs::remove_file(&staged) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        });
    if let Err(e) = made {
        let _ = std::fs::remove_file(&staged);
        panic!("save executable {}: {e}", saved.display());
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
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    /// Make `to` a copy of `from`, in a child process. A file that this process writes is open
    /// here for a while, and a thread that forks in that while hands the open file to a child
    /// that keeps it until it execs: the file cannot be run meanwhile. A child process writes
    /// the files these tests run, so that no handle to them is open here.
    fn copied_by_a_child(from: &str, to: &Path) {
        let copied = Command::new("cp").arg(from).arg(to).status().expect("cp");
        assert!(copied.success(), "copy {from}");
    }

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
        copied_by_a_child("/bin/sh", &built);
        copied_by_a_child("/bin/sh", &newer);
        // Bytes after the last segment tell the builds apart; the loader ignores them.
        let marked = Command::new("sh")
            .arg("-c")
            .arg(r#"printf '\nsaved by the second process' >> "$0""#)
            .arg(&newer)
            .status()
            .expect("sh");
        assert!(marked.success(), "mark the second build");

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

    /// Another test process saved the same unchanged build before this one, so the saved name is
    /// already a link to the built file: saving it again changes nothing and leaves nothing
    /// behind. A temporary name left by each such process would keep the executable of an older
    /// build alive across rebuilds.
    #[test]
    fn saving_an_unchanged_build_again_leaves_no_staging_file() {
        use std::os::unix::fs::MetadataExt;

        let exe = std::env::current_exe().expect("test executable");
        let dir = tempfile::tempdir_in(exe.parent().expect("executable directory"))
            .expect("temporary directory");
        let (built, saved) = (dir.path().join("built"), dir.path().join("saved"));
        copied_by_a_child("/bin/sh", &built);

        save_executable(&built, &saved);
        save_executable(&built, &saved);

        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["built", "saved"], "no staging file is left");
        assert_eq!(
            std::fs::metadata(&built).expect("built").ino(),
            std::fs::metadata(&saved).expect("saved").ino(),
            "the saved file is still the built one"
        );
    }

    /// Threads of this process start programs while a build is saved and run, as the tests that
    /// share a process do: the saved file is never busy. A child forked while the saved file was
    /// open for writing would hold it open until its exec, and the run would fail with ETXTBSY.
    #[test]
    fn saving_while_other_threads_start_programs_never_leaves_the_saved_file_busy() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let exe = std::env::current_exe().expect("test executable");
        let dir = tempfile::tempdir_in(exe.parent().expect("executable directory"))
            .expect("temporary directory");
        let (built, saved) = (dir.path().join("built"), dir.path().join("saved"));
        copied_by_a_child("/bin/sh", &built);

        let stop = AtomicBool::new(false);
        let mut busy = 0;
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = Command::new("/bin/true").status();
                    }
                });
            }
            for _ in 0..1000 {
                save_executable(&built, &saved);
                let run = Command::new(&saved)
                    .arg0("sh")
                    .args(["-c", "exit 0"])
                    .status();
                match run {
                    Ok(status) => assert!(status.success()),
                    Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => busy += 1,
                    Err(e) => panic!("run the saved copy: {e}"),
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        assert_eq!(busy, 0, "runs of the saved file that found it busy");
    }
}
