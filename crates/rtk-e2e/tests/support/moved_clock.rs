//! Time travel for the shipped programs: every program started through [`MovedClock::command`],
//! and everything that program starts, reads a wall clock moved by what the test says, also while
//! it runs. The programs are unchanged. A small library, loaded by the dynamic linker in a mount
//! namespace of its own, answers their clock calls (`moved_clock.c`).
use std::cell::Cell;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

pub struct MovedClock {
    directory: tempfile::TempDir,
    /// Milliseconds.
    moved: Cell<i64>,
}

impl MovedClock {
    /// A clock that shows the present time. It needs a C compiler, which linking Rust needs too,
    /// and bubblewrap with unprivileged user namespaces.
    pub fn new() -> Self {
        let directory = rtk_testkit::private_tempdir().unwrap();
        let clock = Self {
            directory,
            moved: Cell::new(0),
        };
        clock.write();
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/moved_clock.c");
        let built = Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(clock.library())
            .arg(format!("-DCLOCK_FILE=\"{}\"", clock.file().display()))
            .arg(source)
            .status()
            .expect("a C compiler");
        assert!(built.success(), "the clock library did not build");
        std::fs::write(
            clock.directory.path().join("preload"),
            format!("{}\n", clock.library().display()),
        )
        .unwrap();
        clock
    }

    fn library(&self) -> PathBuf {
        self.directory.path().join("moved_clock.so")
    }

    fn file(&self) -> PathBuf {
        self.directory.path().join("milliseconds")
    }

    fn write(&self) {
        // Replaced as a whole: a program may read it at any moment.
        let next = self.directory.path().join("next");
        std::fs::write(&next, self.moved.get().to_string()).unwrap();
        std::fs::rename(next, self.file()).unwrap();
    }

    /// Let `days` pass for every program that reads this clock.
    pub fn pass_days(&self, days: u64) {
        self.pass(Duration::from_secs(days * 24 * 3600));
    }

    pub fn pass(&self, time: Duration) {
        self.moved
            .set(self.moved.get() + i64::try_from(time.as_millis()).unwrap());
        self.write();
    }

    /// Let the clock be `milliseconds` ahead of the right time, or behind it.
    pub fn set_off(&self, milliseconds: i64) {
        self.moved.set(milliseconds);
        self.write();
    }

    /// How far the clock is ahead.
    pub fn moved(&self) -> Duration {
        Duration::from_millis(self.moved.get().try_into().expect("a clock that is ahead"))
    }

    /// The words that go before a program to run it under this clock.
    pub fn starter(&self) -> Vec<std::ffi::OsString> {
        let command = self.command("");
        let mut words: Vec<_> = std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(OsStr::to_owned)
            .collect();
        words.pop();
        words
    }

    /// A command that runs `program` under this clock.
    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new("bwrap");
        // Everything is as it was, except that `/etc` has the linker's list of libraries to load
        // first, which only root could write in place.
        command.args(["--dev-bind", "/", "/", "--tmpfs", "/etc"]);
        for entry in std::fs::read_dir("/etc").unwrap().flatten() {
            let path = entry.path();
            if entry.file_name() == "ld.so.preload" {
                continue;
            }
            match std::fs::read_link(&path) {
                Ok(target) => command.arg("--symlink").arg(target).arg(&path),
                Err(_) => command.arg("--ro-bind-try").arg(&path).arg(&path),
            };
        }
        command
            .arg("--ro-bind")
            .arg(self.directory.path().join("preload"))
            .args(["/etc/ld.so.preload", "--"])
            .arg(program);
        command
    }
}
