//! T-CELL on a Linux KVM host (PRD §7.11 T-CELL, CI-1′, CI-2, CI-5; spec 06 §2.5).
//!
//! Each veiled run gets a fresh virtual machine under KVM (QEMU's `q35` machine): no network
//! device, no shared filesystem, no inherited descriptors besides its one channel, a fixed one-CPU
//! and fixed-memory allotment, its memory its own. Its root filesystem is an in-memory
//! initramfs holding only the cell's init (`rtk-cell-init`) and the veiled program the policy
//! names by digest, so nothing it writes persists. The one channel is the machine's serial
//! line: the value goes in once, one symbol comes out. The custodian destroys the machine at the
//! end of the run budget whatever happened inside it, and the agent sees only the symbol, at the
//! scheduled slot (C4).
//!
//! L cells run on cores not shared with E cells (§7.11 T-CELL). A core is a physical core: its
//! hardware threads (SMT siblings) share its execution units, so the custodian reserves for its
//! cells the whole physical core of the last CPU it may run on, every hardware thread of it,
//! and reports them all; the sandbox launcher starts every E cell on the other cores' threads,
//! and forbids it to change that (`rtkd-core`'s sandbox). Each cell's machine is started from a
//! thread confined to the reserved core's threads this process may use, so QEMU and every
//! thread it starts are born there and QEMU's own sandbox forbids them to move; the custodian
//! checks every thread of the machine before the value goes in. A host whose core topology
//! cannot be read, or that allows the custodian no physical core besides the reserved one,
//! cannot keep cells off E cells' cores and does not construct T-CELL. Physical and
//! microarchitectural channels beyond the core (shared caches, power) remain T-SIDE.
//!
//! A host without a usable `/dev/kvm`, QEMU, its kernel image or the cell init reports T-CELL
//! unavailable, and veiled uses stay `capability-absent`.
use crate::cell_guest::{
    DELIVERY, Delivery, MAX_HEADER_BYTES, MAX_VALUE_BYTES, PROGRAM, READY, ROOT, SYMBOL,
};
use crate::cells::Placement;
use crate::value::SecretValue;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Why there is no cell, in the log and as this function's answer. Only for what fails before a
/// value is delivered (rule 7).
macro_rules! because {
    ($level:ident, $why:literal) => {{
        rtk_env::log::Context::cell_preparation().enter(|| {
            rtk_env::log::note!($level, rtk_env::log::Step::CellPrepare, $why);
        });
        $why
    }};
}

/// QEMU, the hypervisor's user-space half.
const QEMU: &str = "/usr/bin/qemu-system-x86_64";
/// Lists the cell init's shared libraries once, when the backend is set up.
const LDD: &str = "/usr/bin/ldd";
/// A cell's fixed memory.
const MEMORY: &str = "256";
/// The largest veiled program directory packed into a cell.
const MAX_PROGRAM_BYTES: u64 = 256 * 1024 * 1024;

/// The KVM cell backend.
pub struct Hypervisor {
    kernel: PathBuf,
    programs: PathBuf,
    /// The initramfs entries of the cell init and its libraries, without the trailer.
    base: Vec<u8>,
    /// The directories those entries create.
    directories: BTreeSet<String>,
    /// The hardware threads of the physical core cells run on, which no E cell runs on.
    core: Vec<usize>,
    /// Those of them this process may use: where each cell's machine runs.
    threads: nix::sched::CpuSet,
}

/// The verified guest and its boot image. Dropping the child kills it, including on
/// cancellation during admission, delivery or execution.
pub(crate) struct Guest {
    cell: tokio::process::Child,
    _image: tempfile::NamedTempFile,
}

impl Hypervisor {
    /// The backend this host can construct, or why it cannot. `init` is the `rtk-cell-init`
    /// binary; `programs` holds each veiled program in a directory named by its SHA-256, as
    /// `program` plus any files it needs at their absolute paths.
    /// With `expected`, the cell init's bytes must hash to it: the digest that
    /// the release channel accepted or the conformance record names (§7.11, §20.1).
    pub fn detect(
        init: &Path,
        programs: &Path,
        expected: Option<[u8; 32]>,
    ) -> Result<Self, &'static str> {
        if !cfg!(target_arch = "x86_64") {
            return Err(because!(Info, "T-CELL is built for x86-64 KVM hosts only"));
        }
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .map_err(|_| because!(Info, "no usable /dev/kvm on this host"))?;
        if !Path::new(QEMU).is_file() {
            return Err(because!(Info, "QEMU is not installed"));
        }
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|_| because!(Info, "the host kernel release is unknown"))?;
        let release = release.trim();
        let kernel = [
            PathBuf::from(format!("/usr/lib/modules/{release}/vmlinuz")),
            PathBuf::from(format!("/boot/vmlinuz-{release}")),
        ]
        .into_iter()
        .find(|path| std::fs::File::open(path).is_ok())
        .ok_or_else(|| because!(Info, "no readable kernel image for the cell"))?;
        if !init.is_file() {
            return Err(because!(Info, "the cell init is not installed"));
        }
        let mut base = Cpio::default();
        for (path, mode) in [("dev", 0o040755), ("cell", 0o040755), (ROOT, 0o040755)] {
            base.directory(path, mode);
        }
        // The cell's devices: its one channel, the console and null.
        base.device("dev/ttyS0", 4, 64);
        base.device("dev/console", 5, 1);
        base.device("dev/null", 1, 3);
        // The veiled program's own root: what its directory provisions goes below it, and so
        // never replaces the init or a library the init loads.
        base.directory(&format!("{ROOT}/tmp"), 0o041777);
        base.device(&format!("{ROOT}/dev/null"), 1, 3);
        let init_bytes =
            std::fs::read(init).map_err(|_| because!(Info, "the cell init is unreadable"))?;
        if expected.is_some_and(|digest| rtk_crypto::sha256(&init_bytes) != digest) {
            return Err(because!(
                Info,
                "the cell init is not its signed distribution's"
            ));
        }
        base.file("init", 0o100755, &init_bytes);
        for library in libraries(init)? {
            let bytes = std::fs::read(&library)
                .map_err(|_| because!(Info, "a cell init library is unreadable"))?;
            base.file(
                library
                    .to_str()
                    .ok_or_else(|| because!(Info, "a cell init library path"))?
                    .trim_start_matches('/'),
                0o100755,
                &bytes,
            );
        }
        // The physical core of the last CPU this process may run on is the cells', with every
        // hardware thread it has; E cells get the other cores.
        let allowed = nix::sched::sched_getaffinity(nix::unistd::Pid::from_raw(0))
            .map_err(|_| because!(Info, "the cores this host allows are unknown"))?;
        let cpus: Vec<usize> = (0..nix::sched::CpuSet::count())
            .filter(|cpu| allowed.is_set(*cpu).unwrap_or(false))
            .collect();
        let last = *cpus
            .last()
            .ok_or_else(|| because!(Info, "the cores this host allows are unknown"))?;
        let core = hardware_threads(last)?;
        if cpus.iter().all(|cpu| core.contains(cpu)) {
            return Err(
                "T-CELL needs a physical core no E cell runs on, and this host allows one core",
            );
        }
        let mut threads = nix::sched::CpuSet::new();
        for cpu in cpus.iter().filter(|cpu| core.contains(cpu)) {
            threads
                .set(*cpu)
                .map_err(|_| because!(Info, "the cells' core"))?;
        }
        Ok(Self {
            kernel,
            programs: programs.to_owned(),
            base: base.bytes,
            directories: base.directories,
            core,
            threads,
        })
    }

    /// What the custodian reports as the construction.
    pub(crate) fn construction(&self) -> String {
        format!(
            "T-CELL: a fresh KVM virtual machine per run on the physical core of CPUs {:?}, which no E cell runs on; no network device, no shared filesystem, one serial channel, destroyed at its run budget",
            self.core
        )
    }

    /// The hardware threads of the physical core cells run on: E cells never run on any.
    pub(crate) fn core(&self) -> &[usize] {
        &self.core
    }

    /// Start without a delivery. Only the trusted init runs before admission.
    pub(crate) async fn start(
        self: std::sync::Arc<Self>,
        digest: [u8; 32],
        permit: &crate::cells::CorePermit,
    ) -> Result<Guest, &'static str> {
        use rtk_env::log::{Context, Span, Step};
        let begin = |step| {
            Context::cell_preparation()
                .enter(|| Span::begin(step, Some(crate::cells::START_BUDGET)))
        };
        let span = begin(Step::CellPrepare);
        let owner = self.clone();
        // A timed-out caller cannot cancel a blocking image read or process
        // creation. Keep the core reserved until that work actually stops.
        let building = permit.clone();
        let initramfs = tokio::task::spawn_blocking(move || {
            let _permit = building;
            owner.initramfs(&digest)
        })
        .await
        .map_err(|_| because!(Warn, "the cell image"))
        .flatten();
        let initramfs = before_delivery(span, initramfs)?;
        let span = begin(Step::CellStart);
        let mut command = tokio::process::Command::new(QEMU);
        command
            .args([
                "-machine",
                "q35,accel=kvm",
                "-cpu",
                "host",
                "-smp",
                "1",
                "-m",
                MEMORY,
                "-nodefaults",
                "-no-user-config",
                "-display",
                "none",
                "-vga",
                "none",
                "-monitor",
                "none",
                "-parallel",
                "none",
                "-serial",
                "stdio",
                "-nic",
                "none",
                "-no-reboot",
                "-sandbox",
                "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                "-kernel",
            ])
            .arg(&self.kernel)
            .arg("-initrd")
            .arg(initramfs.path())
            // The cell uses nothing on the PCI bus, and searching it takes most of the boot, above all
            // where this host is itself a virtual machine.
            .args(["-append", "rdinit=/init quiet loglevel=0 panic=-1 pci=off"])
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            // Cancelling the run destroys the cell (CI-2).
            .kill_on_drop(true);
        // The machine is started from a thread confined to the cells' core: QEMU and every
        // thread it starts are born on it, and its sandbox (`resourcecontrol=deny`) keeps them
        // there.
        let threads = self.threads;
        let runtime = tokio::runtime::Handle::current();
        let (spawned, started) = tokio::sync::oneshot::channel();
        let spawning = permit.clone();
        let launch = async {
            std::thread::Builder::new()
                .name("rtk-cell-start".into())
                .spawn(move || {
                    let _permit = spawning;
                    let _runtime = runtime.enter();
                    let cell =
                        nix::sched::sched_setaffinity(nix::unistd::Pid::from_raw(0), &threads)
                            .map_err(|_| because!(Warn, "the cells' core"))
                            .and_then(|()| {
                                command
                                    .spawn()
                                    .map_err(|_| because!(Warn, "the cell did not start"))
                            });
                    let _ = spawned.send(cell);
                })
                .map_err(|_| because!(Warn, "the cell did not start"))?;
            started
                .await
                .map_err(|_| because!(Warn, "the cell did not start"))?
        };
        let mut cell = before_delivery(span, launch.await)?;
        let output = cell
            .stdout
            .as_mut()
            .ok_or_else(|| because!(Warn, "the cell channel"))?;
        before_delivery(begin(Step::CellReady), expect(output, READY).await)?;
        // No value enters a machine any of whose threads may run off the cells' core.
        before_delivery(
            begin(Step::CellConfinement),
            cell.id()
                .ok_or_else(|| because!(Warn, "the cell ended"))
                .and_then(|pid| confined(pid, &self.core)),
        )?;
        Ok(Guest {
            cell,
            _image: initramfs,
        })
    }

    /// The cell's initramfs: its init, and below the program's own root the veiled program's
    /// directory with `program` placed at `/cell/program`. The program's SHA-256 must be the
    /// digest the policy names.
    fn initramfs(&self, digest: &[u8; 32]) -> Result<tempfile::NamedTempFile, &'static str> {
        let directory = self.programs.join(data_encoding::HEXLOWER.encode(digest));
        let program = std::fs::read(directory.join("program"))
            .map_err(|_| because!(Warn, "the veiled program is not provisioned"))?;
        if rtk_crypto::sha256(&program) != *digest {
            return Err(because!(
                Warn,
                "the provisioned program is not the policy's"
            ));
        }
        let mut cpio = Cpio {
            bytes: self.base.clone(),
            directories: self.directories.clone(),
            inode: 1 << 20,
        };
        let mut total = program.len() as u64;
        for entry in walk(&directory)? {
            let relative = entry
                .strip_prefix(&directory)
                .map_err(|_| because!(Warn, "a veiled program path"))?;
            if relative == Path::new("program") {
                continue;
            }
            let bytes =
                std::fs::read(&entry).map_err(|_| because!(Warn, "a veiled program file"))?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_PROGRAM_BYTES {
                return Err(because!(Warn, "the veiled program is too large"));
            }
            let relative = relative
                .to_str()
                .ok_or_else(|| because!(Warn, "a veiled program path"))?;
            cpio.file(&format!("{ROOT}/{relative}"), 0o100755, &bytes);
        }
        cpio.file(&format!("{ROOT}{PROGRAM}"), 0o100755, &program);
        let bytes = cpio.finish();
        let mut file =
            tempfile::NamedTempFile::new().map_err(|_| because!(Warn, "the cell initramfs"))?;
        std::io::Write::write_all(&mut file, &bytes)
            .map_err(|_| because!(Warn, "the cell initramfs"))?;
        Ok(file)
    }
}

impl Guest {
    pub(crate) async fn run(
        mut self,
        value: &SecretValue,
        placement: Placement,
        args: &[String],
        symbols: u64,
    ) -> Result<u64, &'static str> {
        let result = async {
            let mut input = self.cell.stdin.take().ok_or("the cell channel")?;
            let mut output = self.cell.stdout.take().ok_or("the cell channel")?;
            let header = rtk_codec::to_vec(&Delivery {
                placement,
                args: args.to_vec(),
                symbols,
            })
            .map_err(|_| "the cell delivery")?;
            let value = value.expose();
            if header.len() > MAX_HEADER_BYTES as usize || value.len() > MAX_VALUE_BYTES as usize {
                return Err("the cell delivery is too large");
            }
            // The value goes into the cell once, on its one channel.
            input
                .write_all(DELIVERY)
                .await
                .map_err(|_| "the cell channel")?;
            input
                .write_all(&(header.len() as u32).to_be_bytes())
                .await
                .map_err(|_| "the cell channel")?;
            input
                .write_all(&header)
                .await
                .map_err(|_| "the cell channel")?;
            input
                .write_all(&(value.len() as u32).to_be_bytes())
                .await
                .map_err(|_| "the cell channel")?;
            input
                .write_all(value)
                .await
                .map_err(|_| "the cell channel")?;
            input.flush().await.map_err(|_| "the cell channel")?;
            expect(&mut output, SYMBOL).await?;
            let mut symbol = [0u8; 8];
            output
                .read_exact(&mut symbol)
                .await
                .map_err(|_| "the cell ended without its symbol")?;
            Ok(u64::from_be_bytes(symbol))
        }
        .await;
        let _ = self.cell.kill().await;
        result
    }
}

// No observable from delivery or later reaches diagnostics.
fn before_delivery<T>(
    span: rtk_env::log::Span,
    result: Result<T, &'static str>,
) -> Result<T, &'static str> {
    span.finish(
        result
            .as_ref()
            .err()
            .map(|_| &rtk_types::Outcome::TargetUnavailable),
    );
    result
}

/// The hardware threads of the physical core `cpu` belongs to, as the kernel lists them.
fn hardware_threads(cpu: usize) -> Result<Vec<usize>, &'static str> {
    const UNREADABLE: &str =
        "the host's core topology is unreadable, so L cells cannot be kept off E cells' cores";
    let topology = format!("/sys/devices/system/cpu/cpu{cpu}/topology");
    let list = ["core_cpus_list", "thread_siblings_list"]
        .iter()
        .find_map(|name| std::fs::read_to_string(format!("{topology}/{name}")).ok())
        .ok_or(UNREADABLE)?;
    let threads = cpu_list(&list).ok_or(UNREADABLE)?;
    if !threads.contains(&cpu) {
        return Err(UNREADABLE);
    }
    Ok(threads)
}

/// The CPUs a kernel CPU list names, such as `0-3,8`: none past what an affinity set holds.
fn cpu_list(text: &str) -> Option<Vec<usize>> {
    let mut cpus = BTreeSet::new();
    for range in text.trim().split(',') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let (first, last) = (first.parse::<usize>().ok()?, last.parse::<usize>().ok()?);
        if first > last || last >= nix::sched::CpuSet::count() {
            return None;
        }
        cpus.extend(first..=last);
    }
    Some(cpus.into_iter().collect())
}

/// Whether every thread of process `pid` may run only on hardware threads of `core`.
fn confined(pid: u32, core: &[usize]) -> Result<(), &'static str> {
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map_err(|_| because!(Warn, "the cell's threads"))?;
    let mut threads = 0;
    for task in tasks {
        let thread = task
            .ok()
            .and_then(|task| task.file_name().to_str()?.parse::<i32>().ok())
            .ok_or_else(|| because!(Warn, "the cell's threads"))?;
        let cpus = nix::sched::sched_getaffinity(nix::unistd::Pid::from_raw(thread))
            .map_err(|_| because!(Warn, "the cell's threads"))?;
        let on: Vec<usize> = (0..nix::sched::CpuSet::count())
            .filter(|cpu| cpus.is_set(*cpu).unwrap_or(false))
            .collect();
        if on.is_empty() || on.iter().any(|cpu| !core.contains(cpu)) {
            return Err(because!(Warn, "a thread of the cell may run off its core"));
        }
        threads += 1;
    }
    if threads == 0 {
        return Err(because!(Warn, "the cell's threads"));
    }
    Ok(())
}

/// Read the cell's channel until `magic`.
async fn expect(
    output: &mut tokio::process::ChildStdout,
    magic: &[u8; 4],
) -> Result<(), &'static str> {
    let mut window = [0u8; 4];
    loop {
        let byte = output.read_u8().await.map_err(|_| "the cell ended early")?;
        window.rotate_left(1);
        window[3] = byte;
        if &window == magic {
            return Ok(());
        }
    }
}

/// Every regular file under `directory`, bounded in number.
fn walk(directory: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let mut files = Vec::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in
            std::fs::read_dir(&next).map_err(|_| because!(Warn, "the veiled program directory"))?
        {
            let entry = entry.map_err(|_| because!(Warn, "the veiled program directory"))?;
            let kind = entry
                .file_type()
                .map_err(|_| because!(Warn, "the veiled program directory"))?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
            if files.len() + pending.len() > 4096 {
                return Err(because!(Warn, "the veiled program directory is too large"));
            }
        }
    }
    files.sort();
    Ok(files)
}

/// The shared libraries `ldd` lists for the cell init, its own trusted binary: each path it
/// names, the dynamic loader under every name it gives.
fn libraries(init: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let listing = std::process::Command::new(LDD)
        .arg(init)
        .env_clear()
        .output()
        .map_err(|_| because!(Info, "ldd is not installed"))?;
    if !listing.status.success() {
        return Err(because!(Info, "the cell init's libraries are unknown"));
    }
    let text = String::from_utf8(listing.stdout)
        .map_err(|_| because!(Info, "the cell init's libraries"))?;
    let mut paths = BTreeSet::new();
    for word in text.split_whitespace() {
        if word.starts_with('/') {
            paths.insert(PathBuf::from(word));
        }
    }
    Ok(paths.into_iter().collect())
}

/// A newc (`070701`) cpio archive, as the kernel unpacks an initramfs.
#[derive(Default)]
struct Cpio {
    bytes: Vec<u8>,
    directories: BTreeSet<String>,
    inode: u32,
}

impl Cpio {
    fn entry(&mut self, name: &str, mode: u32, (major, minor): (u32, u32), data: &[u8]) {
        self.inode = self.inode.wrapping_add(1);
        let fields = [
            self.inode,
            mode,
            0,
            0,
            if mode & 0o170000 == 0o040000 { 2 } else { 1 },
            0,
            data.len() as u32,
            0,
            0,
            major,
            minor,
            name.len() as u32 + 1,
            0,
        ];
        self.bytes.extend_from_slice(b"070701");
        for field in fields {
            self.bytes
                .extend_from_slice(format!("{field:08x}").as_bytes());
        }
        self.bytes.extend_from_slice(name.as_bytes());
        self.bytes.push(0);
        self.pad();
        self.bytes.extend_from_slice(data);
        self.pad();
    }
    fn pad(&mut self) {
        while !self.bytes.len().is_multiple_of(4) {
            self.bytes.push(0);
        }
    }
    /// A directory whose parents exist.
    fn directory(&mut self, path: &str, mode: u32) {
        if self.directories.insert(path.to_owned()) {
            self.entry(path, mode, (0, 0), &[]);
        }
    }
    /// Every directory a path lies in, outermost first.
    fn parents(&mut self, path: &str) {
        let mut at = String::new();
        let parts: Vec<_> = path.split('/').collect();
        for part in &parts[..parts.len().saturating_sub(1)] {
            if !at.is_empty() {
                at.push('/');
            }
            at.push_str(part);
            self.directory(&at.clone(), 0o040755);
        }
    }
    fn file(&mut self, path: &str, mode: u32, data: &[u8]) {
        self.parents(path);
        self.entry(path, mode, (0, 0), data);
    }
    fn device(&mut self, path: &str, major: u32, minor: u32) {
        self.parents(path);
        self.entry(path, 0o020600, (major, minor), &[]);
    }
    fn finish(mut self) -> Vec<u8> {
        self.entry("TRAILER!!!", 0, (0, 0), &[]);
        self.bytes
    }
}
