//! A disposable Linux guest that runs one program as root under systemd, for what needs real
//! accounts, a service manager and root, none of which this host may be asked for.
//!
//! The guest is QEMU/KVM on the host's own kernel image and its own read-only `/usr`, shared
//! over 9p: nothing is downloaded, installed or changed on the host. Everything the guest writes
//! goes to its memory and is gone when it stops; it has no network unless a test gives it one. Accounts start from `root`
//! and what the distribution's own sysusers files make, so an account the installer adds is the
//! guest's alone. The host shares one directory the program is started from and reports into.
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// What the guest's first process needs before systemd's own `/usr` is mounted.
const TOOLS: &[&str] = &[
    "bash",
    "mount",
    "umount",
    "modprobe",
    "mkdir",
    "ln",
    "chmod",
    "cat",
    "cp",
    "switch_root",
];
const MODULES: &[&str] = &["9pnet_virtio", "9p"];
/// A file in the shared directory by which a test that failed ends its guest.
pub const ABANDONED: &str = "abandoned";

const INIT: &str = r#"#!/usr/bin/bash
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
modprobe -a 9pnet_virtio 9p
mkdir -p /new
mount -t tmpfs -o mode=0755,size=75% root /new
mkdir -p /new/usr /new/etc/systemd/system /new/var /new/run /new/proc /new/sys /new/dev /new/tmp /new/root /new/home /new/opt /new/proof
chmod 1777 /new/tmp
chmod 700 /new/root
mount -t 9p -o trans=virtio,version=9p2000.L,ro,cache=loose,msize=512000 usr /new/usr
mount -t 9p -o trans=virtio,version=9p2000.L,cache=readahead,msize=512000,access=any proof /new/proof
ln -s usr/bin /new/bin
ln -s usr/bin /new/sbin
ln -s usr/lib /new/lib
ln -s usr/lib /new/lib64
cp /etc/ld.so.cache /new/etc/ld.so.cache
echo 5af3a1d2c4b64e0f9a7b8c6d5e4f3a21 > /new/etc/machine-id
echo 'root:x:0:0:root:/root:/usr/bin/bash' > /new/etc/passwd
# A distribution's own list (systemd's basic.conf) has the group that udev gives /dev/kvm to; udev
# reads it once, when it starts.
printf 'root:x:0:\nkvm:x:992:\n' > /new/etc/group
echo 'root::::::::' > /new/etc/shadow
chmod 600 /new/etc/shadow
echo 'ID=rtk-guest' > /new/etc/os-release
echo '127.0.0.1 localhost' > /new/etc/hosts
echo 'nameserver 127.0.0.1' > /new/etc/resolv.conf
printf 'passwd: files\ngroup: files\nshadow: files\nhosts: files\n' > /new/etc/nsswitch.conf
# The guest's own cache is current: nothing needs rebuilding at first boot.
echo > /new/etc/.updated
echo > /new/var/.updated
cat > /new/etc/systemd/system/rtk-proof.target <<UNIT
[Unit]
Requires=sysinit.target rtk-proof.service
After=sysinit.target
UNIT
cat > /new/etc/systemd/system/rtk-proof.service <<UNIT
[Unit]
After=sysinit.target sockets.target dbus.socket
Wants=sockets.target
[Service]
Type=oneshot
ExecStart=/proof/bin/program guest
Environment=RTK_E2E_RTKD=/proof/bin/rtkd
StandardOutput=file:/proof/log
StandardError=inherit
TimeoutStartSec=infinity
ExecStopPost=/usr/bin/systemctl --no-block poweroff -f
UNIT
umount /proc /sys
mount --move /dev /new/dev
exec switch_root /new /usr/lib/systemd/systemd
"#;

fn run(command: &mut Command) -> String {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("run {command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// The host kernel to boot: `RTK_GUEST_KERNEL`, or an installed one whose image this user can
/// read and whose 9p modules are installed. It need not be the running one.
fn kernel() -> Result<(String, PathBuf), String> {
    let usable = |directory: PathBuf| {
        let image = directory.join("vmlinuz");
        (fs::File::open(&image).is_ok()
            && directory.join("kernel/fs/9p").is_dir()
            && directory.join("kernel/net/9p").is_dir())
        .then(|| {
            (
                directory
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                image,
            )
        })
    };
    if let Some(chosen) = std::env::var_os("RTK_GUEST_KERNEL") {
        return usable(Path::new("/usr/lib/modules").join(&chosen))
            .ok_or_else(|| format!("RTK_GUEST_KERNEL {chosen:?} is not usable"));
    }
    fs::read_dir("/usr/lib/modules")
        .map_err(|error| error.to_string())?
        .filter_map(|entry| usable(entry.ok()?.path()))
        .max_by_key(|(_, image)| fs::metadata(image).and_then(|m| m.modified()).ok())
        .ok_or_else(|| {
            "no /usr/lib/modules/<version>/vmlinuz is readable beside its 9p modules".into()
        })
}

/// Why this host cannot run the guest, if it cannot.
pub fn unavailable() -> Option<String> {
    if fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_err()
    {
        return Some("/dev/kvm is not open to this user".into());
    }
    for tool in [
        "/usr/bin/qemu-system-x86_64",
        "/usr/bin/cpio",
        "/usr/lib/systemd/systemd",
    ] {
        if !Path::new(tool).exists() {
            return Some(format!("{tool} is missing"));
        }
    }
    kernel().err()
}

fn initramfs(directory: &Path, version: &str) -> PathBuf {
    let tree = directory.join("initramfs");
    for path in ["usr/bin", "usr/lib", "proc", "sys", "dev", "etc"] {
        fs::create_dir_all(tree.join(path)).unwrap();
    }
    for (link, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
        ("usr/sbin", "bin"),
        ("usr/lib64", "lib"),
    ] {
        std::os::unix::fs::symlink(target, tree.join(link)).unwrap();
    }
    for tool in TOOLS {
        let source = Path::new("/usr/bin").join(tool);
        fs::copy(&source, tree.join("usr/bin").join(tool)).unwrap();
        for library in run(Command::new("/usr/bin/ldd").arg(&source))
            .split_whitespace()
            .filter(|word| word.starts_with('/'))
        {
            let name = Path::new(library).file_name().unwrap();
            fs::copy(library, tree.join("usr/lib").join(name)).unwrap();
        }
    }
    let modules = Path::new("usr/lib/modules").join(version);
    fs::create_dir_all(tree.join(&modules)).unwrap();
    for module in MODULES {
        for line in
            run(Command::new("/usr/bin/modprobe").args(["-S", version, "--show-depends", module]))
                .lines()
        {
            let Some(path) = line.strip_prefix("insmod ") else {
                continue;
            };
            let target = tree.join(path.trim().trim_start_matches('/'));
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(path.trim(), target).unwrap();
        }
    }
    for list in [
        "modules.order",
        "modules.builtin",
        "modules.builtin.modinfo",
    ] {
        fs::copy(
            Path::new("/").join(&modules).join(list),
            tree.join(&modules).join(list),
        )
        .unwrap();
    }
    run(Command::new("/usr/bin/depmod")
        .arg("-b")
        .arg(tree.join("usr"))
        .arg(version));
    fs::copy("/etc/ld.so.cache", tree.join("etc/ld.so.cache")).unwrap();
    fs::write(tree.join("init"), INIT).unwrap();
    fs::set_permissions(tree.join("init"), fs::Permissions::from_mode(0o755)).unwrap();
    let image = directory.join("initramfs.img");
    run(Command::new("/usr/bin/bash")
        .args(["-c", "find . | cpio -o -H newc --quiet > ../initramfs.img"])
        .current_dir(&tree));
    fs::remove_dir_all(&tree).unwrap();
    image
}

struct Guest(Child);
impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Boot the guest with `directory`, whose `bin/program` is the program, shared at `/proof`, and
/// wait for it to power off. Returns the guest's console.
pub fn boot(directory: &Path, limit: Duration) -> String {
    boot_with_network(directory, limit, "none")
}

/// [`boot`] with one network interface, as QEMU's `-nic` describes it. The guest configures it.
pub fn boot_with_network(directory: &Path, limit: Duration, nic: &str) -> String {
    let (version, image) = kernel().unwrap();
    let work = tempfile::tempdir_in(directory.parent().unwrap()).unwrap();
    let initrd = initramfs(work.path(), &version);
    let console = work.path().join("console");
    let mut guest = Guest(
        Command::new("/usr/bin/qemu-system-x86_64")
            .args([
                "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "4096", "-nographic",
                "-no-reboot", "-nic", nic, "-nodefaults", "-serial",
            ])
            .arg(format!("file:{}", console.display()))
            .arg("-kernel")
            .arg(image)
            .arg("-initrd")
            .arg(initrd)
            .args([
                "-append",
                "console=ttyS0 loglevel=4 panic=-1 net.ifnames=0 systemd.unit=rtk-proof.target systemd.firstboot=no systemd.log_color=0 systemd.show_status=0 systemd.mask=ldconfig.service",
                "-virtfs",
                "local,path=/usr,mount_tag=usr,security_model=none,readonly=on",
                "-virtfs",
            ])
            .arg(format!(
                "local,path={},mount_tag=proof,security_model=mapped-xattr",
                directory.display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start qemu"),
    );
    let deadline = Instant::now() + limit;
    let read = || {
        let mut text = Vec::new();
        let _ = fs::File::open(&console).and_then(|mut file| file.read_to_end(&mut text));
        String::from_utf8_lossy(&text).into_owned()
    };
    while guest.0.try_wait().unwrap().is_none() && !directory.join(ABANDONED).exists() {
        assert!(
            Instant::now() < deadline,
            "the guest did not finish in {limit:?}; its console ends:\n{}",
            read()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    read()
}
