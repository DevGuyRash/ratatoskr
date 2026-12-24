#!/usr/bin/env bash
# Prepares GitHub's ubuntu-24.04 machine for every test of the workspace: PostgreSQL 18, QEMU with the
# machine's own kernel, user namespaces, and space for the test programs.
set -euo pipefail
[[ "$(id -u)" != 0 ]] || { echo 'PostgreSQL tests require an unprivileged runner' >&2; exit 1; }
# Nothing here needs these, and test programs take the space.
sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL /usr/share/swift
sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
echo 'create_main_cluster = false' | sudo tee -a /etc/postgresql-common/createcluster.conf
sudo apt-get install -y --no-install-recommends postgresql-18 qemu-system-x86 cpio bubblewrap age lld kmod
# One test compares a derivation with OpenSSL's, which knows Argon2 from 3.2 on; Ubuntu has 3.0. Only the
# program is taken from Homebrew, which the image brings along; nothing is built against it.
brew=/home/linuxbrew/.linuxbrew/bin/brew
HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 "$brew" install --quiet openssl@3
mkdir -p "$RUNNER_TEMP/openssl"
ln -sf "$("$brew" --prefix openssl@3)/bin/openssl" "$RUNNER_TEMP/openssl/openssl"
"$RUNNER_TEMP/openssl/openssl" version
printf '%s\n' "$RUNNER_TEMP/openssl" >> "$GITHUB_PATH"
# Ubuntu keeps user namespaces from programs without an AppArmor profile; the sandbox tests make them.
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
# The discovery tests need a network that carries multicast between two programs here; the clouds' own does not.
sudo ip link add rtk-lan type dummy
sudo ip address add 10.77.0.1/24 dev rtk-lan
sudo ip link set rtk-lan up multicast on
ip -brief address
sudo iptables -S || true
sudo nft list ruleset | head -60 || true
sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.conf.rtk-lan.rp_filter net.ipv4.conf.eth0.rp_filter || true
ss -ulpn | grep 5353 || true
python3 - <<'MULTICAST'
import socket, struct
for address in ("10.77.0.1", socket.gethostbyname(socket.gethostname()), *[line.split()[3].split("/")[0] for line in __import__("subprocess").check_output(["ip", "-o", "-4", "address"], text=True).splitlines()]):
    try:
        ends = []
        for _ in range(2):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            s.bind(("0.0.0.0", 5353)); s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton(address))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address)); s.settimeout(1); ends.append(s)
        ends[0].sendto(b"probe", ("224.0.0.251", 5353))
        got = []
        for s in ends:
            try: got.append(s.recvfrom(100))
            except OSError as e: got.append(repr(e))
        print("multicast on", address, got)
    except OSError as e: print("multicast on", address, "failed", e)
MULTICAST
# The cells and the guest boot this machine's kernel, and the guest its programs, all in /usr/bin and /usr/lib.
# GitHub has machines of two clouds; a kernel without its 9p modules in the image has them in a package.
kernel="$(uname -r)"
if ! compgen -G "/usr/lib/modules/$kernel/kernel/net/9p/9pnet_virtio.ko*" > /dev/null; then
  sudo apt-get install -y --no-install-recommends "linux-modules-extra-$kernel" || echo "::warning::no 9p modules for $kernel: the guest cannot start here"
fi
if [[ -e /dev/kvm ]]; then sudo chmod a+rw /dev/kvm; else echo "::warning::this machine has no /dev/kvm: the cells and the guest cannot start here"; fi
sudo chmod a+r /boot/vmlinuz-*
sudo cp "/boot/vmlinuz-$kernel" "/usr/lib/modules/$kernel/vmlinuz"
for program in /usr/sbin/*; do
  [[ -e "/usr/bin/${program##*/}" ]] || sudo ln -s "$program" /usr/bin/
done
[[ -e /usr/lib/ld-linux-x86-64.so.2 ]] || sudo ln -s x86_64-linux-gnu/ld-linux-x86-64.so.2 /usr/lib/
pg_dir=/usr/lib/postgresql/18/bin
for tool in postgres initdb pg_ctl pg_basebackup psql; do
  version="$("${pg_dir}/${tool}" --version)"
  [[ "$version" == *"(PostgreSQL) 18."* ]] || { echo "PostgreSQL 18 required: $tool" >&2; exit 1; }
done
printf '%s\n' "$pg_dir" >> "$GITHUB_PATH"
printf 'RTK_PG_BIN=%s\n' "$pg_dir" >> "$GITHUB_ENV"
echo "kernel $kernel, $(nproc) processors, /dev/kvm: $(ls -l /dev/kvm 2>&1)"
df -h /
