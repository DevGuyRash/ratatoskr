#!/usr/bin/env bash
# Prepares GitHub's ubuntu-24.04 machine for every test of the workspace: PostgreSQL 18, QEMU with the
# machine's own kernel, user namespaces, and space for the test programs.
set -euo pipefail
[[ "$(id -u)" != 0 ]] || { echo 'PostgreSQL tests require an unprivileged runner' >&2; exit 1; }
# Test programs take about 25 GB. These are not needed here, but deleting them takes two minutes.
if (( $(df --output=avail -BG . | tail -1 | tr -dc 0-9) < 45 )); then
  sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL /usr/share/swift
fi
sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
echo 'create_main_cluster = false' | sudo tee -a /etc/postgresql-common/createcluster.conf
# The visible-video journeys launch a separately installed VP8 codec.
video=()
if [[ ${RTK_SETUP_VIDEO:-} == true ]]; then video=(ffmpeg); fi
sudo apt-get install -y --no-install-recommends postgresql-18 qemu-system-x86 "${video[@]}" cpio bubblewrap age gnupg openssh-client lld kmod librsvg2-bin zbar-tools opensc libsofthsm2 libsecret-tools gnome-keyring dbus-daemon
# One test compares a derivation with OpenSSL's, which knows Argon2 from 3.2 on; Ubuntu has 3.0. Only the
# program is taken from Homebrew, which the image brings along; nothing is built against it.
brew=/home/linuxbrew/.linuxbrew/bin/brew
HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 "$brew" install --quiet openssl@3
mkdir -p "$RUNNER_TEMP/openssl"
ln -sf "$("$brew" --prefix openssl@3)/bin/openssl" "$RUNNER_TEMP/openssl/openssl"
"$RUNNER_TEMP/openssl/openssl" version
printf '%s\n' "$RUNNER_TEMP/openssl" >> "$GITHUB_PATH"
# Ubuntu keeps user namespaces from programs without an AppArmor profile; the sandbox tests make them.
# The guest boots the same kernel with this machine's /usr, so it reads the setting there and not in /etc.
echo 'kernel.apparmor_restrict_unprivileged_userns = 0' | sudo tee /usr/lib/sysctl.d/99-rtk-user-namespaces.conf
sudo sysctl -p /usr/lib/sysctl.d/99-rtk-user-namespaces.conf
# The guest makes its accounts from this machine's lists, and Ubuntu's message bus is not in them.
grep -rqs messagebus /usr/lib/sysusers.d || echo 'u messagebus - "System Message Bus"' | sudo tee /usr/lib/sysusers.d/rtk-messagebus.conf
# The cells and the guest boot this machine's kernel, and the guest its programs, all in /usr/bin and /usr/lib.
# GitHub has machines of two clouds; a kernel without its 9p modules in the image has them in a package.
kernel="$(uname -r)"
if ! compgen -G "/usr/lib/modules/$kernel/kernel/net/9p/9pnet_virtio.ko*" > /dev/null; then
  sudo apt-get install -y --no-install-recommends "linux-modules-extra-$kernel" || echo "::warning::no 9p modules for $kernel: the guest cannot start here"
fi
if [[ -e /dev/kvm ]]; then sudo chmod a+rw /dev/kvm; else echo "::warning::this machine has no /dev/kvm: the cells and the guest cannot start here"; fi
sudo chmod a+r /boot/vmlinuz-*
# ops_agents runs unprivileged. Give it two sibling subvolumes with the
# top-level volume unmounted, as on a system with a separate /usr/local.
if [[ ${RTK_SETUP_BTRFS:-} == true ]]; then
  sudo apt-get install -y --no-install-recommends btrfs-progs
  volume=$(mktemp -d "$RUNNER_TEMP/subvolumes.XXXXXXXX")
  mkdir -p "$volume/top" "$volume/work/local" "$volume/home"
  truncate -s 256M "$volume/disk"
  mkfs.btrfs -q "$volume/disk"
  sudo mount -o loop "$volume/disk" "$volume/top"
  for name in local home; do
    sudo btrfs subvolume create "$volume/top/$name"
  done
  sudo touch "$volume/top/local/marker"
  sudo umount "$volume/top"
  sudo mount -o loop,subvol=local "$volume/disk" "$volume/work/local"
  sudo mount -o loop,subvol=home "$volume/disk" "$volume/home"
  printf 'RTK_BTRFS_WORKSPACE=%s\n' "$volume/work" >> "$GITHUB_ENV"
fi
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
