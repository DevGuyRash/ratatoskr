#!/usr/bin/env bash
# Prepares GitHub's ubuntu-24.04 machine for every test of the workspace: PostgreSQL 18, QEMU with the
# machine's own kernel, user namespaces, and space for the test programs.
set -euo pipefail
[[ "$(id -u)" != 0 ]] || { echo 'PostgreSQL tests require an unprivileged runner' >&2; exit 1; }
# Nothing here needs these, and test programs take the space.
sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL /usr/share/swift
sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
echo 'create_main_cluster = false' | sudo tee -a /etc/postgresql-common/createcluster.conf
sudo apt-get install -y --no-install-recommends postgresql-18 qemu-system-x86 cpio bubblewrap age lld kmod "linux-modules-extra-$(uname -r)"
# Ubuntu keeps user namespaces from programs without an AppArmor profile; the sandbox tests make them.
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
# The cells and the guest boot this machine's kernel, and the guest its programs, all in /usr/bin and /usr/lib.
sudo chmod a+rw /dev/kvm
sudo chmod a+r /boot/vmlinuz-*
sudo cp "/boot/vmlinuz-$(uname -r)" "/usr/lib/modules/$(uname -r)/vmlinuz"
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
df -h /
