#!/usr/bin/bash
set -eu
export PATH=/usr/bin
cd /proof
# The host stamps what is written here with its own time, so this clock is off by exactly `clock`.
keep_time() {
  local off host
  off=$(< clock)
  [ "$off" != "${kept:-}" ] || return 0
  : > stamp
  host=$(stat -c %.3Y stamp)
  host=$((${host/./} + off))
  date -s "@$((host / 1000)).$(printf %03d $((host % 1000)))"
  kept=$off
  echo "$off" > kept.part
  mv kept.part kept
}
keep_time
modprobe virtio_net
device=
until [ -n "$device" ]; do
  device=$(ls /sys/class/net | grep -v '^lo$' | head -n 1) || sleep 0.1
done
ip link set lo up
ip link set "$device" up
ip address add 10.0.2.15/24 dev "$device"
state=/root/custodian
driver=$(cat driver)
options=()
pin=/dev/null
umask 077
random_hex() {
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}
case "$driver" in
  pkcs11)
    module=/root/modules/token.so
    install -Dm755 /usr/lib/softhsm/libsofthsm2.so "$module"
    export SOFTHSM2_CONF=/root/softhsm2.conf
    mkdir /root/tokens
    echo 'directories.tokendir = /root/tokens' > "$SOFTHSM2_CONF"
    so=$(random_hex | cut -c1-16)
    user=$(random_hex | cut -c1-16)
    create_token() (
      local token=(pkcs11-tool --module "$module")
      SO="$so" "${token[@]}" --init-token --slot-index 0 --label custody --so-pin env:SO
      token+=(--token-label custody)
      SO="$so" PIN="$user" "${token[@]}" --init-pin --login --so-pin env:SO --pin env:PIN
      PIN="$user" "${token[@]}" --login --pin env:PIN --keygen --key-type GENERIC:32 --id 01 --sensitive --private --usage-sign
    )
    create_token
    pin=/root/pin
    echo "$user" > "$pin"
    chmod 0777 "$module"
    if bin/rtkd remote-custodian init --state-dir /root/bad --url https://localhost --address 127.0.0.1 --pkcs11-module "$module" --pkcs11-token custody --pkcs11-id 01 < "$pin" 2> /root/denied; then exit 1; fi
    grep -q 'policy-denied.*PKCS#11 module' /root/denied
    chmod 0755 "$module"
    options=(--pkcs11-module "$module" --pkcs11-token custody --pkcs11-id 01)
    ;;
  secret-service)
    export HOME=/root XDG_RUNTIME_DIR=/run/keyring-test
    mkdir -m700 "$XDG_RUNTIME_DIR"
    DBUS_SESSION_BUS_ADDRESS=$(dbus-daemon --config-file=/usr/share/dbus-1/session.conf --fork --print-address=1)
    export DBUS_SESSION_BUS_ADDRESS
    random_hex | gnome-keyring-daemon --unlock --components=secrets
    random_hex > /root/original
    secret-tool store --label=custody ratatoskr-custodian signing < /root/original
    options=(--secret-service signing)
    ;;
  machine) ;;
  *) exit 1 ;;
esac
install -m600 seed /root/seed
bin/rtkd remote-custodian restore --state-dir "$state" --backup backup --key-file /root/seed
initialize() {
  bin/rtkd remote-custodian init --state-dir "$state" "${options[@]}" < "$pin" --url "$(cat url)" --address 127.0.0.1 \
    --listen 0.0.0.0:8443 --release-trust records/release-trust.rce \
    --conformance records/conformance.rce > status.part
}
# Force an I/O failure when setting the database aside, after moving the key file.
db="$state/custodian/custodian.db"
touch "$db"
mkdir "$db.before-restore"
if initialize; then exit 1; fi
test -f "$state/custodian/restore.rce"
if [[ $driver != machine ]]; then test ! -e "$state/custodian/machine.key"; fi
rmdir "$db.before-restore"
rm "$db"
initialize
mv status.part status
until [ -e request ]; do sleep 0.1; done
bin/rtkd remote-custodian trust --state-dir "$state" --connection recipients.toml --fingerprint "$(cat fingerprint)" > trusted
bin/rtkd remote-custodian admit --state-dir $state --code "$(cat code)" < request > proposal.part
mv proposal.part proposal
bin/rtkd remote-custodian status --state-dir "$state" > unsigned.part
mv unsigned.part unsigned
until [ -e endorsement ]; do sleep 0.1; done
bin/rtkd remote-custodian place --state-dir "$state" --owner "$(cat owner)" < endorsement > answer.part
mv answer.part answer
bin/rtkd remote-custodian status --state-dir "$state" > placed.part
mv placed.part placed
serve=(bin/rtkd remote-custodian serve --state-dir "$state")
refuses() {
  if timeout 60 "${serve[@]}" < "$pin" > /root/refusal 2>&1; then exit 1; fi
  grep -q "$1" /root/refusal || { echo "expected $1"; exit 1; }
  test ! -e "$state/custodian/machine.key"
}
case "$driver" in
  pkcs11)
    chmod 0777 /root/modules
    refuses 'policy-denied.*PKCS#11 module'
    chmod 0755 /root/modules
    chown 12345 "$module"
    refuses 'policy-denied.*PKCS#11 module'
    chown 0 "$module"
    echo wrong > /root/wrong
    pin=/root/wrong refuses 'target-unavailable.*PKCS#11'
    mv /root/tokens /root/removed
    mkdir /root/tokens
    refuses 'target-unavailable.*PKCS#11'
    create_token
    unset so user
    refuses 'decrypt-failed.*unlock'
    mv /root/tokens /root/replaced
    mv /root/removed /root/tokens
    ;;
  secret-service)
    secret-tool clear ratatoskr-custodian signing
    refuses 'target-unavailable.*Secret Service'
    random_hex | secret-tool store --label=wrong ratatoskr-custodian signing
    refuses 'decrypt-failed.*unlock'
    secret-tool store --label=custody ratatoskr-custodian signing < /root/original
    ;;
esac
host="$state/remote-custodian/host.rce"
cp "$host" /root/original-host
"${serve[@]}" < "$pin" &
if [[ $driver == machine ]]; then
  until [ -e restart ]; do kill -0 $!; keep_time; sleep 0.2; done
  kill $!
  wait $!
  cmp -s "$host" /root/original-host && exit 1
  cp /root/original-host "$host"
  "${serve[@]}" < "$pin" &
  while cmp -s "$host" /root/original-host; do kill -0 $!; sleep 0.2; done
  bin/rtkd remote-custodian status --state-dir "$state" > restarted.part
  mv restarted.part restarted
fi
until [ -e stop ]; do kill -0 $!; keep_time; sleep 0.2; done
kill $!
wait $!
bin/rtkd remote-custodian disconnect --state-dir "$state" > ended
touch finished
