#!/usr/bin/env bash
# Regenerates the external-signer fixtures with the reference tools (OpenSSH, GnuPG).
# Only public keys and signatures are kept; the private keys live in a temporary directory.
# `statement.bin` is RCE("ratatoskr.controller-test") ‖ RCE(("principal-P", 1700000000u64)),
# checked by `the_fixtures_sign_exactly_the_domain_separated_statement`.
set -euo pipefail
F="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
cp "$F/statement.bin" "$W/statement.bin"
cd "$W"

# sshsig
ssh-keygen -q -t ed25519 -N '' -C rtk-test -f ssh_ed
ssh-keygen -q -t ecdsa -b 256 -N '' -C rtk-test-ecdsa -f ssh_ecdsa
ssh-keygen -Y sign -f ssh_ed -n ratatoskr-controller statement.bin
mv statement.bin.sig "$F/sshsig-controller.sig"
ssh-keygen -Y sign -f ssh_ed -n file statement.bin
mv statement.bin.sig "$F/sshsig-wrong-namespace.sig"
cp ssh_ed.pub "$F/ssh-ed25519.pub"
cp ssh_ecdsa.pub "$F/ssh-ecdsa.pub"

# OpenPGP
export GNUPGHOME="$W/gnupg"
mkdir -m 700 "$GNUPGHOME"
G=(gpg --batch --yes --quiet --pinentry-mode loopback --passphrase=)
# Primary (sign, cert; expires 2098-12-31), subkeys: signing (never expires, so it ends with the
# primary), encryption, authentication-only, and signing (expires 2097-12-31).
"${G[@]}" --quick-gen-key 'rtk test <test@example.invalid>' ed25519 sign,cert 2098-12-31
FPR=$(gpg --batch --with-colons --list-keys test@example.invalid | awk -F: '/^fpr/{print $10; exit}')
"${G[@]}" --quick-add-key "$FPR" ed25519 sign never
"${G[@]}" --quick-add-key "$FPR" cv25519 encr never
# GnuPG refuses data signatures by an authentication-only key, so the third subkey is made for
# signing, signs, and then has its usage changed to authentication only. Its signature is then a
# real signature by a key whose current binding does not allow signing.
"${G[@]}" --quick-add-key "$FPR" ed25519 sign never
"${G[@]}" --quick-add-key "$FPR" ed25519 sign 2097-12-31
mapfile -t FPRS < <(gpg --batch --with-colons --list-keys "$FPR" | awk -F: '/^fpr/{print $10}')
"${G[@]}" --armor --detach-sign --local-user "${FPRS[3]}!" -o "$F/openpgp-sig-auth-subkey.asc" statement.bin
printf 'key 3\nchange-usage\nS\nA\nQ\nsave\n' |
    gpg --expert --batch --yes --pinentry-mode loopback --passphrase= --command-fd 0 --edit-key "$FPR" >/dev/null
gpg --batch --armor --export "$FPR" > "$F/openpgp-cert.asc"
"${G[@]}" --armor --detach-sign --local-user "$FPR!" -o "$F/openpgp-sig-primary.asc" statement.bin
"${G[@]}" --armor --detach-sign --local-user "${FPRS[1]}!" -o "$F/openpgp-sig-subkey.asc" statement.bin
"${G[@]}" --armor --detach-sign --textmode --local-user "$FPR!" -o "$F/openpgp-sig-textmode.asc" statement.bin
printf '%s\n' "${FPRS[@]}" > "$F/openpgp-fingerprints.txt"
# Expiry (seconds since the epoch) of the primary and of the expiring signing subkey, as GnuPG
# computes them.
gpg --batch --with-colons --list-keys "$FPR" | awk -F: '/^pub/{print $7} /^sub/ && $7 != ""{print $7}' \
    > "$F/openpgp-expiry.txt"

sed -e 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$FPR.rev" > revoke.asc
"${G[@]}" --import revoke.asc
gpg --batch --armor --export "$FPR" > "$F/openpgp-cert-revoked.asc"

for bits in 2048 3072; do
    "${G[@]}" --quick-gen-key "rtk rsa$bits <rsa$bits@example.invalid>" "rsa$bits" sign,cert never
    KEY=$(gpg --batch --with-colons --list-keys "rsa$bits@example.invalid" | awk -F: '/^fpr/{print $10; exit}')
    gpg --batch --armor --export "$KEY" > "$F/openpgp-cert-rsa$bits.asc"
    "${G[@]}" --armor --detach-sign --local-user "$KEY!" -o "$F/openpgp-sig-rsa$bits.asc" statement.bin
    echo "$KEY" > "$F/openpgp-rsa$bits-fingerprint.txt"
done
