# Local signing agents (§4.2 and §4.11)

Checked 2026-12-30 against [OpenSSH ssh-keygen(1)](https://man.openbsd.org/ssh-keygen) and [GnuPG operational commands](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html). OpenSSH signs stdin under a mandatory namespace and takes a public key whose private counterpart is available through ssh-agent. GnuPG makes an armored binary detached signature with the exact fingerprint, using its agent and card support. A signing device needs the corresponding program on its trusted executable path. Agent prompts are handled by the agent itself.

Choose the agent on the separate device. A local JSON file contains either `{"agent":"ssh","public_key":"controller.pub"}` or `{"agent":"openpgp","certificate":"public.asc","signer":"FULL_HEX_FINGERPRINT"}`. Use the exact signing subkey fingerprint when the primary is certification-only. These files contain only public material. Never give a key file or agent socket to a requesting agent.

- `rtkd device enroll --attest FILE` alongside the usual enrollment arguments requests an identity-only binding as soon as the organization admits the device. The recovery sheet remains available if signing fails. Check the principal in the ceremony and the fingerprint independently. The two signatures establish control at signing time. They grant no authority and establish no real-world identity.
- `rtkd device sign --attest FILE` on a role-binding statement returns the statement and evidence for `rtk key bind`. Use the same public key and a lifetime no longer than the key's validity. The device signs the controller direction and asks the agent to sign the external direction. Both are checked before output.
- `rtkd device sign --signer FILE` adds the selected controller's signature to a controller statement if it belongs to the current set. Existing threshold, role, freshness, objection and verification rules still apply. The agent sees only the canonical statement in its signature domain.

A missing agent or disconnected token reports `target-unavailable`. A build without OpenPGP refuses that selection. No daemon request chooses the agent configuration.

## Named certification (§4.11)

Checked 2026-12-30 against [RFC 9580 §5.2](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2) and [rPGP 0.23.1 signature source](https://docs.rs/crate/pgp/0.23.1/source/src/packet/signature/types.rs) in the locked distribution. The sealed template's optional `admission_certifier` is an armored public certificate. The member must have a two-way OpenPGP identity attestation. Its public certificate, including user IDs, travels in the offer and admission data only for this criterion. Both certificates must fit 32 KiB each. The named primary must have certification authority and a current certification of a self-bound user ID. Verified revocations in either certificate disqualify the affected key or user ID. Administrators must replace the pinned public certificate when its status changes.

The keys shown as certification issuers by key list are unverified claims until checked against the named certificate. An accepted signature is that issuer's statement about that key. It implies no trust in any other signer. The same lookup as the admission's device check must cover the candidate's attested signing fingerprint and unrevoked role. A build without OpenPGP returns `capability-absent` for this criterion.

## PKCS#11 provider

Checked 2026-12-30 against [OpenSSL pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/), [RFC 7512](https://www.rfc-editor.org/rfc/rfc7512.html) and [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html). The installed OpenSSL PKCS#11 provider selects an Ed25519 private object by its unique label. The provider handles login. A seekable anonymous input carries the canonical bytes for the one-shot signature. The desk checks the public SubjectPublicKeyInfo and verifies the exact signature before release.

Provision the key and configure the provider on the offline signing machine. Put a public JSON object with `object` (the unique label, ASCII letters, digits, dots, hyphens or underscores) and `public_key` (the pinned 32 public octets as an array) in `org-root.pkcs11.json` in the root directory or `release-signer.pkcs11.json` in the release desk's state directory. Include `operator` naming a cloud KMS operator. Anyone with permission to use that key at the KMS can sign, and the KMS can change its policy without telling Ratatoskr. Keep the public selection with the desk and separate from software-key directories. `rtkd device sign` takes the same selection with `"agent":"pkcs11"` for controller signing and role binding. Do not include a PIN, module path, environment or provider arguments.

A card, HSM or managed key service must support Ed25519 and the provider's noninteractive PKCS#11 bridge. Failure to reach it reports `target-unavailable`. A public key mismatch refuses the operation. Without a provider selection the offline tool uses the existing local key store.

### Replacing a recovery code with a provider key

On a device of your own, use the existing change-code handover with `rtkd recovery change --next-signer FILE`. The file has the same public fields as an offline desk selection. The current signer and device authorize the change, and the new signer must prove possession before the handover is released. Confirm the fingerprint independently. Keep the previous method until the device reports that the new one is in force. The new signer has no backup key. Make a backup protected by a separate passphrase before retiring the old code. Loss of the provider can mean loss of recovery.

Use `--signer FILE` with recovery use, settle or change when the provider key is in force. A successful use rotates it to a fresh code as usual. A change can instead select a fresh provider object. This replaces the principal's single verifier. It does not register a parallel recovery role.
