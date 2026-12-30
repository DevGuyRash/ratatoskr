# Local signing agents (§4.2 and §4.11)

Checked 2026-12-30 against [OpenSSH ssh-keygen(1)](https://man.openbsd.org/ssh-keygen) and [GnuPG operational commands](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html). OpenSSH signs stdin under a mandatory namespace and takes a public key whose private counterpart is available through ssh-agent. GnuPG makes an armored binary detached signature with the exact fingerprint, using its agent and card support. A signing device needs the corresponding program on its trusted executable path. Agent prompts are handled by the agent itself.

Choose the agent on the separate device. A local JSON file contains either `{"agent":"ssh","public_key":"controller.pub"}` or `{"agent":"openpgp","certificate":"public.asc","signer":"FULL_HEX_FINGERPRINT"}`. Use the exact signing subkey fingerprint when the primary is certification-only. These files contain only public material. Never give a key file or agent socket to a requesting agent.

- `rtkd device enroll --attest FILE` alongside the usual enrollment arguments requests an identity-only binding as soon as the organization admits the device. The recovery sheet remains available if signing fails. Check the principal in the ceremony and the fingerprint independently. The two signatures establish control at signing time. They grant no authority and establish no real-world identity.
- `rtkd device sign --attest FILE` on a role-binding statement returns the statement and evidence for `rtk key bind`. Use the same public key and a lifetime no longer than the key's validity. The device signs the controller direction and asks the agent to sign the external direction. Both are checked before output.
- `rtkd device sign --signer FILE` adds the selected controller's signature to a controller statement if it belongs to the current set. Existing threshold, role, freshness, objection and verification rules still apply. The agent sees only the canonical statement in its signature domain.

A missing agent or disconnected token reports `target-unavailable`. A build without OpenPGP refuses that selection. No daemon request chooses the agent configuration.
