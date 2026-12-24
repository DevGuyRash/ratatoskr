# Make a release

A release is a set of packages that a threshold of signers signed and a witnessed log recorded (PRD §7.8). No workflow, server or single person can make one alone.

**No release has been made yet.** The owner holds no release keys, so people build from source. [What the owner has to supply](#what-the-owner-has-to-supply) lists what is missing before the first. The parts below have been tried with test keys, a test log and test witnesses. Nobody has gone through this guide from start to end.

## Who does what

| Party | Holds | Runs |
|---|---|---|
| Release workflow | No key | [`release.yml`](../.github/workflows/release.yml), on request, for a tag |
| Each release signer | One signing key, on a machine of their own | `rtkd release signer-key`, `sign`, `sign-conformance`, `sign-rotation` |
| Log operator | The log key, and no signing key | `rtkd release log-key`, `channel`, `publish` |
| Each witness | One witness key | `rtkd witness-configure`, `rtkd witness` |

No signer may also operate a broker for others or a witness. No witness may share its owner, administrators, hosting account, state storage or infrastructure with another witness or with the log operator. What passes between the parties is public: keys, records and signatures, as the JSON that the commands print.

Each `--state-dir` is private to its party. The keys in it are encrypted for that machine and cannot be moved. A signer who loses theirs is replaced by a [rotation](#replace-a-signer). The log key has one copy, described next.

## Packages and their channels

`cargo xtask package` makes one package per component and platform: a `.deb` on Linux and a `.tar.gz` on macOS and Windows. It also puts `rtkd`, `rtk-gateway` and, on Linux, `rtk-cell-init` beside them as single programs, because `rtk install`, its updates and `rtk gateway install` each fetch one program.

| Component | Programs |
|---|---|
| `ratatoskr` | `rtk`, `rtkd`, `rtk-mcp`, and on Linux `rtk-cell-init` |
| `ratatoskr-broker` | `rtk-broker` |
| `ratatoskr-gateway` | `rtk-gateway` |
| `ratatoskr-calls` | `rtk-calls-media`, `rtk-forwarder` |

Each package contains the programs, both Ratatoskr licenses, `THIRD-PARTY-NOTICES.txt`, the notices of the Rust standard library, `PROVENANCE.txt` with the commit and compiler, and its trust files in `share/ratatoskr/channels`. The `ratatoskr` package carries the channels of the programs that `rtk install` and `rtk gateway install` fetch as well, and on Linux `release-trust.rce`, which a system install pins. The sources of every dependency, including those under the MPL-2.0, are published beside the packages as `ratatoskr-third-party-sources.tar`.

**Every file in `packages.json` is a line of its own, with its own log.** A release signature names the log, the generation of the signers, the version and the digest. The log's name keeps the lines apart: nobody, the log's operator included, can offer the gateway as an update of the daemon. The generation keeps a change of signers from being hidden. Name them `HOST/NAME/PLATFORM` after the name in `packages.json`, with the program's own name for the single programs, for example `releases.example.org/ratatoskr/linux-x86_64`.

Build the Linux packages on the oldest distribution they should run on. A package requires the C library version its programs were linked with, and refuses to install on an older one.

## Before you start: what cannot be replaced

An installation pins the log key and the list of witnesses for good. Neither can be changed by an update yet. Signers can be changed, but only while enough of them are left to reach the threshold.

So the log key has exactly one copy. The command that makes the key writes the copy, encrypted, and shows its passphrase once. Store the copy offline, in another place than the machine, and the passphrase apart from both. Use it only if the machine is lost. After every publication, also copy the `release-lines` directory of the log operator's state somewhere else. It holds the logs and is public, but nobody can continue a log without it.

**The log's machine is lost.** Nothing is compromised, and installations notice only that updates fail once the last witnessed head is older than the channel allows.

1. On a new machine, run `rtkd release restore-log-key --state-dir LOG --copy FILE` and enter the passphrase.
2. Put the copy of `release-lines` into `LOG`, which has none yet. On a machine that already has a log, do nothing: a log is never replaced by an older copy.
3. Run `rtkd release publish` for each line without a package. If the witnesses refuse, the copy of the logs is older than what they have seen. Find a newer one. Never start the log again from an old state.
4. Keep the copy where it was. This command makes no new one.

**Somebody else has the log key.** They cannot make a release, because that takes the signers. They can stop every update, by adding an entry that is not a release, and they can bring a release back that a later one replaced ([what each party could do](#what-each-party-could-do-alone)). Treat the logs as finished.

1. Take the machine offline. Keep its disk: nothing on it needs to be deleted.
2. Ask the witnesses to stop co-signing these logs. No command does that for one log yet. A witness can only be stopped as a whole, which also ends its service to every other log.
3. Make a new log key, with a new copy, in a state directory of its own beside the old one. Use new origins, and have the witnesses register them.
4. Follow the next case from its third step. The signers stay the same.

**Too few signers are left, or as many keys as the threshold are in other hands.** In the second case, whoever has them can release anything that the log's operator and the witnesses let through. Stop publishing at once, and take `package.rce` off the server.

1. Choose new signers. Make new keys, and a new signer set without `--replaces`.
2. Use new origins, so that nothing signed for the old logs counts.
3. Write new channel files. Give `--package-version` with the version you release next, and make that higher than every version ever released. An installation that takes on a new trust has forgotten which versions it saw, and this number is all that then refuses the old releases.
4. Release packages with these channel files.
5. Tell every user, through a way that does not depend on the old channel, to install the new package by hand and then to follow [Take on a new trust](#take-on-a-new-trust). No update can do this for them: an installation refuses any other trust than the one it pinned.

### Take on a new trust

An installation remembers its trust and the newest version in three files: `release.db`, `release.db-wal` and `release.db-shm`. Only these may go. The empty `release.lock` beside them stays. **Never empty or delete the directory they are in.** On a user install it is the daemon's own state, with the identity, its keys and every message, and nothing brings those back. Nobody has rehearsed these steps yet.

| Installation | Where the three files are | What else is there |
|---|---|---|
| Packages, updated as in [Install and update](#install-and-update) | the directory given as `--state-dir`, `~/.local/state/ratatoskr-updates` above | nothing, if it was used for this alone |
| User install (`rtk install`) | the daemon's state directory, and `cell-init` in it | identity, keys, messages, secrets and settings |
| Gateway under a daemon | `gateway` in the daemon's state directory | the installed gateway and its channel file |
| System install (`rtk install --system`) | `/var/lib/rtk-installer` | the installer's record, and during an upgrade the saved stores of the services |

- **Packages.** Move the three files to another directory while no update runs. The next update uses the channel file of the new package.
- **User install.** Move nothing by hand. Run `rtk install --remove`, which stops the service and deletes the installed programs, the local credential and the three files, and keeps everything else. Install the new package, and run `rtk install`. It pins the new trust.
- **Gateway.** Stop it with `rtk gateway stop`. Move the three files, `channel.rce` and the program `rtk-gateway` out of `gateway`, and leave everything else in that directory. With the new package installed, run `rtk install` on a user install, which brings the new channel file, and then `rtk gateway install`.
- **System install.** There is no safe way yet. The installer keeps the trust it pinned for as long as anything is installed, and `--uninstall` deletes every key and secret of the services, which its custodian refuses to back up. Do not uninstall to get around this. The services keep running on the installed version, without updates ([open point](FOLLOWUPS.md#the-release-and-its-evidence)).

## What each party could do alone

| Party | Alone |
|---|---|
| Download server | Withhold an update for at most 24 hours. Then the check fails visibly |
| One signer | Make somebody believe that a build proved something it did not, if that person's `daemon.toml` names the signer's key in `[trust] release_signers` |
| One witness | Nothing |
| Log operator, or a thief of the log key | Stop every update. Bring back a signed release that a later one replaced, for installations that have not seen the later one. An installation that has is safe, also after a downgrade |
| Log operator with one of three witnesses, where two are required | Show one victim a log of their own and keep them on an older signed release, with fresh confirmations. The victim never gets anything the signers did not release |

Two of three is the default of the PRD (§3.9). `rtkd release channel` refuses fewer than a majority of the witnesses, because the log operator could then split the witnesses between two logs without any accomplice.

## Set up the channel once

1. Each signer runs `rtkd release signer-key --state-dir DIR` and sends the printed key to the log operator.
2. The log operator runs `rtkd release log-key --state-dir LOG --origin ORIGIN --copy FILE` for the first line, and the same without `--copy` for every other. There is one secret, and **one public key per line**: keep each output in a file named after its line, and use it for that line alone.
3. **Test the copy of the log key now**, before anybody pins the key. On another machine, or in a new directory `TEST` that does not exist yet, run `rtkd release restore-log-key --state-dir TEST --copy FILE` with the passphrase, then `rtkd release log-key --state-dir TEST --origin ORIGIN` for each line. Every output must be the one from step 2. If one differs, or the passphrase does not open the copy, start again with step 2 in another state directory. `TEST` now holds the working key: afterwards delete `TEST`, and check first that it is not `LOG`.
4. Each witness operator writes a declaration and runs `rtkd witness-configure --state-dir DIR --declaration FILE --log-origin ORIGIN --log-key FILE --listen ADDRESS:PORT --certificate DER`, once per certificate in the chain. They give `--log-origin` and the `--log-key` of that same line once for **every** line of the release, before the witness can be reached. A witness keeps the first key it sees for a name, and anybody can register one, so a stranger could otherwise block a line whose name follows from the scheme above. They put the TLS key at `DIR/witness/tls-key.der` with mode 0600 and run `rtkd witness --state-dir DIR` as a service. The printed record goes to the log operator. The declaration looks like this:

   ```json
   {
     "name": "witness.example.net",
     "operator": "Example Networks",
     "infrastructure": "one server in Oslo",
     "endpoint": "https://witness.example.net:8443/witness",
     "independence": {
       "controlling_entity": "Example Networks AS",
       "administrators": ["ops@example.net"],
       "hosting_account": "example-net at Host A",
       "state_backend": "local disk of that server",
       "infrastructure": ["witness.example.net"]
     }
   }
   ```

5. The log operator writes their own `independence` object to `operator.json`, and joins the signers' keys: `rtkd release signers --threshold 2 --signer S1 --signer S2 --signer S3 > signers.json`. With more than three witnesses, give `rtkd release channel` a `--required-witnesses` above half of them.

## Release a version

1. **Check that this version opens the data of the one before it.** This has to be prepared before the first update: [every stored type needs a version](FOLLOWUPS.md#compatibility). Then set the version in the root `Cargo.toml`.
2. The log operator writes each line's channel file into `release/channels/PLATFORM/NAME.rce` with `rtkd release channel`. `--package-version` is the version as one number: 1.2.3 is 1002003. The package then accepts nothing older than itself. The files are public and are committed. There is one file for every name in `packages.json`: `ratatoskr`, `ratatoskr-broker`, `ratatoskr-gateway`, `ratatoskr-calls`, `rtkd`, `rtk-gateway` and, on Linux, `rtk-cell-init`. For Linux, the command for `rtkd` also writes `release-trust.rce` with `--trust-output`: the same trust without the download address, for system installs. The packages carry all of them. No trust file is made after the build.
3. **Each signer reads every channel file** with `rtkd release show --channel FILE` and compares it, line by line, with the copy they kept from the last release. They read `release-trust.rce` with `rtkd release show --trust FILE`; it must be the first part of the text for `rtkd`. Only the line that names the version may differ. A channel file decides whom new installations trust, and the packages carry it, so a wrong one that everybody signs hands them over. For the first release, the signers compare the keys and witnesses by voice or in person with the parties they belong to.
4. Commit everything, tag that commit, and tell the signers its full hash. Each checks that `git rev-parse HEAD` prints that hash and that it contains the files they read. A tag alone can be moved.
5. Run the release workflow for the tag. It runs every gate, builds the programs, rebuilds them from a copy elsewhere, compares, and keeps the packages for 30 days. The repository is public, so anybody signed in to GitHub can download them meanwhile. They are unsigned results for the signers to compare and no release. Say so wherever you link to them.
6. **Each signer builds the packages themselves**, at that commit, on their own machine, with the toolchain the repository pins:

   ```sh
   cargo xtask auditable
   cargo xtask package target/xtask-auditable/release packages release/channels/PLATFORM
   ```

   They compare `packages/packages.json` with the workflow's. If a digest differs, nobody signs until the reason is known. If all agree, including the commit, each signs their own copy. The version comes from that list: `rtkd release sign --state-dir DIR --channel release/channels/PLATFORM/NAME.rce --packages packages/packages.json --name NAME > NAME.sig`.
7. For SC-2 on Linux, **each signer runs the `system_install` proof** on the exact `rtkd` they built ([how](../crates/rtk-e2e/tests/system_install.rs)). The record names the first signer's proof. That signer runs `rtkd release sign-conformance --state-dir DIR --program RTKD --proof PROOF` and shares the proof and the output. The others add `--own-proof` with their own result and the first one's `--issued-at`. A result copied from somebody else proves nothing to you. Anyone joins the parts with `rtkd release conformance`. Without this record the build reports SC-3. The proof lists under `not_covered` what it does not show, today veiled uses and installed bridges and notices posting by themselves; a release says neither. For SC-1 with a custodian on another machine, which this version does not offer, the proof is [`remote_custodian`](../crates/rtk-e2e/tests/remote_custodian.rs), which writes `target/remote-custodian-proof.json`, and its record is a second one, signed the same way without `--cell-init`.
8. The log operator publishes each package and single program: `rtkd release publish --state-dir LOG --channel CHANNEL --artifact FILE --signature A.sig --signature B.sig --output SERVED`. It refuses anything the threshold did not sign, before logging it. It writes `package.rce`, which installations fetch, and `release.rce`, the record for a package handed over as a file.
9. The log operator publishes `packages.json`, `inventory.json`, the evidence manifest of each program and the source archive beside the packages. They say what a release was built from and what is proven about it. A release may not be described without its evidence manifests (PRD §23.2).
10. The log operator serves `package.rce` at the channel's endpoint. The server needs no trust: it can only withhold an update for as long as the last witnessed head is accepted, at most 24 hours. After that every check fails and says so.
11. **Every signer publishes the SHA-256 of each package and single program,** from the `packages.json` they built and signed, in a place that they alone control. Not on the download server, not in this repository, and not in an account that another signer or the log operator can change. [Whoever installs for the first time](#before-the-first-installation) compares with it.

**Run `rtkd release publish` again without a package at least every twelve hours for each line.** Installations refuse a witnessed head older than the channel allows, at most 24 hours. The same command also finishes a release that was interrupted or found too few witnesses.

## Install and update

These steps are for the first signed release. There is none to install yet.

### Before the first installation

A first package brings the trust files that everything later is checked against. Whoever can change the package on its server can change those files too, and then every later check passes. So before you install, compare the package with something that did not come from the same place.

1. Download the package from the one official place, which [the owner has not chosen yet](#what-the-owner-has-to-supply). Do not install or open it.
2. Print its SHA-256 with a tool your system already has:

   ```sh
   sha256sum ./ratatoskr_1.2.3_amd64.deb                      # Linux
   shasum -a 256 ./ratatoskr-1.2.3-macos-aarch64.tar.gz       # macOS
   ```

   ```powershell
   Get-FileHash -Algorithm SHA256 .\ratatoskr-1.2.3-windows-x86_64.tar.gz    # Windows
   ```

3. Get the SHA-256 of that same file from **two release signers**, or as many as a release needs if that is more, each from the signer's own place. A value beside the download, or two copies of one page, proves nothing. Neither does a link on the download page: learn where the signers publish from somebody you trust who already uses Ratatoskr, or ask a signer by voice.
4. Compare all 64 characters with both. Capital letters make no difference. If one differs, or you cannot get two, do not install: delete the file and tell the signers.

This shows that both signers released exactly this file. Do it again on every machine that installs for the first time, or carry the compared file there, and also before you [take on a new trust](#take-on-a-new-trust). Nothing on your system enforces it. An [update](#update) needs none of this, because the installed program checks it.

### Install

**Use it.** As the user who will run it:

```sh
sudo apt install ./ratatoskr_1.2.3_amd64.deb
rtk install
rtk up
```

`rtk install` fetches the newest `rtkd` from its release channel and prints which signers signed it, which witnesses confirmed the log and how long ago that was at most. If a check fails, it starts nothing, and the next run tries again. Otherwise it starts the daemon as a service of that user. `rtk install --remove` takes away what it brought and keeps the identity and the messages. On macOS and Windows, unpack the archive and run `usr/bin/rtk` from it; `bin` and `share` have to stay side by side.

For a service that agents under the user's own account cannot reach, an administrator uses the [system install](../crates/rtkd-core/README.md#linux-system-install) instead, with `/usr/share/ratatoskr/channels/release-trust.rce` as `--release-trust`.

### Update

**Update the package.** The installed daemon checks the new package before the platform installs it:

```sh
rtkd release-update --state-dir ~/.local/state/ratatoskr-updates \
  --channel /usr/share/ratatoskr/channels/ratatoskr.rce --install ./ratatoskr-update.deb
sudo apt install ./ratatoskr-update.deb
```

Use that `--state-dir` for package updates alone.

**Update a user install.** The daemon has a line of its own. `STATE` is the daemon's state directory, `~/.local/state/ratatoskr` unless it was chosen otherwise:

```sh
rtkd release-update --state-dir STATE \
  --channel /usr/share/ratatoskr/channels/rtkd.rce --install STATE/bin/rtkd
```

The command says which signers signed, which witnesses confirmed the log and how long ago that was at most. It fails when the offered release is not the newest entry of its log, or when the witnesses last confirmed the log too long ago, even if that release is already installed. Do not give it the name of the package you installed first: it refuses to replace a file it did not write.

Keep the files in that state directory. They remember the newest version seen, and refuse to go back.

## Go back to an older version

Each signer adds `--downgrade-from NEWER` when they sign the older package again. Installations of `NEWER` and of versions before it then accept the older one. From then on they refuse every version up to `NEWER`, except the one they hold, because the signatures of a withdrawn release stay valid. Number the repaired release higher than `NEWER`.

## Replace a signer

The remaining signers must still reach the threshold.

1. Join the next set: `rtkd release signers --threshold 2 --signer ... --replaces signers.json > next.json`.
2. Each signer who stays runs `rtkd release sign-rotation --state-dir DIR --current signers.json --next next.json`.
3. The next set signs a release, with `--signers next.json`, because the channel files keep naming the first set. The log operator publishes it with `--rotation` for each statement from step 2. Installations take on the change with that release.

Keep the first `signers.json` in the channel files. Every published package carries all changes since then, and an installation refuses a channel file whose signers, log or witnesses differ from the one it pinned. Replacing a witness therefore needs a newly pinned installation: the logged change of witnesses that §25 A2 describes is in `rtk-kt`, but the update command does not follow it yet.

## Reproducibility

`cargo xtask reproduce DIR` rebuilds `HEAD` from a fresh copy in `TMPDIR` and compares every program with the one in `DIR`. The build maps every local path away, so the checkout, target directory and Cargo home should not matter. The pinned compiler, the C compiler, the linker and the C library do. **The full comparison has not passed yet.** A test shows it for a small program, and nothing has shown it for the shipped ones. Signers therefore use the same distribution release as the workflow's runner.

## What the owner has to supply

This is the one list of what needs a person, an account or a machine that this repository cannot supply. [Decisions to confirm](FOLLOWUPS.md#decisions-for-the-owner-to-confirm) are listed apart.

### Now, because the repository is public

1. **Somebody who reads the reports.** Private vulnerability reports and Dependabot alerts are switched on since 23 December 2026. Both reach only whoever looks at them or has notifications on.
2. **The patch window.** Confirm the times that [SECURITY.md](../SECURITY.md) promises: 3 days, 14 days, 90 days, and an answer to a report within three days.

### Before the first signed release

The witnesses take longest, so start with them.

3. **Three witness operators** that meet the §25 A2 terms: verified identity, no common control, a signed statement of jurisdiction, address retention and roles, and durable state that cannot be rolled back. Each must have co-signed this log for **30 days** before the first release. To start it, publish a private build to the log and keep that day's `release.rce`: its witnessed head is the evidence. Nothing checks these terms for you yet. `rtk-kt` can (`WitnessList::validate_genesis`), but no command collects the signed review it reads.
4. **Release signers and their keys.** At least three people, each with their own machine, none of whom operates a broker for others or a witness. A threshold of two survives the loss of one.
5. **A log operator** with the log key, a server for the packages, a domain for the origins, and the CA certificate of that server.
6. **One official place for downloads, and a place of each signer's own** for the [SHA-256 that a first installation is compared with](#before-the-first-installation). Name the download place in README.md and in that section. The signers' places have to become known in some other way than through it.
7. **A decision on two advisories.** RUSTSEC-2026-0387 and RUSTSEC-2026-0620 pass `cargo xtask ci` through reviewed exceptions in `deny.toml`. Accept those for a public release, or wait for the [upgrade that removes them](FOLLOWUPS.md#the-release-and-its-evidence).
8. **Build machines** for the six platforms, registered as `ratatoskr-release-PLATFORM` and prepared as the [xtask README](../xtask/README.md#github-actions) describes. Register none before runs from outside contributors need your approval: a pull request from a fork can bring a workflow that asks for one of them. No reproducible build exists yet for any platform, and no complete test run for macOS, AArch64 or Windows.
9. **Platform signatures.** An Apple Developer ID for an installer that macOS opens, an Authenticode certificate for Windows, and a signing key for the APT repository that serves the `.deb` files. The macOS and Windows installers themselves are not written: they can only be built and tried on those systems with those certificates. For macOS that takes a paid membership in Apple's Developer Program, a certificate "Developer ID Application" to sign `rtk`, `rtkd` and `rtk-mcp` with Apple's hardened runtime, one "Developer ID Installer" for the package, and a key for Apple's notary service, which has to accept each release. Signing changes a program's bytes, so sign first, and then prove, record and log exactly the signed `rtkd`. Until then macOS stops programs that were downloaded with a browser, and only the [archive](#before-the-first-installation) can be offered.
10. **Independent reviewers** (§22.4) of the designed protocols. Until then every release calls every capability "unproven in this build". [COMPONENTS.md](COMPONENTS.md#what-follows-from-it) suggests the order.
11. **A maintainer contact** for the Debian packages. They name "Ratatoskr maintainers" without an address.

### To replace stand-ins by the real thing

Until each of these is tried, the release notes say that it was only shown against a stand-in.

12. **Live accounts at the providers,** each with a destination you may write to: a mailbox with SMTP and IMAP, Slack, GitHub, Discord, Telnyx or Twilio, and a Microsoft Teams tenant with a Bot Framework app. For push, a Firebase service account or an APNs key, and an app that obtains a device token. For the shortener, a shlink server. For the journals in an object store, a bucket with versioning, object lock and conditional writes. For assistants behind the gateway, an account at each.
13. **An installation as root on a real machine,** with `rtk install --system`: install, upgrade and remove it on each supported distribution. Tests use a disposable virtual machine.
14. **A real browser and passkey, and an ACME certificate** for a server at a public address.
15. **A reference machine** for the speed targets (PRD §15.3): 8 vCPUs, 16 GiB of memory, NVMe storage, and nothing else running.
16. **Hardware keys,** once recovery with them is built: an OpenPGP card, a PKCS#11 token with `CKM_EDDSA` and a roaming FIDO2 key.
