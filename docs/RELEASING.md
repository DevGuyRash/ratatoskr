# Make a release

A release is a set of packages that a threshold of signers signed and a witnessed log recorded (PRD §7.8). No workflow, server or single person can make one alone.

**No release has been made yet.** The owner holds no release keys, so people build from source. [What the owner has to supply](#what-the-owner-has-to-supply) lists what is missing before the first. The parts below have been tried with test keys, a test log and test witnesses. Nobody has gone through this guide from start to end.

## Who does what

| Party | Holds | Runs |
|---|---|---|
| Release workflow | No key | [`release.yml`](../.github/workflows/release.yml), on request, for a tag |
| Each release signer | One signing key, on a machine of their own | `rtkd release signer-key`, `sign`, `sign-conformance`, `sign-rotation`, `sign-trust`, `sign-listing` |
| Log operator | The log key, and no signing key | `rtkd release log-key`, `channel`, `publish`, `change-trust`, `log-listing` |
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
| `ratatoskr-library` | none: the C library, `rtk.h`, and [bindings](../crates/rtk-ffi/README.md#other-languages) for Python, Swift and Kotlin |

Each package contains the programs, both Ratatoskr licenses, `THIRD-PARTY-NOTICES.txt`, the notices of the Rust standard library, `PROVENANCE.txt` with the commit and compiler, and its trust files in `share/ratatoskr/channels`. The programs that are fetched alone carry both licenses and all notices themselves and print them with `notices` (`rtkd notices`). The `ratatoskr` package also has the [recipe of the image for confined agents](notes/agent-machines.md#the-image). It carries the channels of the programs that `rtk install` and `rtk gateway install` fetch as well, and `release-trust.rce`, which a system install pins. The sources of every dependency, including those under the MPL-2.0, are published beside the packages as `ratatoskr-third-party-sources.tar`.

**Every file in `packages.json` is a line of its own, with its own log.** A release signature names the log, the generation of the signers, the version and the digest. The log's name keeps the lines apart: nobody, the log's operator included, can offer the gateway as an update of the daemon. The generation keeps a change of signers from being hidden. Name them `HOST/NAME/PLATFORM` after the name in `packages.json`, with the program's own name for the single programs, for example `releases.example.org/ratatoskr/linux-x86_64`.

Build the Linux packages on the oldest distribution they should run on. A package requires the C library version its programs were linked with, and refuses to install on an older one.

## Before you start: what cannot be replaced

An installation pins the signers, the log key and the witnesses. Each of them can be replaced by an update, but only while enough of the others are left:

| Replaced | By | Needs |
|---|---|---|
| Signers | [a rotation](#replace-a-signer) | the threshold, from signers who stay |
| Log key, witnesses | [a change of trust](#change-the-log-or-the-witnesses) | the threshold of the signers in force, and the required number of the witnesses that are replaced |

With too few signers or witnesses left, only a new installation helps ([steps](#too-few-signers-or-witnesses-are-left)). So keep more of both than are required.

The log key has exactly one copy. The command that makes the key writes the copy, encrypted, and shows its passphrase once. Store the copy offline, in another place than the machine, and the passphrase apart from both. Use it only if the machine is lost. After every publication, also copy the `release-lines` directory of the log operator's state somewhere else. It holds the logs and every change so far. It is public, but nobody can continue a log without it.

**The log's machine is lost.** Nothing is compromised, and installations notice only that updates fail once the last witnessed head is older than the channel allows.

1. On a new machine, run `rtkd release restore-log-key --state-dir LOG --copy FILE` and enter the passphrase.
2. Put the copy of `release-lines` into `LOG`, which has none yet. On a machine that already has a log, do nothing: a log is never replaced by an older copy.
3. Run `rtkd release publish` for each line without a package. If the witnesses refuse, the copy of the logs is older than what they have seen. Find a newer one. Never start the log again from an old state.
4. Keep the copy where it was. This command makes no new one.

If the copy of the key is lost as well, go on as after a theft.

**Somebody else has the log key.** They cannot make a release, because that takes the signers, and they cannot replace the log, because that takes the signers and the witnesses. They can stop every update, by adding an entry that is not a release, and they can bring a release back that a later one replaced ([what each party could do](#what-each-party-could-do-alone)). Treat the logs as finished.

1. Take the machine offline. Keep its disk: the copy of `release-lines` on it is needed below.
2. [Change the log](#change-the-log-or-the-witnesses) of every line, with a new log key in a state directory of its own.
3. Tell every user to update. Until an installation has taken on the new log, a thief who also controls what it downloads can keep it on an older signed release.
4. Then ask the witnesses to stop co-signing the old logs. No installation needs that to follow the change. No command does that for one log yet. A witness can only be stopped as a whole, which also ends its service to every other log.

## List a harness for tier C

The daemon types into the terminal of an interactive harness only if the release signers listed exactly that build in exactly that environment (PRD §17.1, §25 E2). No harness has been listed yet.

1. The log operator sets up one more line for the listings, for example `releases.example.org/harnesses`, with its own channel file. No package is ever published on it, because a package has to be the last entry of its log.
2. Each signer installs the harness, runs the tier C suite against it and writes `listing.json`: `harness`, `version`, `build_digest` (the SHA-256 of the program), `envelope` with the terminal, locale, geometry, authentication mode and exact arguments, `idle_screen`, which describes the whole idle screen, and `signed_at`, when it passed. The signers agree on one file.
3. Each signer runs `rtkd release sign-listing --state-dir DIR --listing listing.json --artifact HARNESS > NAME.listing`. The command refuses a program with another digest than the listing's.
4. The log operator runs `rtkd release log-listing --state-dir LOG --channel HARNESSES.rce --signature A.listing --signature B.listing --output listing.rce` with the same witness options as for `publish`.
5. Serve `listing.rce` beside the channel file. Run step 4 again at least every twelve hours: a daemon starts the harness only under a witnessed head as fresh as the channel demands.

To withdraw a listing, stop renewing it. Daemons then no longer start that harness once the last head is too old. One that already runs goes on until its daemon or the harness stops. A new build of the harness needs a new listing.

## Change the log or the witnesses

A change of trust brings installations another log, other witnesses, or both, with their next update. No single party can make one. The threshold of the release signers signs the old and the new trust in full. The change is the first thing they see in the new log, and as many witnesses of the **old** list as a release needed have to co-sign it there. So plan the replacement of a witness while it still runs. It may also be the one that is missing: with two of three required, the other two are enough.

**A witness that co-signed two different heads of the same size has to leave.** Keep both `release.rce` files and check them with `rtkd release prove-equivocation --witness WITNESS.json --first ONE/release.rce --second OTHER/release.rce`. It fails unless both carry that witness's co-signature. Then make the change below without that witness, and do not list its operator again.

An installation that takes on the change keeps the version it has, so the new log cannot bring an older release back. Nothing leads back to a trust that was given up. Installations that were away follow all changes in order, however old they are.

Do this for every line, that is, for every name in `packages.json`:

1. For another log, make the key in a new state directory: `rtkd release log-key --state-dir NEWLOG --origin NEWORIGIN --copy FILE`. The new log needs a new name, for example the old one with `/2` behind it, because releases are signed for the name. If only witnesses change, keep the log, its key and its name.
2. The log operator writes the new channel file with `rtkd release channel`, with the **same first `signers.json`** as before, and for `rtkd` also `release-trust.rce`. Leave the address it is served at as it was: installations keep the address of the file they have.
3. **Each signer reads both files** with `rtkd release show --channel FILE`, and compares every new key with the party it belongs to, by voice or in person. Whoever is wrongly named here can take part in what installations accept. A signed change cannot be taken back, only followed by another, so sign one draft and not two.
4. At least the threshold of the signers each run `rtkd release sign-trust --state-dir DIR --current OLD.rce --next NEW.rce > NAME.trust`, with `--signers` and the set in force once the signers were rotated. For each new or changed witness record add `--review MEMBER.json`, using the same files in the same order for every signer. Each file is a review that the release threshold in force signed with [`review-witness` and `sign-review`](#before-the-first-signed-release). It must show 30 days of co-signing on the previous line by the time the old quorum witnesses the change. A change of log alone needs no reviews for unchanged records.
5. The log operator runs `rtkd release change-trust --state-dir NEWLOG --previous-state-dir OLDLOG --signature A.trust --signature B.trust`. `OLDLOG` only has to hold the `release-lines` of the old log, and is left out where the log stays. If the command finds too few witnesses, run it again.
6. The signers sign the next release, or the current one once more, with the new channel file, and the log operator publishes it from `NEWLOG` ([steps](#release-a-version)). From then on use only the new channel files. Every published package carries the change.
7. Serve the new `package.rce` at the old address, for as long as installations may still have to follow.

If a signer is replaced later who signed a change of trust, `publish` may refuse the rotation: installations count only the signers in force, for older changes as well. Then a signer who stays signs the same change with `sign-trust`, and the log operator runs `rtkd release change-trust --state-dir ACTIVELOG --active-channel CURRENT.rce --signature EXTRA.trust`. Use the state directory and channel file you publish with today, even when the signed change was several logs ago. For a change that admitted witnesses, include the original reviews with enough signatures to meet both the current and proposed thresholds. The command checks them against the original witnessed time. It can update the signatures and reviews of an existing change without logging a new transition.

### What an installation has to do

Nothing but its next update, whichever channel file it has:

| Installation | Takes on the change with |
|---|---|
| Packages, and a user install (`rtk install`) | `rtkd release-update`, as in [Update](#update). The command says that the log changed |
| Gateway under a daemon | `rtk gateway install` |
| System install (`rtk install --system`) | run the installed administrator-owned `rtkd install --system --executable RTKD --release release.rce`. `--release-trust` can be left out, or name the new one. The installer says that the log changed. The services keep their keys and secrets |

A new channel file or `--release-trust` alone moves no installation to another trust. If the signers' change is missing, the update is refused.

An operator-statement monitor configured in `monitoring.rce` follows the changes accepted in the same state directory's `release.db` when its pin belongs to that line. On a system installation the installer supplies the public trust history to the services when it installs the executable. Keep the consistency endpoint available at its configured address. A change of witnesses alone still requires consistency with the last observed head.

### Too few signers or witnesses are left

This is so when fewer signers than the threshold, or fewer of the old witnesses than required, can still sign. It is also so when somebody else has as many signing keys as the threshold. They can then release anything that the log's operator and the witnesses let through. In that case stop publishing at once, and take `package.rce` off the server.

1. Choose new signers if they are what is missing. Make new keys, and a new signer set without `--replaces`.
2. Use new origins, so that nothing signed for the old logs counts.
3. Write new channel files. Give `--package-version` with the version you release next, and make that higher than every version ever released. An installation that pins a trust anew has forgotten which versions it saw, and this number is all that then refuses the old releases.
4. Release packages with these channel files.
5. Tell every user, through a way that does not depend on the old channel, to install the new package by hand and then to follow the steps below. No update can do this for them: an installation refuses a trust that its signers did not sign.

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
- **System install.** There is no safe way in this case. The installer keeps the trust it pinned for as long as anything is installed, and `--uninstall` deletes every key and secret of the services. Do not uninstall to get around this. The services keep running on the installed version, without updates ([open point](FOLLOWUPS.md#the-release-and-its-evidence)).

## What each party could do alone

| Party | Alone |
|---|---|
| Download server | Withhold an update for at most 24 hours. Then the check fails visibly |
| One signer | Nothing, unless somebody pinned that signer alone in `[trust] release_signers`. Then they can make that person believe that a build proved something it did not |
| One witness | Nothing. With one of three missing, it could also hold up a change of trust, but not make one |
| Log operator, or a thief of the log key | Stop every update. Bring back a signed release that a later one replaced, for installations that have not seen the later one. An installation that has is safe, also after a downgrade, and so is one that has taken on another log |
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

1. **Check that this version opens the data of the one before it.** Run `cargo xtask layouts` with the pinned Git history available. Keep every released reader and append migration steps as described in [the compatibility contract](ARCHITECTURE.md#saved-representations-and-their-meaning). Exercise reopening real copies from the previous release on SQLite, PostgreSQL and the endpoint, including interrupted upgrades, keys, signed and sealed records, restores and archives. Repeat the MLS evidence whenever its provider changes. The initial pin is an unreleased snapshot. Before the first release, the integrator joins all branches and finishes the joint version, inventory, digest and generated file updates. Once the remaining layout differences have been reviewed as intentional pre-release changes, the integrator pins that final candidate’s full Git hash in `xtask/release-baseline` in a separate commit and reruns the gates. After the first release and every subsequent release the release maintainer sets `xtask/release-baseline` to the full Git hash of exactly the shipped tree in a separate commit. This captures all new records together. Never advance the pin to make a failed comparison pass. Then raise the version of what is released. Each component counts on its own (PRD §25 B2, B4): `ratatoskr`, `ratatoskr-broker` and `ratatoskr-library` have the version in the root `Cargo.toml`, `ratatoskr-gateway` the one in `crates/rtk-gateway/Cargo.toml`, and `ratatoskr-calls` the one in `crates/rtk-calls/Cargo.toml`. `packages.json` lists the resulting number of every file.
2. The log operator writes each line's channel file into `release/channels/PLATFORM/NAME.rce` with `rtkd release channel`. `--package-version` is the version as one number: 1.2.3 is 1002003. The package then accepts nothing older than itself. The files are public and are committed. There is one file for every name in `packages.json`: `ratatoskr`, `ratatoskr-broker`, `ratatoskr-gateway`, `ratatoskr-calls`, `ratatoskr-library`, `rtkd`, `rtk-gateway` and, on Linux, `rtk-cell-init`. On every platform the command for `rtkd` also writes `release-trust.rce` with `--trust-output`: the same trust without the download address, for system installs. The packages carry all of them. No trust file is made after the build.
3. **Each signer reads every channel file** with `rtkd release show --channel FILE` and compares it, line by line, with the copy they kept from the last release. They read `release-trust.rce` with `rtkd release show --trust FILE`; it must be the first part of the text for `rtkd`. Only the line that names the version may differ. A channel file decides whom new installations trust, and the packages carry it, so a wrong one that everybody signs hands them over. For the first release, the signers compare the keys and witnesses by voice or in person with the parties they belong to.
4. Commit everything, tag that commit, and tell the signers its full hash. Each checks that `git rev-parse HEAD` prints that hash and that it contains the files they read. A tag alone can be moved.
5. Run the release workflow for the tag. It runs `cargo xtask ci release` on every tag, including replacements of MLS, persistence or the WASM runtime. Missing provider tests, skipped PostgreSQL runs and missing applicable registered cases stop packaging. A platform exclusion such as the Unix controller suite on Windows stays unproven and cannot count toward a claim. Test executables prove nothing about a different binary. The workflow runs every gate, builds the programs, rebuilds them from a copy elsewhere, compares, and keeps the packages for 30 days. The repository is public, so anybody signed in to GitHub can download them meanwhile. They are unsigned results for the signers to compare and no release. Say so wherever you link to them.
6. **Each signer builds the packages themselves**, at that commit, on their own machine, with the toolchain the repository pins:

   ```sh
   cargo xtask auditable
   cargo xtask package target/xtask-auditable/release packages release/channels/PLATFORM
   ```

   They compare `packages/packages.json` with the workflow's. If a digest differs, nobody signs until the reason is known. If all agree, including the commit, each signs their own copy. The version comes from that list: `rtkd release sign --state-dir DIR --channel release/channels/PLATFORM/NAME.rce --packages packages/packages.json --name NAME > NAME.sig`.
   On macOS and Windows the holder of the platform's certificate then [signs the programs and makes the installers](#sign-for-macos-and-windows). The signers check those against their own build and sign them in place of the archives.
7. For SC-2 on Linux, **each signer runs the `system_install` proof** on the exact `rtkd` they built ([how](../crates/rtk-e2e/tests/system_install.rs)). The record names the first signer's proof. That signer runs `rtkd release sign-conformance --state-dir DIR --program RTKD --proof PROOF --cell-init CELL-INIT` and shares the proof and the output. The others add `--own-proof` with their own result and the first one's `--issued-at`. A result copied from somebody else proves nothing to you. Anyone joins the parts with `rtkd release conformance`. Without this record the build reports SC-3. The proof lists under `not_covered` what it does not show; a release claims nothing of that. Of bridges it shows Slack's alone, against a stand-in. For SC-1 with a custodian on another machine the proof is [`remote_custodian`](../crates/rtk-e2e/tests/remote_custodian.rs), which writes `target/remote-custodian-proof.json`, and its record is a second one, signed the same way without `--cell-init`. For an ordinary Linux install that confines every agent the proof is [`user_install`](../crates/rtk-e2e/tests/user_install.rs), run outside a container, which writes `target/user-install-proof.json`; its record is signed the same way too, and step 8 publishes it with `--conformance FILE`. For [containers](../crates/rtkd-core/README.md#containers) the proof is [`containers`](../crates/rtk-e2e/tests/containers.rs), run once with Docker and once with Podman, and its record goes beside the release files as `conformance.rce` when the image is built.
8. The log operator publishes each package and single program: `rtkd release publish --state-dir LOG --channel CHANNEL --artifact FILE --signature A.sig --signature B.sig --output SERVED`. It refuses anything the threshold did not sign, before logging it. It writes `package.rce`, which installations fetch, and `release.rce`, the record for a package handed over as a file.
9. The log operator publishes `packages.json`, `inventory.json`, `components-evidence.json`, the evidence manifest of each program and the source archive beside the packages. `components-evidence.json` says for each component which programs, version and manifests belong to it and which cases ran on which build. The gateway's manifest names the broker and endpoint build it was rehearsed against, in its configuration. They say what a release was built from and what is proven about it. A release may not be described without its evidence manifests (PRD §23.2).
10. The log operator serves `package.rce` at the channel's endpoint. The server needs no trust: it can only withhold an update for as long as the last witnessed head is accepted, at most 24 hours. After that every check fails and says so.
11. Provide an independent authenticated copy of the public channel file to [first-time installers](#before-the-first-installation). Keep the fresh `release.rce` beside each download.

**Run `rtkd release publish` again without a package at least every twelve hours for each line.** Installations refuse a witnessed head older than the channel allows, at most 24 hours. The same command also finishes a release that was interrupted or found too few witnesses.

## Sign for macOS and Windows

macOS and Windows warn about programs, or stop them, that no publisher known to them signed. One person holds each certificate, so the other signers have to check what comes back. Signing changes a program's bytes: sign first, and then prove, record and log exactly those.

**The services of a macOS system install** run in the App Sandbox only if `rtkd` was built with [signed starters](notes/service-confinement.md#macos). They come before the release is built, and change only when their entitlements do:

1. The holder of the certificate runs `packaging/macos/sign-services.sh "Developer ID Application: NAME" release/macos-services/aarch64`, and with `x86_64` on an Intel Mac, and hands the directory to the other signers.
2. Each other signer makes the same with `-` for the name in another directory, removes the signatures from copies of both and compares them, as below. They also read each one's entitlements: `codesign --display --entitlements - FILE`.
3. The directory goes into the tree that is tagged. Every `rtkd` built from it then has the same starters in it, so the builds can still be compared. Without the directory the services are installed unconfined and say so.

On macOS, with the two Developer ID certificates and a key for the notary service stored as the profile `notary` (`xcrun notarytool store-credentials`):

```sh
codesign --force --options runtime --timestamp --sign "Developer ID Application: NAME" PROGRAMS/rtk PROGRAMS/rtkd PROGRAMS/rtk-mcp
cargo xtask package PROGRAMS signed release/channels/PLATFORM
cargo xtask installer signed/ratatoskr-VERSION-PLATFORM.tar.gz signed
productsign --timestamp --sign "Developer ID Installer: NAME" signed/ratatoskr-VERSION-PLATFORM.pkg ratatoskr.pkg
xcrun notarytool submit ratatoskr.pkg --keychain-profile notary --wait
xcrun stapler staple ratatoskr.pkg
```

On Windows, with the Authenticode certificate:

```powershell
signtool sign /fd SHA256 /tr TIMESTAMP-SERVER /td SHA256 /a PROGRAMS\rtk.exe PROGRAMS\rtkd.exe PROGRAMS\rtk-mcp.exe
cargo xtask package PROGRAMS signed release/channels/PLATFORM
cargo xtask installer signed\ratatoskr-VERSION-PLATFORM.tar.gz signed
signtool sign /fd SHA256 /tr TIMESTAMP-SERVER /td SHA256 /a signed\ratatoskr-VERSION-PLATFORM.msi
```

Do the same with the other components and their programs. **Each other signer** takes the installer apart (`pkgutil --expand-full FILE DIR`, or `msiexec /a FILE /qn TARGETDIR=DIR`), removes the signature from a copy of each program (`codesign --remove-signature`, or `signtool remove /s`) and compares everything with their own build. Signing and removing can leave filler bytes behind, so they first sign their own programs with any certificate, on macOS `--sign -`, and remove that signature too. A difference that the signature doesn't explain stops the release. The signed programs and installers then take the place of the unsigned ones in `packages.json` and in the steps below.

## Install and update

These steps are for the first signed release. There is none to install yet.

### Before the first installation

Use a verifier you already trust, for example `rtkd` built from independently verified source. Get the public channel file for the intended package and platform through an independent trusted channel. Neither the program inside the download nor a channel file supplied only by the download server can authenticate that download.

Download the package and its current `release.rce`. In a directory only you can write, run the following command with a new output name.

```sh
rtkd release verify-first --channel trusted.rce --record release.rce --artifact download --output verified.deb
```

Install only the file this command creates. For macOS choose an output name ending in `.pkg`, for Windows one ending in `.msi`, and `.tar.gz` for an archive. The command checks the signed genesis and its operator reviews, follows authenticated changes from that pin and checks the package bytes, threshold signatures and fresh witnessed inclusion at the end of the log. It refuses a missing genesis or existing output. It prints the verified version and digest. Repeat this step for a fresh installation or a new pin. An existing installation uses [Update](#update) to keep its rollback protection.

### Install

**Use it.** As the user who will run it:

```sh
sudo apt install ./verified.deb
rtk install
rtk up
```

`rtk install` fetches the newest `rtkd` from its release channel and prints which signers signed it, which witnesses confirmed the log and how long ago that was at most. If a check fails, it starts nothing, and the next run tries again. Otherwise it starts the daemon as a service of that user. `rtk install --remove` takes away what it brought and keeps the identity and the messages.

On macOS open the `.pkg`, on Windows the `.msi`, and then a new terminal. The programs are in `/Library/Ratatoskr/ratatoskr/bin` or `%ProgramFiles%\Ratatoskr Programs\ratatoskr\bin`, where only an administrator can change them, and on the path. A later installer replaces them. An archive needs no installer: unpack it and run `usr/bin/rtk`; `bin` and `share` have to stay side by side.

**Remove the package.** First `rtk install --remove`, or the uninstallation of a system install, because this takes away the programs that do it. On Linux `sudo apt remove ratatoskr`, on Windows Settings, Apps. macOS has no command for it:

```sh
sudo rm -r /Library/Ratatoskr/ratatoskr /etc/paths.d/org.ratatoskr.ratatoskr
sudo pkgutil --forget org.ratatoskr.ratatoskr
```

For a service that agents under the user's own account cannot reach, an administrator uses the [system install](../crates/rtkd-core/README.md#linux-system-install) instead, with the package’s `share/ratatoskr/channels/release-trust.rce` as `--release-trust` (on Linux it is below `/usr`).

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

The command says which signers signed, which witnesses confirmed the log and how long ago that was at most. It fails when the offered release is not the newest entry of its log, or when the witnesses last confirmed the log too long ago, even if that release is already installed. It refuses to replace a file that no update wrote, so do not give it the name of the package you installed first. Everything is fetched and checked while the installed version runs. On Linux the same command also brings the `rtk-cell-init` of the install from the channel file beside `rtkd.rce`, and prints one line for each program.

Keep the files in that state directory. They remember the newest version seen, and refuse to go back.

## Go back to an older version

Stop all writers before changing binaries. A signed downgrade does not reverse a database migration. An older program refuses a newer layout. Leave the data in place and use a compatible build or follow the normal controlled restore procedure with a compatible backup. Never lower a marker manually or roll back individual keys, counters or journals.

Each signer adds `--downgrade-from NEWER` when they sign the older package again. Installations of `NEWER` and of versions before it then accept the older one. From then on they refuse every version up to `NEWER`, except the one they hold, because the signatures of a withdrawn release stay valid. Number the repaired release higher than `NEWER`.

## Replace a signer

The remaining signers must still reach the threshold.

1. Join the next set: `rtkd release signers --threshold 2 --signer ... --replaces signers.json > next.json`.
2. Each signer who stays runs `rtkd release sign-rotation --state-dir DIR --current signers.json --next next.json`.
3. The next set signs a release, with `--signers next.json`, because the channel files keep naming the first set. The log operator publishes it with `--rotation` for each statement from step 2. Installations take on the change with that release.

Keep the first `signers.json` in the channel files, also in those of a [change of trust](#change-the-log-or-the-witnesses). Every published package carries all changes since then.

## Reproducibility

`cargo xtask reproduce DIR` rebuilds `HEAD` from a fresh copy in `TMPDIR` and compares every program with the one in `DIR`. The build maps every local path away, so the checkout, target directory and Cargo home should not matter. The pinned compiler, the C compiler, the linker and the C library do. **The full comparison has not passed yet.** A test shows it for a small program, and nothing has shown it for the shipped ones. Signers therefore use the same distribution release as the workflow's runner.

## What the owner has to supply

This is the one list of what needs a person, an account or a machine that this repository cannot supply. [Decisions to confirm](FOLLOWUPS.md#decisions-for-the-owner-to-confirm) are listed apart.

### Now, because the repository is public

1. **Somebody who reads the reports.** Private vulnerability reports and Dependabot alerts are switched on since 23 December 2026. Both reach only whoever looks at them or has notifications on.
2. **The patch window.** Confirm the times that [SECURITY.md](../SECURITY.md) promises: 3 days, 14 days, 90 days, and an answer to a report within three days.

### Before the first signed release

The witnesses take longest, so start with them.

3. **Three witness operators** that meet the §25 A2 terms: verified identity, no common control, a signed statement of jurisdiction, address retention and roles, and durable state that cannot be rolled back. Each must have co-signed this log for **30 days** before the first release. To start it, publish a private build to the log and keep that day's `release.rce`: its witnessed head is the evidence. Then make the evidence that every public channel carries:

   1. Each witness operator writes a statement and signs it with `rtkd witness-statement --state-dir DIR --statement FILE > NAME.statement.json`. It is the JSON of an [operator statement](#the-statement-of-a-witness-operator), with the role `kt-witness` and no role of a release.
   2. The release signers check the operator's identity, the common control and the durable state themselves, and keep a record of each. The program cannot check those facts. One of them puts the review together: `rtkd release review-witness --channel PRIVATE.rce --witness NAME.json --statement NAME.statement.json --identity-review WHERE --state-review WHERE --first OLD/release.rce --latest TODAY/release.rce > NAME.review.json`. It refuses fewer than 30 days between the two co-signed heads.
   3. The signers pass that file from hand to hand. Each reads it and adds a signature with `rtkd release sign-review --state-dir DIR --channel PRIVATE.rce --review NAME.review.json > NAME.next.json`, until the threshold is reached.
   4. `rtkd release genesis --review A.json --review B.json --review C.json > genesis.json` makes the first list, with the witnesses in the order of the channel and `--required-witnesses` like it. The signers add their signatures in the same way, with `rtkd release sign-genesis --state-dir DIR --genesis genesis.json`.
   5. For each public line give `rtkd release channel` the additional argument `--genesis genesis.json`. It checks and embeds the evidence. Read it back with `rtkd release show --channel FILE`.

   Private builds can omit genesis while gathering history.

   A pool operator offering a verifier also signs the `verifier` role in its operator statement. Give `review-witness` the separate public key from `rtkd verifier-key` with `--verifier-key`, before collecting release signatures. Confirm its independence facts and availability commitment. Inspect the binding with `rtkd release show --channel FILE`.
4. **Release signers and their keys.** At least three people, each with their own machine, none of whom operates a broker for others or a witness. A threshold of two survives the loss of one. They alone make their keys, with `rtkd release signer-key`. The same people sign when the log or a witness is replaced. That was only tried with test keys, so rehearse it once with the real parties on a line that nobody uses.
5. **A log operator** with the log key, a server for the packages, a domain for the origins, and the CA certificate of that server.
6. **One official place for downloads** and an independent trusted source for the verifier and [channel pins](#before-the-first-installation).
7. **Review the remaining integer advisory.** Confirm the [OPAQUE exception](DEPENDENCIES.md#advisory-review-rustsec-2026-0387-and-rustsec-2026-0620) before release or wait for a patched dependency.
8. **Build machines** for the six platforms, registered as `ratatoskr-release-PLATFORM` and prepared as the [xtask README](../xtask/README.md#github-actions) describes. Register none before runs from outside contributors need your approval: a pull request from a fork can bring a workflow that asks for one of them. No reproducible build exists yet for any platform, and no complete test run for macOS, AArch64 or Windows.
9. **Platform signatures.** An Apple Developer ID for an installer that macOS opens, an Authenticode certificate for Windows, and a signing key for the APT repository that serves the `.deb` files. `cargo xtask installer` makes the macOS and Windows installers and signs nothing ([steps](#sign-for-macos-and-windows)). It has not run yet, because it needs those systems. For macOS that takes a paid membership in Apple's Developer Program, a certificate "Developer ID Application" to sign `rtk`, `rtkd` and `rtk-mcp` with Apple's hardened runtime, one "Developer ID Installer" for the package, and a key for Apple's notary service, which has to accept each release. Until then macOS stops programs that were downloaded with a browser, and only the [archive](#before-the-first-installation) can be offered.
10. **Independent reviewers** (§22.4) of the designed protocols. Until then every release calls every capability "unproven in this build". [COMPONENTS.md](COMPONENTS.md#what-follows-from-it) suggests the order.
11. **A maintainer contact** for the Debian packages. They name "Ratatoskr maintainers" without an address.

### The statement of a witness operator

`operator` and `independence` repeat the declaration. The other fields say what the operator keeps and which other roles they hold. A field about a service they do not run says so. The signed statement becomes part of the public channel.

```json
{
  "operator": "Example Networks",
  "jurisdiction": "Norway",
  "independence": {
    "controlling_entity": "Example Networks AS",
    "administrators": ["ops@example.net"],
    "hosting_account": "none, own hardware",
    "state_backend": "disk of witness-1",
    "infrastructure": ["example-oslo-1"]
  },
  "client_ip_retention": "7 days in the reverse proxy",
  "session_log_retention": "no such service",
  "audit_log_retention": "no such service",
  "delivery_record_retention": "no such service",
  "link_webhook_log_retention": "no such service",
  "join_request_retention": "no such service",
  "call_metadata_retention": "no such service",
  "roles": ["kt-witness"],
  "encryption_layer": "volume",
  "at_rest_encryption": "LUKS2",
  "backup_retention_ms": 0,
  "legal_demand_policy": "https://example.net/legal",
  "transparency_report_cadence": "yearly",
  "gateway_configs": []
}
```

### To replace stand-ins by the real thing

Until each of these is tried, the release notes say that it was only shown against a stand-in.

12. **Live accounts at the providers,** each with a destination you may write to: a mailbox with SMTP and IMAP, Slack, GitHub, Discord, Telnyx or Twilio, and a Microsoft Teams tenant with a Bot Framework app. For push, a Firebase service account or an APNs key, and an app that obtains a device token. For the shortener, a shlink server. For the journals in an object store, a bucket with versioning, object lock and conditional writes. For assistants behind the gateway, an account at each.
13. **An installation as root on a real machine,** with `rtk install --system`: install, upgrade and remove it on each supported distribution. Tests use a disposable virtual machine.
14. **A real browser and passkey, and an ACME certificate** for a server at a public address.
15. **A reference machine** for the speed targets (PRD §15.3): 8 vCPUs, 16 GiB of memory, NVMe storage, and nothing else running.
16. **Hardware keys,** once recovery with them is built: an OpenPGP card, a PKCS#11 token with `CKM_EDDSA` and a roaming FIDO2 key.

### Separate ceremony frontends

On each endpoint open, call `Endpoint::verify_client_release` with the installed release update and installer trust. Set `ReleaseTrust::ceremony` to the running configuration obtained independently and the signed evidence manifest for the frontend artifact. Its `ceremony.frontend` review must include a recorded usability evaluation of the wording and flows. A CLI evaluation covers only the CLI. The SDK checks the artifact digest, configuration, result records and signature under a pinned release signer. Release verification alone can succeed while `confirm_proposal` still returns `ceremony-required` with the original proposal ID. Rechecking without matching evidence removes permission to sign.

### Installing and renewing daemon evidence

Run `rtk evidence` on the target installation with its release signers already pinned. Record the build hash and active `daemon-config-sha256:…` configuration. Use the matching scoped collector output from the release artifacts, or run `cargo xtask evidence BINARY CONFIGURATION RESULTS collector.json` on the rebuilt daemon and its exact directory of RCE case results. A platform-wide file or a run against a test executable cannot establish deployment claims. If no cases have run for these bytes and settings, use an empty results directory to publish the uncovered obligations.

On each offline signer, inspect the cases and skipped backends against the trusted run and record the SHA-256 of that checked file independently. Run `rtkd release sign-evidence --state-dir SIGNER --binary BINARY --configuration CONFIGURATION --collector collector.json --sha256 DIGEST > SIGNER.json`. Every signer uses the same collector and review files, because only equal manifests can be joined. Then anyone runs `rtkd release evidence --signers signers.json --part A.json --part B.json > evidence-manifest.json`, which refuses fewer signers than the threshold. Install the successful output as `evidence-manifest.json` in the daemon state directory by atomic replacement and check `rtk evidence` again. A daemon believes the signers in `[trust] release_signers`, and as many of them as `release_threshold` says, or else more than half. Without pins it believes those of the release channel that installed it, with their threshold. Repeat after any binary change or restart with changed settings. A different digest, build or configuration requires a fresh check. The collector key alone carries no release authority.

For independent reviews, commit a JSON array of `rtk_labels::evidence::EvidenceRun` records of kind `IndependentReview`, including failed and skipped reviews. Authenticate the file digest directly with the independent reviewer. Pass `--reviews FILE --reviews-sha256 DIGEST` to the signer above. These records must name the exact build and configuration. The signed result includes the review file digest in each source reference. The signer remains responsible for checking independence and scope.

For each adopted component, save the release build's locked Cargo metadata with the same target and feature selection. Run `cargo xtask vetting cargo-metadata.json record.json` with the committed `rtk_labels::evidence::VettingRecord`. Check the open findings before shipping. Renew the record on any version or enabled feature change. Component vetting alone grants no protocol review.

Use the executable SHA-256 that every shipped program prints for `--version` to find the matching manifest among the published files. Gateway descriptions and MCP initialization include the same reference. Native session offers carry the executable hash under the transcript signatures. For proven broker requirements the connector must still verify the deployment configuration and signer independently. The SDK rejects evidence for a different advertised build.

### PostgreSQL release evidence

Before packaging, the Linux x86-64 release pool must have each supported PostgreSQL toolchain in `/usr/lib/postgresql/MAJOR/bin`. The release workflow requires the entire suite with skips disabled for each supported major. Inventory checks the running server against the requested major. Retain each `evidence-postgresql-MAJOR` artifact with the release. Update the matrix and its workflow test when the [community support list](https://www.postgresql.org/support/versioning/) changes, starting at 17 (§25 C3).

For completeness claims the runtime trace must include a passing case named `detection-latency-ms=N` with the measured delay in whole milliseconds. Storage guarantees require an operational drill as well as the security evidence. For adapter opacity use a review scope of `adapter-and-reflection:REFERENCE` covering the grammar and reflection declaration and a rehearsal case of `reflecting-fake:REFERENCE` naming the exercise. Retain the referenced reports for the signer.

### Interoperability records

The manifest lists all twelve §21.4 protocols under `interop.*`. For each actual peer run, supply an `Interoperability` case with one observed implementation and an empty `required_implementations` set. The exercises with stock age, curl, OpenSSH and GnuPG, and the published vectors of WebAuthn and Standard Webhooks, produce observations for their test programs. GnuPG opens the sealed part and leaves the protected headers to the mail program, so a mail program that implements header protection is a peer of its own. No test runs a peer for MLS, Biscuit, KT, OPAQUE, SFrame or Oblivious HTTP. Keep protocol versions and the TLS backend used by curl with the run. In the independently authenticated review file supply one inventory per protocol with empty `implementations` and all required peers in `required_implementations`. Check the peer inventory anew for every release. Missing inventories, incomplete coverage, failed cases and a run declaring its own requirements confer no interoperability credit. An extension engine comparison remains a separate obligation.

In the package matrix, `RTK_RELEASE_PLATFORM` binds the two-agent `rtk up` check to the actual OS and architecture. On Unix the label and bundle cases launch the audited `rtkd` with the channel's initial public signer pins. Their scoped manifests are additional to the platform summary. Only an exact configuration match can reuse a run.
