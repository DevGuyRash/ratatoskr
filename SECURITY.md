# Security policy

Ratatoskr has no signed release yet. The times below apply from the first one (PRD §22.2). Until then only the newest state of the `main` branch gets fixes, and nobody independent has reviewed the code. The [release notes](docs/RELEASE-NOTES.md) say what to expect of it.

## Report a vulnerability

Use **Report a vulnerability** on the repository's Security page. It opens a private report. Say which version or commit you used and what an attacker gains. You will get an answer within three days.

**If that button is missing, private reports are not switched on yet** (on 23 December 2026 they were not). Then open a public issue that says only that you have a security report and how to reach you. Put nothing about the fault in it.

## Patch window

The window starts when an advisory about a dependency is published (RustSec or GitHub), or when a report about Ratatoskr's own code is confirmed. It ends when a release with the fix is in the release channel.

| Severity | Meaning | Fixed release within |
|---|---|---|
| Critical | Input from another party can run code, read plaintext, keys or secrets, or bypass admission, with no unusual condition. Or anything known to be exploited | 3 days |
| High | The same results under a condition an attacker cannot fully control, or a remote crash of a broker | 14 days |
| Other | Everything else, including advisories in code that Ratatoskr does not reach | The next release, at most 90 days |

When no fixed version exists inside the window, a release turns the affected feature off or removes the dependency. If neither is possible, an advisory in this repository says who is exposed and what to do until there is a fix.

Only the newest release gets fixes. An installation refuses to go back to an older one unless the release signers allow it.

## How advisories are noticed

`cargo xtask ci` fails on any RustSec advisory for the locked dependencies and for the built programs. It runs before every release. Between releases the maintainer runs `cargo deny fetch db && cargo deny --locked check advisories` once a week, and watches GitHub's Dependabot alerts for the GHSA database, once [they are switched on](docs/RELEASING.md#what-the-owner-has-to-supply). No scheduled workflow does this: the check on GitHub starts by hand or by a push to a branch its workflow names.

An advisory is never silenced to make a release pass. An exception needs an entry in `deny.toml` with the reason and the date it will be looked at again.

## Update one dependency

This changes one package and what it strictly needs.

1. Start from the released tag, not from the development branch: `git switch -c patch/NAME vX.Y.Z`.
2. Run `cargo update NAME --precise VERSION`. Name the locked version as well (`NAME@OLD`) when there are two.
3. Read `git diff Cargo.lock`. Every changed package must be NAME, or be required by the new version of NAME. If anything else moved, start again.
4. If the root `Cargo.toml` names the package, update its version there when the requirement excludes the new one, and in its [dependency entry](docs/DEPENDENCIES.md).
5. Read the difference between the two published crates: `cargo vet diff NAME OLD VERSION`.
6. Run `cargo vet regenerate exemptions --locked --frozen --store-path xtask/supply-chain`. It records the new version as unaudited unless you certified it.
7. Run `cargo xtask license`. If the package publishes no license text, it says what to add to `xtask/notices/sources.toml`.
8. Raise the patch version in the root `Cargo.toml`, commit, run `cargo xtask ci`, and follow [Make a release](docs/RELEASING.md). Then bring the change to the development branch.

A change of the MLS implementation, the storage backend or the WASM runtime also needs the full evidence set again (PRD §22.2), however small the version step.

### Rehearsal

On 23 December 2026 steps 2, 3 and 6 were run on a copy of the tree for `rustls-webpki` 0.103.16 to 0.103.17, a parser of certificates from the network. They took two minutes. `Cargo.lock` changed in the version and checksum of that one package, `cargo vet` refused the new version until its exemption was recorded, and the license, ban and source checks passed. The rehearsal did not compile the result, run its tests or make a release.
