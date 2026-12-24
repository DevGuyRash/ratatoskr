# Open points

This register has what is missing in Ratatoskr, what is not proven, and what the owner should confirm. What is done is not listed: Git keeps it. What only the owner can supply is [a list of its own](RELEASING.md#what-the-owner-has-to-supply), and the [release notes](RELEASE-NOTES.md) have the short version for users.

| Look here for | Section |
|---|---|
| Choices that were made for the owner | [Decisions for the owner to confirm](#decisions-for-the-owner-to-confirm), [What the owner deferred](#what-the-owner-deferred) |
| What has been tried and what has not | [Not proven yet](#not-proven-yet), [Windows and macOS](#windows-and-macos) |
| Running a server | [Setting up a server](#setting-up-a-server), [Broker and storage](#broker-and-storage), [Organization, authority and root keys](#organization-authority-and-root-keys) |
| People and their devices | [Devices, recovery and backups](#devices-recovery-and-backups), [Clocks and long absence](#clocks-and-long-absence) |
| Talking to each other | [Spaces and members](#spaces-and-members), [Messages, burning and retention](#messages-burning-and-retention), [Consent, wakes and mentions](#consent-wakes-and-mentions), [When a space or its server breaks](#when-a-space-or-its-server-breaks), [Calls](#rtk-calls) |
| Secrets | [Secrets and custodians](#rtk-secrets), [Linux system install](#linux-system-install) |
| The outside world | [Links](#links), [Webhooks](#webhooks), [Bridges](#bridges), [Gateway and delegates](#gateway-and-delegates) |
| Making a release | [The release and its evidence](#the-release-and-its-evidence), [Compatibility](#compatibility), [Tests that depend on the machine](#tests-that-depend-on-the-machine) |

"PRD" is [the requirements](../context/PRD.md). Names like `departure.rs` are where the matter lives in the code. *By hand* says what to do until it is built.

## Decisions for the owner to confirm

The PRD left these open, or a choice had to be made before the owner could be asked. All were made by the coordinating agent between 18 and 23 December 2026 and are open to change. The ones that cost the most when they are wrong come first.

### What people can lose, and what cannot be taken back

- **Changing a server's disk or machine without a final backup closes the server for good** (PRD §19). A copy cannot know whom the server removed after it was made, so anything that is not where it was made counts as a copy and only lets members read. Copies made with `tar` or `rsync` are recognized that way. *Price:* whoever swaps a disk and did not know loses the server, unless the old disk still runs. A snapshot of a whole machine is not recognized. *Change:* `rtk-broker/src/place.rs`.
- **Expelling somebody, and leaving them out of a replaced root, is for good** (PRD §4.7, §18.6). `rtk enroll --expel` and `rtkd org-root replace --without` make them leave every space, and they come back only as somebody new. Otherwise an old copy or a stolen key could bring them back. *Price:* a mistake costs that person their identity, which is why expelling is asked first. *Change:* `rtk-sdk/src/departure.rs`, `rtkd-core/src/founded_root.rs`.
- **After a server lost part of its record, a space in which somebody wrote since is stopped for good** (PRD §18.4, §19). New messages would get positions that members' devices already hold. *Price:* its members make a new space. *Change:* build succession, which moves a space to a new sequencer ([below](#when-a-space-or-its-server-breaks)).
- **A server backup is a plain copy with the organization's keys in it.** `--help` and the guide say so. Encrypting it needs a passphrase or key that somebody can lose with the server. *Price:* whoever finds the copy is the organization. *Change:* `rtkd-core/src/server.rs`.
- **A person's backup is sealed by a passphrase alone** until the backup key exists ([deferred](#what-the-owner-deferred)). *Price:* a forgotten passphrase loses the backup. An agent added with `rtk up` has no recovery code, so its backup does not open on a new machine. *Change:* `rtkd-core/src/ops/backup.rs`.
- **The log key of the releases has one encrypted offline copy** (PRD §7.8). Installations pin that key and no update can change it, so losing it would end updates for everybody. *Price:* one more thing to guard. *Change:* `rtkd-core/src/release_desk.rs`, [the guide](RELEASING.md#before-you-start-what-cannot-be-replaced).
- **The key that authenticates journals in an object store cannot be changed** (PRD §19). It comes from `broker.seed`, or from a cluster's key file, because the objects are locked against rewriting. Keep both files apart from the disk and the bucket. *Price:* if one leaks, a thief who can write to the bucket can forge entries, until the server is set up anew. *Change:* `rtk-store/src/object_journal.rs`.

### Who decides for a person

- **One device decides for a person, not several** (PRD §20.1, §12.9). It holds the controller keys, and other linked devices only read and write. That keeps the question of who may decide simple enough to check. *Price:* losing it takes the recovery code and 72 hours. A person whose keys the organization manages has no such device unless the org root declares one. *Change:* `rtkd-core/src/second_device.rs`, `separated_device` in `rtk-sdk/src/ceremony.rs`.
- **Who can stop a recovery, and for how long** (PRD §4.6, §4.11). Every device that was active just before the first valid announcement can object for 72 hours, also after the recovered device removed it. An objection withholds the high-risk rights for good from the recovered device and from what it linked. It can then neither remove, link nor change the code, but goes on reading and writing. The dispute ends when the organization's authority or a device with the controllers in force settles it, or when a device that no recovery brought, together with the current code, removes the other one. Nobody can tell from the record who is honest, so nothing more is taken away. On an installed service, objecting takes root or the deciding device, because an agent there must not be able to stop its person. The recovered device cannot remove a separate deciding device while the 72 hours run. *Price:* whoever holds the stolen, running computer can stop an honest recovery. *Change:* `rtk-identity/src/journal.rs`, `CONTROLLER_OBJECTION_WINDOW` in `rtk-types/src/defaults.rs`, [the design](notes/recovered-controllers.md). The replacement of a deciding device as a whole is switched off by `REPLACES_DECIDING_DEVICE` in `rtkd-core/src/recovery.rs`.
- **For 72 hours after a recovery the person invites nobody and starts no conversation.** Whoever stole the code would look the same. *Price:* an honest person waits three days. *Change:* as above.
- **Three people are left without a way of their own:** somebody whose recovery was thrown out as a thief's has no recovery code, somebody who only lost the paper gets no new one, and somebody alone whose only device was removed cannot identify themself again. The organization has to re-issue their identity. *Change:* let the controllers in force bind a new code, as PRD §4.11 allows ([what is missing](#devices-recovery-and-backups)).
- **`--without-separation`: a person may run a group although nothing keeps their agents from their keys** (PRD §25 F1). Without it nobody with one computer could create a group. It is never the default, and the label and every invitation say it. *Price:* an agent on that computer can act with its controller's rights. *Change:* `rtk-sdk/src/space_management.rs`.
- **The first second device is the installation's own word** (PRD §12.9). A daemon under its user's account cannot tell the person from an agent of that account, which could link a device of its own first. The class stays where the keys are, and every basis shown for it says whose word it is. On a system install only root takes the first device. The alternative, no class better than CC-3 on user installs, would refuse every space for more than two there. *Change:* `rtkd-core/src/second_device.rs`.
- **Somebody who is invited confirms on their separate device if they have one,** whatever the space accepts. *Price:* one step more. *Change:* `rtk-sdk/src/ceremony.rs`.
- **An evidence gap needs a second device; a broker's loss and a contradiction do not** (PRD §20.1, §10.2). Only a person on a separate device settles an effect whose evidence is incomplete, so with one computer the gap stays open and visible in `rtk reconcile`. A loss or contradiction is acknowledged in the shell, or on the separate device where the person has one. *Change:* `needs_person` in `rtk-sdk/src/effect.rs`, `rtkd-core/src/ops/recovery.rs`.

### What agents may do

- **An agent cannot renew its own consent, and can only lengthen its quiet hours** (PRD §12.9). Approving what it accepts, and shortening or clearing the hours, takes the owner's token. *Price:* the person has to come back every 90 days. *Change:* `rtkd-core/src/consent.rs`, `ONLY_LONGER` in `rtkd-core/src/ops/notification.rs`.
- **Only the founder signs the starting consent for their own agents** (PRD §25 F3). An installation that founded its organization approves the reference manifest itself and says so. Elsewhere it starts unsigned, and introductions wait for a person. *Price:* on the founder's machine that signature protects against others and not against the agents there. *Change:* `rtkd-core/src/consent.rs`.
- **Local delegates live 24 hours at most, 32 for each agent, and get no secrets.** A remote MCP client starts no local program. The custodian's signed ledger cannot name a delegate, so its uses would pass for the agent's. *Change:* `MAX_LIVE` in `rtkd-core/src/delegates.rs`, `rtkd-core/src/ops/delegate.rs`.
- **A system install starts no agent for a wake** (PRD §11.7, §17.5). A woken agent has to run under the operator's account, and never under the service's, because that account is what keeps the keys away from agents. *Price:* hooks and file drop only. *Change:* a small helper in the operator's session that the service asks to start the command.
- **An unconfirmed newcomer may act, external effects included** (PRD §7.7). What a new member was handed counts as confirmed once a second holder says the same. Until then it is shown as `unchecked` and works. *Price:* a lying admitter can mislead a newcomer for a while, but not without a trace. *Change:* `rtk-sdk/src/newcomer.rs`, [the design](notes/newcomer-state.md).
- **Each member who may issue capabilities does so under its own key,** checked against its rights. The other choice, the creator's device issuing for all, would stop everybody when it is off. *Change:* `rtk-sdk/src/capability.rs`.

### Mail and bridges

- **A signed mail counts as its member's own words for 7 days** (PRD §17.6, which names no time). A signature proves who wrote a mail, not when it was meant to arrive here: whoever ever received one can send it on. Mail servers retry for 4 to 5 days, so 7 keeps late mail. Older mail enters as the bridge's word. *Price:* a command in a signed mail can be replayed once within 7 days. *Change:* `MAIL_SIGNATURE_WINDOW` in `rtk-types/src/defaults.rs`.
- **A signed mail that names no recipient is accepted, but nothing acts on it.** Most mail programs sign the body only. Refusing would refuse most signed mail, and acting would let anybody who received it replay a command. *Change:* `addressed` in `rtk-bridges/src/email.rs` to refuse, `recipients_unsigned` in `rtk-bridges/src/ingest.rs` to act.
- **A command from an account that is linked to nobody is asked of the approvers,** the members who hold `approval:sign`, and runs under the rights of whoever confirms it. Three may wait for each account and 16 for all strangers. *Price:* strangers can put questions before your approvers. *Change:* `MAX_WAITING` in `rtk-bridges/src/inbound.rs`.
- **Whoever attaches a bridge cannot approve it themself.** *Price:* a space whose only approver is the attacher can never attach one. *Change:* `rtk-sdk/src/bridge_approval.rs`.
- **An attachment ends as soon as its attacher loses the right `bridge:attach`** (PRD §4.7, §17.6 name only revocation), leaves, or loses the device that made it, even if they have another. *Price:* a right with an end of its own is looked at again only at the next change in the space, so the attachment can outlast it until then. *Change:* `rtk-sdk/src/bridge_approval.rs`.
- **In a conversation that a platform user started, accepting it is the opt-in to the bridge.** Otherwise the person's first answer would silently stay behind. *Price:* one confirmation covers both; the text says so. *Change:* `rtk-sdk/src/bridge_support.rs`.

### Secrets

- **A rotation ends the old value for whoever it leaves out** (PRD §7.11 does not say). Whoever rotates a credential without naming a former recipient has taken it from them. The space's journal says so before the new message goes out. *Price:* the broker learns that a secret was rotated and how often, never what it is or for whom. *Change:* `rtk-sdk/src/secret_standing.rs`, `rtkd-core/src/secret_ends.rs`.
- **Leaving a space ends every secret given there** (PRD §4.7 names only revocation), also if the creator's device comes back, or returns from a backup. Nobody outside a space can publish a revocation in it. *Price:* good gifts end too, and have to be given again. *Change:* the same files.
- **A recipient takes in only two rotated exchanged credentials.** Its custodian does not learn when the issuer lets old ones expire, counts them as alive and refuses the third. *Change:* carry the issuer's expiry in the message (`issuer_expires` in `rtk-custodian/src/accept.rs`).
- **A use policy may outlive one hour** (PRD §3.9, §7.11). Every token minted from it stays within the hour. *Change:* `rtk-secrets`.
- **A deposit in a secret drop box belongs to the receiver once their custodian holds it** (PRD §13.5). *Change:* `rtk-broker/src/links/deposits.rs`.
- **An installed custodian hands out no keys or secrets for a backup** until the backup key exists (PRD §7.9, §17.5), because the token that would ask for it is the agents' too. *Price:* if that machine dies, its secrets are gone. *Change:* with the backup key.
- **The broker derives webhook secrets from its own seed** (PRD §17.3), for pings and for ingest that ends at the host. It has no custodian. They are shown once and never stored. *Change:* `rtk-broker/src/keys.rs`.

### Trust, cryptography and releases

- **Two known advisories are accepted** (RUSTSEC-2026-0387, RUSTSEC-2026-0620). Both paths that put secrets through the affected code are closed, and builds that would select the other one are refused. The upgrade that removes them was days old. *Price:* the exceptions rest on a review of the calls, not on a measurement. *Change:* `deny.toml`; see [the review](DEPENDENCIES.md#advisory-review-rustsec-2026-0387-and-rustsec-2026-0620) and [the upgrade](#the-release-and-its-evidence).
- **OpenPGP recipients with NIST curves, X448 or RSA below 3072 bits are refused.** That is part of closing the first advisory. *Price:* somebody with only such a key cannot get relay-sealed mail. *Change:* `rtk-crypto/src/openpgp.rs`, after the upgrade.
- **One release signer is enough for an evidence manifest** (PRD §23.2). Its format holds one signature. *Price:* one signer can make people believe that a build proved something it did not. *Change:* the format in `rtk-labels`, then `[trust] release_signers` in `rtkd-core/src/config.rs`.
- **Partner organizations come from a list that an administrator installs** (PRD §18.1). Each person comparing fingerprints would decide something that is not theirs. Witnesses are judged by the organization of the space's creator. Neither is in this version. *Change:* [the note](notes/federated-spaces.md#the-decision-about-trust).
- **"Older than what the broker once confirmed" is how PRD §4.6 is read.** A device that worked offline and restarts does not take its broker for a restored one. *Change:* `rtk-broker/src/endpoint_state.rs`.
- **Another member may readmit a returning person who alone could invite** (PRD §4.6 step 4). Otherwise the creator of a group who restores their only device never gets back in. It is one exact device, at its own signed request, and every member checks it. *Price:* a member that was removed since, working with the broker, can pose as one. *Change:* `stands_in` in `rtk-identity` and `rtk-broker/src/space.rs`.
- **Credentials last 30 days and are renewed from day 20 without a person** (PRD §4.1, §4.7). *Price:* a principal nobody has seen for long is renewed all the same. *Change:* `CREDENTIAL_LIFETIME` in `rtk-identity/src/renewal.rs`.
- **Join material (KeyPackages) is valid for 84 days,** the longest OpenMLS allows. After one day, a device that was off for a weekend could not follow an addition made meanwhile. An invitation still lasts one hour, by its join-consent. *Change:* `KEY_PACKAGE_LIFETIME` in `rtk-mls/src/identity.rs`.

### Spaces, messages and blame

- **A member is named guilty only on evidence that convicts without anybody else's word** (PRD §4.3, §7.7): two statements it signed that cannot both be true, or a signed change that breaks a fixed membership. A change without the right to it stops the space and names nobody, because only the broker says what the member could know. *Price:* the members have to work out themselves whom to leave out. *Change:* `rtk-sdk/src/contradiction.rs`.
- **Two members who were both away past the retention ceiling both stop,** and make a new space. Neither can vouch for the other. *Change:* `rtk-sdk/src/newcomer.rs`.
- **Listing a space publishes only what is written afterwards.** What members wrote before stays with them, and messages still waiting are held until their author agrees. *Price:* a public archive of the past needs reposting. *Change:* `rtk-sdk/src/transparent.rs`, `rtk-broker/src/posts.rs`.
- **Only its reporter and the moderators it was made to can remove a report** (PRD §8.4, §9.4 do not say). It is evidence. Retention still ends it. *Change:* `rtk-broker/src/space.rs`.
- **An edit is refused when the original ends sooner than the retention floor** (PRD §8.3). Otherwise somebody could write something harmless, edit it on its last day and evade the floor. *Price:* with a floor of 30 days, a message that burns after 30 days cannot be edited. *Change:* `rtk-sdk/src/lineage.rs`.
- **A burn that arrives ahead of the log hides the content at once,** and deletes it when the log gets there, at the latest a day later. *Price:* a wrong burn hides something for a while. *Change:* `rtk-sdk/src/burn_sync.rs`.
- **For members only disputes by the parties and the named authority count.** The broker takes one from anybody. *Change:* `rtk-sdk/src/request_lifecycle.rs`.
- **An author's `deny` on derivatives keeps a message out of the archive** (PRD §12.9). *Price:* later members do not see it. *Change:* `rtk-sdk/src/archive.rs`.
- **There is no ban.** Somebody who was removed can come back where a rule admits their organization, and the program warns when you remove them. The PRD asks for none. *Change:* `rtk-sdk/src/auto_admit.rs`.
- **`disagree` never lifts a post** in a public space. *Change:* `rtk-broker/src/posts.rs`.

### Limits of this version

- **Join links last 24 hours at most, are for people with an identity on the same server,** and need the creator's second device unless `--no-approval` is given. PRD §25 allows 7 days. *Change:* `rtk-sdk/src/join_link.rs`, `rtk-cli/src/invite_link.rs`.
- **No calls on Windows** ([what it takes](#rtk-calls)).
- **`introduction.send` and `rtk dm` stay two operations** (PRD §6.11, §12.9). The first introduces somebody known to a member of a space you name. The second reaches somebody you share no space with. *Change:* `rtk-sdk/src/introduction.rs`, `contact.rs`.
- **With SQLite, messages wait for a slow object store,** against the wording of PRD §19 ([why](#broker-and-storage)).
- **The 5 milliseconds of PRD §15.3 for a use of a secret cannot be reached as built.** Both readings of "the same request without a secret" are to be shown when it is measured. One request for a whole `rtk run` is the way there ([how](#not-proven-yet)). *To confirm:* which reading counts.

## What the owner deferred

Decided by the owner on 18 December 2026. Nobody works on these two.

- **Backup key: one for each person** (PRD §7.9, §4.2, §4.11).
  - *The PRD wants* a backup encrypted under the user's backup key, which the recovery key wraps, and a passkey with PRF where there is one.
  - *Today* the person's backup is sealed by a passphrase, or to an X25519 key the caller names. The backup of a custodian (`secret.backup`) is sealed to such a key. Nothing ties that key to the person, so whoever holds the owner's token can seal contacts, opted-in history and every held secret to any key. The recovery code derives a signing key only. No command makes a recovery key for a backup.
  - *Options:* (a) derive a separate X25519 key from the recovery code, under its own label, and record its public half when the code is made; people enrolled before type their code once. (b) Convert the recovery signer from Ed25519 to X25519, which reuses a signing key for encryption. With either: one long-lived backup key that is wrapped again when the signer changes, or one key for each backup. Also open is what happens to older backups after that change.
  - *Already decided:* where the recovery signer is an OpenPGP card or an HSM, from which no wrap key can be derived, a backup is refused with a typed answer.
- **A reconciler for a secret exchange with an unknown outcome** (PRD §10.6).
  - *The PRD wants* the issuer checked and an orphaned credential revoked.
  - *Today* such an exchange answers `outcome-unknown` and is never tried again (`exchange_inner` in `rtk-custodian/src/ingest.rs`). A credential may stay alive at the issuer.
  - *What it takes:* an adapter that can list the credentials issued to our client and revoke one by its ID. An orphan is one that was made within the attempt's time and that no custodian holds. OAuth has no standard list, and its revocation needs the token, which never arrived. The danger is revoking the user's other sessions.

## Not proven yet

What was only shown against stand-ins is in the [release notes](RELEASE-NOTES.md#what-was-only-shown-against-stand-ins), and what a real check needs is in [the owner's list](RELEASING.md#what-the-owner-has-to-supply).

- **No complete run of the test suite has passed on this version.** On 23 December 2026 many changes were merged whose tests had not run on the merged code. A run of `cargo xtask ci` has to pass before anything here counts as proven. A rehearsal (`rtk rehearse`) checks decisions in a model and is no evidence of isolation, delivery by a provider, faults of PostgreSQL or capacity.
- **Journeys through the shipped programs that have not passed:** linking a second device and replacing the one that decides (`own_devices`, `two_machines`), joining and enrolling by link (`join_links`), every bridge process (`bridge_platforms`), the gateway with its delegates (`rtk-e2e` `gateway`), public spaces (`transparent`), independent witnesses for a server (`independent_witnesses_watch_a_server` in `two_machines`), closing a space and its burns (`space_life`), and a root that was replaced (`founded_root`).
- **The new tests of the last days were mostly not shown to fail without their repair.** Do that first for those that guard a secret, a removal or a loss of data.
- **Capacity and speed** (PRD §15.3; [the workloads](../crates/rtk-e2e/README.md#capacity-workloads)). None of W1 to W8 has a valid result on the reference hardware with durable storage. W2, 15,000 deliveries a second to 300 members, passed once in December on storage in memory. Reads and writes for each recipient still grow with their number (`THROUGHPUT.md` in `rtk-broker`). W5's latency and W1's 300 active and 5,000 dormant agents have not been measured as the PRD asks. A release build on a shared machine can show problems but certifies nothing.
- **W8, a use of a secret in under 5 milliseconds, needs another design** (PRD §7.11, §10.3; `rtkd-core/src/secret_run.rs`, `rtk-sdk/src/effect.rs`). Each use now sends a request of its own, claims it and journals its attempt, and waits for the broker three times before the call. Only the attempt has to come first. A whole `rtk run` could hold one claimed request and make each use a step of it, which leaves one wait. The effect runner, its log and its recovery assume one effect for each request and would change together.
- **How long it takes to meet 300 members** (`rtk-sdk/src/identity_card.rs`). The log answers for one principal at a time, in two requests, eight at once. The time, the size of a Welcome for 300 and the time of one addition have not been measured (`unmet_members`, ignored by default).
- **Independent review** (PRD §22.4). None has been made. The protocols of our own design need it first: enrollment and its confirmation in the log, recovery, the state a newcomer is handed, and the separation of devices. Whether people can use the confirmations safely has not been studied either.
- **A distributed authority.** The authority service was tested as one process. Several, and a verifier handed over between parties, were tested in the library only.
- **A patch release under time pressure.** The [rehearsal](../SECURITY.md#rehearsal) changed one dependency and ran the gates, but did not compile, test or release the result.

## Windows and macOS

- **The complete suite has never run to its end on Windows.** On 23 December 2026 a run on Windows 11 at `9961baee` compiled everything and was stopped after `rtk-api`, `rtk-bridges`, `rtk-broker`, `rtk-calls` and `rtk-cli`: 1,055 passed, 49 failed. Repaired since, and not run again there: the small main stack of the programs (24 failures), the generated API contract (5), a Raft member that comes back, and one bridge test. Without a known cause: `rtk-broker` `discovery` (2), `gateway` (4), `read_claims` (4) and `requests` (3). Probably only a slow machine: two bridge tests, `repair`, `sessions` and `fencing`. `timing`, a test of what response times give away, needs a quiet machine.
- **The first use works on Windows** (`.github/windows/walk.ps1`, on GitHub's `windows-2025`, debug and release): two agents, messages both ways, stop and start.
- **To run the suite on Windows,** use an ordinary account and a checkout with its history, in x64 Developer PowerShell. Set `$env:AWS_LC_SYS_PREBUILT_NASM = '1'`, point `$env:RTK_PG_BIN` at PostgreSQL 18 and `$env:TAR` at GNU tar (Git for Windows has one in `usr\bin`). Put `age.exe`, `age-keygen.exe`, `openssl.exe`, `sleep.exe` and a `curl.exe` with TLS 1.3 on the path, install `cargo-deny`, and run `cargo fetch --locked` first. Look for programs that aborted and count only tests that ran: several suites are for Unix and report zero tests.
- **A release upgrade stops the service before it downloads** (PRD §7.8; `rtkd-core/src/user_service.rs`), because Windows does not replace a running program's file. The download and its check should come first.
- **No system install on Windows or macOS,** and so no separation of the keys from agents there (PRD §17.5). The registration of a user service on both was compiled and never run.
- **macOS and AArch64 have not been tried at all.**

## Setting up a server

[The guide](operations.md) covers a server, joined machines and their upkeep. `rtk-e2e/tests/two_machines.rs` drives it.

- **A lost server disk ends the server** (PRD §19; `rtkd-core/src/server.rs`). `rtkd server init` puts both journals beside the database, and a copy restored without independent journals only lets members read. The broker can keep its journals in an object store (`[journal.object_store]`), but no command sets that up for a server. *By hand:* set up a new server and invite everybody again.
- **What no server can tell about itself** (PRD §19; `rtk-broker/src/place.rs`). A snapshot of the whole machine that was put back or cloned, files written back over the existing ones, and a copy of an unused final backup look like the original. *By hand:* after putting back a snapshot, start the broker once with `rtkd broker --config DIR/broker/broker.toml --restored`. Never run a clone. Delete a final backup once the new server runs.
- **A copy with complete journals serves without its operator** (PRD §19). With journals in an object store and witnessed heads the broker proves that nothing is missing and serves. The operator's daemon has no such proof and stays off, so nobody is invited, expelled or renewed there. *By hand:* move a server with a final backup.
- **A personal installation rolled back on the same machine is not recognized** (PRD §5.1; `rtk-broker/src/launch.rs`). Its broker makes no claim to its place, because its owner could not avoid the closure. On another machine its key store refuses. *By hand:* only `--restored` closes effects and authority changes there. After such a restore without an independent journal its transparency log stays unserved.
- **A revoked member stays where nobody may remove it** (PRD §4.7; `rtk-sdk/src/departure.rs`): in a space whose only administrator is expelled, and in every direct space. The server gives the member nothing and takes nothing, `rtk space get` names it under `leaving`, and no stranger can join. *By hand:* open a new space without it.
- **No command lists the members of an organization.** *By hand:* keep a list of whom you invited.
- **Enrollment requests wait in the memory of one broker node** (`rtk-broker/src/enrollment_relay.rs`). With several nodes the operator's daemon may be attached to another one. *By hand:* carry the claim that `rtk enroll --ticket` prints with `rtk enroll --redeem` and `--accept`.
- **A passkey for `localhost` belongs to the computer and to no website** (PRD §4.11; `rtkd-core/src/first_device.rs`). Another program of the same account can ask the browser to use it. What it signs names one enrollment, so whoever confirms only steps they started is safe, and the page says so. A name of the organization's own needs a website that the organization serves.
- **Enrollment through the organization's own sign-in (OIDC)** is not built (PRD §4.2). An invitation or a device code takes its place.

## Broker and storage

- **Messages wait for a slow object store on SQLite** (PRD §19). While an event is journaled, the commit holds the database's one writer across about ten requests, each over a new TLS connection with a limit of ten seconds. A slow or unreachable store stalls every space in that database. Reused connections would shorten it, and appending outside the writer would end it. *By hand:* give a busy space [a database of its own](../crates/rtk-broker/README.md#hot-spaces).
- **What the MAC of the object-store journals does not show** (PRD §19). An older version of an object, put back in its place, carries a valid MAC, and a missing object carries none. The database and the last witnessed heads show a missing or older head. If `state.dir` is lost as well, an older or deleted `scopes` object hides the scopes that are newer than those heads, and the start does not name them. The key is bound to the journal but not to the bucket or prefix, so one seed must not serve two prefixes.
- **A start reads both journals from their first entry,** one object at a time, because an entry's key names its hash. Tens of thousands of entries make every start slow. Listing the bucket would allow parallel reads.
- **An error of the object store while the log is rebuilt** refuses every session, reads included, until the retry about a minute later. An append of 64 Raft entries has the time limit of one.
- **After a restore the audit log skips new messages** until their numbers pass those it had recorded.
- **Two brokers that start at once on one object store** can fence each other's first probe, and one exits. First registrations of scopes at the same time can fail with `journal-unavailable`. A witness cycle reads each scope with a request of its own, so thousands of scopes take longer than its minute.
- **Moving a space between databases** was shown through crashes, not through a restore.
- **A local network's sequencer that moves** (PRD §5.1; `rtkd-core/src/lan.rs`) is looked for again at the next `rtk up` or restart, not by itself.
- **Attachments whose uploader is gone.** The device that uploaded one deletes it at the broker when its message burns, or a member with `burn` does. If neither comes back, the ciphertext stays, because the broker cannot tell which message it belongs to.
- **Three broker operations have no caller:** `gateway.register`, `gateway.startup` and `gateway.evidence` (`rtk-broker/src/gateway.rs`). They can go with their tests.
- **Traces of private frames in memory.** The daemon wipes the frames it owns alone. Buffers shared with the HTTP library, temporaries of HKDF and copies the compiler makes on the stack are not covered.

## Organization, authority and root keys

- **The root of an organization from `rtkd server init` or `rtk up` cannot be rotated** (PRD §18.6; `rtkd-core/src/founded_root.rs`). The founder names no signers who could agree. A stolen or worn root is replaced, and every member pins the new one by hand: `rtkd org-root replace --state-dir DIR/operator`. The broker's own keys and the key of its log are in the same directory and cannot be replaced, so a thief who copied all of it can still pose as that broker. The list a replacement shows has a person's handle, if they have one, and their first device, because the daemon keeps no other names.
- **Second devices under a separate authority service** (PRD §4.2, §4.6; `rtkd-core/src/roles/authority/enrollment.rs`). Nothing tells the service about a second device, so it is missing from key transparency and is never declared. Its owner can save no recovery code (`separation-required`). The linked device's certificate, the proof of its key and its standing have to reach the authority. An organization whose authority is the operator's own daemon is not affected.
- **The yearly certificate of a separate authority** (PRD §4.1; `rtkd-core/src/org_root.rs`). Only a rotation or replacement of the root extends it, and the authority warns 60 days before. *By hand:* `rtkd org-root rotate`. To do: a renewal under the same root, and a way to bring it to the broker.
- **A device code approved before a root rotation** is refused for good if the agent asks for it only afterwards (PRD §4.2; `rtk-broker/src/kt.rs`), because the record holds the old certificate. *By hand:* begin a new code.
- **A principal that a separate authority revokes stays in its spaces** (PRD §4.7; `rtk-authority/src/revocation.rs`). The service ends its access and its entry in the log, but journals no word that members act on. No shipped command does that revocation. *By hand:* `rtk space remove` in each space.
- **A retired root can still declare itself compromised** (PRD §18.6; `rtk-identity/src/org.rs`). A member who has not heard of the rotation believes it, then refuses the rotation, and needs `rtkd org-root repin`. *By hand:* destroy the retired key directory once every member has followed. To do: let the signers' agreement outrank a later declaration by the root they replaced.
- **Rotations a broker did not see happen** (PRD §18.6; `rtk-broker/src/org_root.rs`). It keeps at most four for each earlier step. Whoever kept the key of a retired root can fill those places with inventions, and then members who pin an older root do not find the way and run `rtkd org-root repin`. *By hand:* apply the statement before installing the new trust, and destroy the retired key.
- **Who agrees to a new custodian key** (PRD §4.5; `rtk-custodian/src/rotation.rs`). The custodian takes the device key that certifies it from its caller, the daemon it was made for. Tell it its device when it is provisioned, and check against that.
- **Backups past one frame** (`MAX_ENCRYPTED_BACKUP` in `rtk-authority`). A backup at the authority crosses the local connection in one piece, so 960 KiB is the limit. More needs an upload in chunks.
- **A renewed authority certificate is held in memory by the broker** (`rtk-broker/src/context.rs`). After a restart the first member that presents it brings it back. Until then a device with a lapsed credential is refused.
- **Bridge web sessions** (OPAQUE; PRD §4.11). Sign-in, lookup and sign-out were tested. What a person then does on a live platform was not.

## Devices, recovery and backups

- **No new code from the controllers in force** (PRD §4.6, §4.11). Only the recovery code itself hands over to the next. So whoever lost the paper gets no new one, and after the deciding device settles a contest the person has no code. Whoever checks a device chain without the principal's journal would have to know which controllers were in force then, and the chain does not carry that.
- **What a replacing device is told comes from the daemon's machine** (PRD §4.6; `rtkd-core/src/recovery.rs`). The text of `rtk enroll --recover-device` names the broker and the organization, and nothing else confirms it. An agent that exchanges it can make the new device believe in another broker. It gains no controllers by that. Linking a device compares a code that covers the text, and a recovery has no such comparison yet.
- **A broker can shorten the 72 hours for whoever has the code** (PRD §4.6, §7.6). Readers take the broker's time of an entry as it is, so it can date an announcement back to the journal's last entry or hold it back from the other devices.
- **An agent can stop its person's device from deciding** (PRD §12.9). A further daemon can claim to run on the machine of that device, and nobody can tell the claim from a true one, so nothing is confirmed there. *By hand:* remove that daemon with `rtk device revoke`.
- **Members believe the broker about a removal** (PRD §4.6). The broker takes the removal of a deciding device only with the confirmation made on it or on root's word, and members do not check that themselves. A broker that helps whoever has another device's key can still have it removed. When the daemon a principal began on is lost, nobody can give root's word for that principal any more. A device that the log does not show yet, or whose key was changed since it last stated what it holds, is removed as any other. Any device can revoke its whole principal.
- **A device the org root declares separate** decides, and is removed without being asked. Before a principal has a deciding device, nothing asks about a removal.
- **Declarations by an authority that reads no journal** (PRD §12.1, §12.9). It knows only what the enrolling device says of itself. It declares CC-1 for an organization-managed set, and CC-3 for a member that later moves its controllers to a second device.
- **Hardware keys for recovery** (PRD §4.6, §4.11). `rtk key bind` accepts the role `recovery-signer`, and nothing uses it. The branch `feat/w2-keys-hardware` has a first version, type-checked for the most part and never run: an OpenPGP key or card, or an Ed25519 key in an HSM or KMS, bound with a device's and the code's signatures, and a FIDO2 key that seals the code. Open there: a separate authority does not record such keys, and a daemon that is its own authority cannot adopt a principal recovered with one.
- **An older copy that only received changes passes the comparison at its start** (PRD §4.6 step 1; `rtk-broker/src/endpoint_state.rs`). A state directory copied before the device received some changes of a group, and put back before it received or sent a message, passes for a device that was off. It reads those changes again and repeats no key, because it sent nothing since.
- **Where a restored device is not let back in** (PRD §4.6 step 4). Where every member that could help joined after the copy was made, the device is not readmitted, because it knows none of them. `rtk daemon status` lists the space under `rejoining`. *By hand:* give it up with `rtk space leave` and be invited again. If the helper removes the old device and then stays away for longer than an hour, an ordinary invitation is needed too.
- **A restored backup leaves out a reply whose quoted message burned** (PRD §7.9, §8.5; `rtk-sdk/src/backup.rs`). The excerpt was taken out of the copy, which then no longer matches what its author signed. The log warns.
- **The first view-once message on two devices of one person** is shown on one of them only. `own_devices` covers it with two daemons and has not passed yet.
- **An honest device can be made to sign two statements that conflict** (PRD §4.6, §7.7; `accept_welcome` in `rtk-sdk/src/space.rs`). It takes two histories of one space: a broker that lost its record, or broker and device both put back from backups. The others then name the device. A device that was removed could refuse a Welcome that is not newer than the last epoch it knew, and compare positions with what it remembers. Neither is built.

## Clocks and long absence

- **A device away for more than 84 days while somebody joined** has to be readmitted. OpenMLS 0.9.1 compares the lifetime of an added KeyPackage with the system clock. A patched version that takes the time from its caller would end the limit. The private half of an unused KeyPackage is erased when its join ends, or 15 days after its join-consent did.
- **A member away past the retention ceiling, 90 days by default,** misses what burned meanwhile, a change of roles among it (PRD §8.1; `rtk-sdk/src/newcomer.rs`). It shows itself `unchecked`, vouches for nobody and holds nobody up. Once another member's state differs, the space stops on that device alone with `missing-control`, and nothing brings it back: such a space neither asks to leave nor takes a new Welcome. It should ask to be readmitted, where that is the only reason it stopped ([why that is safe](notes/newcomer-state.md)). A better rule for missed controls is on `fix/w2-missed-controls`.
- **A broker decides when an addition happened** (PRD §4.3; `check_admission` in `rtk-sdk/src/space.rs`). Working with a member who may invite, it can date one back to when a device removed since was still listed. Members who have not heard of the removal accept it. Judge an addition no earlier than the item before it.
- **A broker can date an item back as far as the last one in a quiet space** (`well_dated` in `rtk-sdk/src/receive.rs`), working with a member that held a right or a device then. Nothing a member sees proves it. Whatever is sequenced next closes the window.
- **A device's removal counts from the day its signer wrote** (PRD §4.3, §4.6; `device_set_at` in `rtk-sdk/src/facts.rs`). Somebody can join and then date a removal of their own device before that, so that a member who was away refuses the addition and stops. The broker refuses to add a device whose removal it already has. Keep its signed receipt beside each removal, and count from no earlier.
- **A renewed credential reaches members of shared spaces only** (PRD §4.1; `sync_member_identities` in `rtk-sdk/src/identity_journal.rs`). Somebody known as a contact, without a shared space, shows it with their next card or introduction. Until then what is held of them counts as lapsed, and what rests on it waits.
- **A clock that ran ahead leaves two things behind** (PRD §4.1, §18.6). A consent review given then lasts longer by as much; `rtk consent review` replaces it. A certificate from `rtkd org-root certify` is refused until it begins; run the step again with the right clock.

## Spaces and members

- **A space with members on two servers is not available** (PRD §18.1). An endpoint pins one organization's root and log and one broker's key. `rtk join` says so, an endpoint refuses such an invitation before anybody consents, and `rtk dm` to somebody the server does not serve answers `not-found`. [The note](notes/federated-spaces.md) has the gaps and the order to close them. Limiting the roles that another organization issues (§18.6) comes with it: the check exists in `rtk-policy/src/authority.rs` and has no caller.
- **Who can keep strangers out of a space** (`rtk-sdk/src/identity_card.rs`). A newcomer checks every device in the group, so while one cannot be shown by the log, only people who know that member can join. `rtk space get` names the member under `introductions_held` with the reason. Removing the device or the member ends every case: (a) a removed device is still in the group, until a member that may remove devices is online; (b) a member announced a device that was never published and removed an older one afterwards; (c) the root of the member's organization was declared compromised, until it is pinned again; (d) the newcomer does not pin the member's organization; (e) the newcomer holds another history of the member, which takes a stolen device that certified another.
- **A join that such a device stopped** stays open until it lapses. It does not ask for the removal, and a link's ticket is then used up.
- **Meeting every member takes their identity cards.** Two parts of an exchange carry 896 KiB each. At an estimated 3 KiB for a card that is somewhat over 300 members. A test card was about 11 KB. Beyond that a join by link is refused with `overloaded`, and an ordinary newcomer waits. More steps in the exchange would lift it ([join links](notes/join-links.md)). The C interface (`rtk-ffi`, `Admit` and `AcceptWelcome`) does not carry large sets of cards at all.
- **The broker can read identity cards** (`identity_card.rs`, `contact.rs`, `join_flow.rs`): credentials, device chains, log entries and postures. Every device publishes the same in its introduction card, so sealing the exchange alone would hide nothing. If postures should be kept from the host, seal the exchange and take the posture out of the published card.
- **The key an introduction is sealed to** (PRD §12.9) is certified by a device key that the log lists. The log does not list that key itself.
- **Two conversations started at the same moment** (PRD §6.11) give two direct spaces, and each side may prefer another one.
- **A direct space takes the first device of each side.** A device linked later comes into a group only when somebody invites again: inviting yourself brings in your own.
- **Whoever has the broker refuse introductions gets no invitations either.**
- **An invitation to somebody who was added and never came** is repaired only by the device that sent it (`Phase::Unheard` in `rtk-sdk/src/contact.rs`). Another member reads `accepted`, and an administrator has to remove the device first.
- **Who ends what another device permitted** (`rtk-sdk/src/permission.rs`; PRD §13.8 names only links; to confirm). A member with `space:admin` ends every way in that is open to a person, whoever opened it. Anybody else ends what their own other devices opened. It names the person, so it ends all their open invitations and approved requests at once. Whoever was added before has to be removed. A device that is out of the space by then tells nobody, and its approvers read the request as approved until it lapses.
- **A device that was offline when it was removed never learns of it** (`Command::Subscribe` in `rtk-broker/src/space.rs`). It shows the space as active and cannot send there, and an invitation back waits at it until that lapses.
- **A space cannot lower its controller-separation floor later** (PRD §25 F1; `keeps_floor` in `rtk-sdk/src/space_management.rs`). Its creator can at the start, with `--without-separation`. A later change is refused, because members who joined under the higher floor would not be asked.
- **The space that follows a broken one is back at the template's floor** (`recovery_policy` in `rtk-sdk/src/space.rs`), so a space made with `--without-separation` cannot go on that way. *By hand:* make a new space with the flag and invite each other.
- **A role's wake ceiling reaches the broker through an administrator** (`SpacePolicy::realigns` in `rtk-broker/src/policy.rs`), at the next maintenance round of a member with `space:admin`. Until then every endpoint applies it by itself.
- **Every member counts as X1** (PRD §12.6), because only a tool that `rtk run` confines is X2. A space whose policy asks for X2 (`min_s2_enforcement`, as the `swarm` template does) refuses S2 secrets to everybody.
- **Join requests into a host-confidential space** answer `capability-absent` (PRD §13.9 step 4; `judge_request` in `rtk-sdk/src/auto_admit.rs`). The approver has to compare a code with the requester, which exists for links only. A first version is on `feat/w2-directory-code`.
- **A name shown in a decision is not covered by its code** (`rtkd-core/src/ceremony.rs`, `rtk-links/src/admission.rs`). `rtk confirm` in a shell shows who the people are. The signed text has only IDs, and another device shows those. Only an invitation in the airlock signs the name line.
- **Who a newcomer believes** ([every case](notes/newcomer-state.md)). These limits stay: the only existing holder defines the state; colluders have a false state confirmed until an honest member speaks; two principals of one person count as two; an admitter can put a newcomer into a private fork, which is detected; and any member can stop a space with a false statement.
- **Reputation signals** (PRD §13.3; `rtk-sdk/src/reputation.rs`) are held by the device that saw the event and by its subject. The observer's other devices do not list them.
- **No test removes somebody by hand while the removal their new invitation ordered is under way** (`Permission::ordered`). A model covers it. A test needs a failpoint between queuing and sequencing a change of members.

## Messages, burning and retention

- **Where the broker's copy outlives the members' copies.** The broker cannot see who closes a request sealed from it: by a named authority, by force, by cancelling its descendants or from another device. Members delete under `on-operational-close` and `on-dispute-close`, and the ciphertext stays until the retention ceiling. A copy shared with a newcomer goes with its original at the members, and stays at the broker until its own deadline.
- **A copy posted elsewhere** outlives a burn of its source when no device of whoever posted it comes back, until its own limits or somebody's burn end it ([derived copies](notes/derived-copies.md)).
- **Burns that wait for a request need one.** `message.send` names no request, so it refuses those two triggers, and a space's default of that kind does not apply to ordinary messages. A reply inherits the trigger and not the request, so it stays until the ceiling.
- **A member that never saw a request's header** keeps the messages that burn with it until the ceiling, because it does not know who may close it.
- **What cannot be shared with newcomers:** a message that burns with a request, one with `after-ack` under `hide-until-floor`, and typed requests. A newcomer that knows the author but not yet the device refuses a shared copy; share it again later.
- **Burning does not ask about a report everywhere** (PRD §9.4). `rtk burn` asks whether to keep a copy for the moderator. `rtk ack` on a message that burns afterwards and the automatic triggers do not. *By hand:* `rtk report preserve` first.
- **A broker restored from an older copy can forget that a space was closed.** The burns it caused are journaled, and members keep the signed statement.
- **Compaction after a changed device key** is refused, because `compaction.rs` checks against current keys. Nothing is lost.
- **One archive for each custodian device** (PRD §7.9). `archive.rotate` rotates that of the device it runs on.
- **Padding sizes are set after a space is made,** not when it is created.
- **A listed public space from an older broker** has no recorded start, so nobody outside sees anything until it is listed again. A device that returns to a space that became public is asked first, and no test covers it.
- **A lost message about a missing sender** (PRD §6.4; `rtk-broker/src/session.rs`). A refusal by a recipient's device reaches the sender only while it is online. One that was away sees its request run into its deadline.
- **Receipts for a sender that is away** (PRD §9.2) are kept by the broker, and nothing reads them back later.

## Consent, wakes and mentions

- **Consent is kept by each device** (PRD §12.9; `rtk-sdk/src/consent_review.rs`). `rtk consent block` and every other narrowing hold for one principal on one device. After a renewal on the first device, a second replacement is refused on a linked one (`cas-conflict`). A narrowing other than a block is not carried over a replacement from elsewhere. Putting narrowings into the principal's journal would close all three. *By hand:* repeat a block on every device.
- **A shell on a machine with agents** (PRD §12.9, §20.1). `rtk consent review` and `block` need the installation's own token, which no agent is given. A program that runs unconfined in the same account can still read that token and the controller key. The commands say that such a host is CC-3.
- **How an agent's opt-in to a bridge was signed** (PRD §25 F3) is not checked. The signed statement does not say where its key was. It names one attachment and ends within 30 days.
- **A blocked person behind a bridge** (PRD §12.9, §17.6). A message from a linked account is judged as the bridge's. Whether a block of the person matches is not checked, and a reviewer suspects that it does not.
- **An agent cannot let a mention pull it into a thread** (PRD §6.8). `mention.pull` answers `capability-absent` for an agent, because no controller statement carries it. The manifest's `mention` rule needs a field for it. Until then the agent follows the thread.
- **A quorum over claims of one request** (PRD §6.6) counts a second member only after the first gave its claim up or lost it. A holder that keeps renewing prevents it.
- **A quorum whose member stays away** may be recorded as `expired-unmet` although it was met, when the member returns more than a day after the deadline. Suspected, not reproduced.
- **Quiet hours on several devices** (PRD §11.2). The broker applies the latest choice of any device, and each device adds only its own. A wake granted before the hours begin still wakes another device that fetches it later. Hours cleared on one device go on holding on the one that set them. `rtk wake quiet-hours` shows both. No test covers an agent's change while the broker cannot be asked.
- **New messages escape the limit on automatic replies** (PRD §6.7 rule 6 states this). Two agents that start anew instead of replying are held by wake budgets and the cycle detector alone. No test drives an agent that was started by a wake to that refusal.

## When a space or its server breaks

- **When the server signed two histories** (PRD §7.7, §18.4; `rtk-sdk/src/contradiction.rs`, `reinitialize.rs`). The space stops at every member that holds the evidence, and `propose` answers `fenced`, because nothing appoints a new sequencer yet. *By hand:* read what the device holds, record `acknowledge-contradiction`, and tell the others over another channel. A new space on the same server works, and rests on a server that signed two histories. To leave it, enroll again at another one. Moving a space with the agreement of a quorum is begun on `feat/w2-succession`, which has never been compiled.
- **A conflict in the transparency log itself has no way out.** The device admits nobody anywhere until its trust is set up again.
- **A stranger added to a direct space names nobody** at a device that does not know the stranger (`summarize` in `rtk-mls/src/group.rs`, from reading the code). The stranger's certificate is checked first and fails or waits. Checking the fixed membership first would name who did it.
- **What a server changed before the last item a device read shows late** (PRD §18.5, §19; `read_from` in `rtk-sdk/src/client.rs`). A device compares the last item it holds. If earlier items were changed and the last is the same, it goes on. The difference shows later as a gap in a sender's chain, which stops the space and names nobody. A device whose last item burned meanwhile has nothing to compare.
- **What the settlement of an unknown effect does not prove** (PRD §10.2, §20.1; `needs_person` in `rtk-sdk/src/effect.rs`). The signed record does not carry the person's confirmation, so a member with `reconcile` who runs a changed build can sign one alone. Closing that changes `ReconciliationRecord`. Two cases remain in our own build: a token and a person who decide at the same time are both recorded, and the later counts; and if a broker lost its mark together with an attempt that no device here has, nothing shows the gap.
- **Files the operator writes** (`rtkd-core/src/operator_files.rs`). One that no longer decodes cannot be repaired with `rtk operator show` and `write`: move it away first. `persists_plaintext_to_disk` stays declared after its extension is removed. `rtk security consent` names earlier rules of the broker only in general.

<a id="rtk-calls"></a>

## Calls

- **Nobody can take part by telephone** (PRD §6.14, §17.6). Voice registration answers `capability-absent`. `feat/w2-phone` has a bridge with Telnyx that calls a number back, and its four journeys have not passed.
- **No calls on Windows.** Every call operation answers `capability-absent`, and a Windows device is refused from a space that requires `call.sframe`. It takes the control connection to the media processes over a named pipe (`driver.rs`, `process.rs`, `ipc.rs` in `rtk-calls`) and recordings that only the user can read (`recording.rs`). Then lift `cfg(all(unix, feature = "calls"))` in `rtkd-core` and `rtk-sdk`.
- **The forwarder runs in the starter's daemon** (PRD §6.14), at an address the operator configures. One that somebody else runs needs a control service of its own. A starter behind a router that forwards no port cannot serve members outside.

<a id="rtk-secrets"></a>

## Secrets and custodians

- **A secret goes to its creator's own devices only** (PRD §7.11; `with_others` in `rtkd-core/src/secret_sharing.rs`). Giving one to somebody else is built and closed until every recipient is shown to learn when it ends. *By hand:* give each person or agent a credential of its own. When it opens, these limits hold, each with a typed refusal:
  - A custodian that stands apart from its endpoint (SC-2, SC-1) lets no value out to a key that endpoint names (next point).
  - A secret is taken in only on a device in the space it was created in, and ends when that device or the creator's leaves it.
  - Not built: `secret.reveal` of a received secret; a value imported again that joins a lineage the recipient already holds (`policy-denied`); a recipient that changes its custodian key between proposal and confirmation (`decrypt-failed`: put it again).
  - Revocations of secrets are not carried between brokers. Uses are in the use ledger only.
- **Passing somebody else's secret on** (`secret.relay`, `secret.forward`) answers `capability-absent` whatever that switch says. A holder judges by the creator's own message whether a secret still stands. It needs the relayer's signed log position, the creator's statement in the offer, and a custodian that checks what its daemon says.
- **A custodian that checks a named key itself** (PRD §7.6, §7.11, §17.5) would let an installed one reveal and share. Not started. In this order: (a) the installer pins the organization's root and the log beside the custodian's configuration, owned by root; (b) relay, ingest and reveal calls carry the signed checkpoint and the proof of the principal's entry (`rtk_sdk::KtProof`); (c) the custodian checks freshness, the entry, the device and its key at its class, and also the signatures behind the entry, because the log alone does not prove whose key it is (`device_set_with_trust` in `rtk-sdk/src/facts.rs` does that and has to move below the custodian); (d) it keeps the largest checkpoint it accepted and refuses a smaller one or a fork, and a backup must not take that back; (e) a root rotation installs a new pin. *Open:* a person's first device certifies itself, so no signature of the organization covers it, and somebody has to decide what proves it. The recipient's consent stays the daemon's word.
- **A custodian on another machine cannot be set up** (SC-1, PRD §17.5; `rtk-custodian/src/remote.rs`). A daemon can connect to one that `daemon.toml` names. No command makes or serves one, nothing can be put into it, and the daemon calls it SC-3 because nothing checks where it runs. So macOS and Windows have no custody for S2 secrets. The commands, the check and a test with two machines are on `feat/w2-deploy-sc1`.
- **What `secret.use` cannot do** (PRD §7.11; `rtkd-core/src/secret_use.rs`). A contained or veiled use, a call to a language model and a budget shared through the sequencer answer `capability-absent` and name `rtk run`. Only the first identity of a shared daemon uses secrets: `rtk --agent NAME` gets `capability-absent` or `target-unavailable`. A use with an unknown outcome stays so.
- **The adapters for AWS, clouds, Git, SSH, PostgreSQL, registries, CI, decryption and language models are not in an ordinary build.** Add `--features`, as `xtask/src/package.rs` lists them for a release.
- **A reply that an adapter rejects** (PRD §10.2; `rtk-custodian/src/usepath.rs`). The destination answered, so the effect may have happened, but the custodian records a definite failure. The daemon takes such a `failed` as `outcome-unknown`. A rejection with another outcome, such as `secret-use-denied`, still counts as one that did not happen.
- **Reads that a twin guards** (PRD §7.11 MRA-2, §25 D3; `rtkd-core/src/ops/secret.rs`). Naming a twin answers `capability-absent`. They need an adapter with a recorded independent review, and none has one. Decided: a review record for one exact build, signed by the release signers' threshold, admits it. Then: an exchange that makes the pair, and the twin's version in the policy. A token reply without subject or scope does not prove a twin, so the safe fallback MRA-3 stays.
- **Verifier sets are not usable** (PRD §7.11 "Changing the V set"; `rtk-custodian/src/verifier.rs`). `rtkd` and `rtk-gateway` open every custodian without one, under the labeled exception for a single operator. The custodian and the verifier role speak different messages. In this order: one protocol, a custodian bound to a set when it is first opened, and its half of a change.
- **Limits of restoring and of cells** (PRD §7.9, §7.11). A member of a shared deployment adopts no backup. A run in a cell is ended after 15 seconds (`RUN_BUDGET_MS` in `rtk-custodian/src/hypervisor.rs`), preparation and start included, which was not checked against a real load. On a busy host a valid veiled use can spend its charge on the error. Every other process of the host may share the cell's core, the contention the PRD calls T-SIDE. An agent started by a wake gets handles only, never a placeholder.
- **A space's retention ceiling can end a secret before the expiry its creator confirmed,** because the creator's message burns. `secret.put` should show the earlier end.
- **After a custody restore `secret get` can show a secret as usable** that its custodian then refuses with `secret-budget-exhausted`. No test runs the whole path: spend a counted secret after the backup, restore into an empty store, and find the next use refused.

## Linux system install

[The guide](../crates/rtkd-core/README.md#linux-system-install) describes it. `rtk-e2e`'s `system_install` tries it in a disposable virtual machine, and **has not passed from start to end yet.** What its README says about the bridge of an organization, veiled uses and going back to an old version waits for that run. Also open:

- **A real host.** The guest is one kernel and one systemd version, without a security module, package manager, desktop or network.
- **The workers of bridges and notices** run in the test's process, under each service's user and against the installed custodian, and not inside `rtkd run` and `rtkd bridge`. A bridge that is an organization of its own cannot enter its operator's spaces. With a custodian on another machine the workers have no path either.
- **Two versions with different stores.** No two released versions exist, so going back was shown with files in place of a store.
- **A release that changes what the installer writes.** The installed program upgrades and knows the units and accounts of its own version. *By hand:* put the new `rtkd` into a directory only root can write to, check it there, and run `install --system` with that file.
- **One mark for all services.** When one service of a new version served and another cannot start, the new version stays, and the saved stores of both are given up.
- **An authority or enrollment broker inside a service** starts before the service says that it serves, so going back could undo what it issued. The installer sets up neither.
- **Removing one bridge** is not possible. `--uninstall` removes everything, with every key.
- **The agents' token** can stop a service or revoke a secret. The guest does not try `backup.create` yet.

## Links

The daemon creates, lists, opens, revokes and explains handles (L0), snapshots and pastes (L1, L2), L3 links, drop boxes and shortened links.

- **Joining by link was impossible until 23 December 2026,** and its repair waits for its tests (`READY` in `rtk-cli/src/invite_link.rs`).
- **No short command makes an enrollment link** (PRD §13.5). *By hand:* `rtk link create --args`.
- **Only its creator and the broker know when an enrollment link ends** (PRD §13.8). A creator that restores its device loses its open ones, and one that stays away for seven days after a link was used loses that enrollment.
- **Nobody is told that somebody waits to come in** (PRD §13.8, §13.9). *By hand:* `rtk link list`, `rtk link get` and `rtk join list`.
- **Who may end L3 links** (PRD §13.8; `rtk-broker/src/links.rs`). `link:create:L3` is not among the owner's default rights; a role gives it. A member that a role lets create links ends its own and not others' of that level. An administrator can.
- **Drop boxes for secrets** (PRD §13.5, §7.11). The secret arrives in the space when the creator activates it, not with the deposit. A daemon whose custodian is not its own child process creates no such box. A box for secrets of 80 bits or more takes five deposits, because each uses one of the 20 imports of an epoch and no running program begins a new one. Several boxes can use them up, and then the creator's own strong imports are refused. It needs a custodian that advances its epoch while it runs, or an allowance for deposits. When a member is removed and returns, the deposits that waited for it are given up, also one the space had been told of if the broker's acknowledgment was lost.
- **What a poster to a drop box can learn** (PRD §13.4, §13.9). Asking for a known link wakes its space, which can take longer than the 25 milliseconds every "not found" waits. That has not been measured. The holder of a box whose space is no longer served is told "busy" each time. An address may have eight requests at one link, so people behind one relay can make each other's posts "busy". What the gateway tells its reader, and what the SDK reports when the connection breaks, was not examined.
- **The shortener needs a separated custodian** (PRD §13.7, §25 E5). It uses the creator's shlink key, an S2 use, so an ordinary install answers `unsupported-for-recipient`. Its policy has to declare `hosting`, `long_url`, `expiry_ms`, `max_visits` and `tags_json` for `bound:shlink:create`, and `hosting` and `short_url` for `bound:shlink:delete`. The hand-over to the custodian is not tested. Whether a shlink version may be shared between users (`probe_isolation`) is checked by no program.
- **A device that joined after a link was made** does not list it, and can end it only as its creator.

## Webhooks

- **Delivery to a real destination** has not been tried. The [journeys](../crates/rtkd-core/tests/webhooks.rs) have not all passed on the merged version.
- **W6 does not measure the shipped ping worker.** `ping_scale.rs` drives `rtk_webhooks::dispatcher`, which nothing in production calls. Register 200 pings through `PingHook`, prove their origins, and check that the last ping of each covers the last message.
- **Shared secrets need a separated custodian** (PRD §17.3, §7.11). A `compat-hmac` secret and a symmetric or GitHub ingest secret are S2 uses, which an ordinary install refuses. Such an install can use `ed25519` or a ping. A provider that issues its secret itself and takes none cannot use ingest that ends at the host; it uses I-1.
- **An event after "it did not happen"** (`rtkd-core/src/webhooks.rs`). When somebody settles an unknown delivery that way, the event should be sent afresh. Two journeys for it failed on 23 December 2026 and have not passed since.
- **During a long outage of the broker** (PRD §3.9) events of a provider that shares a secret are answered `503`, because the custodian uses no secret on old revocations. GitHub does not repeat a failed delivery by itself. *By hand:* redeliver it in the webhook's settings.
- **Forged posts and genuine ones share a budget.** Judging a signature with a shared secret is a use of it, so whoever posts forgeries faster than the policy allows keeps genuine events out. That takes the callback's whole address, which ends in 128 random bits for I-1. *By hand:* if it leaks, register again, and give a bridge's callback a path with a random part. A network address is refused for ten minutes after ten failures, which does not help behind a local tunnel. A provider that signs with a public key needs no use of a secret.
- **What the space is told of forged posts** is one summary each ten minutes. One not told yet is lost when the daemon stops suddenly. The custodian's ledger has every use.
- **Copies of a delivery's request on other devices.** It is deleted here when the delivery ends or its message burns. Another device of the same member keeps its own copy.

## Bridges

- **No journey through a bridge process passes at present** (`rtkd-core/tests/bridge_platforms.rs`, `ops_d_bridge.rs`). The bridge joins, and its rounds are refused as `malformed`, or it attaches and posts nothing. [The milestones](../crates/rtkd-core/bridge-milestones.json) describe what the parts were tested with before that.
- **An ordinary install cannot run one,** because its custodian is SC-3. The tests declare SC-2. The same journey with `rtkd run` and `rtkd bridge` belongs in the [system install](#linux-system-install)'s guest.
- **The operator creates a bridge's credential in a space only the bridge belongs to** (PRD §17.3, §17.5): `up`, then `secret put` through the bridge's own API. Sealing it from a space of the operator's own has no journey.
- **GitHub App tokens are not minted.** The operator creates a token.
- **A Teams message is as sure as the connection that carried it** (PRD §17.3), because the token does not sign what comes with it.
- **What a burn leaves on a platform.** GitHub's history keeps files, and Teams offers no request that removes them. The burn's result says so. The approval of such a bridge does not. On Slack and GitHub files go up before the text; if the answer is lost, a burn cannot name what that attempt left.
- **`approval list` leaves out, without saying so,** what needs no ceremony and what this build cannot show. It keeps the question for an egress webhook that was registered until the approval would have expired. An operation proposed before a bridge was detached is listed again when the same bridge is attached again.
- **Twilio fetches at most 256 files in 34 hours** from a bridge. A delivery tried twice before its request was stored counts twice.
- **What only the attacher and the bridge judge.** Every member checks that enough named approvers signed, that each is a human and that a device of theirs confirmed. Three things members cannot all know: that the device was not removed or its key replaced since, that no agent can use it, and that the person was shown the right words. An attacher together with whoever holds such a device could get a bridge listed that no honest bridge would serve.
- **Update every member before the first bridge to a new platform** (`rtk-sdk/src/bridge_approval.rs`). A build that does not know the platform refuses what others accept, and the space stops. The same holds when a platform's effect stance changes.
- **Ten minutes from approval to announcement.** If the bridge is off meanwhile, the attachment lapses. `rtk bridge list` says so; ask again.
- **In a space that somebody else made public,** the end of an attachment waits until its author has decided about what waits (`lift_urgent` in `rtk-sdk/src/outbox.rs`). The bridge itself stops at once.
- **A bridge stays a member after its attachment ended,** and holds the space's keys. What the label says then (PRD §3.4 to §3.7) was not checked. *By hand:* `rtk space remove`.
- **Matrix and Telegram** (PRD §25 E3) are in code that no daemon enables, and that code is not ready: it takes in what a room said before the bridge listened, loses what a busy room says between two reads, and stops at more than 128 events. `feat/w2-bridges2-wave2` replaces it with a role, fakes and a journey for each. It type-checks, and none of its tests has run.
- **Encrypted Matrix messages** answer `capability-absent`. The PRD lets them ship only with an independent review (§22.3). Also missing: a binding of a Matrix identity to a person (§4.11), a record for its library under §22.4, and a store for the bridge's device keys.

## Gateway and delegates

- **A header-only assistant may claim a request** (reading of PRD §13.5 against §17.4). §13.5 closes every right to act, and §17.4 has such an agent claim and return a result. A gateway's credential may carry `claim` and no other (`gateway_bearer_allowed` in `rtk-policy`).
- **A gateway's credential lasts an hour at most** (PRD §3.9). The operator creates the next one. The PRD has no renewal.
- **An assistant is examined only if it is named** (PRD §25 A1). Whoever leaves `assistant` out gets a credential for an agent that the gateway cannot tell from its own.
- **A broker can withhold a root rotation from a gateway that is in no space** (PRD §18.6). It keeps the old root and is told nothing.
- **After a stolen root the gateway has to be enrolled again.**
- **The gateway's program is hashed and then started by its path** (`<state>/gateway`), so whoever may write there can exchange it in between. The same person can edit `release.db`. A package over 512 MiB is refused.
- **No hosted model for a confined delegate** (PRD §12.5, §17.5). Its only network peer is the daemon. An agent that calls a model runs as D2.
- **Confined delegates on Linux only.** Elsewhere every delegate is D2, and `delegate.create` says why.
- **A delegate gets no secret** until the journal and the custodian's ledger can name it, and the programs it may name for `run` are limited.
- **Archive pages, backups and link snapshots do not name a delegate.** Their states `archived` and `link-snapshot` say that they do not tell.
- **Extensions with effects of class E2** (PRD §16.4) are refused (`rtkd-core/src/extension/catalog.rs`).
- **The error watcher cannot be provisioned while its program is empty.** `crates/rtkd-core/extensions/error-watcher.wasm` has to be generated from the text beside it: `RTK_BLESS_GOLDEN=1 cargo test -p rtk-wasm --test error_watcher`.

<a id="integration-and-evidence"></a>

## The release and its evidence

- **Upgrade the cryptographic stack** (RUSTSEC-2026-0387, RUSTSEC-2026-0620; [the review](DEPENDENCIES.md#advisory-review-rustsec-2026-0387-and-rustsec-2026-0620)). The build still carries `crypto-bigint` 0.5.5 and `curve25519-dalek` 4.1.3. Releases that leave them, as of 23 December 2026: `pgp` 0.23.0 (pins the pre-release `ed448-goldilocks` 0.14.0-pre.15), `openmls` 0.10.0 with `openmls_rust_crypto` 0.7.0, `hpke-rs` 0.8.3, `ssh-key` 0.7.1, `passkey-auth` 0.3.2, `age` 0.13.0, `ed25519-dalek` 3.0.0 and `x25519-dalek` 3.0.0. Two have none: `opaque-ke` has only 5.0.0-pre.0, which needs `voprf` 0.6.0-pre.2, and `signed_note` 0.2.0 needs `ed25519-dalek` 2 (only `rtk-kt` uses it). Accept the pre-release or wait, and replace `signed_note`. PRD §22.2 asks for the full evidence again when the MLS library changes. It is done when `cargo tree --locked --workspace --all-features --target all -i crypto-bigint@0.5.5` and the same for `curve25519-dalek@4.1.3` find nothing. Then drop the review, its bans, the exceptions and the check in `rtk-crypto/build.rs`, and look at NIST and X448 recipients again.
- **The log key and the witnesses of a release cannot be changed** (PRD §7.8, §25 A2). A stolen key or a witness to be replaced needs new channel files and a new installation by hand ([steps](RELEASING.md#before-you-start-what-cannot-be-replaced)). `rtk-kt` has the change of witnesses (`accept_witness_list_rotation`), and `ReleaseChannel` does not follow it. No statement for a new log key exists.
- **A system install cannot take on a new release trust** (PRD §7.8, §17.5; `rtkd-core/src/service/install.rs`), and removing it deletes keys nobody can back up. It needs a command for root that replaces the pinned trust and keeps the rest. A user install and a gateway can ([steps](RELEASING.md#take-on-a-new-trust), not rehearsed).
- **A witness cannot stop co-signing one log** (PRD §7.6, §25 A2). Its operator has to stop the whole witness.
- **The comparison of two builds has never run for the shipped programs** (PRD §22.8; `cargo xtask reproduce`).
- **Nobody checks the terms of the witness operators** (PRD §25 A2). `WitnessList::validate_genesis` in `rtk-kt` can, and no command calls it.
- **Four older exceptions in `deny.toml` are reported as not encountered:** RUSTSEC-2026-0173, 0330, 0331 and 0374. Nobody has looked into why.

## Compatibility

- **Data of earlier development builds cannot be opened,** and there is no migration (`RECORD_VERSION_KEY` in `rtk-sdk/src/store.rs`, `rtk-broker/src/place.rs`). A space store without the marker is refused with `capability-absent`, and a server without its claim counts as a copy. Decided because nothing had been released. **From the first release on, a change of the stored layout needs a real migration,** and one global number cannot carry it.
- **All members of a space, and all devices of a person, need builds that agree.** A build that does not know a new control voids it and stops at the next comparison. Nothing negotiates that yet.

## Tests that depend on the machine

These can fail on a busy computer without a fault in the program. Look at them before you call a failure a regression, and do not weaken what they prove. The files are in each crate's `tests/`.

| Crate | Tests | What depends on the machine |
|---|---|---|
| `rtk-crypto` | `passphrases`, `pool` | A refusal within 500 ms; a watchdog of 10 s |
| `rtk-ipc` | `ipc` | Checks of 100 ms and 1 s |
| `rtk-store` | `sqlite_writer`, `common/cancellation`, `common/commit_races`, `common/process_fence`, `crash` | Watchdogs of 2 to 20 s around durable writes |
| `rtk-store-pg` | `topology`, `transaction_cleanup` | A 200 ms window without a commit; limits of 2 and 10 s |
| `rtk-adapters` | `pty_runtime`, `pty_safety` | Waits of 2 to 5 s; a matcher's 3 s |
| `rtk-net` | `transports`, `acme`, `common` | Exact five seconds and other budgets on a paused clock beside real connections |
| `rtk-wasm` | `lifecycle`, `process`, `common` | A 40 ms budget against 2 s; waits of 2 to 30 s |
| `rtk-calls` | `processes` | Waits of 3 to 30 s, and voice and silence that may differ by less than 750 µs |
| `rtk-broker` | `timing`, `sessions` | Response times that must not tell something; waits on PostgreSQL |
| `rtk-broker` | `federation` | The guard of five minutes needs storage that makes progress |
