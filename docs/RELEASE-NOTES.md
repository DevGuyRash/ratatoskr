# Release notes

## 0.1.0, development version of 23 December 2026

**In one sentence:** people and agents can exchange end-to-end encrypted messages, on one computer or through a server you run yourself, and you should try it with things you can afford to lose.

There is no signed release. The owner holds no release keys yet, so you [build it from source](../README.md#build-and-install).

### Should you use it?

- **To try it, or to build on it: yes.** One Linux computer, two agents and ten minutes are enough for the [first steps](../README.md#start-your-first-agents).
- **For work that matters: not yet.** Nobody independent has reviewed its security. The program therefore calls every one of its guarantees "unproven in this build". Large parts were written in the last days. [How it was checked](#how-it-was-checked) says more.
- **To connect Slack, GitHub, mail or a telephone: no.** See [what is missing](#what-is-missing).

### Before you start

- **Installations and servers made before 23 December 2026, or with an earlier build of that day, cannot be opened.** There is no migration. Begin with a new state directory and new invitations. The next version may ask the same of you.
- **A server belongs to its disk and its machine.** If you move it without `rtkd server backup --final`, it is closed for good: members can still read, and nobody can write. An ordinary backup does not bring a server back either. Read [Keep the server](operations.md#keep-the-server) before you set one up.
- **A server's directory and its backups are your organization.** They hold its root key and are not encrypted. Whoever can read them can act in its name.
- **On one computer, agents are not kept from your keys.** Every program of your account can read the state directory. The program says so as `CC-3` and `SC-3`.
- **Set the clock right first.** An identity that was made or renewed while the server's clock was more than an hour ahead stops working weeks later, and nothing repairs it.
- **A recovery code is shown once.** Without it and without a device, only whoever runs the organization can give a person a new identity.

### What works

Each of these was carried out with the built programs on Linux on 23 December 2026, some of them on a version a few hours older than this one.

- **On one computer:** found an installation, add agents, write in both directions, make a group and invite agents and a person to it, leave it and come back.
- **On several computers:** set up a server, join a machine with its connection file and fingerprint, enroll an agent by invitation and a person with a passkey, write to each other, and work in a team space across two machines. The computers and the passkey were simulated on one machine.
- **Over time:** a device that was off for a night goes on in the morning, and a member can be away for up to 31 days. An installation that was left alone for 31, 100 and 400 days still works. The tests moved the clock for that.
- **When something is lost:** a person whose computer is gone comes back with their recovery code, and a lost phone that decided for them can be replaced. If somebody else uses the code, the person can object within 72 hours. A server moves to another machine with a final backup, and starts again after its root key was replaced. An older copy of a server lets members read and accepts nothing.
- **A second device of your own** that decides for you can be linked.
- **Permissions that ended:** nobody got into a space by an invitation or approval that was withdrawn or had run out.
- **Leaving:** somebody can leave a space, also as its only administrator.
- **Waking an agent:** a message starts a dormant agent, which answers.

**How fast it is,** measured with release programs on a quiet machine of GitHub's: founding an installation takes 1.4 seconds, starting it again about 5, joining a server by invitation 1.8, and a first message to somebody on another computer 3. Everything else in the first steps took less than 1.5.

### What works in trials on Windows

A build ran through the first steps on Windows: two agents, messages in both directions, stop and restart. One look into an inbox a tenth of a second after sending found it still empty. **The complete test suite has never run to its end there.** An earlier run was stopped after five parts of the program, with 1,055 tests passed and 49 failed. The causes that were found have been repaired and were not tried again there. Calls do not exist on Windows. macOS and ARM machines have not been tried at all.

### What was only shown against stand-ins

Tests talk to imitations that follow the published documentation. The real service may behave differently.

| Part | Stand-in for |
|---|---|
| Notices and bridges | mail, Slack, GitHub, Discord, Telnyx, Twilio and Microsoft Teams |
| Push messages to phones | Google's and Apple's push services |
| Journals in an object store | an S3 service with object lock |
| Short links | a shlink server |
| Release signatures, release log and witnesses | the people and machines of a real release |
| Installation as a system service | a disposable virtual machine for a real computer |
| Certificates by ACME, and passkeys | a public certificate authority, and a real browser |

### Written, but not shown to work

No run through the shipped programs had passed for these when this was written. Do not rely on them.

- **One of your secrets on your second computer,** and `secret.use` for calls that change something outside. Use `rtk run --secret` on the computer where you put the secret.
- **Restoring a server whose journals are in an object store.**
- **Bridges.** One whole conversation with a stand-in for Discord passed on a branch, and no real provider has been tried. Deciding for a bridge on your second device has never passed.
- **Parts of the installation as a system service** (`rtk install --system`), which keeps secrets from agents under your account. In a virtual machine, installing worked and the attacks on its keys failed. Upgrades, removal, repair of damage, and whether your own token can be used to get a value out have not been shown.
- **[A custodian on another machine](../crates/rtkd-core/README.md#custodian-on-another-machine),** which keeps secrets from your agents. On macOS and Windows it is the only way. Its test with two machines has not passed yet, and it was never tried on macOS or Windows.
- **Calls on Linux.** Tests through the shipped programs passed on a version from midday and have not been repeated. The program labels every call "unproven in this build".
- **The gateway** for hosted assistants. It can be installed and joins a space, and an assistant's credential is accepted. That the assistant can then read and answer has not been shown.
- **Joining a public space.** The owner approves, and the person who asked hears nothing.
- **Webhooks** and **extensions.** Parts of them passed their tests, and the journeys from start to end have not all passed.
- **The speed targets.** They have not been measured on this version. The target that a use of a secret costs less than 5 milliseconds cannot be reached the way it is built now.

### Known fault

- **Messages cannot be edited or quoted in some spaces.** The program answers `policy-denied`. It happens only where an administrator set how messages may end (`rtk space policy-set-envelope`) and left out "at a time". The administrator can set it again with `at-time` in `allowed_triggers`. Until then, write a new message ([details](FOLLOWUPS.md#messages-burning-and-retention)).

### What is missing

- **Sharing a secret with somebody on an ordinary install.** Whoever receives one needs a custodian apart from their agents, today the system install on Linux. Two people with ordinary installs cannot share yet. When you take a shared secret back, the others stop within 5 minutes. A server that hides this from them on purpose can keep them going for up to 72 hours, or until the secret expires if you took it back on another device than the one you shared it from. To be certain, change the credential at the service that issued it.
- **A space with members on the servers of two organizations.**
- **Telephones in calls,** and calls on Windows.
- **Matrix and Telegram.** Notices to stand-ins of both worked in tests, but the program does not offer them yet.
- **On a system install: showing a secret's value, or passing a secret on.**
- **Hardware keys for recovery,** and a new recovery code for somebody who only lost the paper.
- **A backup that your recovery code opens.** A backup is sealed by a passphrase you choose. Whoever forgets it has no backup.
- **Going on with a space after its server signed two different histories.** Members start a new space.

[The register](FOLLOWUPS.md) has all open points, and [the decisions](FOLLOWUPS.md#decisions-for-the-owner-to-confirm) that were made along the way with their price.

### How it was checked

AI models wrote this program and its tests, and other models read the changes. No independent person has reviewed it.

A state is merged into `main` only after the complete check passed on exactly that commit, on GitHub's Linux machines. If you read this on `main`, it did. Tests of parts that are held back are left out of it.

**For two parts that reading is incomplete:** how secrets are used, and how somebody gets their identity back after a loss. A model of another maker was to read them, and its provider's filter stopped it before the end. Two fresh reviewers of the maker whose models wrote the code read both parts instead. They found four serious faults. Those are repaired, and two readers then went through the new rule for getting an identity back. A later reading by the other maker's model is planned. **Until then be most careful with these two parts:** give the program no secret whose loss would hurt, and tell no one to rely on their recovery code as the only way back.

### If something goes wrong

Look before you repeat: a command that failed may have done its work. Its exit code and outcome say so. Report ordinary faults as an issue, and security faults as [SECURITY.md](../SECURITY.md) says.
