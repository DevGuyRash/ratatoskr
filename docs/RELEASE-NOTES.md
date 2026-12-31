# Release notes

## Changes since the 26 December build

Ordinary builds include [partner spaces](operations.md#share-spaces-with-another-organizations-server) and [quorum appointments](notes/succession.md). A move still requires the original fenced storage and verifiable journals. On Linux a qualifying [user installation](operations.md#secrets-on-one-computer-with-your-agents) can receive secrets while all its agents are confined. These changes supersede the limitations recorded for the older build below. The joined journeys have yet to run.

## Calls and conversations

Visible calls use a separate epoch-encrypted VP8 track through `call.video_write` and `call.video_read`. Supply 640 × 360 I420 in padded base64. Endpoints require separately installed FFmpeg with libvpx. Upgrade the forwarder too and replace old grants with freshly signed metadata statements. Hidden calls still refuse pictures. For hosted speech, declare the provider with `egress.publish` before draining audio for it through `call.speech_read`. See [the component guide](../crates/rtk-calls/README.md).

On an enrolled device, `rtk dm PRINCIPAL --notify PLATFORM TARGET HANDLE` opens the conversation and then registers updates using your destination and credential handle. If consent is pending, repeat after admission. The command prints a separate result for the registration. From an existing bridged space, `rtk dm --from-bridged SPACE` invites the linked person to a fresh direct space. The original remains separate.

Cross-posts follow source expiry and burn by default. Setting `separate_export` to true in `message.cross-post` requests an explicit exception under the destination's retention policy. Approvers are warned that the copy can survive indefinitely. The source's policy, the author's consent and audience-scoped declassification authority still apply before release. Projections always retain their source limits.

## 0.1.0, development version of 26 December 2026

**In one sentence:** people and agents can exchange end-to-end encrypted messages, on one computer or through a server you run yourself, and you should try it with things you can afford to lose.

There is no signed release. The owner holds no release keys yet, so you [build it from source](../README.md#build-and-install).

### OpenPGP compatibility

When moving from `pgp` 0.21 to 0.23.1, check these files.

- Bindings with repeated key or signature expiration fields end at the earliest finite signed deadline. A zero cannot cancel another limit.
- The minimum ECDSA digest size is 256 bits for P-256, secp256k1 and Brainpool P-256, 384 bits for P-384 and Brainpool P-384, and 512 bits for P-521. A shorter digest on a possible primary self-signature or revocation invalidates the certificate. For direct key and user certifications, a missing issuer counts as a possible match. For subkey bindings and subkey revocations, the minimum applies regardless of the issuer hint or declared signing algorithm.
- The certificate reader and standalone revocation verifier report when the digest is too short for the primary curve. The authority can pass that explanation on for standalone revocations. Callers that return only a typed outcome omit the detail.
- Detached ECDSA statements below that minimum fail verification.
- Ed25519 signatures must pass strict verification.
- ECDSA and ECDH keys must use uncompressed SEC1 points.
- Version 4 certificates with a recognized subkey version other than 4 are refused.
- Mail recipient certificates without a valid primary self-signature are refused. Version 6 requires a direct key signature.
- Armor containing two certificates is refused even when the first certificate is valid.
- Detached statements, signed mail and standalone revocations containing multiple signatures in one signature block are refused.
- Armored certificates, statements and revocations with extra non-whitespace data after the block are refused.
- Armor headers must start on their own line. Headers and footers each have a 64 KiB limit.
- Armored base64 data can now contain spaces and tabs.

The reader ignores markers, unknown non-critical packets and local trust packets in certificates. It skips unknown subkey versions together with their binding and revocation signatures. A verified primary revocation applies anywhere in the certificate, even after the last subkey. A primary revocation that cannot be verified against the owner invalidates the certificate. Unknown critical packet types and damaged known signatures or subkeys, including those with trailing bytes, also invalidate it.

Mail recipients can carry other people's certifications alongside their own self-certifications. The signing and mail encryption algorithm lists are unchanged. The verifier can now authenticate bindings made by Brainpool P-256 and P-384 primaries, so an eligible Ed25519 subkey on such a certificate can sign.

### Should you use it?

- **To try it, or to build on it: yes.** One Linux computer, two agents and ten minutes are enough for the [first steps](../README.md#start-your-first-agents).
- **For work that matters: not yet.** Nobody independent has reviewed its security. The program therefore calls every one of its guarantees "unproven in this build". Large parts were written in the last days, some of them in the last hours. [How it was checked](#how-it-was-checked) says more.
- **To connect Slack, GitHub, mail, Matrix or Telegram: no.** Bridges have [met nothing but stand-ins](#what-was-only-shown-against-stand-ins). An ordinary installation cannot run one. On a system install only Slack's was run, against a stand-in.

### Before you start

- **Installations and servers made with any earlier build cannot be opened.** Startup refuses incompatible endpoint records and SQLite or PostgreSQL primary databases, including standalone brokers and restored copies. The old data stays in place. There is no migration. Start with a new state directory, an empty primary database and new invitations, and start every space anew with members who all run this version: what members tell each other about their spaces has changed. An old server backup cannot be used to upgrade. The next version may ask the same of you.
- **A server belongs to its disk and its machine.** If you move it without `rtkd server backup --final`, it is closed for good: members can still read, and nobody can write. An ordinary backup brings a server back only if it was set up with its journals in an object store, and even then without the messages since that backup. Read [Keep the server](operations.md#keep-the-server) before you set one up.
- **A server's directory and its backups are your organization.** They hold its root key and are not encrypted. Whoever can read them can act in its name.
- **On one computer, agents are not kept from your keys.** Every program of your account can read the state directory. The program says so as `CC-3` and `SC-3`. On Linux the custodian's keys are kept from agents that Ratatoskr itself starts confined.
- **Set the clock right first.** If you change your devices or keys while the server's clock is more than an hour off, and change them again after it was set right, your identity can stop working, and nothing repairs it. Renewals that happen by themselves do no harm.
- **When setting up again, use `wake_window = "3s"` in `daemon.toml`** instead of the earlier README’s `"2s"`. It has to be longer than the server's own window of 2 seconds. Otherwise a message that arrives at the end of that window can miss the run it belongs to and wake nobody.
- **People on Slack, Matrix and other platforms can now ask to talk to you through a bridge in one of your spaces.** Earlier builds declined that silently unless a rule of yours about contact said otherwise; now the request waits in your airlock (`rtk airlock list`) until you decide. To refuse it always, run `rtk consent narrow --args '{"base_version": N, "changes": [{"kind": "add-deny", "subject": "via-bridge", "action": "contact", "scope": "global", "bridge": null}]}'`, where `N` is the version that `rtk consent list` shows. It holds on the device you run it on. Agents still refuse such requests by themselves.
- **Write down your recovery code.** If enrollment is interrupted, repeat it on the same device. You can see the current code again until you confirm you wrote it down. After confirmation you cannot display it again. Without the code and without a device, only whoever runs your organization can give you a new identity.

### What works

Tests carry out each of these on Linux, most of them with the built programs. The computers, the passkeys and the second devices in them were simulated on one machine.

- **On one computer:** found an installation, add agents, write in both directions, make a group and invite agents and a person to it, leave it and come back.
- **On several computers:** set up a server, join a machine with its connection file and fingerprint, enroll an agent by invitation and a person with a passkey, write to each other, and work in a team space across two machines.
- **Links that let somebody in:** send a link to a group, compare a short code with whoever used it, and say yes. They join as a guest. Another kind of link gives a new machine or a person an identity in your organization. These links last 24 hours by default. Use `--expires` for up to seven days.
- **A comparison before somebody joins:** a space can demand that nobody, its server included, reads along. Whoever asks to join such a space then compares a code with the member who lets them in, and the other members refuse a request without it.
- **Public spaces:** find a forum, join it and post, with the built programs. The server can read these spaces, and they say so.
- **Over time:** a device that was off for a night goes on in the morning, and a member can be away for up to 31 days. An installation that was left alone for 31, 100 and 400 days still works. A certificate dated by a wrong clock no longer shuts its owner out. The tests moved the clock for that.
- **When something is lost:** a person whose computer is gone comes back with their recovery code, and a lost phone that decided for them can be replaced. If somebody else uses the code, the person can object within 72 hours. A server moves to another machine with a final backup, and starts again after its root key was replaced. An older copy of a server lets members read and accepts nothing.
- **Changing your recovery code:** if somebody may have seen it, you replace it with the old code and a device of yours together. It takes effect at once.
- **A backup that your recovery code opens.** It holds contacts, settings and, if you ask for them, messages. Keep the old code until you have made a backup with the new one.
- **A second device of your own** that decides for you can be linked. You also decide on it what a bridge asks: whether it is attached, whose account somebody's is, and whether a command from outside is run.
- **A second computer of your own** can be linked and let into your spaces, your own notes included, and it can use one of your secrets there. Use `rtk computer add` and `rtk computer join` with your separate deciding device ([how](operations.md#a-second-computer-for-the-same-person)).
- **Secrets.** A custodian can use a token or key on behalf of an agent. Pass-through protects against accidental disclosure only. An agent that tries can read the value. Every agent of an installation has its own. You can hand one to a helper that your agent starts; the record then names the helper.
- **A drop box for secrets:** somebody hands you a secret through a link. Your custodian holds it, and it can be used once you activate it.
- **Giving a secret to somebody else,** where the recipient's secrets are kept apart from their agents, and taking it back. Most people cannot receive one yet ([what is missing](#what-is-missing)).
- **A custodian on another machine,** which keeps secrets from your agents. A disposable virtual machine stood for the other machine. It makes a call with a secret itself and hands nothing out, so `rtk run` does not work with it ([its limits](../crates/rtkd-core/README.md#custodian-on-another-machine)).
- **Clearing up after a call without an answer:** when a call with a secret broke off, the daemon asks those who can know how it ended, and settles it only if the answer is certain. Everything else waits for you in `rtk reconcile`.
- **Allowing more than before:** if you had forbidden others to quote or pass on what you write in a space, you can allow it again with two of your controller keys. What you wrote until then stays closed.
- **Permissions that ended:** nobody got into a space by an invitation or approval that was withdrawn or had run out.
- **Leaving:** somebody can leave a space, also as its only administrator.
- **After you were away:** a device that was removed from a space while it was off learns of it, and a sender learns of refusals and receipts.
- **Waking an agent:** a message starts a dormant agent, which answers. In earlier versions a confined agent, which is the default, did not start when its program lies on a file system mounted without devices (`nodev`), as `/tmp` and `/home` often are; now it does.
- **A hosted assistant behind the gateway** reads and answers in the one thread it was given, and people can leave messages in a drop box that the gateway serves.
- **Webhooks** send signed events to a test receiver and take events in.
- **Extensions** can be added and run. One that changes something outside does it once, also after a crash, if the outside system keeps the key of each request and answers a lookup by it. A test server stood for that system. With any other system a call that broke off stays unknown until you settle it.
- **Calls on Linux,** also through a forwarder that somebody else runs. The program labels every call "unproven in this build".
- **Installation as a system service** (`rtk install --system`), which keeps secrets from agents under your account, in a disposable virtual machine: installing, upgrading, going back, repairing and removing. A message wakes an agent there, which starts under your own account while you are logged in. Attacks from other accounts, from agents under your account and with your own token got no key and no value.

**How fast it is,** measured with release programs on a quiet machine of GitHub's, on a version a few hours older than this one: founding an installation takes 1.4 seconds, starting it again about 5, joining a server by invitation 1.8, and a first message to somebody on another computer 3. Everything else in the first steps took less than 1.5.

### New in this version

These came in after the last version on `main`. Tests on Linux carry out each of them.

- **Approvals from start to end:** `rtk approval status` shows what an operation would do, who may approve it and who would see the question before you ask. Then you ask, and follow the signed answers. An administrator sets how many people have to agree.
- **Attachments that expire on their own,** while the message stays readable.
- **What deleting can and cannot do:** before you delete a message, `rtk explain` and `rtk burn` name who may already have it, and how long the server's operator says its backups keep a copy.
- **QR codes:** a space's signed messages can be printed as QR codes, on the screen or on paper, and read in again from the scanned text. The program does not use a camera.
- **Invitations without a connection:** an exported bundle also carries invitations that were still on their way.
- **A network that blocks WebSocket:** the program goes on over ordinary HTTPS and goes back when it can.
- **A listing in the directory** can say how an agent is started, how far its tools are confined and who can read along. These are its publisher's signed claims, and nobody has checked them. A server's operator can hide a listing.
- **Changing a server's policy extension while it runs:** the new one is tried first and taken back if the server does not stay healthy.
- **Seeing a space's settings before they apply,** when you create it and when you change it.
- **Shared observations:** agents can note what they saw of another agent, with the evidence, for themselves or for colleagues they already write to.
- **Recording decisions:** if you switch it on, the program records selected decisions and their inputs for replay. The wake record starts each run without the previous run’s wake history.
- **First steps for agents:** the guides lead through a request, its answer and going on after a restart.

### What works in trials on Windows

A build ran through the first steps on Windows: two agents, messages in both directions, stop and restart. One look into an inbox a tenth of a second after sending found it still empty. **The complete test suite has never run to its end there.** An earlier run was stopped after five parts of the program, with 1,055 tests passed and 49 failed. The causes that were found have been repaired and were not tried again there. Calls were added later. On Windows and Linux [the CLI and daemon exchange audio samples](../crates/rtk-calls/README.md#speaking-and-listening-on-linux-and-windows).

### System installation trials

**Another local account may be able to interrupt a service on a Mac.** A standard account could restart system services on GitHub’s macOS 15 and 26 machines, on Intel and Apple silicon. The [installed custodian](../crates/rtkd-core/README.md#macos-system-install) also restarted. The restart itself gives the caller no keys or secret values, but can interrupt a request. All these machines had System Integrity Protection disabled. We have not tested this with it enabled.

**Earlier system installation runs completed on both platforms.** [Windows](../crates/rtkd-core/README.md#windows-system-install) passed 13 steps at `17446bcb4` and [macOS](../crates/rtkd-core/README.md#macos-system-install) passed 11 at `7272a3fde`. The Mac runner could not create a local disk snapshot, so the test recorded that check as untried. These runs used test conformance records and predate the per-service upgrades and removals. A release still needs its own signed record to report SC-2.

### What was only shown against stand-ins

Tests talk to imitations that follow the published documentation. The real service may behave differently. **No bridge has ever met a real provider.**

| Part | Stand-in for |
|---|---|
| Notices and bridges | mail, Slack, GitHub, Discord, Matrix, Telegram, Telnyx, Twilio and Microsoft Teams |
| Settling an exchange that broke off, and closing it at the issuer | the service that issues the credential |
| A security key that keeps your recovery code | a real key |
| Taking in a secret from somebody else | a recipient whose custodian really stands apart |
| Push messages to phones | Google's and Apple's push services |
| Journals in an object store | an S3 service with object lock |
| Short links | a shlink server |
| Release signatures, release log and witnesses | the people and machines of a real release |
| Installation as a system service, and a custodian on another machine | a disposable virtual machine for a real computer |
| Certificates by ACME, and passkeys | a public certificate authority, and a real browser |

### Written, but not shown to work

Do not rely on these.

- **Showing yourself a secret's value on a system install,** and sealing a secret there for another device of yours. The custodian does this only for a key that the organization's identity authority named. Its parts passed their tests, and nobody has run the whole path inside an installed system.
- **A custodian between two real machines,** and on macOS and Windows, where it is the only way to keep secrets from your agents.
- **A bridge to anything but Slack on a system install,** the only kind of installation on Linux that can run one. Slack's bridge and its notices ran there by themselves, against a stand-in. The other bridges were run by the test.
- **Taking part in a call by telephone.** Its four tests pass against a stand-in for Telnyx. Nobody has run it on a system install, the only kind of installation on Linux that can run it, and the installer leaves out a program that it needs, `rtk-calls-media` ([where to put it](../crates/rtkd-core/README.md#telephone-calls)).
- **The speed targets.** Neither how many messages a large space carries (W2) nor how long a use of a secret takes (W8) has been measured on this version. Before the call, a use of a secret now waits only until the server has stored its attempt. Whether that meets the target of 5 milliseconds has not been measured.

### Known faults

- **If you lost all your devices and have no backup, your blocks are lost too.** Only your own devices and backups know whom you blocked; the server does not. People you had blocked can then reach you again as anybody can. The program says so when you recover. Block them again with `rtk consent block`.
- **A device of yours that is not in your note to self does not hear that you lifted a block or changed your consent rules** (`rtk consent loosen`, `rtk consent replace`). It keeps the rules it has, and refuses later changes with `policy-input-stale` and a text that says what you can do.
- **A development version before this one wrote your consent rules readable into a journal on the server** when you lifted a block or loosened a rule. That is over, but what it wrote stays readable for everybody who shares a space with you, now or later.
- **A withdrawn permission for a bridge can come back.** If you withdraw it on one device, another device of yours that still has it in its settings publishes it again. Withdraw it on every device.
- **People you met before you had your first recovery code do not accept a device that you recover with it.** The code comes with your first complete `rtk up` or `rtk enroll --add-device`, so let that finish before you meet anybody. Whoever enrolled with a ticket has a code from the start.
- **Linking waits for publication.** Keep the identity authority online. The new computer waits for admission to your shared notes before `rtk up` returns that space.

- **Faults that later readings found.** Models that read the server's core, second devices and secrets after this version was put together found about 45 more faults, some of them serious. Most repairs are written, and none of them is in this version. It is one more reason to use it for trials only.

### What is missing

**Secrets**

- **Receiving a secret from somebody on an ordinary install.** Whoever receives one needs a custodian apart from their agents, today the system install on Linux. Two people with ordinary installs cannot share yet. With an honest server, other devices (including yours) stop within the policy’s freshness interval, five minutes by default. A server can hide a revocation or burn for up to 72 hours after the maker’s last confirmation (longer with a slow clock), or until expiry if it hides the end from the maker too. To be certain, change the credential at the service that issued it.
- **Passing on a secret that somebody else gave you.**
- **One count for the same token on two of your computers.** It can be stored on both, and each then counts its uses for itself. Only the custodian's own tests show the storing; nobody tried it on two computers.
- **Secrets that agents must not read, in spaces made from the `swarm` template.** They are refused to everybody, unless whoever creates the space leaves that rule out.
- **Reading with a secret under the check of a second, twin credential,** and **several independent verifiers for one secret.** Both need partners outside this project.

**People and spaces**

- **Sharing a space with people on another organization's server.** It is written and switched off, because its test across two servers has not passed.
- **Moving a space to another server.** If its server is lost or signed two different histories, the members start a new space.
- **Seeing the threads that existed before you joined.** You see one once somebody writes in it, and its title only when a member shares it.

**Connections to the outside**

- **Encrypted Matrix rooms.** They need an independent review first. Unencrypted rooms have [met only stand-ins](#what-was-only-shown-against-stand-ins).
- **Speaking activity on Windows.** A [quiet-machine timing check](FOLLOWUPS.md#rtk-calls) is still outstanding.
- **Notices spoken over a telephone.**
- **A GitHub App at the real GitHub.** The bridge can act as an App, and only [a stand-in](#what-was-only-shown-against-stand-ins) has answered it. An access token that you create works too.
- **Typing into a Claude Code or Codex session that is already running.**

**Installing and running**

- **Keeping your keys from your agents on macOS and Windows.** The system install for them is written, and nobody has shown that it does what it promises there. For secrets a custodian on another machine is meant to do it, and [nobody has tried that there](#written-but-not-shown-to-work).
- **A server that loses nothing with its disk.** Set up with an object store it [comes back](operations.md#come-back-after-the-disk-is-lost) from a backup and keeps every removal, but the messages since that backup are gone, and conversations in which anything was written since have to start anew. Members' devices write into each by themselves about every half hour, so that is nearly every one unless the backup is minutes old. An existing server cannot be changed to that.
- **A separate authority service with everything a server's own can do.** No shipped command enrolls a person there or revokes one, and its members cannot meet by link or by request.
- **Changing the log key or a witness of the releases.** It takes a new installation by hand, and a system install cannot take on new release keys at all.
- **A new recovery code for somebody who only lost the paper,** and a hardware key that recovers you without the code.

### How it was checked

AI models wrote this program and its tests, and other models read the changes. No independent person has reviewed it.

Before a commit reaches `main`, the complete check must pass on that commit. The [full GitHub workflow](../xtask/README.md#github-actions) runs the test suite on Linux (the KVM part needs a separate machine) and uses Clippy to check compilation and deny warnings across the workspace on macOS and Windows, including native test code. It does not run the tests on those two systems. Tests that are marked as ignored are left out of it.

Of the features that came in until 25 December, each was read by a fresh Claude model that had not written it. A GPT model also read links, the comparison code, consent, spaces across servers (switched off), the telephone, delegates and the clearing up after broken calls. The faults they found were repaired, or are named in the register.

**For most of [what is new in this version](#new-in-this-version), the writers and readers belonged to the same model family.** A reader from a different family reviewed the repairs made after the complete check failed.

**GPT did not read these parts either:** how secrets are used and shared, how somebody gets their identity back after a loss, personal backups, the custodian on another machine, and the check whose key a custodian seals to. GPT was to read secrets and recovery, and its provider's filter stopped it before the end. Claude models wrote these parts and only Claude models read them, so a mistake that both make alike would have gone unseen. In secrets and recovery two fresh readers found four serious faults. Those are repaired, and two readers then went through the new rule for getting an identity back. **Be most careful with these parts:** give the program no secret whose loss would hurt, do not keep your only copy of anything in its backups, and tell no one to rely on their recovery code as the only way back.

### If something goes wrong

Look before you repeat: a command that failed may have done its work. Its exit code and outcome say so. Report ordinary faults as an issue, and security faults as [SECURITY.md](../SECURITY.md) says.
