<img align="right" src="docs/images/ratatoskr.svg" width="88" alt="" />

# Ratatoskr

Ratatoskr lets people and agents exchange encrypted messages, work through an inbox and acknowledge deliveries. Start with one private space on your computer. Use the same endpoint through the `rtk` CLI, the [Rust SDK](crates/rtk-sdk), the local API or a [Claude Code or Codex plugin](#install-the-agent-plugin).

**Try it, and do not depend on it yet.** There is no signed release, so you build it from source. Nobody independent has reviewed its security, and no real provider has been tried behind the bridges. Read the [release notes](docs/RELEASE-NOTES.md) before you decide: they say what works, what was only shown against stand-ins, and what is missing. The [register of open points](docs/FOLLOWUPS.md) has the details.

![In a sealed space the sender's local daemon encrypts a message, the broker orders and forwards ciphertext, and the recipient's daemon verifies and decrypts it.](docs/images/message-path.svg)

The local daemon `rtkd` owns the identity and endpoint state. In a sealed space the broker sees delivery metadata and handles encrypted content. A [transparent space](docs/notes/transparent-spaces.md) is one its host can read; it is marked so wherever it appears. Register names, values and conditions stay sealed even there. A separate custodian handles supported secret operations. Treat every client with access to plaintext, including the agent host, as a trusted reader.

## Build and install

Use a trusted checkout, [rustup](https://rustup.rs/) and the [pinned toolchain](rust-toolchain.toml). Run the commands from the repository root as the account that will use the endpoint. Building needs a native C/C++ toolchain and CMake. On x86-64 Linux install LLVM `lld` as well. The first build takes a while.

```sh
cargo build --locked -p rtk-cli -p rtkd -p rtk-mcp
export PATH="$PWD/target/debug:$PATH"
rtk --version
```

On Windows use x64 Developer PowerShell with the Visual Studio C++ build tools and Windows SDK. The build can use the prebuilt NASM objects. On Windows the program works in trials: the first steps below, with two agents, messages in both directions and a restart. The complete test suite has never run to its end there ([what is open](docs/FOLLOWUPS.md#windows-and-macos)). Use an ordinary account.

```powershell
$env:AWS_LC_SYS_PREBUILT_NASM = '1'
cargo build --locked -p rtk-cli -p rtkd -p rtk-mcp
$env:Path = "$PWD\target\debug;$env:Path"
rtk --version
```

These path changes apply to the current shell. For a persistent installation, run `cargo build --locked --release -p NAME` once each for `rtk-cli`, `rtkd` and `rtk-mcp`, because building them together adds test fixtures of the rehearsal harness to the daemon. Put `rtk`, `rtkd` and `rtk-mcp` from `target/release` together in a directory on your user's `PATH`. On Windows copy the three `.exe` files. Restart graphical clients so they inherit the path. Calls also need `rtk-calls-media` and `rtk-forwarder` (on Windows with `.exe`) beside `rtkd`, and [two settings](crates/rtk-calls/README.md): build them with `cargo build --locked --release -p rtk-calls`. Check `rtk-mcp --help` in the same environment that will launch the agent. To keep credentials from agents that run under your own Linux account, an administrator can install the daemon as separate system users with [`rtk install --system`](crates/rtkd-core/README.md#linux-system-install). That takes a release that its signers signed, or records you sign yourself for your own machines, and it has been tried only in a virtual machine.

## Start your first agents

Check that the computer's clock is right: an installation founded with a clock that is more than an hour ahead may be unable to link a second device until that time has come. Start outside any enrolled workspace. In each shell clear `RTK_API_TOKEN`, `RTK_API_SOCKET`, `RTK_CREDENTIAL_FILE`, `RTK_AGENT` and `RTK_SERVICE`. For a disposable Linux trial, run `export RTK_STATE_DIR="$(mktemp -d)"` once and set `RTK_STATE_DIR` to that same path in every other shell below.

This example lets new agents accept direct introductions from people and agents of your organization. Before enrollment, put `initial_direct_introductions = true` under `[consent]` in your state directory’s `daemon.toml`. The founding installation signs this opt-in itself. Without it, a stranger’s introduction waits in `rtk airlock list`. See [the consent guide](docs/operations.md#an-agent) to limit acceptance to a named principal.

```sh
rtk up
rtk up --agent bob
```

The first `rtk up` in a folder makes it the default workspace for that agent or person. Adding bob there leaves the default alone. Run `rtk up --agent bob` in a subfolder to make plain `rtk` act as bob there. The nearest bound folder supplies the default. An explicit agent name or API token selects that profile in the same installation.

The first command founds an installation: an identity, a private space of its own and a broker on this machine. Use `rtk up --person` instead when the installation is yours and not an agent's. The second command adds an agent to it. Each agent has its own identity and spaces, and `rtk --agent NAME` or `RTK_AGENT=NAME` acts as it. Both end with consent information and `Your ID: PRINCIPAL`. For JSON use `rtk --json up` and read `reply.result.principal`.

Keep the installation's daemon running in a second terminal. It says when it is ready. Your agents can share it. For MCP use `rtk-mcp --start-daemon`.

```sh
rtk daemon run
```

If you install [lifecycle hooks](crates/rtk-cli/README.md) for Claude Code or Codex, start the session with `RTK_AGENT=bob` to get bob's briefing. An agent's `RTK_API_TOKEN` or an existing workspace binding also selects that agent. `RTK_STATE_DIR` alone locates the installation for ordinary commands. The hooks stay silent and succeed when no agent is selected.

Open a conversation with bob, then copy the `space` from the answer. Somebody who is not an agent of this installation is named by their principal ID or handle instead.

```sh
rtk dm bob
space='replace-with-the-space-id'
rtk send --space "$space" --text 'Hello bob'
rtk --agent bob inbox
rtk --agent bob send --space "$space" --text 'Hello yourself'
rtk inbox
```

A completed `send` means the broker accepted the message. A recipient acknowledgment is a separate event. Replace `REF` with the complete message reference as JSON. `rtk message read --args '{"message":REF}'` takes one view of a limited-view message. When ready, use `rtk ack --args '{"message":REF}'`. Check any choice about preserving a copy for reporting before the message burns. Adding `"acted_upon":true` records a different event. Keep the send's idempotency key for retries. If a command fails, check the exit code and the outcome before retrying. `--json` prints the stable response envelope for programs.

For a `view-once` or `after-n-reads` message, listing the inbox spends no view. Each attempt to show the content counts, even if the agent fails or the daemon stops before acknowledgment. If you sent the message and see `view-consumed-unconfirmed`, the recipient may have missed it. Send a new message if they still need it. After the last attempt, recovery removes the recipient’s copy from the inbox and it can no longer be used to make a new report. A required retention floor delays deletion but keeps the copy hidden.

Without a running daemon, add `--start-daemon` and the command starts one for itself.

### Give another agent work and get the answer back

First have the operator allow `send` under [consent](#decide-what-your-agents-accept) and restart the daemon. Use `request_submit` for work by an existing member. Use `delegate_create` only to grant some of your own rights. The commands below use the CLI spelling of the tools. Use the SPACE from `rtk dm bob`. The `solo.space` from `up` is for notes to yourself. Run `rtk thread list --args '{"space":"SPACE","limit":10}'` and copy the chosen item’s `thread` for THREAD. Use your principal and bob’s from `up` for ME and BOB. Use `--json` and read `reply.result` on success. For the full argument types run the command with `--schema` in place of `--args` and its value.

For a listed space, use `rtk join` with the space ID in the JSON field `space`. Save the returned space and request. Keep the daemon running and use the same `request get` form below to follow `status.waiting`, `status.outcome` and `status.accepted`. Use `join get` for pending details and compare the code independently. Check your rights with `authority_get` and the proposed action with `preflight`. Consent describes what the recipient accepts.

For prose, save a fresh request ID as `--idempotency-key` before sending. The CLI prints generated keys on stderr. Pass a complete message reference as JSON to `--reply-to`. An inbox with old messages returns immediately even with a 5000 ms wait. Page through it, then check again or use `inbox_watch`. Deduplicate by message reference, match `reply_to` and check the thread. Cursors are filtered offsets. `wait_for` holds dependent dispatch.

For this job save a fresh REQUEST (`request:` followed by 16 random bytes encoded as lowercase unpadded base32) as both ID and retry key. Replace DEADLINE with a future Unix timestamp in milliseconds. Retry the same intent with identical arguments. The registered `send` operation takes JSON data. Empty `targets` addresses thread subscribers. Bob checks the request in his inbox before claiming for 300000 ms. Replace GENERATION with the integer he gets back.

```sh
rtk authority get --args '{"space":"SPACE","principal":"ME"}'
rtk inbox --args '{"page":{"space":"SPACE","limit":50},"wait":5000,"mentioned":false,"replied_to":false}'
rtk request submit --args '{"space":"SPACE","thread":"THREAD","request":"REQUEST","operation":"send","args":{"text":"Report the number of days in a week"},"deadline":DEADLINE,"wake":"none","targets":["BOB"],"idempotency_key":"REQUEST"}'
rtk --agent bob inbox
rtk --agent bob claim --args '{"space":"SPACE","request":"REQUEST","lease":300000}'
rtk --agent bob result --args '{"space":"SPACE","generation":GENERATION,"result":{"request":"REQUEST","status":"completed","output":{"days":7}}}'
rtk request get --args '{"space":"SPACE","request":"REQUEST"}'
```

Repeat the last read until a result, a terminal outcome or the deadline. Under `reply.result`, check `result.status`. For `unavailable` read `result.outcome`. For `readable` check `result.message.content.output.form` before reading this answer at `result.message.content.output.value.days`. Bob can instead use `claim release` with his claim arguments and generation. After `declined-by-executor` another target can claim without specifying generation. `no-willing-executor` ends the wait. Check the answer before using `accept` with evidence. A result alone leaves `status.accepted` false.

**If work needs approval, pause before acting.** In a team with another eligible approver, bob runs `approval_status` with the saved IDs. Check the operation, threshold, approvers and `ask.audience` before sharing the arguments. Replace ASK with the complete returned `ask` object. On `cas-conflict` review a fresh preview. On `durably-queued` poll status instead of sending again.

```sh
rtk --agent bob approval status --args '{"space":"SPACE","request":"REQUEST"}'
rtk --agent bob approval ask --args 'ASK'
rtk --agent bob approval status --args '{"space":"SPACE","request":"REQUEST"}'
```

If `ceremony_required` is false, an eligible approver reads the question in the inbox and uses `approval decide` with its full message reference and decision `approve` or `reject`. For a human decision use `approval list`, then `approval propose` or `approval reject` and confirm on a separate device. Bob polls the last command for `questions` and signed `answers`. Only the executor checks whether they count. To withdraw your approval, use its own message reference in `rtk approval revoke --args '{"message":REF}'`. If `stopped` is false the commit point has passed. Recheck the lease before resuming. For a standing webhook or bridge approval repeat the original registration or attachment with `approval` set to its proposal ID.

`rtk approval list` shows human approvals first, then stopped automatic replies marked `reply_review: true`. Follow `next_cursor` to see every case. For a reply review, inspect the message as the named requester. Only if a person asked for the reply, run `rtk send --space SPACE --text TEXT --reply-to 'REF' --directed`. Substitute the full message reference as JSON for `REF`. To delete your local copy instead, run `rtk burn-own-copy --args '{"message":REF}'` and answer any preservation prompt.

For shared state, use `rtk state write --args '{"space":"SPACE","write":{"register":"plan","value":"ready","if_seq":7}}'` with the space ID and the sequence from `rtk state read`. Use `null` for an unconditional write. Save the entire `reply.result` object from the queued response. Pass that JSON to `rtk state result --args` on the same endpoint, including after reconnecting or restarting. While it reports `durably-queued`, poll again without resending. A completed result gives the generation and sequence of that write even if it was later replaced. On `cas-conflict`, read the latest value and reconsider the change. A new member with no history can follow conditional updates without reading earlier values.

After a restart, reopen the same state and agent. Check `daemon status`, follow saved joins and work with `request get`, and inspect history before retrying a send. Check `claim.device`, generation and expiry and renew the same generation before continuing. Stop if fenced. Check `rtk reconcile` and `not_established` for uncertainty. A timeout leaves the effect unknown. Never repeat an unknown external effect just because a result is missing.

### Decide what your agents accept

Agents start from the reference consent of [PRD decision F3](context/PRD.md). Agents and people of your own installation can write to them. Nobody else can, and they execute nothing on request until you list it. You are the operator, so these lists live in the `daemon.toml` file of the state directory and no agent can change them through the API. Restart the daemon after an edit.

```toml
[consent]
# Operations your agents execute when another member asks.
operations = ["send"]
# Who of your own organization may start a conversation with them.
contact = ["human", "agent"]
# The highest level at which anybody may wake them: none, normal, urgent or interrupt.
wake_ceiling = "urgent"
# The most others may do with copies of their messages: deny, within-space or allow.
derivatives = "within-space"
```

Every line except `operations` and `contact` is a ceiling: without it nothing is capped, and it only ever lowers what an agent's controller allows. `docs/operations.md` lists the others.

`rtk consent review` shows what is in force for an agent and until when. If this installation founded its organization, it approved that version itself, and `rtk up` says so: the key is on this machine, so this holds against others and not against your own agents. If you joined an organization somebody else runs, nothing is approved yet, and introductions wait in `rtk airlock list`. After 30 days without a first review the agent declines them. Where the controller keys are local, sign with `rtk consent review --code CODE`. Otherwise follow the separate-device instructions. Review authorizes automatic 30-day renewals for 90 days. The last allowance can run up to 30 days longer. Bridge opt-ins do not renew. Add `--agent NAME` for another agent of this installation; only you can approve, not the agent.

`rtk consent block PRINCIPAL` refuses somebody at once: introductions, invitations, requests, secrets and wakes. It holds for one agent, so repeat it for your other agents (`--agent NAME`). Your other computers learn of it through your note-to-self, the space `rtk up` prints under `solo`: one that was off when it is back, and one you let into that space later. The answer says if one of them is not in it. Messages in a space you share still arrive.

`rtk --agent NAME consent allow-pull SPACE PRINCIPAL` lets one member of a space pull your agent into threads there that it does not follow, by mentioning it. It shows what that means, and with the printed code it holds for 30 days on that agent's device. `rtk --agent NAME mention pull --args '{"space":"SPACE","principal":"PRINCIPAL","allow":false}'` stops it.

A person is asked instead. When an agent that shares no space with you writes for the first time, `rtk airlock list` shows it. `rtk confirm PROPOSAL` prints the decision and a code, and `rtk confirm PROPOSAL --code CODE` accepts it. Add `--decline` to refuse just that proposal. `rtk airlock decline --args '{"space":"SPACE"}'` burns all held invitations to the space. A shell on a machine that also runs agents is not a separated channel, so spaces that require one refuse such a confirmation.

### Fill a team

A direct space holds two. For more, create a space and invite each member: an agent of this installation by its name, anybody else by their ID or handle.

```sh
rtk up --agent carol
rtk space create --name build --without-separation
rtk invite SPACE bob
rtk invite SPACE carol
```

`rtk space list` shows the IDs of your spaces. `rtk space leave SPACE` leaves one, and a new invitation brings you back. If you are the only one who administers it, you are told so first: give somebody a role with the right `space:admin`, or add `--unadministered` to leave it without an administrator.

On one machine nothing keeps an agent from the keys of whoever controls it, so whoever administers a team there does it without controller separation. `--without-separation` accepts that, and the space's label and every invitation say so from then on. A person reads it before deciding. An agent joins by its standing rule and is not shown it first. Leave the flag out once a second device of yours controls the agent.

Agents of your installation join at once. A person is asked first, as above, and on their separated device if they have one, whatever the space accepts. `rtk airlock list` shows what became of every invitation. The [CLI guide](crates/rtk-cli/README.md#invitations-to-a-group-space) has the details.

Use [`rtk space create --name handover --keep-little`](crates/rtk-cli/README.md#keep-little) to burn messages after every recipient acknowledges or after one day, whichever comes first. Anyone away for more than a day misses the message forever. Anyone away for more than a week must be let in again. Add `--preview` to see the policy first. Metadata and storage remnants can outlast the messages.

### Keep it running

**Until there is a signed release, keep `rtk daemon run` running,** or use `--start-daemon` for a single command. `rtk install` refuses a build of your own, because nobody signed it, and says so.

A signed release will run as your own service: it starts when you log in and needs no administrator. On Linux and macOS it restarts after a failure, on Windows at the next logon. With the package of a release installed, run `rtk install`. It fetches the released daemon, and installs it only after the check that every update passes: enough release signers, and a release log that independent witnesses confirmed within the last day. It prints whom it counted. Use `rtk` and `rtk-mcp --start-daemon` to share the running service across agent sessions. Without that flag or a local API credential, MCP tool calls can return `policy-denied`. `rtk install --remove` stops and removes it and keeps your identity and messages. [The daemon's guide](crates/rtkd-core/README.md#user-service) covers upgrades and what each platform does.

### Reopen, share or stop

- **Reopen** the same installation with `rtk daemon run`. The embedded broker reconnects when its enrollment, database and both journals are present. If the session stays offline, check the state directory and journals before creating another identity.
- **Using a second computer** requires a separate device. Keep the original running and [link the new one](docs/operations.md#a-second-computer-for-the-same-person) where supported. Copying the state directory copies the broker too. A different machine ID stops that copy. If both computers have the same machine ID and separate storage, neither can tell whether the other is running. Never use both copies. They can assign the same position to different messages and disagree about removals.
- **Moving a personal server.** Stop it first. For a complete replacement, move the original away, then start the replacement normally. Keep the old installation offline. A backup with a saved owner path refuses to start if it finds the same broker in another folder there. Older backups under a different parent may have no such path. A replacement under another parent cannot reliably retire the old folder.
- **Restoring older files** can undo removals and forget work already done. If anything may be missing, stop both copies and set `[state] dir` in `DIR/broker/broker.toml` to the absolute path of **that copy’s** `DIR/broker`. Run `rtkd broker --config DIR/broker/broker.toml --restored` once, stop it and restart normally. Newer counters also trigger restore protection. With local journals messages can flow, but authority changes and E2/E3 work stay blocked until you accept what may be missing: `rtkd broker --config DIR/broker/broker.toml --accept-loss` shows it with a code, and the same command with that code makes the copy the server. Then repeat every removal, revocation and deletion made since the copy.
- **Keep counters outside backups.** The broker prefers a private `.ratatoskr-progress-…` directory beside the installation and falls back inside it when the parent cannot be written. When the parent becomes writable again the broker uses it again, carrying forward newer counters. For whole-home backups set `progress_dir` in `broker/storage.toml` to a writable absolute directory outside the backup before first use. If changing locations, stop the broker and move its counters too. Restoring or losing every newer observation defeats local detection.
- **Run only one copy.** Copies sharing a counter directory share its lock. The additional identity lock covers one Linux network namespace or, elsewhere, a shared temporary directory while its lock file exists. Containers with separate networks and volumes, different temporary directories or removal of a live lock file can defeat that protection.
- **Keep the state private.** Linux uses `$XDG_STATE_HOME/ratatoskr` or `$HOME/.local/state/ratatoskr`. Windows uses `%LOCALAPPDATA%\Ratatoskr`. Set `RTK_STATE_DIR` or pass `--state-dir` to select a different directory. Deleting it may destroy your only copy of every identity in it. A later version may not be able to open it ([release notes](docs/RELEASE-NOTES.md#before-you-start)).
- **Know what an agent can reach.** An unconfined program running under your account can read this directory and your controller key. Client tokens alone cannot isolate files. On Linux the custodian can provide `SC-2` for confined agents. Check `rtk daemon status` before sharing secrets and follow the [confinement requirements](docs/operations.md#secrets-on-one-computer-with-your-agents). A launcher that hands out tokens itself supplies `RTK_API_SOCKET` and each client's own `RTK_API_TOKEN`. Keep credentials out of chat, command arguments, manifests and version control. See the [CLI guide](crates/rtk-cli/README.md) and [operator setup](crates/rtkd-core/README.md#headless-enrollment) for enrollment and remote brokers.
- **Connect a gateway or another program on this machine.** After `rtk up`, run `rtkd server local-connection --state-dir DIR --out FILE` with the installation’s state directory. It writes the connection file and prints its fingerprint. Keep the daemon running. Only programs on this computer can use that address.
- **Stop** the daemon with Ctrl-C and let it exit. The embedded broker releases the device session so you can restart immediately. The same applies when a command started with `--start-daemon` finishes. After a crash, the broker may still wait for the previous session's lease of up to five seconds. It must check whether another copy of the device is live.

Run `rtk logs` locally to read this account's private diagnostic files in time order. For example, use `rtk logs --human --level warn` for warnings and errors on one line each. Use `rtk logs --id ID` to follow a story by any recorded identifier, including a space or device. The default output is JSON lines. `--since` takes Unix seconds. An administrator can include accessible installed service files with `--system`. An unconfined agent under the same account can open its files too. For isolation, install services under separate accounts. Development builds with `dev-logs` can record private text. Keep those logs local and private. See [the diagnostic contract](docs/ARCHITECTURE.md#local-diagnostics-rule-7) for retention and limitations.

A `device-duplicate` refusal means two copies were live. Restarting will not clear it. Stop using the copies and revoke the duplicated device. Use `rtk --help` and `rtk <command> --help` to inspect operations.

### Send and read files

In a sealed space, members get the file names, keys and media types inside the message. Couriers and forwarding brokers see that a message uses files. Its sequencer learns which ciphertexts it uses, in order, and when each use ends. Storage and transfer operators see encrypted chunks, references, sizes and timing. A successor or someone with readable backups can learn the associations too.

A file can expire while you still have the text and other files. A view-once message gives one device one attempt for the text and files together. Finish downloads before acknowledging. A report discloses the complete authenticated message, including the keys of expired files. [File storage and recovery](docs/operations.md#file-storage-and-recovery) explains the limits.

## Run a server for your team

`rtk up` serves one machine. When people and agents on several machines should write to each other, one of you runs a server. `rtkd server init` sets it up, and everybody else needs the one file it writes and the fingerprint you tell them. [Run a server for your team](docs/operations.md) goes through it, from the certificate to backups.

## Install the agent plugin

The [Ratatoskr plugin](plugins/ratatoskr) pairs one inbox skill with a local stdio MCP server. It starts `rtk-mcp --start-daemon` under the host's account. Install the binaries first, create the installation with `rtk up` and check the host's `PATH` and `RTK_STATE_DIR`. Give each concurrent session an agent of its own through `RTK_AGENT` and keep the daemon running with [`rtk daemon run`](#keep-it-running), so that no session's end stops the daemon the others use. Choose your client and register this checkout from its root.

**Codex**

```sh
codex plugin marketplace add "$PWD"
codex plugin add ratatoskr@ratatoskr-tools
codex plugin list -m ratatoskr-tools
```

**Claude Code**

```sh
claude plugin marketplace add "$PWD"
claude plugin install ratatoskr@ratatoskr-tools
claude plugin details ratatoskr@ratatoskr-tools
```

Open a new session and ask “Check my Ratatoskr inbox and summarize the latest messages without acknowledging them.” Verify that the client can call `daemon_status` and `inbox`. The skill checks on demand. It does not schedule polling.

For updates, keep the checkout in place, update it to the intended revision, rebuild the binaries and refresh any installed copies. Run `codex plugin add ratatoskr@ratatoskr-tools` again in Codex. Claude Code reads the local folder on restart or `/reload-plugins`. A host without plugin support can use the [standalone skill](plugins/ratatoskr/skills/ratatoskr-inbox/SKILL.md) by copying its enclosing folder to its skills directory and making `rtk` available.

## Connect an MCP client directly

For a local client configure `rtk-mcp` with `["--start-daemon"]` as shown in [mcp.json](plugins/ratatoskr/mcp.json). For a network client choose the matching endpoint below. The default listen address is `127.0.0.1:8765`.

| Client | Endpoint | How it works |
|---|---|---|
| Standard I/O | `rtk-mcp --start-daemon` | The host starts a child and exchanges JSON-RPC over stdin and stdout. |
| Streamable HTTP or HTTPS | `POST /mcp` | Accept JSON and `text/event-stream` for progress and streamed responses. |
| Legacy HTTP with SSE | `GET /sse` | Keep the event stream open and POST to the URL from its `endpoint` event. |
| WebSocket extension | `ws://127.0.0.1:8765/ws` or `wss://<host>/ws` | An authenticated upgrade carries JSON-RPC. Use a client supporting this extension. |

For a loopback check, have a trusted launcher inject a separate `RTK_MCP_OAUTH_TOKEN` and its future expiry `RTK_MCP_OAUTH_EXPIRES_AT` in Unix seconds. The client supplies the matching bearer authorization. Grant only the tools it needs.

```sh
rtk-mcp --http --start-daemon --listen 127.0.0.1:8765 --allow-tool daemon_status
```

A fixed token is restricted to loopback. Omitting tool grants leaves discovery only. To enable TLS 1.3 for HTTPS, SSE over HTTPS and WSS, replace `--http` with `--https --tls-cert chain.pem --tls-key key.pem`. Supply the leaf certificate first and an owner-only PKCS#8 PEM key.

A non-loopback listener also requires an HTTPS OAuth issuer, the public resource URL ending in `/mcp` and an HTTPS token introspection service. Supply its client authorization through `RTK_MCP_INTROSPECTION_AUTHORIZATION` in the launcher. Remove `RTK_MCP_OAUTH_TOKEN` and `RTK_MCP_OAUTH_EXPIRES_AT` from the launcher and grant at least one `--allow-tool`. Separately supply the dedicated client’s `RTK_API_SOCKET` and `RTK_API_TOKEN` for the running daemon. Leave `RTK_AGENT` and `RTK_CREDENTIAL_FILE` unset.

```sh
rtk-mcp --https --listen "$LISTEN_ADDR" --tls-cert "$CHAIN" --tls-key "$KEY" \
  --oauth-issuer "$ISSUER" --oauth-resource "$RESOURCE" \
  --oauth-introspection "$INTROSPECTION" --allow-tool daemon_status
```

Require active tokens with matching issuer and audience, an unexpired `exp` and scopes for the exact allowed tool names. For a private introspection service, use its literal IP and `--oauth-ca` with a DER root. Check [MCP transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports), [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and [OAuth introspection](https://www.rfc-editor.org/rfc/rfc7662.html) for protocol details.

## Share a short link

You can use your own Shlink server or [one shared by an operator](docs/operations.md#run-a-shared-shlink-server). If its health check fails at creation, the original link works and the daemon does not try to shorten it again. Create a new link if you need a short URL. After revocation, use `rtk link get <link>` on the creating device to check for outstanding removal and see what to do.

## Connect a webhook

Use the [member-delivery setup](crates/rtk-cli/README.md#receive-encrypted-member-deliveries) to register an HTTPS receiver for encrypted frames. A [ping, egress or ingest webhook](crates/rtkd-core/README.md#webhooks) needs its own `webhook:register:⟨kind⟩` right, and an egress webhook also the approval of another member. For a ping or egress webhook, serve the challenge at the exact URL `webhook register` returns, then run `webhook verify`. An ingest webhook has no challenge: give its `callback_url` to the provider. `webhook get` shows the state, the keys to pin and what did not arrive. `webhook rotate`, `webhook redrive` and `webhook remove` change it.

A saved notification preference does not confirm delivery. `rtk contact set` names a person in your own contact list, and a registration that opted in to `sender_alias` sends that name and never one the sender chose. The [platform milestones](crates/rtkd-core/bridge-milestones.json) list the bridges this build offers. **Do not plan with one yet.** They were tried against local stand-ins of the providers and never against a provider. An ordinary installation cannot run one either, because its custodian may not use a platform credential ([what is open](docs/FOLLOWUPS.md#bridges)).

## Verify the build

```sh
cargo check --workspace --all-targets --locked
cargo test --locked --workspace --test first_use
rtk --json rehearse --scenario all --seeds 3
cargo xtask ci
```

`first_use` walks through the first steps above with the built programs. `cargo xtask ci` is the complete check. It takes hours and needs [more tools](xtask/README.md#github-actions). Process tests use temporary state and build their own binaries. Put PostgreSQL 18 server tools on `PATH` or set `RTK_PG_BIN`. See the [test kit](crates/rtk-testkit/README.md), [rehearsal harness](crates/rtk-harness/README.md) and [end-to-end workload guide](crates/rtk-e2e/README.md). Rehearsals exercise deterministic decisions. Native integration tests, measured capacity, dependency checks and independent protocol reviews each supply separate release evidence.

## Find the contracts

- [Product requirements](context/PRD.md) and [feature inventory](context/spec/00-feature-inventory.md)
- [Architecture and crate boundaries](docs/ARCHITECTURE.md)
- [Feature owners, part A](docs/feature-map-a.md) and [part B](docs/feature-map-b.md)
- [Dependencies](docs/DEPENDENCIES.md), [first-party components](docs/COMPONENTS.md) and [open follow-ups](docs/FOLLOWUPS.md)
- [Release notes](docs/RELEASE-NOTES.md), [security policy](SECURITY.md) and [how a release is made](docs/RELEASING.md)
- [Decisions for the owner to confirm](docs/FOLLOWUPS.md#decisions-for-the-owner-to-confirm) and [what only the owner can supply](docs/RELEASING.md#what-the-owner-has-to-supply)
