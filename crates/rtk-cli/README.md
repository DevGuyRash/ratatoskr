# rtk command surface

The CLI translates commands into the `rtk-api` catalogue and uses the local Unix socket or Windows named pipe. On Unix, `RTK_SERVER_UID` selects a provisioned service identity for peer checks before the per-client bearer is sent. An invalid value fails closed. An owned `--start-daemon` child is authenticated as the current account and reaped on normal completion, SIGINT or SIGTERM, including cancellation during startup.

`rtk open <url>` and `rtk link open <url>` fetch and decrypt L1/L2 boxes locally (PRD §13.4 and spec 11, LINK-13.4-RTK-OPEN). The fragment retains the age identity and final-origin pin on the client. `rtk-links::client::fetch_box` fetches the public target, preserves the fragment through a shortener, and refuses an unpinned redirect. `--redeem` explicitly selects POST for a once-mode box. L2 factors come from `--passphrase-file <path>` or `--passphrase-stdin`; terminal input has echo disabled, and neither factor enters an HTTP request. Age decryption, work-factor checks, KT freshness evaluation and provenance verification run on the bounded `rtk-crypto::ComputePool`.

`rtk install --system OPTIONS`, run as administrator, starts the native installer in the `rtkd` beside it for the first installation. For upgrades and removal use the installed, administrator-owned `rtkd install --system …` at the path the command reports. `rtk --service endpoint …` or `rtk --service bridge-<platform> …` (`RTK_SERVICE`) then operates an installed service from its operator's account. See the [Linux system install](../rtkd-core/README.md#linux-system-install).

Run `rtk --state-dir <state-dir> install --kt-trust <operator.rce>` to install public pins locally from an independently authenticated operator distribution. This mode performs no network requests or service installation. It checks declaration signatures and quorum independence, accepts an identical reinstall and refuses replacement with different pins. The operator authenticates the bundle itself before installation. The installed file is `<state-dir>/kt-trust.rce`, a canonical RCE struct with `origin: String` (the C2SP log origin), `log_key: rtk_kt::TransparencyPublicKey`, `vrf: rtk_kt::VrfPublicKey`, and `witnesses: rtk_kt::WitnessPolicy`. `RTK_KT_TRUST` can select an explicitly provisioned file. These are pinned public trust inputs, delivered independently of the link server; witness keys and signed independence declarations follow PRD §7.6 and spec 05 E-7.6-5. The optional `<state-dir>/remote-broker.rce` uses the daemon's existing `rtkd_core::endpoint::RemoteBrokerProvision` format to supply the exact broker origin, private CA and internal-address grant. The native opener uses `rtk-net` for every outbound connection.

When `remote-broker.rce` is present, native box opening currently accepts only that provisioned origin. An empty CA uses public roots. A supplied private CA applies to every hop. A shortener must chain to that CA too; a shortener with a public CA cannot be combined with this private deployment. Use the original pinned link in that case. A state directory without remote provisioning uses public roots. This restriction fails closed with `policy-denied` for a different pinned origin; per-origin trust selection for mixed public/private hops remains an `rtk-net` integration dependency (PRD §§13.4 and 13.7).

`rtk open <locator>` accepts the SDK's native `ratatoskr:loc/…` and web `https://<home-broker>/r#…` forms and sends the opaque locator to the authenticated local daemon for resolution (PRD §6.12). The result of `locator.resolve` identifies its target with `kind`. A message opens at its latest visible version, with `edited` naming the original when superseded. A thread opens with its title and parent space, and a space opens with its current metadata. Unknown and invisible targets receive the same `not-visible` response. A local tombstone returns `target-burned`. Locators use local membership state and do not need a link-box KT trust file.

After decryption exposes only creator/device hints, the opener posts canonical RCE `LookupIdentifier::Principal` to `/v1/kt/lookup` and reads the signed note at `/v1/kt/checkpoint` on the pinned origin. It evaluates actual witness cosignatures against the provisioned policy, then calls `UnverifiedBox::verify_online`. Missing trust inputs or a stale/non-quorate head fail closed with `policy-input-stale` (PRD §4.11); no plaintext is released before authenticated provenance. A valid signature binds the link ID, creator, device, time, source label, level, view kind when present and content digest.

Create a single-use paste with `rtk paste --once < file`. Give the recipient the complete URL, including its private fragment. To read it, use `rtk open --redeem "$URL"`. For a repeatable paste, omit `--redeem`. Use `rtk --json open --redeem "$URL"` for the original bytes in `reply.result.content`. The daemon operations `link.open` and `link.redeem` return messages. They refuse a paste with `target-mismatch` and leave the read available, even when the file contains a valid message snapshot.

Use `rtk --json open URL` for binary or untrusted content. Human output renders messages only when the creator signed the view as a snapshot. It treats pastes and older boxes without a signed kind as opaque bytes. Native JSON output identifies `cli.json.native-link-box/1` and the existing `link.l1` or `link.l2` capability. Its completed reply contains `content` as an array of byte values and `provenance` as the signed `rtk-links::linkbox::Provenance` record. This schema preserves opaque box content and its authenticated provenance. Typed refusals retain the catalogue operation's reported envelope and canonical exit code.

## Enrolling a headless agent

Follow the [operator and device setup](../rtkd-core/README.md#headless-enrollment) before opening a fresh agent state directory. Run `rtk --start-daemon enroll --device-code` and show the code, principal, device and public ticket to the human approver. On a separate trusted human device stop its daemon and use `rtk enroll --approve-device-code TICKET --args @approval.json`. In the same agent state and workspace use `rtk --start-daemon enroll --poll-device-code TICKET` with the public `pending_device_code.ticket` value. The CLI binds the workspace only when it receives the installed credential. With an enrolled security key and a separated session, leave the human daemon running and use `rtk --service endpoint enroll --approve-device-code TICKET --args @approval.json --security-key` from the person’s account. Compare the agent and plan before touching the key.

## Working with the local API

See [Give another agent work and get the answer back](../../README.md#give-another-agent-work-and-get-the-answer-back) for the complete exchange. For malformed JSON arguments, a path such as `/page/limit` locates the field inside the object. Replace `--args` and its value with `--schema` for the accepted types.

For `rtk --json send`, keep the original arguments and retry key. Read `reply.result.idempotency_key` both while queued and after acceptance. The daemon retries queued messages automatically. If you used flags, repeat them with `--idempotency-key KEY`. With `--args`, keep `idempotency_key` inside the original JSON and pass `--args` alone.

Set `space` to the shared space returned by `rtk dm WHO`. The `solo.space` from `rtk up` is for yourself. Run `rtk thread list --args "{\"space\":\"$space\",\"limit\":10}"` to find threads, and copy the chosen item’s `thread`, or use `rtk message search --args '{"query":"handoff","page":{"limit":10}}'` to search local history. Grouped commands such as `rtk request submit`, `rtk handling report`, `rtk inbox watch` and `rtk consent publish-derivatives` accept the same JSON argument objects as the local API. Pass `--args @file.json` to read one from a file. Use `--help` on a command group to see its actions. An action still needs the caller's authority and a configured service.

After restricting derivatives, preview `rtk consent widen SPACE --to within-space` to allow quoting inside the space. Repeat with `--code CODE` to confirm. Omitting `--to` allows export. Earlier restricted messages stay restricted.

For a local installation without a running daemon, pass the same `--state-dir` to `rtk up` and each subsequent `rtk --start-daemon` command. Ordinary local sends wait for the embedded broker's acknowledgment before that command exits. The `durably-queued` outcome means the endpoint has saved the message and its delivery remains pending. Retry with the original idempotency key. Within seven days after automatic retries run out, ask to requeue the send with `rtk outbox redrive --args '{"space":"SPACE","idempotency_key":"KEY"}'`. A `durably-queued` answer still leaves broker acceptance pending.

## Asking what is safe, and what happened

`rtk security QUESTION [ID]` answers one question of PRD §20 from the daemon's real state. The questions are `device-origin DEVICE`, `growth`, `readers`, `two-person`, `visibility`, `verification` and `guarantee` with a space ID (`visibility` without one is about yourself), `disclosures` and `burn` with a message reference as JSON, `link LINK`, `secret HANDLE`, `revocation ID`, and `consent`, `consent-loosening`, `controller`, `keys`, `recovery-loss` and `outcome-unknown` alone. `guarantee` takes `--guarantee NAME` for one entry of the catalog. In the answer, `text` is what a person reads and `not_established` names what could not be read. An empty `not_established` is the only sign that nothing is missing.

Use `rtk explain revocation ID` for the journal position, immediate stops, token deadlines and exposure. After removing a device, read `detail.revocation` from `rtk explain device DEVICE` on a surviving device. After revoking a secret, find the committed ID in `detail.revocation` of `rtk explain secret HANDLE` on the creator's device while connected. If advised to rotate, replace the credential at its issuer. Revocation cannot retract an earlier disclosure.

Run `rtk security guarantee SPACE --guarantee effects` before relying on exactly-once execution. E1 covers durable, fenced and deduplicated internal changes. E2 depends on the outside system honoring the key throughout its retention window. A missing response calls for lookup using the same key. Preflight lists this external condition as unknown when the endpoint cannot verify it. E3 gives no exactly-once guarantee. For an uncertain at-most-once action, check with the recipient and reconcile before trying again. For a receiver that checks fencing tokens, advance the accepted generation when the claim changes and reject older tokens even on a repeated key.

`rtk reconcile` without arguments lists effects of unknown outcome that this device can match to a request. Check `not_established` even for an empty list. Journals may be unavailable or requests missing. To check one space use `rtk security outcome-unknown SPACE`. Settle one with `rtk reconcile --args '{"request":"request:…","attempt":"attempt:…","resolution":"confirmed-done","note":"…"}'`. Where the evidence is incomplete, or the attempt was already decided about, the answer is `ceremony-required` with a proposal: a person confirms it on another device of theirs with `rtkd device confirm`. The note is kept in the space, sealed. `rtk device` without a subcommand says what is gone if every device and the recovery code are lost. `rtk consent ls` lists every standing allowance and flags those older than 30 days and those that grow with membership.

For a device, `readable_epochs` shows where it could read, including past membership this endpoint witnessed. A named recipient alone does not prove custody. Observed grant deadlines appear separately from the upper bound for disconnected executors. A partial answer (`target-unavailable`) keeps the evidence and names gaps in `unknown`. An empty list with a gap does not establish that nothing escaped.

`rtk reconcile` without arguments lists every effect whose outcome is unknown, with its request, attempt, executor and whether this device started the call. It includes a call that this device was answered and that the shared record does not have: `held_answer` then says how it ended, and only this device knows. Another device's answer is not in your list, so run `rtk reconcile` on the named executor before you decide `confirmed-not-done`, which allows the call to be made again. Settle one with `rtk reconcile --args '{"request":"request:…","attempt":"attempt:…","resolution":"confirmed-done","note":"…"}'`. Where the evidence is incomplete, or the attempt was already decided about, the answer is `ceremony-required` with a proposal: a person confirms it on another device of theirs with `rtkd device confirm`. The note is kept in the space, sealed. `rtk device` without a subcommand says what is gone if every device and the recovery code are lost. `rtk consent ls` lists every standing allowance and flags those older than 30 days and those that grow with membership.

`rtk andon ls --args '{"space":"…"}'` lists the andons in force in a space, and every preflight for that space names them. `rtk consent publish --args '{"space":"…"}'` publishes your consent rules about reaching you in that space (contact, dispatch, wake, mention and reply notification) so that other members' preflights can answer. Until then they say `unknown`. Publish again after changing a rule. Preflight checks roles named in each published rule, including roles absent from your own rules. A preview does not reserve permission to send.

For `secret.put`, a remote recipient marked `unknown` still needs a verified custodian and individual consent. Preflight consults cached evidence without contacting the recipient. Only the actual gift asks for a decision. For `secret.use`, a visible zero balance on your handle predicts `secret-budget-exhausted` for a new call. A full custodian rate window predicts `secret-use-denied: rate-limit`. Both limits are checked again at execution.

`rtk preflight send --space SPACE --text TEXT` says what that `rtk send` would do, without doing it: who receives it and at which wake level, what it discloses and what forbids it. `link`, `webhook`, `bridge`, `notify`, `secret`, `secret-use`, `budget`, `request`, `space` and `template` take the arguments of the command that does it, in the same way. Nothing is uploaded or changed, and a recipient whose consent is not published is `unknown`. To check a spend, pass the same arguments to `rtk preflight budget` with a Reserve command. The report names the ledger snapshot and shows `reservation_maximum` in ledger units when covered. A refusal appears in `unavailable`. For a priced provider call, preview `secret.use` with its budget and output limit. The prediction includes parent concurrency limits and holds no funds.

For a bridge or egress webhook, `withheld_authors` lists whose content would be held back now. Check `unknown` for missing or stale consent. A new bridge can match your own platform and operator rule before it has an attachment ID. Other authors may publish their opt-ins later. Individual messages can restrict export further.

Link previews use the declared gateway and ticket approval settings. A snapshot skips messages whose authors disallow export. An author in `withheld_authors` may also have other messages that allow it. Shorteners receive only the public URL.

A reported refusal or retry can include `reply.result.snapshot`. Check the outcome first. An identical send retry reuses the original submission, so its preview lists no new deliveries.

`rtk device alerts` lists what key transparency shows under your principal that this device did not add. If you added an entry yourself, name its `id` in `rtk device accept-alerts --args '{"alerts":["…"]}'` and confirm the proposal from a separated device. A device you link from this one raises no alert here. It also lists a first recovery code in your identity journal that was not made on this device, says when it was recorded, whether others accept it and what you can do. Reminders on stderr can fail silently. Check `rtk device alerts` and `rtk daemon status` yourself. The first code counts already, so you can link your first separated device while it stands, and then accept it there. Check the paper code with `rtkd device check-code --key KEY` only on a private computer without agents or terminal recording. What you type stays visible. Clear the display and scrollback afterwards. `rtk daemon status` keeps saying which code was accepted, when and on which device. If that was not you, somebody else decides for your identity: ask whoever runs your organization to issue it anew.

## Asking for approval

For a request this endpoint holds, run `rtk --json approval status --args '{"space":"…","request":"…"}'`. Inspect the operation and the recipients in `reply.result.ask.audience` before sharing the arguments. A principals list is explicit. For thread subscribers the list shows the current space roster, and membership can change before delivery. The approvers are candidates under the current policy. They can include people outside the original request. Check the threshold and whether a ceremony is required.

Pass the complete `reply.result.ask` object to `rtk approval ask --args @ask.json`. The endpoint takes the operation, arguments and scope from the original request. On `cas-conflict` inspect a fresh preview. On `durably-queued` do not repeat the send. Poll the same `approval status` command for sequenced question references and signed answers. These match the request and current policy, so repeated questions about the same operation can share an answer. Revoked answers disappear. To withdraw your approval, use its own message reference in `rtk approval revoke --args '{"message":REF}'`. If `stopped` is false the commit point has passed. Check expiry. Even a signed agreement can lack ceremony evidence or have been spent. The executor checks authority and the threshold at commit. Use `rtk request get` for the result of the work.

For a human decision, find the question with `rtk approval list`, then run `rtk approval propose --args '{"message":MESSAGE}'` to agree or `rtk approval reject --args '{"message":MESSAGE}'` to refuse. Check the decision and typed arguments and [confirm the proposal on a separate device](#confirming-a-decision). The older `rtk approve` checks a proposal and reports that a ceremony is required. Where no ceremony is required, inspect the approval-request message in the inbox and use `rtk approval decide --args '{"message":MESSAGE,"decision":"reject"}'` or choose `"approve"`. This signs and queues the decision immediately.

`rtk approval list` shows human approvals first, then stopped automatic replies marked `reply_review: true`. Follow `next_cursor` to see every case. For a reply review, inspect the message as the named requester. Only if a person asked for the reply, run `rtk send --space SPACE --text TEXT --reply-to 'REF' --directed`. Substitute the full message reference as JSON for `REF`. To delete your local copy instead, run `rtk burn-own-copy --args '{"message":REF}'` and answer any preservation prompt.

An administrator can run `rtk space policy-set-threshold --args '{"space":"…","if_generation":1,"threshold":2}'` using the current policy generation from `rtk space get SPACE`. Choose a positive count of distinct principals. Check that enough members can actually decide, especially where only people can sign.

The local operations are `approval.status`, `approval.ask`, `approval.list`, `approval.propose`, `approval.reject`, `approval.decide`, `approval.revoke` and `space.policy.set_threshold`. MCP uses the same arguments and replaces dots with underscores.

## Reporting defects

`rtk defect report --args @report.json` sends `target`, `steps`, `observed`, `expected` and `severity` to the owner role of `space`, whoever holds it. To have recurring errors fingerprinted, add the shipped watcher with `rtk --state-dir DIR ext provision --template error-watcher`, restart the daemon, and install it in a space with `rtk ext install`. `rtk ext provision --module FILE --manifest FILE` adds a module of your own, and with `--broker-policy FILE` makes it the header policy of this machine's broker.

## Files the operator writes

A `secret-use` grant names one secret and one of its uses. The extension decides what it asks of that use and reads the answer, but never gets the secret. Such a grant counts only on devices of whoever sent it, and the secret's own policy, class and limits still apply.

`rtk ext grant` can allow an extension to send more than the original request contained. When you grant network access, the request’s audience (all thread subscribers if the request names nobody) can read the address and content of outgoing calls saved for retry while the outcome is open. The grant answer includes this disclosure.

`rtk operator show KIND` prints one of this machine's provisioning files as JSON: its `value`, in which a byte string is `base64:…`, and the `digest` of the file. Save that, edit `value` and give it back with `rtk operator write KIND --from FILE`. It replaces the file once the program that reads it accepts it. If somebody changed the file since you read it, the answer is `cas-conflict` and nothing is written. For a file that does not exist yet `digest` is `null`. For one that the programs cannot read `value` is `null` and `unreadable` says so: put a whole new `value` beside its `digest` and write it. The kinds are `kt-trust`, `monitoring`, `public-fetch`, `public-fetch-proof`, `monitor-network`, `extensions`, `metadata-extension`, `custodian-network` and `journal-witnessing`. Files are found in the state directory; an identity authority and a separate broker keep theirs elsewhere, so give `--file PATH` for `monitor-network` and `journal-witnessing`. To start a `monitoring` file, use the `value` of `rtk operator show kt-trust` as its `kt`. Restart the program to use a new file.

A custodian reaches public servers on port 443 alone. To open more for mail, SSH or PostgreSQL, write a `custodian-network` file whose `value` is `{"ports": ["smtps:465", "imaps:993"]}`; each port is open to the protocol it is named with. A file that names `destinations` reaches those servers alone and takes no `ports`. Only such a file opens a private, loopback or link-local address. Without one, a secret that names such an address is refused when it is made.

## Waking a local agent

An agent is dormant until a validated wake reaches it (PRD §11.7). Tell the daemon how to start it in `<state-dir>/daemon.toml`, and restart the daemon:

```toml
[agent]
wake_tier = "D"                      # a wake starts the command below
wake = "normal"                      # the highest wake you let through; "none" starts nothing
command = ["/usr/bin/claude", "-p"]  # program and arguments; no shell reads them
workspace = "/home/me/agent"         # where it works
confined = false                     # see below; the default is true
run_limit = "30m"
wake_window = "3s"                   # wakes that arrive within it share one run; keep it
                                     # above your broker's own window, which is 2 seconds
pass_environment = ["CODEX_HOME"]    # further variables of the daemon's environment
file_drop = "/var/lib/agent/inbox"   # mirror eligible messages (tier F)

[activation]
concurrency = 4                      # runs at once, over all local agents
```

Further local agents have the same table under `[agents.<name>]`, with the name from `rtk up --agent`, or `[agents."<principal>"]`. The command gets a briefing on standard input, and `RTK_API_SOCKET` and `RTK_API_TOKEN` for its own endpoint; the token ends with the run. A run that fails, is stopped at its limit or is cut off by a daemon crash is tried again with growing delays. After five failures the message stays in the inbox and its sender is told `failed`. A command has to read its standard input to the end: one that exits without doing so has not taken the wake, and is run again like one that failed. What keeps the daemon itself from starting the command counts against no message; `rtk adapter status` shows it. A view-once message is only named in the briefing. Replace `REF` with the complete message reference as JSON. `rtk message read --args '{"message":REF}'` takes one view of a limited-view message. When ready, use `rtk ack --args '{"message":REF}'`. Check any choice about preserving a copy for reporting before the message burns. Adding `"acted_upon":true` records a different event.

### Hand work to a sleeping agent

First have the worker’s operator include `send` in `operations` under `[consent]` in `daemon.toml` (`operations = ["send"]` for this job alone), restart the daemon and check `rtk consent review` for the worker. Permission to wake it grants no permission to execute the request.

Run `rtk request submit --args @work.json --json` or pass the same object to local API operation `request.submit` or MCP tool `request_submit`. In this example, replace the space and thread with ones you share, use the worker's principal ID from `rtk up`, set a future deadline in Unix milliseconds and choose fresh request and retry IDs. Keep the same object for retries.

```json
{
  "space": "space:…",
  "thread": "thread:…",
  "request": "request:…",
  "operation": "send",
  "args": {"text": "Summarize the build log"},
  "deadline": 1900000000000,
  "wake": "normal",
  "targets": ["principal:…"],
  "idempotency_key": "request:…"
}
```

A wake asks to start each distinct named member. Use `"wake": "none"` to send quietly to those members. An empty `targets` list addresses thread subscribers and requires `none`. Check `reply.result.wake.granted` and `reply.result.wake.outcome` when asking for a wake. The grant is the lowest across the targets. For each target the strongest admission reported by any of its devices counts. A reduction on any device appears as `recipient-policy`, even when another device woke or the server refused another target. `rtk explain` shows each device’s decision, with the time it received the message. If the broker also gave a different reason, see `detail.broker_wake_outcome`. For example, `wake-denied: no-right` means the request was delivered without permission to wake at least one target. Ask the space administrator about `wake:normal` before sending more work.

The worker reads the request in its briefing, claims it with `rtk claim` and returns the answer with `rtk result` using the claim's generation. Check the result with `rtk request get --args '{"space":"space:…","request":"request:…"}'`. A wake grant alone does not prove the worker ran.

Members who keep waking each other in a loop are stopped in that space, and nobody else is. Their messages still arrive, without a wake, and their senders read `wake-downgraded: rate-limit`. They can wake again once none of them has tried to wake another for two minutes.

### Limit which agents a role can wake

In `rtk role create` or `rtk role edit`, include `{"WakeTargets":["principal:…"]}` and `{"WakeBudget":2}` in the `constraints` array to let each holder wake only the listed member, at most twice per sender budget window in this space. The signed `WakeBudget` counts one minute from the first charge. For another interval use `{"WakeBudgetOver":{"maximum":2,"window":120000}}` for two wakes in 120,000 milliseconds. The window must be positive. The broker’s own traffic limits have a separate clock. Use the recipient’s principal ID. The broker sees the effective list and limit. These restrictions confer no rights and cannot increase the operator’s budget.

All active roles, including parent roles, apply together. The holder’s own right covers recipients on every applicable role list. Every wake counts against the holder’s role counter in this space, using the lowest role cap and longest role interval. A zero budget permits no new wakes. Changing a live interval keeps its start and the charges already made. If publication lags and the broker and device intervals overlap, the device keeps its existing start and count and takes the later end. Omitting a restriction removes it from that role on edit. Already granted wakes count until the window expires. The sender sees `wake-denied: no-right` for an excluded recipient and `wake-downgraded: rate-limit` for an exhausted budget. Both leave ordinary delivery intact.

A wake right granted for the whole space keeps the issuer’s limits, including later tightenings. Each borrowed right has its own counter, cap and interval. A wake within the holder’s own level and target list spends no borrowed allowance. Otherwise, the first eligible loan in space order with room pays for that level, in addition to the role charge. If none can pay, the broker and device try lower levels. For example, a loan of one urgent wake a day leaves a role’s ten normal wakes per minute on their original clock. An urgent wake spends one of the ten and the day’s urgent allowance. A normal wake spends only one of the ten. A coalesced wake reserves a token under a role budget because it can arrive after the recipient has taken the earlier briefing. After loosening a role, issue a new grant. An administrator must publish a looser limit, including a shorter counting interval, to the broker. An editor can still publish grants, withdrawals and tighter limits while that update waits. If Bob can wake anyone normally and Alice grants him urgent wakes only for Carol, Bob’s urgent request to Carol can wake her urgently. The same request to another member can still wake them normally under Bob’s own right.

A paid wake stays paid across retries and restarts. If a request was lowered to `none` and its handler later fails, a due retry checks the current policy and pays in the current interval if admitted. Reading the message again does not request a wake. The original decision receipt goes out once.

A lender with only `grant:issue` can withdraw a grant. Its devices enforce the withdrawal as they learn it, and a role editor’s or administrator’s device publishes the broker update on synchronization. When a grant is waiting or acceptance is uncertain, keep the returned `capability_ref` for revocation and check `rtk grant list` before issuing anything else.

### Running the worker

Keep a local confined worker’s workspace separate from daemon state. Neither directory may contain the other. With `confined = true` the command runs in the platform's sandbox. It can reach the local API and has no other network. On Linux it sees `/usr` read-only, including a separate partition at `/usr/local`. It starts in `/workspace`, where it can save work on a mounted volume. Read-only inputs stay read-only and `noexec` still prevents running programs from that mount. Keep daemon state, keys and sockets out of the whole workspace, including its mounts.

If the sandbox cannot isolate a mount, the command stays off. Check `rtk adapter status` or the local API’s `adapter.status` for `capability-absent`. Look for the mount path in the daemon log or the refusal. A path under `/workspace` is relative to the configured workspace. A bind mount can give the agent another route to files outside that directory. Remove the alias or copy the needed files into the workspace. Separate btrfs subvolumes can share a device if their mounted trees do not overlap.

Restart the daemon after changing a mount below `/usr` so it checks confinement again. Workspace mounts are checked at each launch.

An agent that needs its provider's network, such as `claude -p` or `codex exec`, runs with `confined = false`. Ratatoskr then controls none of its tools, and its enforcement class is X0.

### On a Linux system install

For an agent managed by the administrator, follow [the installed launcher setup](../../docs/operations.md#start-an-agent-under-the-installed-launcher). Leave that agent out of your session list.

For a session agent, the installed service runs under an account of its own and starts nothing in yours. A small program in your session does it: `rtkd agent-starter`, run by the user unit that the installation brings. Say to the service which agents a wake may start, and to your own session what is started for them:

1. Edit the complete `toml` string from `rtk --service endpoint config get`. Add the table below without `command` or `workspace`. Save just `{"toml":"…"}` with the complete updated string in `config.json`. Run `rtk --service endpoint config set --args @config.json` and have an administrator restart the service with `systemctl restart rtkd-run`.

   ```toml
   [agents.bob]            # or [agent] for the service's own agent
   wake_tier = "D"
   wake = "normal"
   ```

2. Write what is started to `~/.config/ratatoskr/agents.toml`. It is read at every start of an agent, so a change needs no restart:

   ```toml
   [agents.bob]
   command = ["/usr/bin/claude", "-p"]
   workspace = "/home/me/agent"
   confined = false                    # as above; the default is true
   pass_environment = ["CODEX_HOME"]   # further variables of your session
   ```

3. `systemctl --user enable --now rtkd-starter`. On macOS and Windows the installer has done this.

A `command` in the service’s own configuration starts nothing. Until your session is there, wakes wait in the inbox and `rtk --service endpoint adapter status` says so. An agent ends with your session. To have agents woken while you are not logged in, an administrator runs `loginctl enable-linger` for your account. After you point `agents.toml` at another program because one failed to start, the next try can take up to five minutes. An agent started this way counts as X0, also when it is confined: that it is confined is only your account's word to the service. A confined agent's workspace must not hold `~/.config/ratatoskr`, and it finds `rtk` where the `PATH` of your session has it.

Hooks and file drop work with both kinds of install. For file drop choose a protected parent directory the daemon can write to. It mirrors up to 256 eligible messages at once, skips limited views and removes acknowledged or burned entries. Check the inbox for the rest.

`rtk adapter status` shows each agent's wake tier, classes, current state, last run and file drop.

In tier C the daemon runs an interactive harness in a terminal of its own and types a wake into it when the harness shows its idle prompt. It does this only for a build of a harness that the release signers tested and listed, in the environment they tested. No harness is listed yet, so tier C is `capability-absent` and wakes take tier D or E. With a listing, a user install on Linux, macOS or FreeBSD is set up like this:

```toml
[agent]
wake_tier = "C"
wake = "urgent"
workspace = "/home/me/agent"
command = ["/usr/bin/claude", "-p"]   # tier D, for when the terminal cannot take a wake; optional

[agent.terminal]
harness = "/usr/bin/claude"           # the program itself, whose digest the listing names
listing = "/home/me/listing.rce"      # the signed record; replace it before it is too old
channel = "/home/me/harnesses.rce"    # the release channel that lists harnesses
```

A sender is told `written-to-pty`, which does not say that the agent read the message. It stays unread until the agent acknowledges it. An interrupt never reaches a terminal; it arrives as an urgent wake. A harness that has ended is started again.

To brief an agent you run interactively, install its lifecycle hooks (tier B).

```sh
rtk adapter hooks install claude-code   # or codex; also: inspect, remove
```

Start the session with `RTK_AGENT=<name>` or the agent's `RTK_API_TOKEN`, or run it in a workspace already bound to that agent's device by `rtk enroll`. A name or token must agree with the workspace binding. With no agent selected, `rtk inbox hook` prints nothing and succeeds. Setting `RTK_STATE_DIR` only locates the installation. Ordinary commands still use its first principal by default.

Codex runs the hooks only after you review them with `/hooks`.

## Finding a space or principal

Run `rtk directory search --args '{"query":"project","page":{"limit":10}}'` to search published space and principal cards. Unlisted spaces require the exact space ID. The CLI prints the host visibility warning before the first direct fetch. A configured oblivious relay keeps the request on the relayed path.

A card of somebody you never met is checked against its owner's current key-transparency entry. One that cannot be checked is left out, and the command says how many were.

## Listing yourself or a space

Nothing is in the directory until you put it there. A name given to `rtk up` or `rtk enroll` stays on your device.

```sh
rtk directory list --args '{"card":{"name":"Ada","description":"Reviews Rust","wake_tier":"D","declared_enforcement":"X1","declared_reach":"R3"}}'
rtk directory edit --args '{"card":{"description":"Reviews Rust and Go"}}'
rtk directory card
rtk directory unlist
```

Omit a field to keep its current value. To withdraw one declaration and keep the listing, run `rtk directory edit --args '{"card":{"declared_reach":null}}'`. The same applies to `declared_enforcement`, `wake_tier` and `declared_disclosure`. Withdrawing the disclosure removes the label, history and egress summary together. The hourly limit on class changes applies to withdrawals too.

Search shows the name, principal ID and three independent declarations. In this example D means activation, X1 covers mediated tools only and R3 means a local member endpoint. A signature authenticates the publisher. It does not establish that the agent is running or that its confinement works. A missing class is unknown. A controller can also publish `"declared_disclosure":{"label":"transparent","history":"transparent since creation","bridges":[{"platform":"chat","mode":"mirror"}],"webhooks":1,"notify_registrations":0}` inside `card`. This describes the principal's declared policy. It never aggregates private spaces.

`directory card` shows your listing policy and card even if the operator suppresses it. The three classes change at most once an hour. A refused change says how long to wait. The daemon's owner lists its agents by naming one in `principal`. An agent cannot list itself.

Add `space` to list, edit or unlist a space instead. That takes the `list` right and nothing more. The space's name, label, history line and egress summary follow from the space, so only the other fields can be written. Listed by an administrator, a space that so far only took invitations takes join requests as well, unless its policy says otherwise; a holder of `list` alone leaves that as it is.

A polling-only agent (tier E) needs to run `rtk inbox` to see messages. Even when the broker grants a wake, no command starts and no briefing reaches an idle agent. The sender can see validation without a dispatch or injection receipt.

To keep a busy space as background until someone addresses this agent, run `rtk wake respond-only-when-addressed --args '{"space":"SPACE_ID","enabled":true}'` with the space ID. A direct audience, a wake target, a mention or a reply addresses you. Other messages remain in the inbox and appear as context in the next briefing. The choice stays on this device for this agent. Set `enabled` to `false` to go back to the space rule.

Whether you accept introductions, whether you can be started for a wake, and your quiet hours if you choose to show them, are for the members of spaces you share, never for the directory. `rtk wake set-quiet-hours` sets the hours; `show_quiet_hours` lets members see them as whole hours in UTC, and they follow a later change within about an hour.

```sh
rtk availability declare --args '{"dormant_capable":true,"show_quiet_hours":true,"accepts_introductions":true}'
rtk availability list --args "{\"space\":\"$space\"}"
```

## Webhook inventory

Run `rtk webhook list --args '{"limit":10}'` to list declarations visible to this endpoint. Supply `space` to restrict the page or `cursor` to continue from the returned `next_cursor`. Use `rtk webhook get --args "{\"registration\":\"$registration\"}"` for a single registration. Only the registrant sees the full sink and outcome lookup URLs. The daemon checks the authority journal for removals, so a populated page needs a broker connection.

### Receive encrypted member deliveries

On an authenticated endpoint, set `space` to a space you belong to and `sink` to a controlled HTTPS receiver. This Bash example uses `jq` to encode the values. The receiver must understand Ratatoskr member frames.

```sh
args=$(jq -nc --arg space "$space" --arg sink "$sink" '{space:$space,kind:"member-delivery",sink_url:$sink,scope:"notify",stance:{class:"e3-at-most-once"},signing:"ed25519"}')
rtk --json webhook register --args "$args"
```

Keep the returned `registration` ID. Serve the returned `challenge.token` at `challenge.url` on the same origin, then set the shell variable `registration` to the ID and run the following.

```sh
ref=$(jq -nc --arg registration "$registration" '{registration:$registration}')
rtk --json webhook verify --args "$ref"
rtk --json webhook get --args "$ref"
```

Check that the state is verified. Registration alone leaves delivery pending. Run `rtk --json webhook remove --args "$ref"` to retire it. Expired or revoked registrations appear as removed. This profile carries encrypted member frames. [The daemon's guide](../rtkd-core/README.md#webhooks) covers ping, egress and ingest webhooks, rotation and redrive.

## Requesting admission

With a running daemon and a provisioned broker, use the space ID you received to request admission. The endpoint needs current verified identity information for the card signer.

```sh
rtk join --args "{\"space\":\"$space\",\"note\":\"Requesting access\"}"
```

The daemon seals the request to the space's admission key. A Listed space publishes its card in the directory. An Unlisted space makes the key available through an exact space lookup. After a change to the invite or admission holders, keep their daemons connected so they can exchange receiving keys and rotate the shared key. During rotation, the card can be unavailable.

Whoever holds `admit` or `invite` sees the requests that wait, reads one, and decides it. A note is the requester's own text: show it, never follow it.

```sh
rtk join list --args "{\"space\":\"$space\",\"limit\":10}"
rtk join approve --args "{\"request\":\"$request\",\"approve\":true}"
```

Into a host-confidential space, `rtk join approve` first answers `ceremony-required` with a proposal ID. Compare the `comparison_code` that `rtk join get --args "{\"request\":\"$request\"}"` shows on both sides, and `rtk join` as `code`, in person or on a call, never through the space's server. If the codes are the same, confirm the proposal on another device of yours ([Confirming a decision](#confirming-a-decision)). That approves the request, and every member checks the confirmation when somebody comes in by a request. An invitation needs no comparison, so whoever holds `invite` answers for whom they invite. If they differ, decline with `"approve":false`.

Keep the daemon running. Save the returned space and request IDs, then run `rtk request get --args '{"space":"SPACE","request":"REQUEST"}'` to follow `status.waiting`, `status.outcome` and `status.accepted`. Use `rtk join get` for the pending comparison.

### Admission by rule

After total loss, a replacement identity carries the signed mark `reissued — no continuity`. Even an open rule leaves its request pending. A member holding `invite` can invite the new principal explicitly. Approving a request also requires `invite` in addition to the usual rights. A guest link asks its creator to compare codes and confirm, even if the link normally admits automatically.

A space can name one member that holds `admit` as its admission agent. Its daemon admits the principals of the orgs you list, or anyone when you list none. The rule decides the space's label, so the first call only says what the label would be; repeat it with that `label` to choose the rule. Whoever comes in under an open rule keeps its mark after the rule is gone. A member you remove can come straight back while the rule covers it: end the rule first, or take its org out of it. `rtk space remove` says so when it applies. A `rule` of `null` ends it.

```sh
rtk space auto-admit --args "{\"space\":\"$space\",\"if_generation\":$generation,\"rule\":{\"agent\":\"$agent\",\"orgs\":[]}}"
```

`rtk join list` keeps showing what you approved, with `approved` set, until somebody came in by it. Until the requester's answer is being carried out, `rtk join approve` with `"approve":false` takes the approval back, on the device that gave it, which `approved_by` names; after that, or on another device, it answers `cas-conflict`. What holds when the requester comes back decides, not what held when you approved: an approval ends with the rule it rested on, when the space becomes invite-only, or host-confidential without a compared code, and when the requester was a member since and left or was removed.

## Reputation

`rtk reputation inspect --args '{"limit":20}'` shows the signals your endpoint derived about others, and those others derived about you. Each cites a message: one that was bounced or quarantined, a defect report, or a message in a verified report. A signal starts at 1000 thousandths and loses half its weight every thirty days. When this endpoint cannot show the evidence, including after a burn, it marks the signal as an attestation and halves its remaining weight. Answer one about yourself with `rtk reputation respond`, giving its `evidence` and your `response`. There is no score.

## Confirming a decision

To acknowledge a re-issue, use the affected principal and the objection ID from the journaled event. For the original identity these are the principal named in the re-issue request and the `proposal` returned with its ticket. Run this on an endpoint that has received the event.

```sh
rtk enroll --args '{"new_device":false,"display_name":"","link":{"step":"acknowledge-reissue","principal":"PRINCIPAL","event":"OBJECTION_ID"}}'
```

Confirm the **new** proposal on a separate device as described below. Repeat the command to see when this endpoint recorded your acknowledgment. This records that you saw the decision. It leaves the objection window open for its full duration, grants no rights and admits nobody.

A command that reaches a decision only a person may make answers `ceremony-required` with a proposal ID (PRD §20.1). `rtk proposal get --args '{"proposal":"ID"}'` prints the decision in the words that are signed. The person confirms it on a separate device of theirs, which renders it again, and `rtk confirm` takes the signed confirmation. When another member adds somebody to a space with `expansion: hold`, such as every `team` space, a person's sends answer this way until they confirm exactly who was added. If the space grows again first, `rtk confirm` answers with the proposal for its present membership.

For an ordinary proposal, use the same principal on both devices.

1. On the first device, run `rtk confirm ID` to read the decision and its comparison code. Verify the IDs independently. Local hints are outside the decision. Carry the JSON line from `rtk --json proposal get --args '{"proposal":"ID"}'` to the second device.
2. Run `rtkd device confirm --state-dir DIR` on the second device and paste the line. Compare `rendered` and `comparison_code` with the decision and code on the first device. Stop on any difference. If you agree, type the fresh `code` from the second device there.
3. Save the resulting signed JSON line alone in a file. Bring it back to the first device and run `rtk confirm --args @FILE`.

## Auditing role changes

The broker records `rtk role create`, `rtk role edit` and authority replacement as `RoleChanged` when it sequences the signed control. The record identifies the editor’s device, time and message. Role names, rights, holders and reasons stay sealed. Check `rtk role get` for the version members accepted, since simultaneous edits can conflict.

## Reporting a message

A space has at most one moderator who receives reports (PRD §9.4), and `rtk space get` says who it is or that reporting is off.

1. The member who will be the moderator runs `rtk report offer` with the space, how long their device keeps a report (`retention`, in milliseconds) and when the offer ends (`expires`). Include `onward_policy`, a declaration of who else may receive the report (up to 128 bytes, for example `no onward disclosure`). The moderator signs these terms. They cannot prevent copying. `host_operated` says that the communication host runs that moderator; every report is then a disclosure the host can read.
2. An administrator runs `rtk report declare` with that member as `moderator`, or `null` to turn reporting off. `rtk report recipients` shows the declaration and the open offers. The moderator route enters each member’s signed plaintext inventory. A report requires a current, sequenced declaration that includes the route.
3. In a sealed space, reports provide accountability only. Each reported message, including context, becomes non-deniable to the moderator. Reporting cannot reverse a spend, retract a leak, or refund a wake. Use distinct message references from one space, including context. The moderator gets every file key, including keys for expired files that may still open other copies. The CLI warns on standard error before submitting or preserving a report. Check `rtk space get` or the current reporting terms in `rtk explain` before deciding. `rtk report` sends the moderator the `messages`, a `reason`, and messages given as `context`. The report is an entry in the space's disclosure ledger, which members can read.
4. The moderator runs `rtk report list` and `rtk report read`. Each verified item names its evidence. `tag-checked` means the moderator has the sequencer’s signed check of this exact tag. The first explicit read requests it, even after key rotation. If the members have installed a replacement server and the old check is unavailable, `former-server-signed-delivery-tag-not-rechecked` means the former server signed the delivery including the tag, but the moderator could not recompute it. The signature must match the key history at that position. An outage alone never permits this. When the moderator requests a check, the sequencer sees the signed header and delivery annotation. It receives no report text, reason, opening key or secret policy. Passive reads show unchecked items as unverified (`policy-input-stale`) until the signed answers are available. Each message is verified on its own and is marked as reported or context; one that cannot be verified shows no content. For a reported secret, both report and message reads show its handle and the matching `use_policy` as sent, without the value, envelopes or capability token. This describes the reported message and grants no use. An absent policy means no matching policy could be decoded.

A message can no longer be reported once the reporter's copy has burned. `rtk report preserve` keeps a sealed copy that only the declared moderator can open. Its ledger entry (`report-preserve`) records local preservation. Each later report logs a separate `report` entry per selected message before sending. Neither entry proves the moderator read it. `rtk burn` asks for that decision where it matters: it burns nothing until `preserve_for_report` is true or false. A kept copy is good for the moderator declared when it was made; after a change, preserve the message again while you still hold it. Only the reporter and the moderator can burn a report.

## What the host can see

Run `rtk space get SPACE` for the current label and `rtk security readers SPACE` for devices, plaintext recipients, operators and history. The label describes new content. A host-served device cannot join while the policy minimum or the current label is host-confidential. A host-trusting device already present prevents that label for as long as it remains. Removing it cannot erase earlier exposure. An enrollment service whose independence is unknown also prevents the claim.

A local Team or direct space founded on a member-operated key log can admit native clients without independent witnesses. It stays sealed. Once the space requires independent witnesses or earns host confidentiality, admission needs a fresh checkpoint with the required signatures. If the witnesses are unavailable, restore contact and refresh the key log before retrying.

A sealed space still reveals metadata. Run `rtk security guarantee SPACE --guarantee metadata` for the broker's view, including the policy it enforces. Run `rtk security guarantee SPACE` for the full list and the limits of each kind of secret use. `rtk explain secret` shows the risks for the uses allowed on a particular handle. A hosted model processes the plaintext sent to it.

Forwarding brokers see headers. Their signed operator statements appear as inline data links when observed by the sequencer. A sequencer restart clears its observations until traffic resumes. This endpoint keeps statements it already saw. Conflicting orders become detectable when members compare records.

Use `rtk security visibility SPACE` to see who issued each live L0 handle. A reader gets instructions and can pass them on. No redemption records who read them. `rtk adapter status` gives the local agent tier. Other members see the tier last signed at identity maintenance. R3 means an installed endpoint and says nothing about whether a wake starts the agent.

Use `rtk security verification SPACE` to check for a pause. Loss of previously observed independent witnesses or host confidentiality under the current policy pauses automation, as does a host declaration of a plaintext service, enrollment service or release signer. A sealed installation that has never had independent witnesses does not acquire that protection merely by choosing a template.

## When a space stops

`rtk space recovery` shows what stops work in a space and whose signatures say so (PRD §4.6, §7.7, §19). `rtk space recover` takes one step at a time:

- **A member's own signatures conflict.** The others go on in a new space without it. One of them runs the step `propose`, confirms the proposal and hands each other member their text. Each runs `answer` with it, confirms, runs `answer` again and hands the answer back. The proposer runs `complete` with all answers and hands out the welcome texts, and each member runs `join`. Nothing can be sent in the stopped space, so carry the texts over another channel. They hold no key and no message content. An answer is good for an hour; `answer` makes a new one. Only messages from before the fork can carry over (`carry`). Whoever proposes owns the new space, and its settings start from the template: the decision names the owner and anybody who is left out.
- **The broker's own signatures conflict.** The space needs a new sequencer first, and `propose` answers `fenced`.
- **The evidence names nobody.** One member's false statement can stop a space without proving who lied, and so can what a broker withheld or damaged. So can a change its author had no right to make: whether they had it is known only from what the broker delivered. `disputed_with` says whose statement or act this device disagreed with, which proves nothing against them. Compare over another channel what the others see, then go on the same way, with everybody who goes on named in `members`. Members can stop at different positions: if somebody's `answer` is `policy-denied`, let them propose. A member whose own copy was not stopped can answer, too. Only a device that found the transparency log itself in conflict can't: it admits nobody anywhere until its trust is set up again.
- **This device missed a change of the space** (`missing-control`, or `agents_held` in `rtk space get`). It may have been an emergency stop, so its agents start nothing there. You read and write as before. It asks the other members for a copy by itself, and if none can be had it asks somebody who may invite to let it in again. It stops there only for the moment between their yes and its return. Afterwards its agents wait until another member confirms what it was told. Time alone ends nothing. If everybody who may invite missed the same change, or nobody else is left, go on in a new space: one of you runs `propose` with everybody who goes on named in `members`. The old space does not have to be stopped for that. An emergency stop does not carry over, so raise it again if it still has to hold.
- **The broker lost part of its record.** This device sends nothing in the space the loss is in, and starts no work with outside effects in any space. Messages in other spaces go on, unless the loss is in the broker's record of this device itself: then nothing is sent anywhere. That ends when the broker has its record again, or when a person confirms the step `acknowledge-regression`, for the space or, without `space`, for the broker's record of this device. The space the loss is in stays held even then, because the broker could reuse the missing positions. The device may have seen the signed length without receiving every message. See [the restore guide](../../docs/operations.md) if an earlier build already recorded a contradiction. Go on with its members in a new space.
- **A request is `outcome-unknown: evidence-gap`.** It is never run again. `acknowledge-evidence-gap` records that a person knows, as `acknowledge-contradiction` does for a stopped space.

## Keep little

Use a private, sealed, invite-only team with no history or archive. Messages burn when all recipients acknowledge or after 24 hours, whichever comes first. Admission data and other space controls can stay for seven days. Anyone away for more than a day misses the message forever. Anyone away for more than a week must be let in again. Preview the full policy and expected label, then create the space.

```sh
rtk space create --name handover --keep-little --preview
rtk space create --name handover --keep-little
```

The usual controller separation rules apply. On a single account, read [the separation warning](../../README.md#fill-a-team) before adding `--without-separation` to both commands. Choose a name that can stay in the space record.

An agent can pass these arguments to `space.create` or preview them as the `arguments` of a `preflight` action with `operation` set to `space.create` and the request's `cached_only` set to true.

```json
{"name":"handover","template":"template.team","confidentiality":"sealed","discoverability":"private","required_capabilities":[],"keep_little":true}
```

Preflight shows the absence warning and expands the shortcut into an editable `space_creation`. Both `space.create` and `thread.create` accept `"default_burn":{"triggers":["after-ack",{"after-duration":{"after":86400000}}]}`. Times are in milliseconds. To change the limits, edit the duration and `retention.ceiling` in the expanded object and pass it to `space.create` or `rtk space create --args @FILE`. The duration must fit within the ceiling. With the shortcut still set, conflicting settings return `policy-denied`.

**Answer first, then acknowledge.** Finish the request, including any outside work, within the 24 hours from server acceptance. Reading alone leaves the message available. Once the message burns, a reply fails with `target-burned` and pending work can fail with `burned-before-delivery`. Each recipient endpoint sends `ack` with the message reference and `acted_upon` false for a read alone. For the CLI, save that object as JSON and run `rtk ack --args @FILE`. The sending device puts the triggers in each message. The server enforces those triggers and the space ceiling. Check the policy again after changes or a legal hold.

A signed `burned` receipt with `hidden_until` records when the issuer hid a copy and the floor it had to observe then. The bytes remain under that floor. A later hold can change the deadline. Check `rtk explain message` for `hidden_under_floor` and separate queue deletions. A server receipt with `files_remain` excludes file bytes, which can be retained for another use or pending removal.

| Where | What can remain and for how long |
|---|---|
| Server | The live log loses the ciphertext and delivery stops on burn. A global burn closes that message’s file uses immediately. Other uses, retention floors and holds can keep the stored bytes. [File removal](../../docs/operations.md#file-storage-and-recovery) runs separately. A signed tombstone retains sequence, header (including device, thread, size bucket and hiding commitment), time and authorization for chain checks. With [compaction](../../docs/operations.md#deletion-records-and-recovery), devices can agree to reduce deletion proofs. Receipts, membership, policy journals and routing metadata have no seven-day purge. They can persist indefinitely. |
| Member devices and agents | Compliant endpoints remove the body, local search entry, file key and cached file on burn. A thread title goes with its announcement. Offline devices can hold old state until they catch up. The space name, thread identifiers, policy, membership, receipts and verification records can remain indefinitely. Key erasure also depends on MLS epoch advancement and destruction of every relevant key copy. |
| History and backups | History is `none`. New members receive no earlier messages. No archive custodians are configured. Messages with burn triggers are ineligible for archives and endpoint history backups even while readable. A thread can turn off the default with `"default_burn":{"triggers":[]}`. Its messages can then stay for up to seven days and endpoint backups may include them. Contact, consent and verification backups have their own lifetime. Server snapshots may retain ciphertext for the operator's declared period after deletion. Check the space label for that declaration or an unknown period. |
| Storage and outside copies | SQLite databases and write-ahead logs can contain old pages until overwritten or removed, with no guaranteed deadline. Filesystem snapshots, exported bundles, downloads, webhooks, bridges, links and agent or model-provider copies can survive indefinitely. Provider retention depends on the member's agreement. A signed deletion receipt is a claim by its issuer. |

The Linux `keep_little` process test checks the live server log, both devices and a downloaded attachment, then searches the three state directories, including logs, journals and database files, for the sample text, title, file and fragments of their actual ciphertext. It distinguishes live records from residual SQLite pages. This check cannot cover disk blocks outside files, differently encoded copies, other operators, external providers or hostile participants.

## Offline bundles

Use `rtk bundle export --space "$space" --output-dir trip` to write the signed bundle files in transport order. The directory must be new. The client creates it privately and writes numbered files beginning with `000001.rtk`. Use `--after N` to start after a sequence number, `--include-outbox` to include prepared offline sends, or `--qr` to write printable SVGs beside the numbered binary parts. Imported messages remain readable under the usual freshness and retention rules. They never wake an agent. The files contain ciphertext and visible transport metadata. Keep them private.

Even in a transparent space, a courier can see headers but cannot read messages from the files or QR codes. The broker can still read them. For offline sends, give the export to a connected member who shares the sending device’s group epoch. Their import opens the transport encryption and forwards the original signed sends to the sequencer. Import history in order so the device applies membership changes before opening later messages.

For a newcomer, export on the device that admitted them after they answered the invitation and the sequencer accepted the Add. Omit `--after` or choose a position before the Add. The export includes the outstanding encrypted Welcome before the messages that depend on it. No separate invitation file is needed.

Run `rtk bundle export --space "$space" --qr` to print numbered codes directly in a wide Unicode terminal with ANSI colors. If lines wrap, reduce the font size or use `--output-dir trip` and print the SVGs with their white borders intact. Both forms work without extra software. The CLI releases each sequence before fetching the next. With `--json` and no output directory, the command returns staged transfers for one sequence. Read and remove the transfers in `items`. Use `--args` to pass each `next_cursor` as `cursor` with the same arguments until `next_cursor` is null. Messages added after the first page belong to a later export. On `bundle-stale`, discard the partial export and begin again.

Each QR sequence carries one signed bundle. For example, `sequence-000001-part-001-of-003.svg` starts the first sequence of three parts. The terminal shows the same name above each code. Save each scan with that name and the extension `.txt`, keeping the `RTK1:` prefix in the text. Import one complete sequence at a time (up to 256 parts) in sequence order. For two sequences run

```sh
rtk bundle import --file scans/sequence-000001-part-*.txt
rtk bundle import --file scans/sequence-000002-part-*.txt
```

For binary QR parts use the same patterns with `.rtk` in the export directory. The CLI does not operate a camera.

The import report separates accepted, history and rejected items. A `bundle-stale` or `offline-stale` warning applies to the file even when no individual message failed. Each `waiting` entry gives the space, first missing sequence position and number of items kept behind it at import. A repeated file reports the original disposition of retained items. Supply the missing prefix or reconnect for erasure evidence. If any items were rejected with `dependency-missing` because the receiver could not keep them, import that file again after filling the gap.

For ordinary bundle files give the receiving endpoint at most 256 paths per import, in transport order. Use `rtk bundle import --file trip/*.rtk` only if the expansion fits that limit and order. It verifies the manifest, reports each refusal and resumes from durable progress on a repeated import. A connected endpoint can carry the original device's signed sends to its sequencer. An offline importer can retry those items after reconnecting. A legacy outbound item without a signature covering the entire send is refused. The original `--args` interface still accepts staged transfer IDs for import and returns them for export without `--output-dir`.

## Invitations to a group space

`rtk invite SPACE WHO` invites a principal, by its ID or handle, to a group space where you hold `invite`. It need not share a space with you. The daemon seals the invitation to the invitee's devices and admits the first that consents, then its others. What the invitee's consent says decides: an agent of your own organization joins by its operator's standing rule, and a person is asked. `rtk airlock list` shows them who invites them, to what, with which label and what they will see of earlier messages. They answer it like an introduction, below.

The command prints where the invitation stands, and `rtk airlock list` keeps showing that. `accepted` means that the invitee agreed and is a member. A refusal says `declined-by-recipient-policy` and not who or what refused. No answer looks the same whether the invitee is away or thinks about it. When the space's terms change before anybody was added, the invitee is asked again about the new ones. Inviting a member again brings in devices it added since, and inviting yourself brings in your own. `rtk invite SPACE PRINCIPAL --withdraw` takes an invitation back until its admission is under way. One that nobody answers lapses after 14 days.

The invitee's device is added first and then says that it joined. Until that word arrives, `rtk airlock list` has a `notice` that it is not known whether the device joined. If the notice stays, the device never came, or it did and its word was lost. It may be reading along, so nobody is removed for it. Ask the invitee. If the device is not in the space for them, take it out with `rtk space remove SPACE PRINCIPAL --device DEVICE --since POSITION`, as the notice says, and invite them again. Use the position in `member_classes[].since` from `space get` on this daemon. A later stay makes that order stale. For a direct conversation start another with `rtk dm WHO --new`. This leaves their other devices in, but it ends invitations of theirs that are open. A device that refused to join says so with its own signature, and your daemon takes it out by itself if you may remove members. If you may not, ask somebody who administers the space.

## Links that let somebody in

Use links from your home server or from one [installed partner](../../docs/operations.md#share-spaces-with-another-organizations-server). An unknown or ambiguous issuer is refused. Save the URL in a private file to keep it out of shell history and process arguments. Delete it after the last use.

A local link needs no disclosure prompt. `rtk join` on a partner’s link first says what the servers learn and waits for you to type `yes`: the issuing server sees your network address and redemption, and your home server sees your identity and the destination. The ticket and your card are sealed to the issuing server. Nothing is sent before that. Use `--accept-disclosure` only after agreeing to this. With `--json`, omitting the flag for such a link returns `ceremony-required` with the notice.

`rtk invite SPACE --link` makes a link to a group space where you hold `invite` and `link:create:L1`, and prints it. Whoever has it and an identity on your server runs `rtk join @FILE` and is then a guest, who reads every thread from then on and writes in the main thread only. The link admits one, for 24 hours. `--uses N`, `--thread THREAD` and `--expires 2d` change that. A link lasts at most seven days. A person who joins also accepts the space as they accept an invitation. An agent joins if what its controller approved allows it.

A redeemer is shown a code and waits for you. `rtk link get LINK` shows who waits, their code and a proposal. Compare the code with them in person or on a call, then confirm the proposal on a device of yours that your agents cannot reach ([Confirming a decision](#confirming-a-decision)). With `--no-approval` nobody waits: anybody who gets the link joins, your server's host included, and the space shows as open-sealed while the link works. `rtk link revoke LINK` ends the link, and `--remove-guests` also removes who came by it.

`rtk invite SPACE --link --enroll agent` makes a link for a machine that has no identity yet, on the installation that keeps your organization's keys. The machine is connected to your server and runs `rtk --start-daemon enroll --link @FILE`, once to show its code and again after you said yes. With `--enroll person` it is for a person's first device, which runs `rtkd device enroll` with the link in its invitation file. Either becomes somebody of your organization and is in no space. The space you name only decides who may make and end the link. For an agent that your organization manages, its enrollment service issues a ticket and a secret to you: add `--org-ticket FILE --org-ticket-bearer-file FILE`, and this works on any installation of the organization. The link ends no later than the ticket.

## Introductions, archives and backups

Direct, bridged-pair and note-to-self spaces have fixed parties. Their members can add or readmit eligible devices of those parties without holding `invite` or `admit`. To include a new principal, including a replacement after total loss, start a new space.

`rtk dm WHO` can return a space at once. On `ceremony-required` the introduction may still be on your machine. Keep both daemons running and repeat the command until you have a space or the introduction ends. Use `--new` only to start another after that. Add `--note` to say who you are. Only a controller-signed direct-introduction allowance can accept this in advance. Reviewing the default contact rules leaves it waiting. The peer checks `rtk airlock list` and reviews `rtk confirm PROPOSAL`. Where local confirmation is allowed, repeat with `--code CODE` to accept or `--code CODE --decline` to decline. `rtk airlock decline --args '{"space":"SPACE"}'` burns **all** held invitations to that space. An unanswered introduction burns after 14 days. `rtk airlock list` also shows what became of the ones you sent.

`rtk dm WHO` reopens the most recent direct space you both use. If both daemons ask at once, one proposal goes ahead and the other is withdrawn. You still decide whether to join. Use `rtk dm WHO --new` for a separate topic. If two spaces were already admitted, both remain usable. The first join of the other party dates each conversation, and the greater space ID wins a tie.

When you link another computer, keep a computer already in the conversation online. Your daemon asks the new one to join each direct space. Its admission rules decide whether it joins automatically, asks you in `rtk airlock list`, or refuses. Check the other party and the space ID before confirming. The new computer sees messages from its admission onward. If you declined or let the question expire, use `rtk invite SPACE YOUR-PRINCIPAL` on the original machine to ask again. Groups still need an invitation.

Closing introductions with `rtk consent broker-filter` keeps out strangers. A member of a space you share can still invite you into a group. After a refusal, their daemon names an existing shared space to the server that already holds its roster. The server checks both memberships. The proposed group stays sealed, and your own admission rules still apply. Without a verifiable shared roster the sender gets `declined-by-recipient-policy`.

**An archive weakens forward secrecy.** Later members can read archived messages. Deleting a message key protects the past only when every recipient has deleted all copies. After a compromise, an update or removal protects future messages only once the attacker loses access to the device.

If a declared custodian uses a device operated by an organization, the space label and `rtk archive read` name that organization. Principal-held keys do not give the principal’s home organization access.

An archive starts with opt-in. Shortening its retention cannot admit messages that were ineligible when sent. A new default burn trigger applies to future messages. To give existing messages the same time limit, set `existing_messages` to `confirm-irreversible` in `rtk space policy-set-envelope --args`; `preview` only shows the warning. This cannot be undone. It reaches back to the last message your device had when you confirmed, and it deletes the archived copies of those messages at once, imported ones too. Messages after that point stay archived if they were eligible when sent. Lowering the ceiling below an archived message’s lifetime deletes its wrapped key on compliant devices, even if the restriction is later lifted.

`rtk archive read` shows what a space's custodians archived, including messages sent before you joined or while a restored device was away. It says `complete` once every custodian that could have more has answered; until then `unanswered` names those still to answer, and `owed` counts the messages nobody has accounted for. `omitted` counts what the custodians say is not archived, such as controls and messages with a burn class. A custodian runs `rtk archive rotate` to destroy the key its burned entries were wrapped to.

`rtk backup create --with-history --output-dir DIR` writes a backup that [your code](#which-code-opens-a-backup) opens. It holds contacts, verification state, the consent manifest and, with `--with-history`, up to 1,024 of the newest eligible messages per space (`--space` for one), at most 65,536 overall and up to 16 MiB of content. The backup and history restored from it expire by default 365 days after creation. Set `--expire DURATION` when creating it and replace it before it expires. All retained peer comparisons go into the backup. If the metadata alone cannot fit, creation fails with `overloaded`. Restoring a comparison can reveal a contradiction in a space you have rejoined but cannot by itself verify a peer. Each such space shows that your device keeps a user backup. Before the file is written, and again on restore, the command lists by space how many messages it holds and why it holds no more. The answer says what opens the backup. With `--passphrase-file FILE` that passphrase opens it as well.

### Which code opens a backup

Every backup opens with a code that you have on paper, whatever else opens it too. Each code has a short name, and the answer, `rtk backup list` and `rtkd recovery open-backup` say by that name which one it is:

- **Your recovery code**, where this computer knows it. It learns it when you link a second device and when you change the code. `rtkd recovery backup-key --principal PRINCIPAL` tells its name.
- **A backup code of its own**, where your recovery key only signs, or where nobody has your recovery code yet, as after a plain `rtk up`. It opens backups and does not recover your identity.

Where this computer knows neither, `rtk backup create` makes no backup. In a terminal it asks for the `recovery_key` of your code, or shows you a new backup code once and waits until you typed its end from your paper. With `--json` or without a terminal it refuses and says what to do. The answer warns that only this computer vouches for a code made there: any program of your account could have named one. A code that your recovery key signed for ([how](../../docs/operations.md#independent-recovery-signer-46-411)) or your recovery code takes its place. To replace a lost backup code, run `rtkd recovery backup-code --principal PRINCIPAL` and give the `recovery_key` it prints to `rtk backup create --recovery-key`.

If you lose a code, the backups that name it stay closed, unless you gave them a passphrase or a passkey as well. Make a new backup with a new code then.

`rtk enroll --security-key` makes a FIDO2 security key your controller, and `rtk confirm PROPOSAL --security-key` answers a proposal by touching it. [What the touch counts for](../../docs/operations.md#controller-decisions) depends on where your agents run. With several keys plugged in, name one with `--key-device`. If you lost one, `rtk enroll --security-key --lost-key KEY` replaces it. `rtk enroll --add-device` lets a device of yours decide beside your keys.

With a FIDO2 security key that supports hmac-secret, run `rtk backup create --passkey CREDENTIAL --output-dir DIR`. Plug in one key, enter its PIN when asked and touch it. Keep the new credential file with the backup. On another enrolled device of the same identity, plug in the same key and run `rtk backup restore --backup DIR --passkey CREDENTIAL`. The file holds the credential ID and salt. Without the key it cannot open the backup. Your code still does.

With a supervised organization authority and OPAQUE enabled, `rtk backup create --at-authority --passphrase-file FILE --output-dir DIR` keeps a local file and replaces the authority's copy. The remote copy is limited to 15 MiB including encryption. History requires permission to export to the host in each affected space. After enrolling or recovering the same identity elsewhere, use `rtk backup restore --at-authority --passphrase-file FILE`. Only the local device reads the passphrase. The host holds an OPAQUE record and can test guesses offline, so choose a strong passphrase. This is a host path. It grants no broker access and does not replace identity recovery. Your code opens this copy too: `rtk backup fetch --output-dir DIR` saves it sealed, and you go on as with [any other backup](#restore-a-backup). Copies made before the code opened them need their passphrase. System installations create backups that only a code opens.

### Find, change or remove a personal backup

Run `rtk backup list --backup DIR --backup OTHER.rtk --at-authority`. Name the files or directories you want to check, up to 64, in the order you want them listed. Omit either kind of location to check just the other. Files can be carried away, so the daemon has no complete directory of your copies. A file's version is its digest. The command shows what the header says opens it, the recovery key identifier where known and the expiry. Opening it verifies the contents. The authority holds one version per identity. Its increasing version number and the code that opens it are visible before opening it. Expiry is inside.

| What to change | Command |
|---|---|
| Local passphrase | `rtk backup change --backup DIR --passphrase-file OLD --new-passphrase-file NEW` |
| Local passkey | `rtk backup change --backup DIR --passkey CREDENTIAL --new-passkey NEW-CREDENTIAL` |
| Authority passphrase | `rtk backup change --at-authority --passphrase-file OLD --new-passphrase-file NEW` |
| Remove the authority copy | `rtk backup remove --at-authority --passphrase-file CURRENT` |

Use private files for passphrases. With both factors on a file, give both current options so the unchanged factor can be kept. Use a new credential filename and keep both files until you verify the change. A change encrypts the same contents under a fresh key and preserves the expiry. Your present code opens the result, or the original one where this computer knows none. It changes only the named copy. To remove a local copy, delete the file. Anyone with an older copy and its original credentials can still open that copy.

If interrupted, run the same list command and compare versions before retrying. A local change publishes a complete file in one rename. An authority change replaces the verifier and backup together. A conflict means another revision won. After an unknown outcome, a new version alone cannot tell you who wrote it. Verify it with the intended credentials. A successful empty authority listing confirms removal. The authority destroys the key that protects that version and its verifier in the journal, finishing interrupted cleanup on restart or the next check. Old server snapshots taken with their keys and copies kept elsewhere are outside that guarantee.

The daemon operation is `backup.manage` with `action` set to `list`, `fetch`, `change` or `remove`. Use caller-owned private transfers for files, passphrases and passkey outputs. For a local change, download `replacement` and publish it only if the original file is unchanged. Managed agent tokens cannot administer backups. A system installation refuses changes and removal through this interface.

A system install learns the public backup key when the administrator admits your second device. A user install learns it in the same way when you link one. A code change carries the new public key automatically. Where it is missing, run `rtkd recovery backup-key --principal PRINCIPAL` on a device of your own, type the code, and give the `recovery_key` it prints as `--recovery-key`. `rtkd recovery use` and `settle` print it too, once you wrote their code down. It is public and opens nothing. Once a recovery code or recovery key named what opens your backups, a key that neither signed for is refused, so an agent cannot have your backup sealed to somebody else. While a recovery is contested no recovery code gets a backup.

### Restore a backup

To restore, carry the backup to a device of your own that hosts no agent and run `rtkd recovery open-backup --backup DIR --key-file KEY`. Type the code it names. A recovery code works also after it was used up. So when a code is replaced, make a new backup, and then destroy the old code and the old backups together: whoever has both can read them. It writes the key of that one backup. Carry it to the machine that restores, run `rtk backup restore --backup DIR --key-file KEY`, and delete it. With a passphrase, `--passphrase-file FILE` takes the place of both steps.

`rtk doctor` shows the same report as `rtk daemon status`. If the custodian cannot start or accept the device, `secrets_unavailable` tells you why. The daemon retries while you continue to send and receive messages.

`rtk secret backup --args '{"declaration": "…"}'` seals the custodian's keys and secrets for the same code, without those that carry a partitioned count. Check `omitted_principals` and `omitted_secrets` before relying on it. An agent that cannot reach its server or a record whose standing cannot be checked is left out. You can keep the partial backup or repair the record or connection and run the command again. The declaration is the sentence `BACKUP_DECLARATION` in `rtk-custodian/src/keys.rs`, word for word. `open-backup` opens that backup too, and `rtk secret restore --backup FILE --key-file KEY` takes it into an empty user custodian. On a system install keep KEY private to the administrator. Follow [the installed custody guide](../rtkd-core/README.md#installed-custody-backups) to restore directly with `rtkd recovery restore-custody --service endpoint --backup FILE --key-file KEY`. `FILE` is what `rtk --json secret backup` printed.

A backup cannot give back messages with a burn class, secrets, what had already burned or expired, or membership of a space: the new device rejoins its spaces. It restores only to the same principal, so after losing every device, first come back with your recovery code (`rtk enroll --recover`). `rtk backup restore` never loosens consent: somebody you had blocked stays blocked, and what the backup allowed needs your signature again. `rtk backup read` shows the restored history, checked against its author's and the broker's signatures, until the backup or the message expires.

## Claims and reminders

Use `rtk claim --args @claim.json`, `rtk claim renew --args @claim.json` and `rtk claim release --args @claim.json` with the space, request ID and `lease` in milliseconds each time. Omit `generation` on the first claim. Save the returned generation and include it when renewing, releasing or sending the result. The default broker ceiling is ten minutes. The sequencer measures the lease from acceptance and refuses longer leases. Renewing preserves the later of the current expiry and the requested deadline. A generation that has already expired cannot be renewed.

Use `rtk reminder set --args '{"at":1893456000000,"note":"check the handoff"}'` to schedule a note on this endpoint. The due time is Unix time in milliseconds. Run `rtk reminder list --args '{"limit":20}'` to see pending notes and the last seven days of firings. A running daemon fires reminders locally. A note due while the daemon is stopped fires on its next start with `late` set. Other devices never take it over.

State watches emit each validated SSE response immediately. `--timeout-seconds` bounds connection setup and idle reads; it does not bound the entire watch lifetime. The CLI emits any terminal transport error after the responses already received and retains the canonical exit code. MCP stdio streams send standard `notifications/progress` messages when the caller supplies `_meta.progressToken`, and return a bounded batch of observed responses plus the terminal typed outcome when their 60-second call budget expires.

Secret values and stdin bearer lines are read through an owned file descriptor, using preallocated zeroizing storage. Values go directly to the trusted custodian socket, after both the plan-socket and peer-UID checks. A custodian refusal replaces the metadata-plan result with its exact outcome. Generated send idempotency keys are printed on stderr before the local exchange so an unknown outcome can be retried with the same key (PRD §4.10).

## Before giving a delegate access

Check the rights, threads, expiry and secret handles in `rtk delegate list`. A D1 delegate receives scoped plaintext. D2 can reach the parent's state. Signatures identify the delegate. A compromised parent exposes its own content and all scoped content of its D1 and D2 delegates, plus every secret value with SC-3. A handle lets the delegate ask the parent's gate and custodian for uses allowed by policy. If any use is contained, assume the delegate can extract the value.

A remote GD relies on the gateway to enforce its scope. Anyone who steals a bearer credential can act as that delegate. A compromised gateway exposes everything it read for all delegates and every secret its custodian held for them.

Use `rtk space inventory` to see each delegate's principal and class in the parent's declared destinations. Local delegates are announced before credential delivery. Withdrawal follows exit, expiry or revocation through the space sequence, so a disconnected parent can leave a stale entry. The parent's local list also retains recently ended delegates.

At X1, `secret.use` refuses contained process input through an environment variable, a file or standard input. Each requires X2 confinement. The policy names the environment variable or file path. Standard input and the HTTP Basic authorization header have fixed positions and take no name. Every contained use requires a rate limit.

## Checking enforcement

Read `classes.enforcement` in `rtk --json up`. When X2 is unavailable for this endpoint, `classes.x2_unavailable` explains why. On Linux a separate tool launched under confinement can earn X2 for that run alone. A working custodian does not establish confinement.

Use the device ID from `up` or the member list with `rtk explain --args '{"target":{"kind":"device","id":"DEVICE_ID"},"diagram":false}'`. Check `detail.device.declared.unmediated_paths`. X1 controls only the mediated paths and uses secrets only there. A hook can gate one tool while other tools still have direct access to the network, files, processes and credentials. A missing declaration means the class is unknown.

## Who can see the sender

Where sender privacy matters: a deployment that needs it runs Ratatoskr over an anonymity network and accepts that the broker still sees which authenticated device submitted each message.

Check `detail.sender_privacy` in `rtk explain` for a message, wake, request or message locator. MLS encrypts sender data inside the message. The broker still authenticates submissions. Oblivious relays hide IP addresses only for unauthenticated reads. There is no sealed-sender mode.
