# Member adapters

This crate implements the adapter mechanisms of tiers B to F around the endpoint's protocol pipeline. `rtkd-core/src/agent` drives them, and the [CLI guide](../rtk-cli/README.md#waking-a-local-agent) says how an operator sets them up. A `DispatchableMessage` carries the pipeline's signature, admission, header-honesty and dispatch-gate evidence. The SDK owns the durable inbox, the open run, retries and signed receipts; writing a file or terminal does not prove agent acknowledgment.

| Owned row | Implemented mechanism |
|---|---|
| WAK-11.6-INBOX-FILEDROP | Dispatchable-message input, handle-only secret rendering, sidecar-owned Unix directory, bounded atomic JSON files. A separate agent UID and a readable agent group are required for write isolation, and `adapter.status` says so. |
| WAK-11.7-ACTIVATION | `Activation` can be built only from wake evidence addressed to the agent. It starts a keeper process with the command, its limits and the briefing. The keeper runs the command once, ends it at its limit or with the daemon, and leaves a record (`lock`, `started`, `agent`, `exit`) from which a later daemon learns how the run ended. |
| ADP-17.1-PROFILE | Independent fields supplied by the runtime classifier. No inferred SC/X classes or A1 classification authority. The member-status command is owned by the surface crates. |
| ADP-17.1-TIER-B | `hooks` installs, inspects and removes one handler, `rtk inbox hook`, for `SessionStart`, `UserPromptSubmit` and `Stop` in Claude Code's and Codex's own settings. Neighbors, key order, indentation, file mode and symlinks survive; a conflict or a file that does not parse is refused without a write. At `Stop` a briefing makes the agent go on, so only a wake gets one. |
| ADP-17.1-TIER-C | Public construction verifies a threshold-signed listing and its inclusion in a fresh witnessed release log through `rtk-kt`. The runtime uses a fixed emulator screen, pinned argv/locale, paste-mode and quiescence checks. |
| ADP-17.1-TIER-D | As WAK-11.7-ACTIVATION. The daemon supplies the confinement (X2) and the bound on concurrent runs. An unconfined agent is X0. |
| ADP-17.1-TIER-E | Bundled `SKILL.md` with an idempotent installer. MCP schemas are owned by `rtk-api`/`rtk-mcp`. The instruction text has not been evaluated in model trials. |
| ADP-17.1-TIER-F | One readable JSON file for each message. The receipt is `dispatch-attempted` through tier F; only the agent's acknowledgment produces `acknowledged-by-agent`. |
| SEC-24-T13-TIER-C-PTY | Public-interface fake-TUI tests cover real redraws, partial input, permission/confirmation prompts, update banners, streaming, prompt imitation, disabled paste, stale screens, terminal controls and split UTF-8. No live-harness support is claimed. |
| DEC-E2-TIERC-LISTING | Distinct external release pins and threshold, future-date rejection, canonical absolute artifact path and streaming digest. The public wrapper also requires `rtk-kt` release-log inclusion evidence; no record enables it without that proof. |

The fake-TUI integration tests use the public constructor with test release signers and independently declared witnesses, then exercise real PTY input and output. They are not evidence of a live Claude/Codex harness pass. Release tooling sets `TestedListing::envelope_digest` to `TierCListing::release_envelope_digest()`, binding all adapter fields (including version, argv and whole-screen pattern) to the logged record. The caller supplies the pinned release signer set, witness policy, log key/origin, time and staleness bound. Invalid, unlogged or stale evidence never enables the wrapper. The exact argv replaces the previous unbound authentication/configuration labels; real harness-specific configuration envelopes still need release qualification. Digest checking and path-based spawn retain a replacement race, so the executable and its ancestors must be protected from writes by the agent. PTY I/O is nonblocking and bounded; its direct child is killed/reaped on drop without joining a reader held open by descendants.

For file drop, provision a directory owned by the sidecar with mode 0750 and the agent's read group; newly written files are assigned that directory's group before publication. Files are created 0600 and published 0440. Ancestors must be trusted and not group/other writable, except a root-owned sticky temporary directory. The sidecar creates new private directories as 0700. Same-UID processes and privileged users can change these permissions; this construction does not isolate them. Non-Unix file-drop setup returns `capability-absent`. Files are limited to 1 MiB per frame, 256 directory entries and 64 MiB in total; a full queue returns `overloaded` and leaves the message in the endpoint's durable inbox. `FileDrop::remove` retires an acknowledged/expired/burned local copy and its flag presentation under the writer lock, with directory sync. Writers reclaim crash-orphaned `.rtk-drop-*` temporary files while holding that lock.

`briefing` renders what an agent is given on activation or at a hook. The sidecar's own lines are the type `Own`, made of literals and typed facts alone; what anybody else wrote is `Theirs`, which is always quoted with `|`. Terminal controls are removed. Every part shares one limit, room for the names of the wakes is kept, and anything left out is counted. What an agent prints is discarded, because it can repeat sealed content.

Validation must include `--all-features` (or `--features pty`) to exercise the PTY runtime. The non-PTY build omits its clock and terminal dependencies. Both configurations are checked; the PTY feature is intentionally optional under the architecture contract.

# Lifecycle-hook contract notes

Checked on 2026-12-23 against the [Claude Code hooks reference](https://code.claude.com/docs/en/hooks) (CLI 2.1.354) and the [Codex hooks reference](https://developers.openai.com/codex/hooks) (CLI 0.179.0). Both read the same handler shape and accept `hookSpecificOutput.additionalContext` at `SessionStart` and `UserPromptSubmit`, and `{"decision": "block", "reason": …}` at `Stop`. Four points decide the design:

- An exit status of 2 blocks the user's prompt, so `rtk inbox hook` returns only 0 or 1.
- `stop_hook_active` marks a turn that a stop hook already continued. No briefing is given then.
- Codex treats the `Stop` reason as a new user prompt, and runs a new or changed hook only after the user reviews it with `/hooks`.
- Claude Code replaces hook output over 10,000 characters with a preview, and Codex cuts it at about 2,500 tokens. A hook's briefing stays under 8 KiB.

Whether the live harnesses act on a briefing as intended has not been tried with a model.
