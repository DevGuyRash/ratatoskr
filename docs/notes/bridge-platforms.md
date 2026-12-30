# What bridges rely on at the platforms (for `rtk-bridges` and `rtk-custodian`)

Each line names the public page and the day it was read. What a page does not say is marked, so that nobody takes it for documented.

| Point | What the code does with it | Source |
|---|---|---|
| GitHub answers `GET /repos/{owner}/{repo}` with a required boolean `private` | Before a post, a bridge reads it and holds back while the repository is public (PRD §25 E3) | [Repositories](https://docs.github.com/en/rest/repos/repos#get-a-repository), 30 Dec 2026 |
| That read needs the repository permission "Metadata" at `read` | The minted token asks for `metadata` wherever the installation has it. Whether a token narrowed to other permissions keeps it is **not documented**. Without it the read fails, and nothing is posted | [Permissions required for GitHub Apps](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps), [Create an installation access token](https://docs.github.com/en/rest/apps/apps), 30 Dec 2026 |
| A server names `IDLE` among its capabilities, and `DONE` ends it | The custodian waits with it for 5 seconds at a time, and only where the server named it | [RFC 2177](https://www.rfc-editor.org/rfc/rfc2177.txt), 30 Dec 2026 |
| A mailbox has a UIDVALIDITY, by which a change of its UIDs can be seen | On a change the mailbox is read from its start, and mail already taken is known by its content. The section **does not say** what a client has to do | [RFC 9051 §2.3.1.1](https://www.rfc-editor.org/rfc/rfc9051.txt), 30 Dec 2026 |
| Slack: `thread_ts` names a thread by its first message's `ts`. On that message both are equal, on an answer they differ | An answer goes into the space's thread for it. The first message stays in the main thread | [Retrieving messages](https://docs.slack.dev/messaging/retrieving-messages), 30 Dec 2026 |
| Slack: `chat.postMessage` takes the first message's `ts` as `thread_ts`, never an answer's. `reply_broadcast` is false by default | What is said in such a thread of the space is posted into Slack's | [chat.postMessage](https://docs.slack.dev/reference/methods/chat.postMessage), 30 Dec 2026 |
| Slack: `files.completeUploadExternal` takes `thread_ts` too, with one channel | The files of such a message go into the same thread | [files.completeUploadExternal](https://docs.slack.dev/reference/methods/files.completeUploadExternal), 30 Dec 2026 |
