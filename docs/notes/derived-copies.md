# What is made from a message, and what ends it

Requirements: PRD §8.5 (burns), §8.8 (derivatives), §8.10 (what a burn cannot reach), §6.6, §6.7, §6.10. Whoever adds something that holds a message's words, or says what they were, adds a row here and the code that ends it. A row without an end is how something burned comes back.

## At an endpoint

`rtk-sdk/src/burn.rs::derived` runs in the transaction that burns the copy, and `burn::remaining` is the inventory that a burn is checked against. `derivation::burn_sources` follows copies into other messages, also in other spaces.

| Made from the message | Where | Ended by |
|---|---|---|
| Its text, ciphertext, attachment cache and search words | message record, `attachment`, `search` | the burn, directly |
| A file the daemon writes for an agent of wake tier F | `agent/file_drop.rs`, the agent's directory | the next pass, which every change starts and at least each tick: a burned message leaves the unread index, and a file without an unread message is removed. A message with limited views is never written. What the agent copied from the file is out of reach |
| Webhook delivery that waits or failed | `rtkd-core/src/webhooks.rs`, its request in the member's solo space | `tidy`, which asks for the newest burns before every round, whatever state the job is in. A burned one is dropped with its request; one that may have been sent ends as unknown. What the sink received is out of reach, and it is told when to delete it. Another device of the member keeps its copy of the request (`docs/FOLLOWUPS.md`) |
| Post that a bridge made on a platform | the platform, and the bridge's record of the post | `mirror.rs::delete_burned` asks the platform to delete it and burns the request that carried the words. Advisory: the platform may refuse, and one that takes nothing back keeps it. GitHub keeps a file in the history and Microsoft Teams keeps files; the member is told so (`files_after_burn`) |
| File that a bridge holds for a provider to fetch | `rtk-bridges/src/media.rs` | `sweep_media` in each round. Nothing is served for a burned message, nor while the bridge cannot learn what burned |
| Archive entry, restored backup, reinitialized history | `archive`, `backup`, `reinitialize` | the burn, directly. No archive holds a control, and so none holds a summary (`docs/FOLLOWUPS.md`) |
| Thread title, register value, notice, request arguments and keys, mentions, reactions | `burn.rs` | the burn, directly |
| Inbox entry, view parts, the replied-to flag | `dispatch::burn_entry` | the burn, directly |
| Quote in a reply, sent or waiting | the reply's body, and in a transparent space the frame it travelled in | the burn removes the excerpt, and a clear frame as a whole (`burn::redact`), so that a history file carries only the reply's header; a file that was prepared before the burn is not handed over (`publish_bundles`); the reply's own limits are at least those of what it quotes. A request closure redacts the excerpt through its target’s burn, without making the conversation a child of the request (§6.7) |
| Edit | a message of its own | its own limits, which are those of the version it replaces. A burn of one version does not burn the others: `rtk burn` ends the version it names |
| Text that names the messages it was made from (`send_derived`), waiting | the outbox | `burn_sources`, for a burn for everybody. It loses its words and is not handed to a transport again, whether or not one had it. While such a burn is ahead of the log, the text waits, and what was written after it and does not depend on it goes ahead (`outbox::pass_hidden`), up to a control that closes or leaves the space. If an earlier copy may have been sequenced, its status is `outcome-unknown` until the log settles it; a request, a result or an edit keeps its words that long, because this device needs them to follow it. If the copy was sequenced, the sender's record says so, without the words. A quoting reply that nobody was given is sealed again without the excerpt. One that was sequenced with it is marked in the sender's record like any other reply whose target burned (`lost_quote`) |
| The same, sent | a message of its own | its own limits, which are at least those of its sources |
| Summary | a sealed control | `burn_sources`, by its lineage; a draft fails |
| Cross-post, fork | a message in another space | `burn_sources`, by its statement; a draft fails; the copy also inherits the limits. After verifying a global source burn, a device of the poster or a member with the destination burn right asks for the burn of the copy in its own space (`burn_elsewhere`, `burn_copies`), which also reaches members who are not in the source's space, and the broker. If no such device ever comes back, the copy lasts until its own limits or until somebody burns it. If the poster learns only after its device dropped the draft that the copy was sequenced, its record names the sources without the words, so that the burn of the copy is asked for all the same (`copy_without_words`) |
| Statement of a copy (its source, a digest of its words) | `projection-manifest` | the burn of the copy |
| Note about the source of a copy in a transparent space | a sealed control | `burn_sources` of the copy; a waiting note fails; one that arrives after the burn is refused. It is queued only once the copy is sequenced, and inherits the copy's limits. A member who joined between the copy and the note holds the note without the copy: an explicit burn of the copy leaves it there, and only its own limits end it |
| Source of a copy that is not sent yet | `copy-provenance` | the end of the draft, sent or not |
| Message shared again with a newcomer | `reshare` | `burn_sources`; the copy inherits the limits, and burns with what it quotes |
| Link snapshot | the broker's link store | a signed invalidation that the link's endpoint sends (`links.rs`, cause `burn`) |
| Report preserved for a moderator | a packet only the moderator opens | meant to outlive the burn (§9.4) |

## At the broker

| Made from the message | Where | Ended by |
|---|---|---|
| Its record, readable in a transparent space | the space's log | `burn_ciphertext`, in the transaction that applies the burn |
| Ciphertext of its attachments, also of those a cross-post sealed anew | the blob store | not the burn's transaction: the device that uploaded it asks for the deletion once the message burned (`attachment.rs::flush_blob_deletions`). The broker cannot tell which message it belongs to. Until then a member can still fetch the ciphertext, whose key went with the message. If that device never comes back, it stays |
| Its place, its standing and reactions, its rank, its place among the recent posts | `posts.rs` registers | `posts::burned`, in the same transaction |
| Search answers and feeds | not stored: made from the log for each question | nothing to end |
| A quote in a clear reply | the reply's signed body | nothing: the broker cannot change what was signed. A reader who is no member gets only the reply's own words |
| A version an edit replaced | the log | its own burn. Search, ranking and feed never show it again, also when the newest version burns |

What somebody already fetched, from a feed or a search, is out of reach (§8.10).
