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
| Archive entry, restored backup, reinitialized history | `archive`, `backup`, `reinitialize` | the burn, directly |
| Thread title, register value, notice, request arguments and keys, mentions, reactions | `burn.rs` | the burn, directly |
| Inbox entry, view parts, the replied-to flag | `dispatch::burn_entry` | the burn, directly |
| Quote in a reply, sent or waiting | the reply's body | the burn removes the excerpt; the reply's own limits are at least those of what it quotes. A request closure redacts the excerpt through its target’s burn, without making the conversation a child of the request (§6.7) |
| Edit | a message of its own | its own limits, which are those of the version it replaces. A burn of one version does not burn the others: `rtk burn` ends the version it names |
| Summary | a sealed control | `burn_sources`, by its lineage; a draft fails |
| Cross-post, fork | a message in another space | `burn_sources`, by its statement; a draft fails; the copy also inherits the limits. A signed source confirmation lets a destination reader relay deletion under the original projection header. See below |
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
| Ciphertext of its attachments, also of those a cross-post sealed anew | the blob store | not the burn's transaction: for a rekeyed projection, any destination member can supply the signed file list after a global burn. Otherwise the device that uploaded it asks for the deletion once the message burned (`attachment.rs::flush_blob_deletions`). Until then a member can still fetch the ciphertext, whose key went with the message. Without a connected authorized member the ciphertext stays |
| Its place, its standing and reactions, its rank, its place among the recent posts | `posts.rs` registers | `posts::burned`, in the same transaction |
| Search answers and feeds | not stored: made from the log for each question | nothing to end |
| A quote in a clear reply | the reply's signed body | nothing: the broker cannot change what was signed. A reader who is no member gets only the reply's own words |
| A version an edit replaced | the log | its own burn. Search, ranking and feed never show it again, also when the newest version burns |

What somebody already fetched, from a feed or a search, is out of reach (§8.10).

## Conditional deletion of projections (§8.5, §8.8)

For each copy the projector chooses two independent random values. Both travel in the sealed manifest or the sealed provenance note of a transparent copy. The first salts the ordered list of original message references. The second hides the commitment to this selection and the source sequencer key. The grant also binds the destination space, sending device, request ID and send idempotency key. The signature covers the destination header and content commitment. A destination reader keeps the routing references after a local deletion. On reconnect and during ordinary maintenance it can ask the source sequencer whether at least one exact reference has a global burn in the authority journal. An unknown reference and an unburned reference give the same negative answer. A local deletion creates no journal entry. The source signs the salted selection, result, sequencer key and the time it began checking. Neither the question nor the answer names the copy. Only a positive answer authorizes a burn. A negative answer permits further disclosure for at most the burn synchronization window from that check. No answer, a stale answer or an unverified signer cannot renew this window. The SDK checks this separately from the destination feed for excerpts, gateway and external exports, bridge posts and notices. It checks up to 32 copies per round, starting with those never checked and then the oldest attempts more than one third of a window old. At most eight questions are in flight. Checks, deletion retries and file cleanup each have one second of network time per round. A signed positive answer blocks disclosure and stays queued through a destination refusal or restart. A delayed check can therefore stop sharing but cannot extend a deadline. The destination sequencer and readers verify the opening, signer, signature and copy binding. The usual journal, delivery fence and floor still apply. The projection author and destination moderators can also relay a burn they verified directly.

The destination already receives the selection in the sealed manifest or provenance note. Its broker and burn-feed readers learn the source sequencer's public key, a salted selection digest, the fact that at least one original burned globally, the time of the check and the time the copy burned. The confirmation omits source references, authors, reasons, trigger and text. The source service sees the checking session, original references and selection salt. Even a host serving both spaces lacks the second opening until deletion. A host serving both spaces can link the copy to its original by timing the first question, especially when there is little other traffic. Each reader waits a random 5 to 60 seconds before asking. Local display does not wait for this check. Further disclosure requires a fresh answer. The delay reduces synchronized questions but cannot prevent correlation. The burn opens the grant, so a host that saw the question can then link it to the copy. Possession of an exact reference including its header digest permits checking its burn status. The confirmation is an assertion by the source sequencer, not evidence of physical erasure. This construction is unreviewed.

A file deletion opens the copy's separate salted commitment to its ordered list of destination ciphertext hashes. The destination broker learns which blobs accompanied this copy. It checks the header against the committed global burn and deletes only uploads of the signing device. There is no original blob reference or key in that opening.

A replacement source sequencer cannot prove its appointment to a destination reader using its own signature. The original projector can verify the change from the source policy and roster and confirm the burn through a signed request for the exact copy. If the projector never returns, the copy can remain. A failed check is reported separately and leaves the previous answer valid until its original expiry. A pending deletion means a burn is known and the destination has yet to confirm it.
