# What is made from a message, and what ends it

Requirements: PRD §8.5 (burns), §8.8 (derivatives), §8.10 (what a burn cannot reach), §6.6, §6.7, §6.10. Whoever adds something that holds a message's words, or says what they were, adds a row here and the code that ends it. A row without an end is how something burned comes back.

## At an endpoint

`rtk-sdk/src/burn.rs::derived` runs in the transaction that burns the copy, and `burn::remaining` is the inventory that a burn is checked against. `derivation::burn_sources` follows copies into other messages, also in other spaces.

| Made from the message | Where | Ended by |
|---|---|---|
| Its text, ciphertext, attachment cache and search words | message record, `attachment`, `search` | the burn, directly |
| Archive entry, restored backup, reinitialized history | `archive`, `backup`, `reinitialize` | the burn, directly |
| Thread title, register value, notice, request arguments and keys, mentions, reactions | `burn.rs` | the burn, directly |
| Inbox entry, view parts, the replied-to flag | `dispatch::burn_entry` | the burn, directly |
| Quote in a reply, sent or waiting | the reply's body | the burn removes the excerpt; the reply's own limits are at least those of what it quotes |
| Edit | a message of its own | its own limits, which are those of the version it replaces. A burn of one version does not burn the others: `rtk burn` ends the version it names |
| Summary | a sealed control | `burn_sources`, by its lineage; a draft fails |
| Cross-post, fork | a message in another space | `burn_sources`, by its statement; a draft fails; the copy also inherits the limits |
| Statement of a copy (its source, a digest of its words) | `projection-manifest` | the burn of the copy |
| Note about the source of a copy in a transparent space | a sealed control | `burn_sources` of the copy; a waiting note fails; one that arrives after the burn is refused. It is queued only once the copy is sequenced, and inherits the copy's limits |
| Source of a copy that is not sent yet | `copy-provenance` | the end of the draft, sent or not |
| Message shared again with a newcomer | `reshare` | `burn_sources`; the copy inherits the limits, and burns with what it quotes |
| Link snapshot | the broker's link store | a signed invalidation that the link's endpoint sends (`links.rs`, cause `burn`) |
| Report preserved for a moderator | a packet only the moderator opens | meant to outlive the burn (§9.4) |

## At the broker

| Made from the message | Where | Ended by |
|---|---|---|
| Its record, readable in a transparent space | the space's log | `burn_ciphertext`, in the transaction that applies the burn |
| Its place, its standing and reactions, its rank, its place among the recent posts | `posts.rs` registers | `posts::burned`, in the same transaction |
| Search answers and feeds | not stored: made from the log for each question | nothing to end |
| A quote in a clear reply | the reply's signed body | nothing: the broker cannot change what was signed. A reader who is no member gets only the reply's own words |
| A version an edit replaced | the log | its own burn. Search, ranking and feed never show it again, also when the newest version burns |

What somebody already fetched, from a feed or a search, is out of reach (§8.10).
