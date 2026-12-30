# Transparent spaces

Owner: `crates/rtk-sdk/src/transparent.rs` at the endpoint, `crates/rtk-broker/src/posts.rs` at the broker, `crates/rtk-proto/src/clear.rs` for the wire form. Requirements: PRD §6.2 (two axes), §3.4, §3.5 and §3.7 (labels, exposure), §6.6 (cross-posts), §6.9 (reactions), §6.10 and §13.1 (search, moderation), §6.15 (`forum`, `announce`), §17.5 (feeds). Evidence status: `unreviewed` (§22.3); the clear form is a protocol Ratatoskr designs.

A transparent space is one its host can read. Everything else a member relies on stays: who is in the space, who wrote a message, that nobody changed it, and the order in which things were said.

## What the group is for

A transparent space is an MLS group like any other. Admission, join-consent, removal, epochs, key rotation, the newcomer handoff and the order of commits are the same code with the same checks. The group also encrypts what the host has no business reading: messages of kind `control` and `checkpoint`, which carry the space's state and keys (the locator key among them), and `secret`, which carries an envelope and its policy.

Register writes (`state`) also stay sealed, even in a listed forum. The broker sees the kind and sequence, but cannot read the register name, value or condition or include them in a public feed. The specific confidentiality rule in §6.13 applies in every room.

Every other kind travels in the clear. The kind is in the signed public header, so the sender, the broker and every member decide the form alike (`rtk_proto::travels_clear`).

## Which kind of space this is

The answer is in the GroupContext, as the required capability `space.transparent`. Every member computes its keys with the same GroupContext or is not in the group. It is set when the group is created, and `rtk-mls` refuses a commit that adds or removes it, whoever sends it. A locked space (direct, solo, bridged pair) never has it.

The signed space policy, which people are shown, has to say the same. An invitation, a handed-over state or a policy change in which the two disagree is refused with `header-mismatch`. What the broker says about the space is never asked. A build that does not know the capability refuses to join.

One rule says which form a message has: the group and the header's kind. `transparent::travels` applies it wherever the endpoint sends, takes or shows a message, and `SpacePolicy::reads` wherever the broker takes one in or reads it. Neither looks at the content to find out. The clear form starts with a prefix that no MLS message has, so content in the wrong form does not parse and is refused.

One function puts content in the clear, `transparent::frame`, and it does so only where the live GroupContext says so. The form is read once more, by the same rule, before anything leaves the endpoint.

"Sealed to transparent" is therefore never a change to a space. It is a new space and a cross-post or a fork into it, which is a declassification (§6.6).

## How a clear message is authenticated

MLS framing gives a sealed message its sender, group and epoch, and protection against change and replay. A clear message gets the same from two signatures of the sending device:

- The header, as in every space. It commits to the body through the franking commitment and to the sender's previous message through `prev_link`.
- A `ClearFrame` over the space, the MLS epoch and the header's digest, under its own domain tag.

A member takes the message when the sender's device holds a leaf in the group at this epoch, both signatures verify under that leaf's key, the epoch is the current one, the body opens the commitment, the body's kind and size are the header's, and it has not taken the same header in this epoch before. The broker makes the same checks, apart from the last, before it sequences.

A commit that overtakes a message makes its frame stale. The endpoint frames it again under the same signed header, as it does with a stale ciphertext.

## What the broker does with posts

- **Search** (`rtk space search`). Anyone may search a Listed transparent space from the position where it became Listed. A member may search any transparent space from the position it joined at, or from there if that is earlier. Everyone else is told what they would be told about a space that does not exist. The broker reads the query. An endpoint never sends it a query about a space it knows to be sealed, whether as a member or from an invitation in its airlock.
- **Ranking.** The PRD leaves the formula open. A post ranks by the number of principals other than its author whose latest reaction to it is anything but `disagree`, and among equals the newer comes first. So nobody lifts their own post, what people reject is not lifted by it, and the count still shows both. A reaction of somebody who left the space still counts: it was given by a member. Counts and ranking are shown for Listed spaces only.
- **Feeds.** `GET /v1/feeds/<space>.atom` and `.json` for a Listed transparent space, newest first. The broker keeps the positions of the newest public posts at hand and reads those. Only when so many of them burned or were hidden that a feed would be short does it look for older ones, within a fixed number of positions and bytes.
- **Edits** take the place of the version before them for good. A replaced version is history (§6.10): it is not shown again when the newest one burns.
- **Names.** The signed form of a message names the members it wakes and mentions, and holds what it quotes, which may be older than the space's listing or have burned since. A reader who is no member gets the words of such a post alone, on the broker's word. The feed never carries more than words.
- Messages addressed to some members are shown to those members only, and messages that burn when they are read are not listed at all.

An endpoint checks that every post a search returns is what its signed header says, and names the author only when the device's signatures verify under a key it authenticated. Without an author, who wrote the post and that it says this are the broker's word. What the broker leaves out and how it counts reactions always are.

## Becoming public

Listing a transparent space makes public what is said in it from then on, and nothing from before: that was said to the members and the host, and stays with them. The broker records the position at which the space's policy becomes Listed. A space that is unlisted and listed again is public from the later position. A space created as Listed is public from its first post. Its card, and with it anyone's access, comes a little later, once it can carry an admission key. Until then the broker's policy says `awaiting_card`, which also keeps the position while an admission key is being replaced.

A message that its author wrote before somebody else listed the space, and that had not been sent by then, waits in the author's outbox. Every member that did not list the space itself decides before it sends there again, in the ceremony that a grown membership has (§4.3): it says that the space became public, and either sends what waits or withdraws it. A "no" stands: nothing they write there leaves until they confirm after all, or the space is public no more. What an agent wrote before is refused. Its first message after that is refused once as well, with the reason, and the next one goes. Whoever joins a space that became public after its invitation was made, or returns to one that became public meanwhile, is treated the same way, and so is an agent that joins a public space.

Whoever lists a transparent space reads what becomes public first: `rtk space update` and `rtk directory list` refuse the step, say so, and take it with `goes_public`. From then on the label of the space tells every member that anyone can read it.

## Copies from other spaces

A cross-post or fork into a transparent space is a declassification (§6.6). In the open the copy is its words and attachments, and says that it is a copy, but not of what: neither the space and messages it came from nor who is in the space it is in. The signed statement with all of that goes to the members in a control, which stays sealed. They check it as they check the statement of a copy in a sealed space, and that without its source it is the one in the copy. This note is sent once the copy is sequenced, so there is none about a copy that never was. It has the copy's limits, burns with it, and is refused once the copy has burned.

A `secret`, a `control` or a `checkpoint` is never copied into any space, except a summary, which is prose.

## Moderation

Two different things, by two different parties:

- A member with `burn` (a moderator role, or the administrator) removes a post everywhere with `rtk burn`. Each endpoint checks the authorization in the tombstone (§8.6). An author burns its own posts the same way.
- A principal the operator lists under `moderators` in the broker's `[operator]` section hides a post from the broker's search and feed with `rtk message moderate`, and can show it again. Members keep what they hold: §8.6 gives the operator no authorization to burn on their devices.

## Who is told

The label is *"The host and its moderators can read this space."* from the first epoch. A person who joins, by invitation or by request, confirms a ceremony that says so first, even where a standing consent would have admitted the invitation. An agent joins only where its operator's consent allows it. Every message read from such a space is marked `host_readable`, and the frame around a message injected into an agent says so too.

## Limits

- The broker can withhold posts and hold them back until the epoch ends, as in a sealed space. The sender chains and the comparisons of §7.7 show it.
- A summary travels as a control and stays sealed, so the broker neither finds nor feeds it.
- A request to do something travels in the clear like prose, with the random key its journal commitments and external idempotency key come from. The host can therefore open those commitments, whose arguments it has read anyway.
- The feed names devices, not people.
