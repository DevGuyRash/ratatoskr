# Join links, enrollment links and the guest

Owners: `crates/rtk-links` (ticket box, reservation, the admission rule), `crates/rtk-sdk/src/join_link.rs` (state) and `link_join.rs` (flow), `crates/rtk-broker/src/links/tickets.rs` (redemption). Requirements: PRD §13.5, §13.6, §13.8, §3.4 path 2, §3.5, §4.2, §4.3, §6.11. Evidence status: `unreviewed` (§22.3).

## What a guest may do

A guest reads every thread from the join epoch on, because it is a member of the MLS group, and sends `text` in the threads its link names. It has nothing else: no other content kind, no reaction, no thread of its own, no request, no wake, no call, and no right of §13.5's ceiling. What its endpoint says for itself stays open to it, by a list that names each control: its identity and consents, its declarations, comparisons, receipts, and that it leaves. It burns its own messages by authorship.

The guest role is a ceiling, not a starting point. A named role, a grant, an authority snapshot, a capability token or a second device of a guest adds nothing while it is one. To make a guest a member, somebody who holds `invite` removes it and invites it, and it consents again.

## How the members agree on it

The space's sequenced state (`SpacePolicy::join_links`, in the anchor digest and in every newcomer's handoff) holds three things:

- **Open links.** The creator's `Signed<Declaration>`, sent as a state control. Every member applies it if the creator may use `invite` and `link:create:L1` or `L2` at the sequenced time, the space is not locked, the names and bounds fit, and, where the policy demands host-confidential, the link requires approval. A link into a projection comes with the signed manifest, so every member checks the digest the declaration names against the document.
- **Guests.** Who came by a link: the link, its creator, whether they compared codes, and the threads. The Add commit writes it and nothing else does.
- **Closed links.** The ID of every link that was used up, revoked or lost its creator, until it would have expired. None opens again.

So who is a guest, and in which threads, follows from the declaration, the redemption in the admission data and the order of the log. An open link carries its creator's signature into every handoff. That a member is a guest is derived, like the table of members, and a second holder confirms it to a newcomer.

`SpacePolicy::rights_at` answers for a guest from this alone: `read`. It does not answer `send`, because its callers ask about the whole space, so every check nobody thought about refuses a guest. The one question that knows a thread and a kind, `posts`, answers yes for `text` in a named thread.

| Right | Enforced by |
|---|---|
| `send` in named threads only | the guest's endpoint (compose, and again before sealing), every member (step 4), the broker (header thread and kind) |
| Only its own controls | every member. The broker sees a control's kind and not which one it is |
| No wake | every member's wake gate and the broker's, both from the rights |
| The ceiling | every member, at each boundary that reads rights, roles, grants or tokens |
| Its word settles nothing | every member (below) |

**A guest's word.** A link without approval lets a stranger in. A second holder's word settles what a newcomer holds, and one differing word halts the space, so neither may come from whoever found a URL. A guest is no "other holder", its anchor is void, and its comparison neither verifies nor contradicts. What it brings still counts where it proves itself: two statements the sequencer signed for one position, or two irreconcilable heads the transparency log signed (§7.7). One rule decides this for controls and for views handed over in person (`verification::proves_itself`).

The broker learns the guest from its own ticket: the Add names the KeyPackage that redeemed the link, and the roster entry takes the link's threads. It does not depend on the committer saying so. For a right enforced at both places the stricter result governs.

## How many a link admits

One, unless the creator says more. §13.6 makes `once` the default for join tickets, which leaves the other mode to choose, §13.8's declaration carries `uses`, and its revocation removes "guests who joined through it". So a link admits up to 1000, one redemption each. Many people come through one link, so the bound of 64 open links in a space (16 of one creator) does not bound its guests.

A guest takes about 100 bytes of the space's state (its entry and its rights), or 350 when its link names all 16 threads. The cap of 256 KiB then holds a community of roughly 1000. An Add asks for room first, before the ticket is used up. The bound that bites earlier is the Welcome: it has to introduce the members to a guest that knows none of them (see Limits).

## The flow

1. The creator's daemon journals the intent, stores the ticket box at the broker, and sends the declaration to the space. The URL's fragment opens the box. The box holds the bearer credential, the space and the creator.
2. The redeemer fetches the box, opens it locally and `POST`s the credential with its signed redemption. The broker reserves the ticket for exactly that redemption. The same bytes again get the same answer while the reservation lasts, any others the uniform not-found (§13.4). When the broker could not look the link up in time it says `target-unavailable`.
3. The creator's daemon collects the reservation. With approve-on-redeem it proposes a ceremony. Both sides show one code: 80 bits of a digest over link, space, device key and KeyPackage. The creator confirms on a separated channel. Without approve-on-redeem the daemon goes on alone.
4. The ordinary join exchange runs: invitation, consent, then, with every check of the Add already made, the creator obtains authorization from the broker, sends the admission data and commits the Add. The broker rechecks the reservation under the space fence and journals the use with the Add. The redeemer's join-consent names the digest of the declaration and its redemption, and the admission data carries the redemption and the confirmed ceremony.
5. Every member checks the Add with one function, `rtk_links::ticket::approve_join`: the link is open in the state at the commit's sequenced time, the redemption is signed by the added device's key and names this KeyPackage, the consent names both, the committer is the link's creator, still holds `invite` and `link:create`, and its capability is not revoked, and the confirmation is there if the link or the label demands it. The broker asks the same of what it can see at the reservation and at the consumption. A failure is an invalid commit, as for every check of §4.3.

**No number of not-founds ends a redemption.** The broker answers a link that ended, a device that is barred and a link whose creator just now lacks the right alike, and as fast (§13.4). A look-up that took too long gets `target-unavailable` over a session, and the same not-found at the public URL. So whoever opens a link is told both, and that trying again is safe, with `retry_after` for a program. The broker may also have reserved the ticket at the very first try, with only its answer lost. So a redemption goes on, after two seconds at first and a minute at most, also after a restart, until it is over (`crates/rtk-sdk/src/link_refusal.rs`). Beside the ticket it asks for the exchange a reservation opens. There the broker tells that device alone that its reservation is over, however long it was away. After the third answer without the ticket the person reads that the link may be gone. `rtk request cancel` ends it, until the device accepted the invitation: from then on the creator may be admitting it. Opening the same link again while the redemption goes on is the same redemption, with the same KeyPackage and code, and tries at once.

**One deadline, and the broker counts it.** A reservation lasts a day from when the broker made it, or until the link ends if that is earlier (`tickets::PATIENCE`). Its end is in the broker's answer to the redeemer and in the task for the creator, and both stop at that time. Until the redeemer has that answer it goes on until the link's own expiry. Afterwards the place is free for anybody, unless the Add or enrollment consumed the ticket by then.

### One reservation, event by event

One reservation has a record at each of three places. The **broker** holds `tickets::Holder` and the count in `TicketState`, and it alone decides: the use is *reserved* until T, then *consumed* or *over*. The **redeemer** holds a stored flow: it *asks*, then *waits* until T, then it *accepted* the invitation, and then it is *in* or *over*. The **creator** holds who waits and a stored flow: *undecided*, *yes*, *use asked*, then *in* or *over*. *Consumed*, *in* and *over* are final.

| Event | Broker | Redeemer | Creator |
|---|---|---|---|
| Redeem | reserved until T, if the link stands, a place is free and the device is not barred. Otherwise no record, and not-found | asks → waits until T. A not-found changes nothing | undecided until T, or yes at once where the link asks for no approval |
| The same request again | reserved: the same answer with the same T. Consumed: "consumed", until the link's end. Over: not-found, and nothing changes | as before | nothing |
| The device redeems anew, with another KeyPackage | the earlier one, if reserved → over, and the new one is reserved, if a place is free. Consumed stays. From now on the new one is the latest of this device, also where it got no place | possible only when its earlier one is over | undecided, yes, use asked → over, without a bar. If the Add is unsettled, see below |
| An earlier request of the device arrives after a later one, whether the broker ever saw it or not | not-found, for good. No record, and nothing moves: the later one keeps its place. One that was consumed answers as above | nothing: its earlier one is over | hears nothing of it |
| Consume | reserved, before T, link and right stand → authorized for the Add (enrollment → consumed). Otherwise → over, and the creator hears `not-admitted` | nothing | use asked → admits it: the Add, then the Welcome. Otherwise → over |
| Consume again | consumed: yes again. Over: `not-admitted` again | nothing | as before |
| The Add fails, or comes after the guest's consent ran out | reservation released by refusal or timeout | accepted → over, by the exchange | use asked → over, without a bar. A no from then on still bars, until the redeemer was told |
| The person cancels | the original device frees that reservation over its session, also after a restart | asks, waits, invited → over at once. Accepted: `cas-conflict`. An answer still under way changes nothing | the next complete poll clears the proposal or the exchange carries the decline |
| The person or a rule of theirs declines the invitation | carries the word to the creator, which frees the place | invited → over | yes → over, without a bar |
| A no, of the creator or of a rule | reserved → over. Consumed stays, and its place is spent. The device is barred in every case | → over, by the exchange, however far it is | undecided, yes, use asked → over, also when an answer is under way. In: `cas-conflict`, and only a removal helps. It is about the device, so every other redemption of the link by it ends alike, and one that arrives later is refused |
| T | reserved → over. Consumed stays | asks: hears at the next contact that it is over. Waits → over. Accepted: over, unless its Add was made before T | undecided, yes, use asked → over, without a bar. A no stays a no |
| The link is revoked or expires | reserved → over. Consumed stays | → over, by the exchange | → over. Members void an Add after it |
| The creator's right is missing | reserved stays and answers nobody. A consume ends it for good | asks on, waits | a consume ends it |
| The creator's right is withheld for a while: its identity was recovered and somebody can still object (§4.6), or its device is below the space's floor for `invite` (§25 F1) | as before, until T | waits | yes, use asked → judges nobody, asks for no use and makes no Add until the right is back. At T → over, without a bar |
| The device opens the link twice at once, and one look-up ends late | not told: opening fetches the box and reserves nothing | nothing. Opening a join link keeps only its creator's card, and redeeming looks at what is stored in the transaction that writes. Opening an enrollment link keeps the ticket, and looks again for one it kept before it writes | nothing |
| Restart, at any point | everything is stored | goes on from its stored step | goes on from its stored step |
| The answer is lost, or the look-up took too long | the same request gets the same answer | asks again | asks for the use, and says its yes or its no, again |

A withdrawal or a removal by another member counts when the space sequenced it, even if the creator catches up after T. While the creator is still telling the redeemer that an invitation lapsed, both `decide_redemption(false)` and `end_invitations` can turn that lapse into a no. Once the exchange ends, the lapse alone bars nobody.

Withdrawing an ordinary invitation made by `invite` or `invite_member` also ends this device’s open invitations by link to that person in the same space. When no other device would heed the withdrawal, the caller hears `Here`. Each device whose link invitation was withdrawn is barred from using that link again.

An accepted Add stands. A local attempt to take back that admission returns `cas-conflict`. An ordinary invitation to the same guest, even one made before the guest joined, can still be withdrawn. If another device of the inviter or, for an administrator, any other member device can act, `withdraw_invitation` returns `OnItsWay` even when this device found nothing open. An administrator can also decline an approved request from another device of that guest. The guest stays in.

Restoring an older copy of the creator’s data can discard a pending invitation or a local decision. If the copy predates acceptance of the Add, `decide_redemption(false)` can report success even though the guest is already in. Only removal takes the guest out.

A device that cannot take its Welcome because its controller withdrew consent signs a request for removal naming the space, device, Add position and KeyPackage. This also applies when the newcomer learns that a device in that epoch has left its principal’s device set. The endpoint persists the request across disconnects. The sequencer checks it against the current stay and consent. Members that observed the Add verify the signature and position and attempt removal under their ordinary permissions. Until then `rtk space get` distinguishes an unconfirmed Welcome from a signed refusal. A silent device may be reading. The inbox retains the result and the command for a new invitation after removal.

An authorized reservation still occupies one place. Only the Add spends it. If refusal, expiry or replacement wins before the journal decision the Add fails. After the Add even a guest unable to use its Welcome needs a fresh invitation. The spent ticket stays bound to the original redemption.


One place can know more than another for a while. These four states are reached without anybody doing anything unusual, by a stop, a lost answer or a person who takes their time:

| State | How it goes on | A no meanwhile | T, or the link's end |
|---|---|---|---|
| **Reserved, and no exchange yet.** The broker stores the reservation and its task for the creator, and opens the exchange after that | the redeemer's next try opens it. What the creator sends there before gets a not-found, which is no answer: it is sent again | reserved → over, barred. The broker tells the redeemer without an exchange | reserved → over. Both stop |
| **Authorization or enrollment answer lost.** Nothing at the creator tells it from a use that was never taken | the creator asks again: for a join until T, for an enrollment without an end. Only `not-admitted` ends it as not taken | a join before the Add: the place is freed, the device is barred, and the creator tells the redeemer in the exchange. An enrollment: `cas-conflict` | a join before the Add: the creator gives up and the place is freed. The redeemer is over when the exchange is. An enrollment goes on |
| **A no that the broker has not heard.** It counts from when the creator stored it | the creator says it again until the link's end, also after a restart. A not-found is no answer | the same one. A no that comes while a reservation is being let go without a decision takes its place, and goes out as well, also when the broker has let it go and only the redeemer was not told yet | stays a no |
| **Invited, and not accepted.** The redeemer holds the invitation until its person or a rule of theirs decides | acceptance sends the offer. Meanwhile the redeemer looks whether the exchange is over | the redeemer hears it at the next look, and the invitation is gone | redeemer → over, and the invitation is gone |

A link with several uses counts them together and judges each for itself: one that was consumed stays consumed whatever becomes of another device's reservation.

A link admits a principal once. If the same device redeems again while the creator still has an unsettled Add and no recorded refusal, the creator leaves the new reservation at the broker and goes on with the other reservations and the old Add. Each poll checks again. An accepted Add or a recorded no rules out the retry. A lapse lets it proceed. Waiting never extends the new reservation beyond its own T, at most a day. If it runs out first, the device may try again.

If another device of that principal redeems while the first invitation is pending, the creator releases the second reservation without a bar. The first invitation keeps its deadline. Once that deadline passes, the second device may try again even before the creator comes back. If the first Add is still unsettled, the new reservation waits under its own deadline as above.

Of two redemptions of one device the later one counts, in whatever order they arrive. The device signs into each when it made it (`Redemption::made_at`), later than in the one before even where its clock was set back, and the broker keeps the latest it had for each link and device as long as the link's record. The creator orders overlapping collections the same way, by `(made_at, exchange)`, then by reservation turn for a repeated enrollment.

An enrollment differs in three points. Its redemption names no KeyPackage, so the device makes and stores only the one, and when its reservation is over the same request makes the next one, if a place is free. The broker numbers them (`ConsumeTicket::turn`): a consume, and a refusal that bars nobody, are about the numbered one alone, so a late copy takes and ends nothing that came later. The device has no session and so no exchange to ask in: it goes on until the link's expiry. And a use that was asked for outlives T and the link, as the next paragraph says.

**The use of a ticket is asked for until the broker says what became of it.** The broker may have taken the first request with only its answer lost. Then an enrollment ticket is used up and a guest ticket is reserved for the Add. So neither a not-found nor a look-up that took too long ends it: the same request goes again, less and less often. The broker gives the ticket's creator, and nobody else, a definite answer that it repeats: yes, or `not-admitted` when the use was not taken and cannot be any more. The uniform answer protects a link's existence from strangers, and the creator knows its own link. A join waits for that as long as an Add could still follow, which is until T or until the guest's consent runs out. Then it refuses instead, and the broker says yes to that whether or not the use was spent. An enrollment waits beyond the link's end, without an end of its own, because a use the broker took has to be finished whenever its creator is back. The broker keeps a consumption as long as the space's records. Where no answer came for 14 days after the link's end (`tickets::SETTLED_FOR`), the creator reads `outcome-unknown`, and its device goes on asking once a minute.

Each step is a stored phase of one flow on each side, so a restart resumes it. What a step brings is stored only if the flow is still the one the step began with (`join_flow::untouched`), so an answer under way undoes no cancel and no no. A decision against the guest, of its creator or by a rule, releases the reservation and bars that device from the link. An exchange that ran out because a side was away, or that the guest ended itself, releases it too and bars nobody: the same device may open the link again. The creator revokes the link if the URL leaked. A link bars at most 64 devices. When a refusal would bar a 65th device, the broker changes nothing and the creator's device tries to revoke the link. A stored refusal is retried after a stop, even after T. For a redeemer that proved nothing the creator keeps no exchange, so a stop before revocation can leave the link open until another refusal. Any outstanding reservation still has its ordinary deadline. A reservation already released stays released.

Only the endpoint that records a confirmed automatic revocation as the first cause of the ending reports `LinkView::leaked`. This means it reached the refusal limit. It does not prove that the URL leaked. Other devices see the ordinary ending. So does the creator if the broker says only `not-found`, since the link may have expired or been revoked another way.

An **enrollment link** (`crates/rtk-sdk/src/link_enroll.rs`) puts the enrollment ticket of §4.2 in the box. Its creator keeps the org's identity authority, because only that can enroll whoever redeems it. The new device has no principal and so no session: it `POST`s to the public URL what it would otherwise carry back by hand, the presentation of the ticket with the token sealed to the creator. A human's first device passes its own ceremony before that (§4.2, §20.1), and a human's link always asks its creator to compare codes. The creator's daemon checks the claim whole, takes the use of the link at the broker, and only then makes the principal, publishes it in the transparency log and leaves the answer at the link. Nobody can unmake a principal, and the broker takes a use only while the link stands, whoever revoked it. Only the bytes of the same redemption get that answer. The new principal joins no space by it and is probationary (§13.3).

What each side holds after each step, and what can still end the enrollment:

| Step | Creator's endpoint | Broker | New device | What ends it |
|---|---|---|---|---|
| 1. The device redeems | nothing | a reservation with the claim, its end and its number | its redemption and claim | expiry, revocation, the loss of the creator's right |
| 2. The creator takes it up | who waits, and the proposal | the same | the same | the same, a no, and no answer until the reservation's end |
| 3. The creator says yes | the confirmation | the same | the same | the same, and a yes taken back |
| 4. The claim is judged whole and the use asked for | the signed request for the use, and when it was judged | the same | the same | only the broker's no, because the link or the reservation ended first |
| 5. The broker takes the use | that it was taken | the use, its time and the authority’s signed probation decision in the principal journal | the same | only the replacement of the org's identity authority, which voids its open tickets |
| 6. The principal is made and published | the approval, by ticket | the same | the same | nothing |
| 7. The answer is left | nothing | the answer for that redemption | the same | nothing |
| 8. The device fetches it | nothing | the same | its identity | |

A stop between two steps repeats the later one: the same request for the use gets the same yes, the same claim makes the same principal, and the first answer stays. The claim is judged as of step 4, so an expiry afterwards does not matter, and the creator finishes even after it left the space. The device can retry the same signed redemption with its credential after a long absence. An unanswered request for the use stays on the creator until the broker settles it, over the link's end and a restart.

The authority signs version 1 of `PrincipalStatus` for the new principal. The creator submits it after the broker takes the use and waits for the journal acknowledgement before making the credential. The separately hosted authority instead stores the signed decision with the enrollment and returns it through the broker, which journals it before releasing the reply. Both paths retry the same signed version. Only a later authority-signed version can lift principal probation (§13.3). The organization’s own restrictions still apply.

Restoring a snapshot (§4.6) is different from restarting. The broker records the creating device's last removal in the space, including readmission with a fresh leaf, and binds each enrollment link to that stay. Open links from earlier stays stop serving, including links missing from the snapshot. A restored decision cannot consume a reservation. The creator asks whether the broker already took that exact use and still needs an answer. Only then can the identity authority finish the saved claim. A posted answer stays available to its original redeemer. If the creator was removed or revoked and there is no answer to a consumed use, that redeemer gets `outcome-unknown` and can check with the organization. Neither a missing answer nor a restore frees the use.

For an **agent the org manages** the ticket is the org's own: its enrollment service issued it to an operator, and only that service redeems it (§4.2). The link hands it over. The box says which ticket it is, and not what opens it. The redeeming device signs the key the bearer secret is to be sealed to, because the host carries that key. After the code was compared, the creator seals the secret to it and leaves it at the link. The device takes both to the service, which signs its certificate and publishes it. A lost answer is asked for again: the service answers the same device with what it made.

## Who is who

Whoever joins by link may know nobody in the space, and nobody in it may know them. The box carries the creator's identity card, the redemption the redeemer's, the admission data the newcomer's to all members, and the invitation and the Welcome together the members' to the newcomer (`crates/rtk-sdk/src/identity_card.rs`). A card counts for what it proves against the pinned org root and the transparency log, whoever hands it over.

## What the dishonest can try

| Who | Tries | What stops it |
|---|---|---|
| Whoever finds the URL | joins | With approval: the code. Without: nothing, and the label says open-sealed from the declaration on. The guest is marked `host-satisfiable-admission` for as long as it stays. |
| Broker | swaps in its own redemption after seeing the credential | With approval, the code differs. Without, it can: this is what open-sealed means. |
| Broker | redeems one ticket for more than it admits, or after the end | The state counts who came by a link and remembers closed ones, and expiry and revocation count at the sequenced time. |
| Broker | hides a redemption, or reserves for a stranger | Denial of service only. The creator declines or makes another link. |
| Second redeemer, or a replay | takes the reservation | It is bound to the first redemption. The replayer cannot sign as that device. |
| Whoever finds the URL of an enrollment link | carries the ticket in its box to the organization by hand, past the code | The ticket is redeemed through its link alone. |
| A guest that was removed | redeems a link for several again, also with another device | A link admits a principal once. |
| Redeemer | sends another device's KeyPackage | The redemption, the certificate and the Add must name one key and one KeyPackage. |
| Guest | sends elsewhere, wakes, reacts, edits, claims, approves, uses a token it was handed | The table above. A role that names it gives nothing. |
| Guest | says it is no guest | It is not asked. |
| Guest | halts the space with a false anchor or comparison | Its word does not count. Evidence that proves itself does. |
| Another member | admits through somebody's link, or widens the threads | The committer must be the creator. The threads are in the creator's signed document. |
| Creator | leaves the redemption out and presents the consent as one to an ordinary invitation | The consent names the redemption, so the Add is invalid without it. With `invite` it can ask the person for another consent. |
| Creator | declares a closed link again, or keeps admitting after it lost `link:create` | Closed links stay on record until they would have expired. The rights count at the Add. |
| Creator | skips the approval it declared, or keeps the link after revoking | Every member asks for the confirmation. A revoked link is not in the state. |
| Creator | declares a link in a locked space, or without approval where the policy demands host-confidential | The control is void at everybody, so no Add through it is valid. |
| Committer | hands a newcomer a false link or guest | An open link carries its creator's signature. A false guest, or one left out, is found by the anchors, as for every other derived part of the state. |

## When the link ends

Expiry, revocation and the loss of its creator's authority do the same thing: nobody else joins. Each of them is for good: a creator that gets its right back, or a policy that is loosened again, gives back no link (`join_link::close_fallen`). The guest inside stays a guest, keeps its named threads and its mark, and is shown with the link it came by. Its admission was valid when it happened, exactly as for a member whose inviter has left.

`link revoke --remove-guests` also removes it. The creator may remove the guests of its own links without `space:admin`, unless it is a guest itself by then, and every member accepts that Remove; an administrator may remove anybody. The removals are stored first and committed one after another, each asking again who is still a guest of that link, so neither a restart nor a lost race drops one, and nobody who returned as a member is removed. When the guest is gone, so is its entry, and the same person can be invited as a member.

The label follows from the same state. A live link without approval is an open path. A guest that came by one keeps the space open-sealed until it is removed or re-attested. An ordinary invitation made while such a link is live is not marked: the consent proves that it did not come by the link. An admission whose way in is not known here stays marked.

## Join a thread

A link always names what it opens, and the creator chooses: guests of the space (`rtk invite SPACE --link`; every thread can be read, named ones can be written) or a projection (`rtk link create --args` with `join.projection`; the link is made in a projection space, §7.9, and its declaration carries the signed manifest's digest). The second is the first in a separate group, so no thread is ever claimed to be a read boundary. The creator of such a link is the device that made the projection.

## Why this way

- **Guest as a role document or an authority snapshot.** Only a role editor or the space's creator may write those, while a link's creator needs only `invite`. A role is also what later edits widen, and the ceiling must survive them.
- **Threads as scoped grants.** A grant lives at most 24 hours and its issuer must keep `grant:issue`. A guest's `send` lasts as long as the guest.
- **The committer states the threads in the Add.** Then the members trust one device for what the signed declaration already fixes.
- **The broker decides who is a guest.** The host is the party the label is about.
- **A separate exchange for links.** The join-request exchange already carries invitation, offer and Welcome across restarts. A redemption is another way to start it.

## Limits

- A redeemer needs a principal this deployment's trust anchors accept. A stranger from an unknown org enrolls first.
- The creator's daemon must be reachable to admit. A link is no standing auto-admission.
- A guest checks each member before joining. Cards beyond the inline allowance travel in a sealed blob of up to 64 MiB. For an answered introduction, the admitting device seals a separate copy for bundle export with the cards inside, so the invitee can finish offline. For explicit SDK transfers, `export_portable_welcome_bundle` returns the courier file and a separate complete binding. Deliver the binding privately to the invitee for `import_bundle_with_welcomes`. The file alone carries only the encrypted MLS Welcome. Welcomes without a local snapshot still require their original exchange.
- What a stranger sees before it joins, in the ticket box and in the invitation, names nobody but the link's creator and whoever signed the space's terms (§13.9). The label's grounds, the rights and everybody else come with the Welcome.
- The label a space has actually earned is each endpoint's own reckoning. So members refuse an unapproved link by the policy's label, and its creator by the earned one too. A creator that ignores this makes the space open-sealed, which every member then shows.
- Nothing expires a guest. It stays until it leaves or is removed.

## Guest tickets between partners

A guest opens the public box using the origin, certificate authority and addresses in the installed partner list. A local address uses the local pins even if a partner lists the same address. The signed creator must belong to the selected server's organization. The guest's device asks the issuing server for a per-process HPKE public key over the direct peer link. It checks the broker signature under the current pin over the destination organization, broker ID, fresh nonce and key. It then seals the entire submission including the identity card and ticket presentation to that key, binding the route as associated data. The device signs each frame. The home server sees the guest identity and destination. The issuing server sees the address at box fetch and the redemption.

The issuer checks the caller and uses the same reservation store and comparison as for local guests. A restart or a new verified connection for the same organization can require a fresh key exchange. The signed redemption and its comparison code stay the same. A changed organization cannot inherit the redemption. Invitation, consent, offer and Welcome use the existing exchange. This route is only for guest admissions. Device enrollment retains its own flow. With `--no-approval` anyone holding the link can take an available place. Keep approval enabled and compare the code independently to check who is joining.

### Reading the selection (§7.9, §13.5)

For a projection link the creator reopens the selected copy, verifies its signed manifest against the link digest and checks source policy before admitting the redeemer. The source must grant the projector both `project` and `declassify` for the exact resulting audience and destination. Grant them for the source thread or the whole source space before approving the redemption. The original single-person fork grant cannot authorize a guest.

The Add transaction queues a fresh projection in the new epoch with the current audience, re-keyed attachments and inherited burn limits. A concurrent withdrawal can still prevent release. Admission then stands, but the guest receives no withdrawn selection. No old epoch key is shared. A guest can read subsequent messages throughout that projection group, including later selections for that audience.
