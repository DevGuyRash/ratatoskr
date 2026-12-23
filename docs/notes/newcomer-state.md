# What a newcomer holds

Owner: `crates/rtk-sdk/src/newcomer.rs`. Requirements: PRD §7.7 (verification states), §11.3 and §12.1–§12.3 (roles, grants and restrictions are sequenced and apply everywhere alike), §6.14 (calls), §4.10 (one engine, identical authenticated inputs), §7.3 (a new member sees nothing sent before it joined). Evidence status: `unreviewed` (§22.3); it is a protocol Ratatoskr designs.

## The problem

The members of a space hold state that is a function of its sequenced log: the policy bundle with its authority snapshots, named roles, grants, revocations and issuer keys; policy changes waiting for their group commit; the andons in force; the bridges attached to it; and, in a space that requires `call.sframe`, the call and the speaking policy. A device admitted later cannot read that log. It must be told the state, and whoever tells it can lie.

Three requirements pull against each other: the newcomer ends with the members' state although its committer is honest, slow or gone; it is never refused its work for good while it waits; and no single member can make it hold something else. With history `none` nobody can prove the past to it. Two things can be had: it can compare the word of one holder with that of another, and it can always say how sure it is.

## The mechanism

One mechanism carries both kinds of state, and one module owns it.

**Handoff.** Right after its Add is sequenced and applied, the committer signs the complete state (`ratatoskr.sdk.state-handoff`) and seals it with ChaCha20-Poly1305 under an MLS exporter key of the new epoch (purpose `ratatoskr.state-handoff.v1`, bound to the commit and the newcomer). The Welcome carries it. The newcomer refuses a Welcome whose state is missing, does not open, or names another space, commit or device. The state is the one at the Add; the invitation's older copy decides only whether the inviter could invite.

**Documents are checked, not trusted.** Authority documents carry their own signatures, and the handoff's signature does not replace them. The newcomer verifies the policy against its author's statement and each authority snapshot against the creator, in both cases with any key the signer's authenticated history certifies, so that a later key rotation or loss of the right keeps nobody out, each role version and grant against a key its editor's or issuer's authenticated history certifies, each grant record against the capability inside it (issuer, holder, rights, scope, restrictions, lifetime, generation, revocation identifiers), each issuer key against its device, and every bound. A document that fails refuses the whole Welcome before anything is kept. The facts of signers who left since come with the handoff, each authenticating itself. What signatures cannot show is that a version is current, complete, and was written by someone who held the right at that moment; only the log shows that, and confirmation stands in for it.

**Members are introduced first.** Joining checks the certificate of every member, so a newcomer that never met one could not even open the handoff. The Welcome carries the members' identity cards beside it (`crates/rtk-sdk/src/identity_card.rs`), and the invitation carries some ahead when they do not all fit. A newcomer that still lacks one waits with `policy-input-stale` and joins when it learns who that is.

**Unchecked, then confirmed.** The admission is *open* until a holder other than its source confirms the state. The set of open admissions is part of the state itself, changed only by sequenced commits and anchors, so every member agrees on who is open.

**Anchors.** The broker sequences a sealed message only in the epoch it was framed in. Once the commit that starts epoch *k* is sequenced, nothing can change the state at the start of *k*. Every member keeps the digest of that cut for the last 64 epochs, and an anchor (`rtk-sdk.state-anchor/1`) is a holder's sequenced statement `{epoch, digest}` of one. Every receiver applies one rule:

1. An epoch outside the window is void (`epoch-stale`).
2. A digest that differs from the receiver's own for that epoch is conflicting authenticated evidence. The receiver's space becomes `contradicted`. If its own state is confirmed, it first queues its own anchor for the same cut, the only message that still leaves.
3. An anchor from a device whose admission is open is void (`policy-input-stale`): it has only somebody else's word.
4. Otherwise the anchor confirms every open admission up to its epoch whose *sources* do not include the sender. The sources are the principal that committed the Add and, while that committer's own admission is open, whoever stands behind it.

**A sole holder defines the state.** An admission with nobody left to check it against (every other device belongs to its committer's principal or was admitted later and is itself open) is confirmed. This is evaluated at every commit, so removing an absent holder settles what waited for it. It is the limit the owner accepted: with one existing holder there is no other state to differ from.

**Who answers.** Three principals, chosen by a digest over the space, the admission and the principal, anchor unasked. A newcomer still open after five minutes asks (`rtk-sdk.state-request/1`), and each request widens the circle fourfold, so absent holders are passed over without 300 members answering every admission. One anchor serves every open admission.

## What an unchecked newcomer may do

Everything a member may, except vouch. PRD §7.7 defines *unchecked* as "Shown. Agents continue according to their policy" and reserves stopping for *contradicted*, "authenticated evidence conflicts". §4.10's `policy-input-stale` is for an input older than its freshness bound; the newcomer's is as fresh as its committer's. Refusing work until a second holder answers would let one absent member stop every newcomer, which the owner's second requirement forbids. So it sends, joins calls, dispatches, edits roles it may edit and admits others; every member judges what it sends by its own state. What it hands on is marked: the next newcomer can see that its committer was itself unconfirmed, and counts nobody behind that committer as a second source.

The state is shown and never dressed up: `SpaceInfo::confirmation`, `space.get` and `space.list` (`confirmation`), `rtk space get`, and the comparison state, which stays `unchecked` however many epoch comparisons succeed. The open admission itself holds back nothing: where a space requires `verified-within T`, a newcomer sends once a comparison with any member agreed on epoch, sender chains and KT, its committer included (`crates/rtk-sdk/src/verification.rs`). A label does not rely on an unconfirmed speaking policy: until confirmation it says that speaking activity may be visible to the forwarder (LR-17).

## Why a sealed control and not a GroupContext extension

An anchor in the GroupContext would make a false one an invalid commit, so a liar and its newcomer would be split from the group. It costs an extra epoch for every admission, races every other commit, and is still one member's statement: the member that commits it is the only one that speaks, so it does not supply the second source. A sealed control framed in an epoch states an equally fixed cut, any number of members can state it, and it survives being overtaken. What it gives up is that the liar and an unconfirmed newcomer stay in one MLS epoch with the honest members, who stop at the contradiction.

## The same log must give the same state

A digest comparison turns any difference between honest members into a halt that names honest members. So whether a control of the space's state applies, and what it does, may depend only on the control itself, on what the sequencer said about it (position, time), and on state that every member derived from the same sequence. One module, `rtk-sdk/src/state_control.rs`, states which controls these are and applies all of them; no handler looks anything else up.

- **Its form.** A state control carries nothing but itself: a reply, quote, mention, reference, attachment, lineage or restriction on derivatives, or an audience or burn class that keeps it from a member, voids it at everybody. The message checks that read a receiver's own history (quotes, lineage), its delegations or its consent do not run on it, because members hold different histories.
- **Its author.** The sender is the device whose leaf in the group at this epoch signed it, and every signed document in it is that device's own: it names the device and verifies with the key in its leaf. A document of another device, also of the same principal, is void, because members know different devices of a principal that is not in the group. A member's own copy of the author's device history is not consulted: whether a device was revoked reaches members at different times. A revoked device stops at the sequencer, which refuses it, and at the Remove commit, and until then at every use (below).
- **Its time.** The sequenced time, never the receiver's clock. A signer's clock may run up to five minutes ahead of the sequencer.
- **Its context.** Roles, grants, revocations, policy, andons, open admissions and requests to leave, all of them part of the state. The template floor (§25 F1) is judged by the org-signed device postures the control carries. Lifetime bounds come from the core operation registry, not from what an endpoint registered beside it. A capability's issuer is one the sequence certified.
- **A stale bundle.** State controls in it apply. They are the next steps of a state this device holds, so they are newer than the device's mark (§5.1); leaving them out would part the device from the members for good. A device-key rotation announced in it applies too, because the commit behind it needs it. Freshness still gates every effect.
- **Losing a race** is void everywhere: `cas-conflict`, or `policy-input-stale` for a policy change whose base generation has passed. Nothing waits at the cursor for an authority input.
- **An Add.** The committer's claim to admit somebody names the policy generation it held. A change sequenced between the claim and the commit voids no claim: whether the committer may admit is asked of the policy at the commit's position. The template floor for the right it used is judged by the posture its admission data carries.
- **A commit that lost its right on the way.** A commit cannot be void: members that reject one part from its committer for good, so it stops the space (§7.7). Commits that rest on a right therefore tell the sequencer the last position their committer had applied and when the right runs out by itself (`CommitBasis`). It refuses one, `epoch-stale`, when that time has come or a control was sequenced since from somebody else who, by the sequencer's own role document, may change authority, and the committer decides again. A member that may only send therefore holds up nothing. What counts is what the sender could do when its control was sequenced, and the space's creator always counts, because it issues the members' authority whatever rights it keeps. An editor or an issuer of grants can still hold up every commit that rests on a right, its own removal included, by sending controls: an administrator first takes that right from it, which nothing can hold up, and removes it once the sequencer has been told, which the administrator's daemon does right after. The committer's own changes are its endpoint's to respect: it makes no commit under a right that a change of its own on the way takes away (`cas-conflict`). The header of a control that changes who may do what says `op_class: control`, and one that does not is void everywhere; the host learns that much, and not what changed. Between the change that makes somebody an editor and the publication of that at the sequencer, a tightening by the new editor is not ordered this way. Endpoints still judge every commit, so a sequencer that lets one through gains nothing it could not do before.

**Judged at use instead.** What only this endpoint knows still decides what it does: a capability, a grant or a role counts for nothing here while the device that issued it is not an active device of its principal, whatever the shared state says (§4.7, §12.1), and the operation boundary checks the current local posture. Such a check refuses an action. It never changes the state.

**A posture's root.** The org-signed postures a conferral carries are the one input whose signer is outside the space. Members hear of a root rotation (§18.6) at different times, so a posture counts whichever root of the org's succession signed it, for as long as it has not expired, and a member that confers under a new root first sequences the rotation in the space (`trust.rs`, `tell`). At use, only a posture under the live root counts, so after a rotation the org signs its postures anew. A member that was installed with a later root cannot know the earlier ones, and one pinned to another root altogether knows neither: a posture signed by no root it knows it refuses and marks, as below, because the others may have applied the control.

**A recording.** That a member records a call is a fact the others are told, so it is judged by the announcement: the recorder's own device signed the attempt, the ledger entry and the declaration, they describe this call and this destination, and the confirmation it presents decides this proposal over a separated channel. Whether the confirming device may confirm for the recorder rests on that principal's devices outside the group, their revocations and their postures, which members know differently. The recorder's endpoint requires it before it announces anything. Refusing the announcement elsewhere would only hide the recording. What each member books of it (declaration, label history, ledger) is its own, and the recorder's sink opens only once its own ledger holds the entry.

**A control that never arrives.** The host can keep a control's content from one member or damage it, and a control can burn or pass the retention ceiling while a member is away. That member's state may then be behind, through nobody's fault it could name. It knows, because the header arrives, and counts every control it goes on without having read; the name is sealed, so any may have been one of the space's state. Two kinds are none: one that carried a burn trigger of its own and burned, because the state is sent without one, and a body that opens under its sender's authentication and does not decode, because it decodes for nobody. A control the member could not judge, because no root it knows signed the posture in it, counts too. It shows itself `unchecked` with itself as the source, and asks for an anchor of a later epoch, less often each time nobody answers.

Missing a control costs nobody else anything, because any member can send one that opens for nobody, and nobody can tell it from one the host damaged. The member goes on admitting, vouching and answering, and its anchors name what it misses before that cut:

- One that names something and *agrees* confirms like any other. Two members that reached one state apart from each other hold what the members hold, unless the host kept the same change from both; whoever has that change stops them later, without a word against them. For this to change the open admissions alike everywhere, it counts only for the current epoch, whose start every member knows; one for an older cut is stated again.
- One that names something and *differs* confirms nobody and accuses nobody.
- A *complete* one that differs stops a member with a gap alone, with the reason `missing-control`, and it states nothing that would halt the others. So does a commit such a member has to reject: it may lack what the commit rests on.
- At the member that receives an anchor that agrees, every missed control the sender does not name is settled, because the sender received it and holds the same state. The ones both name stay on the list, and the member is sure of its state again (`confirmed`).

A member that stopped with `missing-control` does not come back by itself: an anchor shows it that it is behind, and not what it lacks. One that was away for longer than the retention ceiling while a role changed ends there, because the content is gone for good (§8.1). It could ask to be readmitted as a restored device does (§4.6), which hands it the whole state with a fresh Welcome and gives it no new right. That is safe, because this stop is a doubt about itself and no evidence against anybody, and the state it gets is `unchecked` like a newcomer's until a second holder agrees. Not built; it needs a member that did not stop, a limit on how often a device asks, and has to leave alone a space that is contradicted for any other reason (`docs/FOLLOWUPS.md`).

A committer that misses controls hands their positions over with the state, so a newcomer misses them too and holds no difference against it. The price is that a liar can name controls it did not miss, or hide behind ones that everybody misses: its newcomer then stays `unchecked` or stops, and nothing names the liar. That is no more than any member can do with a false anchor, and nobody honest is blamed.

## Attached bridges

Whether a bridge is attached decides who may post a space's words elsewhere, and whose account of what somebody outside said is believed. Every member has to know the same, those who join later too, so an attachment is an entry of the state (`rtk-sdk/src/bridge_approval.rs`): what was approved, the device that declared it, and the positions where it began and ended.

- **It is judged once, where its announcement was sequenced.** The space's approvals travel in it. Each counts if a device in the group signed it with the key in its leaf and its principal is a named approver there. That an approver leaves or the threshold rises afterwards changes nothing. Whose device a human confirmed on is no part of it: members know different devices of a principal. The attacher judges that before it attaches, and the bridge before it carries anything.
- **It ends in the sequence.** The attacher, or whoever else may attach or administer, says so in a control, which goes out even while a growth of the membership waits to be confirmed. It also ends at the commit after which the attacher, the attaching device or the bridge is not in the group, and at the control after which the attacher does not hold `bridge:attach`. A device readmitted in one commit ends nothing.
- **An ended entry stays until its expiry**, so a second copy of the announcement does not revive it. Then it leaves the state at the next commit or change of rights, and each member keeps it by itself to read old messages.
- **A message is the bridge's if the entry stood at its position**, whenever it is read.
- **The bridge asks more than the state before each post:** whether its attacher or the attaching device is revoked, and whether the authority journal has removed the attachment. Those come before the space hears of them.

## Limits on resources

- A limit refuses something new, never a tightening, and the limit on live state is the limit on handed state.
- The identifiers of a grant are reserved when it is sequenced: the identifiers of live grants and of revoked ones together stay under 4096, so revoking or pruning a grant always fits. A revocation that names no sequenced grant (a token minted without one) is kept for the member that sent it, at most 128 at a time for each member, so made-up identifiers exhaust only their author's allowance.
- The whole state encodes to at most 256 KiB when something is added to it. A tightening may pass that. A Welcome carries the state twice (the invitation's copy and the handoff) beside the MLS Welcome, and has to fit the broker's frame, 1 MiB by default.
- A policy change waits for its commit only while its author's device is in the group and its base generation is the current one. Then it is dropped, at the same position everywhere, so an abandoned change keeps nobody out.

## Who left holds nothing

When a principal's last device leaves, its rights entry goes, the grants to it are revoked, and what a role or an authority snapshot conferred on it by name lapses: if it is admitted again it has the member's default rights until a role editor or the policy issuer names it again. What a snapshot took from it stays taken. A device that is readmitted with a fresh leaf (§4.6) never leaves: one commit, on the consent it signed, replaces its old leaf, so its principal keeps its standing. The key it issued capabilities under ends with the old leaf, and it certifies one anew. Its admission is open until another holder confirms it, like any newcomer's.

## Cases

Holders are A (committer), B, D; C is the newcomer. Tests are in `crates/rtk-sdk/tests/newcomer.rs` unless another file is named.

| Case | What happens | Test |
|---|---|---|
| Honest committer, B present | C holds the state on joining; B's anchor confirms it | `a_newcomer_holds_the_members_authority_state`; `calls.rs` `a_device_admitted_during_a_call_takes_the_call_and_the_policy_as_they_stood` |
| Slow committer | C is not a member until the Welcome arrives; then as above | the join exchange retries (`join_flow.rs`) |
| Committer gone after the Welcome | C holds the state; B confirms it | `a_newcomer_is_confirmed_when_its_committer_is_gone_after_the_welcome`; `calls.rs` `a_newcomer_holds_the_members_state_when_its_committer_falls_silent_once_the_welcome_is_out` |
| Committer gone before the Welcome | No admission took place; the leaf is removed like any lost Welcome's | none: unchanged MLS behavior |
| B away | C is `unchecked`, shows it and works; B's return confirms C and whoever C admitted | `an_unchecked_newcomer_works_until_the_absent_holder_confirms_it` |
| B never returns and is removed | C is confirmed at the removal, then confirms those behind it | `removing_the_absent_holder_settles_a_pending_admission` |
| The expected answerers are away | C's request reaches others | `a_newcomer_that_asks_reaches_the_holders_that_were_not_expected_to_answer` |
| A is the sole holder | Confirmed at once; A's word is the state | `a_sole_holders_word_is_the_state` |
| A lies in the handoff only, or keeps to the lie in an anchor | A's anchor confirms nothing, because A is the source. B's anchor differs from what C holds: C is contradicted, with A's signed handoff and B's anchor as evidence. If A's false anchor reaches B first, B is contradicted too, and its own anchor still goes out | `a_committer_that_lies_consistently_is_found_out`; `calls.rs` `a_false_speaking_policy_is_not_relied_on_and_does_not_survive_the_other_holder` |
| A also ends the epoch to keep B from being heard | B follows commits until its evidence is sequenced, and an anchor may name an earlier epoch | same test |
| A and D collude, B honest | D's anchor may confirm C for as long as B is silent. B's anchor then contradicts C | `two_colluding_members_do_not_outvote_an_honest_one` |
| A and D collude and no honest holder exists or ever speaks | C holds what they agree on. No design prevents this: there is nobody to contradict them | none |
| A hands over an altered, foreign or falsely attributed document | The Welcome is refused with `header-mismatch`; nothing is kept | `a_handed_document_that_does_not_verify_is_refused_with_the_welcome` |
| A misstates the open admissions, to look like the only holder | C derives its own entry from the MLS roster and refuses a state that disagrees. Misstating others' entries can only keep C open longer | `newcomer.rs` unit tests |
| B alone lies | B's anchor contradicts A and C, and names B. One member can halt a space, as with any invalid commit; it cannot make anyone hold its version | `an_unchecked_newcomer_vouches_for_nobody_and_only_incriminates_itself` |
| C lies | The same, naming C | same test |
| A racing commit that is not an Add | The anchor names a past cut and confirms all the same | `an_anchor_overtaken_by_another_commit_still_confirms` |
| Role, grant, mute or policy changes racing the Add or the anchor | They change later cuts, never the one named | `calls.rs` `honest_controls_racing_admissions_contradict_nobody` |
| C removed while open | Its admission is dropped; a later one starts afresh | `a_newcomer_removed_while_unchecked_starts_afresh_when_it_returns` |
| Clocks differ; a member reads the log late | Every change is judged at its sequenced time | `members_whose_clocks_differ_hold_the_same_state` |
| The policy's author lost `space:admin` since | The bundle is authentic and counts; confirmation covers the rest | `a_newcomer_takes_a_policy_whose_author_no_longer_administers_the_space` |
| A member catches up from a stale bundle | The state controls in it apply; its content is history only | `a_stale_bundle_brings_the_spaces_state_up_to_date` |
| A member floods refused governance controls | They change no state and reset nothing: confirmation counts no votes | by construction |
| An org root rotates and only some members have heard of it | Postures under either root count at everybody; who confers under the new one tells the space first | `a_root_rotation_only_some_have_heard_of_parts_nobody` |
| Each member misses a different control | Newcomers are confirmed, and the two settle it; if one was a role, both stay unsure and nobody is accused | `members_that_each_missed_a_control_settle_it_between_them` |
| A member sends a control that opens for nobody | Newcomers are confirmed, and the members are sure again after one comparison | `a_control_that_opens_for_nobody_stops_no_vouching` |
| A committer missed a role and admits somebody | Both stop at the next complete anchor, and hold nothing against anybody | `what_an_admitter_missed_is_no_lie_of_its` |
| The host keeps the admission data of an Add from a member | It stops with `missing-control`; the commit is not called invalid | `a_commit_whose_inputs_were_withheld_is_not_called_invalid` |
| A member sends controls to hold up its own removal | The removal is sequenced | `rtk-broker` `requests.rs` `a_commit_yields_only_to_a_change_of_authority` |
| The credential of a departed editor ran out | Its role counts at a newcomer | `a_newcomer_counts_a_role_of_somebody_whose_credential_ran_out` |
| An org root rotated before the newcomer joined | The handed state carries the rotations | `a_newcomer_is_told_how_the_org_root_changed` |
| A posture is signed by a root one member cannot know | That member may be behind, says so, and stops alone if it is | `a_member_that_cannot_judge_a_posture_blames_nobody` |
| A recording is confirmed on a device some members do not know or believe revoked | Everybody is told that the member records | `calls.rs` `a_recording_confirmed_on_a_device_not_everybody_knows_is_shown_to_everybody` |
| A removed device is invited again | It joins as a new member does, with a fresh leaf and the sender chain the members know | `a_removed_device_joins_the_same_space_again` |
| A member sends a control only some can check: with lineage or a quote, for a part of the members, or signed by its other device | Void at everybody | `a_control_only_some_members_can_judge_applies_nowhere`, `a_document_of_another_device_applies_nowhere` |
| A member floods revocations | Its own allowance is exhausted; tightening it and admitting newcomers still work | `flooding_revocations_blocks_neither_a_tightening_nor_an_admission` |
| An administrator's policy change never got its commit, and it left | The change is dropped; a newcomer that never met it joins | `an_abandoned_policy_change_keeps_no_newcomer_out` |
| A member confers a right and admits somebody before it hears that the first was sequenced | Both count | `calls.rs` `a_right_conferred_while_the_same_member_admits_somebody_holds_nobody_back` |
| A member loses `invite` while its admission is on the way | The sequencer refuses the commit; the space goes on | `rtkd-core` `ops_g_governance.rs` `an_admission_overtaken_by_a_tightening_is_refused_and_the_space_goes_on` |
| An expelled member is invited back | It has default rights; its roles and grants do not return | `an_expelled_member_returns_without_what_it_held` |
| The host keeps one member from a control's content | That member vouches for nothing until a later anchor agrees; one that differs stops only that member | `a_member_kept_from_a_control_blames_nobody` |
| The host reads, drops or alters the state | It is sealed; the Welcome is refused and the genuine one still works | `the_host_neither_reads_nor_alters_the_handed_state` |

## Limits

- **Guests do not count.** Who came by a join link (§13.5) is no holder: a link without approval lets anybody in who found its URL. Its anchors are void, it confirms nobody, and its comparison changes nothing unless the evidence proves itself ([join-links.md](join-links.md)).
- **Principals, not people.** "Another holder" is another principal. A person who controls two principals in a space can be both sources. Nothing in a credential says so.
- **Fork.** A committer can always put a newcomer in a group of its own (RFC 9420 §16.12). The epoch comparisons of §7.7 detect that, not this mechanism.
- **Late truth.** Until an honest holder speaks, colluders can have a false state confirmed. The newcomer has acted on it by then. The evidence says who signed it.
- **A revoked device until its Remove.** A state control that a dishonest or lagging sequencer takes from a revoked device applies at every member until a commit removes the device. What it issued counts for nothing at a member that knows of the revocation; a role it edited has to be edited again.
- **An older posture.** A conferral may present an unexpired posture that a newer one has replaced, or that a root signed before it was rotated. It stays valid until it expires, and the operation boundary checks the current one.
- **An editor can make members doubt themselves.** Who may confer rights can send a conferral with a posture that no root signed. It applies nowhere, and every member marks that it may be behind, because none can tell it from one signed by a root it does not know. Like any missed control, that costs nobody else anything.
- **An inviter can make everybody wait.** One that puts a posture signed by a made-up root into its admission data stops every member at that position, and nothing names it. A member whose pin of a replaced root lags has to wait there too, until its operator pins the new one, and the two look alike. Going on after a while is no way out: whoever skipped the admission data would have to reject the commit behind it.
