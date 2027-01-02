# Spaces with members at two brokers (PRD §18.1)

PRD §18.1 says that a space can include members homed on different brokers. This note says how that works here, who is trusted for what, and what is left. The code is in `rtk-sdk/src/partner.rs`, `sequencer.rs` and `contact.rs`, and in `rtk-broker/src/federation.rs`, `peer_trust.rs` and `introduction.rs`.

## How it works

Each device keeps its authenticated session at its own broker. It can fetch a public ticket box or log proof from a partner. A space is sequenced by the broker of the org it was made in. The other org's broker hands its members' requests over the peer link and hands the answers back. It cannot sign in the sequencer's place, and an endpoint checks every item of the space under the sequencer's key.

1. **An invitation crosses.** The inviter's broker hands each step to the broker that homes the recipient's org (`introduction.across`). That broker keeps the introduction like any other, with its own limits and refusals. The recipient answers at the own broker.
2. **The recipient joins.** The invitation names the sequencer and is signed by the inviting device. The endpoint takes the key of that broker from its own list of partners. A broker the list does not name is refused as `not-admitted` before anybody is asked.
3. **It stays current.** Revocations, burns, execution evidence and the state of this device are asked of each sequencer about its own spaces, and kept apart for each. What starts an effect in such a space needs current answers of both brokers: the home broker journals the revocations of this device.
4. **It starts again.** A reopened database may be an older copy. The home broker tells for its spaces, and each partner's broker for its own. Until a partner's broker has answered, its spaces wait: nothing is read or sent there. Nothing at home waits for it. What a partner's broker says about this device counts for its own spaces only: where it says that it saw a later state, the device starts anew there and in no other space.
5. **It wakes devices that sleep.** A device registers for pushes at its own broker alone. Where the sequencer grants a wake to a partner's member who is away, it names that device to the partner's broker, which sends the ping without content. Nothing waits for an answer.
6. **It stops claims and grants when too few can be reached.** In a space that names a successor, the sequencer counts the people who could appoint one: the administrators, or both people of a pair. Somebody counts if their own broker is this one or is linked to it, also while they are away. With fewer than the required number, the others may already have appointed a successor, so a claim, a renewal and a grant are refused as `fenced` until the link is back. Messages go on. This costs availability on the side with fewer administrators (§18.4). If all administrators belong to the sequencer's organization, a lost link stops nothing. Somebody whose home is beyond a forwarding broker always counts: no home beyond one vouches for its members to the sequencer, which therefore doesn't know whose people they are. Where that matters, peer the two brokers directly.

## Who is trusted for what

**An administrator installs a signed list of partner orgs.** This was decided by the coordinating agent on 2026-12-23 and is open to change by the owner. Each entry is the partner's connection file: its root, its broker's key, and its log with that log's witnesses. The own org's root signs the list. This is §18.1 in its own words: "trust between orgs is explicit: pinned roots plus witnessed KT." A partner that is no longer on the list is a stranger again. What was said stays readable, and nothing more goes either way.

Not chosen: each person comparing a partner's fingerprint, which would make everybody decide something that is not theirs; and taking the partner from the home broker's peer directory, which is that broker's word alone.

**Each org's people are checked against that org's own log.** What an endpoint remembers of one log says nothing about another, also where two logs have the same name. A log that contradicts itself stops the spaces with that org's people, and everything only where it is the own org's log.

**The space's creator decides about witnesses** (open to the owner). Every member has to judge an admission alike, or one keeps an epoch that another refuses. So the org of the creator, which the signed policy fixes, decides whether the space asks for witnesses at all and how many. The number is never lowered for a partner: an org whose log has fewer has nobody admitted. A space made by an org without independent witnesses is never host-confidential.

**The price of a partner without witnesses.** Nobody but itself watches its log, so it can show different members different devices of its own people. The list an org installs protects that org from the partner. Only the list the partner installed protects the partner.

**A principal keeps its org.** A first device can certify itself. A partner could copy that certificate and sign a credential of its own for the person. To prevent this even on first contact, a new principal ID commits to its home organization. It is the first 16 bytes of SHA-256 over the ASCII string `ratatoskr.principal-home/1`, the raw organization ID and a fresh random 16-byte public nonce, in that order. The authority signs the nonce in the credential. For a separate authority, `rtkd org-root invite` chooses the number and shows the ID before signing the invitation plan. The service checks that pair with `PrincipalCredential::id_for_home` and signs the same pair on enrollment. Renewal, recovery, restore, renaming and root changes preserve both. An ID made without this evidence works only within its home deployment.

**What a device checks.** The credential must verify under the pinned root and the ID must match its org and nonce. A first introduction also needs the principal's witnessed KT lookup. This covers invitations, join requests, link creators and redeemers, membership changes and the members presented in a Welcome. A lookup that selects a partner before an introduction must itself prove the binding in that partner's log. A handle additionally needs its exact lookup in its own domain. The device takes a journal receipt or progress statement only under the broker key pinned for the verified home. Roles and departures use the org from the verified credential. A name shown at a decision never replaces the organization ID.

**When evidence is missing.** The home is unknown (`policy-input-stale`). The device keeps the facts and journal position it already has. Pending introductions, reservations and journal reads are retried. A nonce that gives a different ID is a forgery (`signature-invalid`). That answer cannot change the home or prevent a valid answer from a different log being checked.

**At the broker.** A foreign session or revocation needs a credential whose ID matches the named organization. The peer must be pinned for that organization. The home broker checks a device against its current KT entry and signs the public nonce with its admission. The sequencer verifies the binding before admitting the device. A later journal read must name the home proved by the admission receipt. A missing proof can be supplied on retry. A mismatched record cannot advance the journal or change the roster. When more than one peer is configured for the same organization, a question that requires a single home waits for an unambiguous route.

**A domain belongs to one org.** A list that names the own org's domain for a partner, or one domain twice, counts for nothing.

**Roles** (§18.6). A role that somebody of another org issues carries only rights that person holds in the space (`require_delegated` in `rtk-sdk/src/governance.rs`).

**An agent accepts no inviter from another org by itself** (`agent_allow_matches` in `rtk-policy/src/consent.rs`). A person decides.

## What an operator sets up

Both servers peer, and both organizations install each other's connection file in their list. A broker trusts a peer only with a witnessed head of each of its orgs' logs that is less than an hour old. It reads those heads itself from the address in the `kt` file (`LogSource`), every ten minutes. Without an address somebody has to bring them, and the broker does not start with an old one.

The partner list confirmation, invitation from a foreign sequencer and space label explain the route (§18.7). The sequencer sees membership and timing for the whole space. Both servers see headers for traffic they handle and the space, device, cursor positions, revocation identifiers and timing of feed queries. These queries carry no secret values. The label links to each operator's statement.

## Three or more organizations

The operator can publish the root-signed list at `/v1/partner-orgs` with `rtkd server peer publish`. This exposes the listed connection addresses. A connected member can retrieve it with `rtk install --fetch-partners`. The daemon periodically fetches signed lists from installed partners when there are at least two. SDK hosts use `refresh_partner_lists`. Before admission into a space spanning more than two organizations, the endpoint checks every pair for matching root, broker and KT pins. A partner cannot add trust on this device. An observation older than the stricter of the deployment and space KT freshness limits leaves admission waiting for fresh evidence. A signed omission denies admission. An operator changing pins should publish the replacement and restart member daemons with the same list.

## What is left

- **Introductions reach only a direct peer.** A space works through a forwarding broker, an invitation does not: the forwarding broker knows no such recipient.
- A guest ticket must come from the local server or exactly one installed partner. A different origin is refused with `target-mismatch`. [How guest tickets cross the peer link](join-links.md#guest-tickets-between-partners).
- **The directory lists what the own broker serves.** Somebody who knows a space at a partner can ask to join it.
- **The list counts from the start of a session.** A partner taken off it while a session runs is followed until the next one.
- **Offline bundles between members of two orgs** carry the head of the sender's own log, which the receiver compares with that of its own. Nobody has tried what comes of it.

## Device removals during a partition

The daemon checks member journals every minute, skipping overlapping rounds. Each pass reads up to 64 pages and reserves capacity for a home read while partners are silent. New journal information triggers a check of the affected spaces. After each timed removal pass the daemon looks again for the next turn within that interval. A silent sequencer, a missing journal prefix or the absence of an authorized remover can still delay removal. Pending work follows the normal outbox retry and reconciliation rules.

## Waiting for a private lookup

The sequencer can report that it has established access on the authenticated link. This signal carries only the pending request number. Each relay accepts it once from the peer asked and passes it back under its own incoming number. This retires the short discovery deadline for that question only. The ordinary limit of 30 seconds still applies. A confirmed member can receive a definitive miss in that space even while a different peer is unavailable. Without confirmation, private and absent spaces keep the same response window and availability check. Lost progress grants no access and can cause a retry.

## Contact from a shared space

After a closed recipient's home declines a group invitation, the sender can name a space they already share. The SDK prefers a space sequenced by the recipient's home. Otherwise the recipient's home learns the shared space and its sequencer. It asks only that pinned sequencer, naming the recipient and the sender's principal, device and admitted key. The sequencer checks the roster and signs the exact question with a fresh challenge from the home. Each broker verifies the recipient's completed admission for this home and sequencer. An answer never authorizes a later invitation. Individual refusals and rates still apply. This composition is unreviewed.

## Revocation evidence after an issuer change

A principal revocation carries the credential and the issuer certificate from the journal. A receiving broker that no longer lists that online issuer can still check the certificate against the organization's current root at the credential's issue time. This grants no admission rights. A changed or compromised root cannot be replaced by anything a peer sends on this path. Unverifiable events wait in the bounded queue until trusted evidence arrives. The queue holds at most 256 entries and 512 KiB per peer. Overflow stops checkpoint advancement and triggers replay after a change or five minutes.

## A device number shared by two people

The home certifies a principal and device together (§4.1). The broker checks both against the enrolled key before selecting a queue, cursor or sender chain. The first holder keeps the original storage address. A second holder gets a separate address derived from both identifiers. A stored address grants no membership. The signed header retains the device number, and the endpoint uses the signature and certified key to distinguish the two sender chains. An MLS removal by number alone refuses an ambiguous target. What a member is told, shown or allowed goes by person and device: comparisons, admissions, rights, issuer keys, reports, claims, attempts and the participants of a call. To vouch for an admission again where two members have the number, name the person as well (`principal`).
