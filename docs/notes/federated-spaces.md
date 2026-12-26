# Spaces with members at two brokers (PRD §18.1)

**Switched off in this version** ([why](../FOLLOWUPS.md#spaces-and-members)). PRD §18.1 says that a space can include members homed on different brokers. This note says how that works here, who is trusted for what, and what is left. The code is in `rtk-sdk/src/partner.rs`, `sequencer.rs` and `contact.rs`, and in `rtk-broker/src/federation.rs`, `peer_trust.rs` and `introduction.rs`.

## How it works

Each device keeps its authenticated session at its own broker. It can fetch a public ticket box or log proof from a partner. A space is sequenced by the broker of the org it was made in. The other org's broker hands its members' requests over the peer link and hands the answers back. It cannot sign in the sequencer's place, and an endpoint checks every item of the space under the sequencer's key.

1. **An invitation crosses.** The inviter's broker hands each step to the broker that homes the recipient's org (`introduction.across`). That broker keeps the introduction like any other, with its own limits and refusals. The recipient answers at the own broker.
2. **The recipient joins.** The invitation names the sequencer and is signed by the inviting device. The endpoint takes the key of that broker from its own list of partners. A broker the list does not name is refused as `not-admitted` before anybody is asked.
3. **It stays current.** Revocations, burns, execution evidence and the state of this device are asked of each sequencer about its own spaces, and kept apart for each. What starts an effect in such a space needs current answers of both brokers: the home broker journals the revocations of this device.
4. **It starts again.** A reopened database may be an older copy. The home broker tells for its spaces, and each partner's broker for its own. Until a partner's broker has answered, its spaces wait: nothing is read or sent there. Nothing at home waits for it. What a partner's broker says about this device counts for its own spaces only: where it says that it saw a later state, the device starts anew there and in no other space.

## Who is trusted for what

**An administrator installs a signed list of partner orgs.** This was decided by the coordinating agent on 2026-12-23 and is open to change by the owner. Each entry is the partner's connection file: its root, its broker's key, and its log with that log's witnesses. The own org's root signs the list. This is §18.1 in its own words: "trust between orgs is explicit: pinned roots plus witnessed KT." A partner that is no longer on the list is a stranger again. What was said stays readable, and nothing more goes either way.

Not chosen: each person comparing a partner's fingerprint, which would make everybody decide something that is not theirs; and taking the partner from the home broker's peer directory, which is that broker's word alone.

**Each org's people are checked against that org's own log.** What an endpoint remembers of one log says nothing about another, also where two logs have the same name. A log that contradicts itself stops the spaces with that org's people, and everything only where it is the own org's log.

**The space's creator decides about witnesses** (open to the owner). Every member has to judge an admission alike, or one keeps an epoch that another refuses. So the org of the creator, which the signed policy fixes, decides whether the space asks for witnesses at all and how many. The number is never lowered for a partner: an org whose log has fewer has nobody admitted. A space made by an org without independent witnesses is never host-confidential.

**The price of a partner without witnesses.** Nobody but itself watches its log, so it can show different members different devices of its own people. The list an org installs protects that org from the partner. Only the list the partner installed protects the partner.

**A principal keeps its org.** A person's first device certifies itself and names no org, so any org's authority could sign a credential for that person. A broker takes a peer's word only for people its own log does not name under another org (`of_another_org` in `rtk-broker/src/identity.rs`). An endpoint keeps the org it holds somebody under, and only its own org's log corrects a partner's claim (`record_verified` in `rtk-sdk/src/facts.rs`).

**A domain belongs to one org.** A list that names the own org's domain for a partner, or one domain twice, counts for nothing.

**Roles** (§18.6). A role that somebody of another org issues carries only rights that person holds in the space (`require_delegated` in `rtk-sdk/src/governance.rs`).

**An agent accepts no inviter from another org by itself** (`agent_allow_matches` in `rtk-policy/src/consent.rs`). A person decides.

## What an operator sets up

Both servers peer, and both organizations install each other's connection file in their list. A broker trusts a peer only with a witnessed head of each of its orgs' logs that is less than an hour old. It reads those heads itself from the address in the `kt` file (`LogSource`), every ten minutes. Without an address somebody has to bring them, and the broker does not start with an old one.

## What is left

- **Introductions reach only a direct peer.** A space works through a forwarding broker, an invitation does not: the forwarding broker knows no such recipient.
- A guest ticket must come from the local server or exactly one installed partner. A different origin is refused with `target-mismatch`. [How guest tickets cross the peer link](join-links.md#guest-tickets-between-partners).
- **The directory lists what the own broker serves.** Somebody who knows a space at a partner can ask to join it.
- **A partner that changes its broker's key** ends the spaces joined under the old one. They stay readable.
- **The list counts from the start of a session.** A partner taken off it while a session runs is followed until the next one.
- **A space has people of two orgs at most.** A member can check the people of a third org only if its own administrator lists that org too, and whoever invites them cannot know. The invitation is refused with `capability-absent`.
- **A partner can claim somebody of a third org** whom an endpoint never met. Nothing that endpoint holds says otherwise.
- **Nobody is told at the consent** that another organization's server runs the space and sees its metadata (§18.7).
- **Offline bundles between members of two orgs** carry the head of the sender's own log, which the receiver compares with that of its own. Nobody has tried what comes of it.
