# Spaces with members at two brokers (PRD §18.1): what works, what is missing, how to build it

PRD §18.1 says that a space can include members homed on different brokers. **In this build it cannot.** This note says what exists, the four things that are missing, the decision about trust between orgs, and an order to build it in. It was written on 2026-12-23 from the code at `e03d2123`.

## What works today

Brokers of different orgs peer over mutually authenticated TLS, with each other's root pinned and a witnessed checkpoint of each other's log that must stay fresh. Over that link they relay requests, answers, deliveries and pairing ends for a space that one of them sequences, look up handles in each other's log, vouch for a device's admission, serve a member the identity journal of a principal the other homes, and carry revocations ahead of other traffic. `rtk-broker/tests/federation.rs` covers this with clients that speak the broker protocol directly. No endpoint takes part in it.

## What people see

| | Until this change | With this change |
|---|---|---|
| `rtk join` for a space that a peer sequences | `not-found`, as for a space that does not exist | `capability-absent`: "this space is run by another organization's server, and this version cannot join it" |
| `rtk dm` to somebody the inviter's own broker does not serve | `ceremony-required`, as if the invitation waited for its recipient. It had already ended with `not-found`, which only `rtk airlock list` showed | `not-found`, with the reason: nobody with this identity takes introductions at this server, and this version cannot invite people whose server is another organization's |
| An invitation that names another sequencer, handed to a client built on the SDK | The person is asked and consents, and the endpoint then cannot verify what the space's broker signs | `capability-absent` before anybody is asked or anything is signed (`space::require_own_sequencer`) |

The first column is read from the code at `e03d2123`, not from a run.

A space that shows its card to nobody stays `not-found`, so that its existence is not given away (§13.9). The answer to `rtk dm` covers a stranger and a person at another broker alike, because the broker cannot tell them apart. It still names the proposal that carries the invitation another way. With the shipped programs the third case does not occur, because of gap 2. A join link made at another broker is refused with `target-mismatch` before anything is exchanged (`rtkd-core/src/ops/link.rs`).

`rtk-e2e/tests/across_brokers.rs` tests the first two with shipped daemons and two peering brokers. `rtk-e2e/tests/federated_space.rs` tests the third, beside a control in which members of two orgs share a space at one broker.

## The four gaps

1. **An endpoint trusts one org.** A daemon pins one org root (`rtkd-core/src/endpoint.rs`), and `TrustAnchors::kt` (`rtk-sdk/src/facts.rs`, `KtTrust`) holds one log with its witnesses. It cannot authenticate anybody of another org. Nothing that ships can add a second.
2. **Invitations do not cross brokers.** The broker keeps an introduction under its recipient (`rtk-broker/src/introduction.rs`) and answers `not-found` when that principal publishes no card there. It does not ask its peers. The join card of a space is not relayed either.
3. **An endpoint knows one broker key.** It checks the Welcome's commit, every delivered item, burns, budgets, receipts and evidence against `TrustAnchors::broker`. A relayed item keeps the signature of the broker that sequenced it.
4. **Startup and freshness come from the home broker alone.** `endpoint.startup`, `endpoint.feeds`, `endpoint.evidence` and `burn.sync` are answered by the broker that receives them, which does not hold the space. A member would be blocked after its first restart, and its authority would go stale.

## The decision about trust

**Decided by the coordinating agent on 2026-12-23, and open to change by the owner:** an administrator installs a signed list of partner orgs. Each entry names the partner's org root, its log with that log's witnesses, and its broker's key. This is §18.1 in its own words: "trust between orgs is explicit: pinned roots plus witnessed KT."

An endpoint rests on what the administrator pinned. The sequencer an invitation names, which the inviter's device signs, and the peer directory the home broker signs must both agree with it. Neither is believed by itself.

Not chosen: each person pinning the partner in a ceremony, which would make everybody compare fingerprints for a decision that is not theirs; and taking the partner from the home broker's peer directory, which is that broker's word alone.

An inviter from another org stays a question for a person. An agent accepts none by itself (`agent_allow_matches` in `rtk-policy/src/consent.rs`).

## Order of building

1. **Partner list.** The signed document, its installation beside `kt-trust.rce`, and its removal. `TrustAnchors` takes several roots already; `KtTrust` has to become one per org, chosen by the org of the principal whose proof is checked. The test is that a daemon records and verifies a person of a partner org, and refuses one of an org that is not listed.
2. **The sequencer's key per space.** `rtk-sdk/src/sequencer.rs` on `feat/w2-succession` has the lookup and the list of places that need it. Take the key from the partner entry, not from the peer directory. That branch's routes, sessions with other brokers and undo journal are for succession and are not needed: the home broker relays.
3. **Freshness, startup, evidence and burns.** Let the home broker relay these when all the spaces asked about are at one peer, and let the endpoint ask per sequencer and keep its marks per sequencer (`marks_in`, `apply_feeds_of` and `refresh_from` on the same branch, never compiled). Decide what a restart does when the peer is away: only that space should wait, not the whole endpoint.
4. **Invitations across brokers.** Relay the introduction steps and the join card to the broker that serves the recipient or the space. The recipient's broker applies its own limits and its answer stays the same for everybody it does not know.
5. **Remove the refusals** listed above, and prove the feature with shipped `rtkd` and `rtk`: invite, accept, write both ways, restart either side, remove the member and see that nothing arrives any more, in a direct space and in a group.

Steps 1 to 3 each stand alone behind the refusal. Only step 5 makes the feature visible.
