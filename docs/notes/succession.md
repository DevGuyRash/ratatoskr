# Changing the sequencer of a space

Design for PRD §§7.7, 18.2–5, 19 and C3. The first step covers loss of the server process and its signing key. The operator can still give a different server in the same organization exclusive use of the live storage for one direct space.

## First step

The direct space has one original, unrotated device per principal. The creator names up to eight eligible broker IDs through `PolicyChange::successors`, commits the change and publishes the broker policy before the loss. The broker and both endpoints must have every position from their respective starts through the same tip. The implementation bounds the proposal at 4,096 positions and refuses gaps, including burns. The storage contains just this space and its dependencies. Use the single coordinator with the former service stopped.

An operator calls `rtk_broker::succession::propose` on the surviving stores. The members exchange the proposal and votes outside the failed service. Each uses `Endpoint::approve_succession` with separate confirmation. Start the replacement with `BrokerBuilder::succeed`. Each endpoint checks both votes and the signed `Broker::installed` reply in `adopt_succession`, then connects with `BrokerClient::start_successor` for this space. A repeated appointment needs no new vote. Neither the transport address nor a member's request sets the trusted key.

These are broker and SDK entry points. The replacement has no new authority over identity, account recovery, key transparency or the other spaces of a member. A restarted endpoint retains its pin and still needs its normal startup comparison before acting. The appointment cannot substitute for that comparison.

## Separate work

- Independent destination storage, migration of unrelated spaces, remote coordination and cross-server partnerships need an independently established source and completeness proof.
- Discarded history, gaps, effects after the last common point and restoration from an older backup need the reconstruction below.
- Two servers claiming the same space on independent copies need retirement and reconciliation. The shared fence only controls writers using that storage.
- Full §18.4 includes group and bridged electorates, changes of voting device and progress when a designated device is lost. Their rules below are design requirements.
- §7.7 and recovery from conflicting histories need a new MLS group. An endpoint holding the contradiction stays stopped.

## What a candidate can trust

The operator attaches the original fenced primary (or its synchronous failover) and both original journals, with the deployment's normal completeness and witness checks. The candidate gets its own signing key. It must already be trusted to host this data. Giving it an organization's entire database to recover one space would disclose other spaces. Use dedicated storage or isolate the space and all its dependencies first. This does not establish a partnership or authorize forwarding.

The primary and applied authority journal establish the space ID, policy generation, eligible broker keys, membership lock, committed roster, device keys, rights and current holder. A member can carry signatures between machines. A member cannot supply the root of trust, declare a roster, reserve an empty space at the candidate or choose which restrictions to copy. A signature under a predecessor key supplied by the proposer solves none of those problems. Even a genuine former roster can be obsolete.

An existing space needs a policy naming eligible replacements while its sequencer is still available. Absence means nobody is eligible. For independent destination storage a deployment would also need to establish the source and space binding independently of the proposer before the outage, preserve an authenticated snapshot and complete suffix, and have access to the latest independent authority and execution evidence. Without those inputs refuse the move. A signed bundle of selected messages cannot establish completeness.

## What the members sign

Use the last checkpoint all signers verified. Bind the space, outgoing broker, current generation, policy, voting devices and sequence history into the checkpoint hash. Cover the common identity of each item, including position, header digest, time and MLS epoch. A recipient's wake grant can differ. A member joining part way through checks its own admission and the suffix it holds. Someone who held the earlier history must attest to it too. Each endpoint checks against its own MLS membership, policy, received annotations and generation high water before signing and again before adoption. It preserves its decision across restart.

Both distinct principals of a direct space sign. For a group use the configured attainable strict majority of distinct administrators, by default a bare majority. A bridged pair needs the counterpart and, when linked with enrolled devices, the represented principal. The bridge has no vote. Ambiguity about these roles stops the move. One principal has one vote. Designate one device per principal from the fixed roster so two devices cannot vote independently. Loss of that device can cost availability. Majority intersection only applies to the same electorate. Competing valid appointments are a contradiction, never a tie broken by arrival order.

The statement names the new broker, the anchor position and hash, and exactly the next generation. The generation stamped on the last agreed item may be older than the lease that ordered the last work. Use the current predecessor fence, check both journal generations, reject regression or overflow and never lower an endpoint's high water. A still higher local storage fence cannot be substituted for the approved number. Once installed, an ordinary later acquisition by that broker can advance the lease again.

## Installation and return

1. Recover both journals. Require their applied positions and hashes, the complete sequence through the checkpoint, and matching derived state. With the intact primary at the agreed tip the original transactions already hold deduplication, claims, balances, spend, approvals, retention and restrictions. No reconstruction from message headers is necessary. Reject missing material before altering a fence.
2. Under the primary writer lock recheck the predecessor and agreed state. Persist the full validated appointment as pending and replace the primary holder at the signed generation atomically. Advance both journal fences to that same generation and holder, including the object journal's conditional head. A pending space serves nothing. Retry the same transition after interruption, without taking another generation.
3. Commit the appointment through the authority journal. Its durable append is the commit point. Apply before service. Recover a committed decision by replay, including after loss of the reply. No ordinary lease, delivery, claim, grant or effect can slip through a partial installation. The first new item belongs at the anchor plus one.
4. Members independently check the decision and pin the new key for this space. Preserve signer intervals for historical items. Reject the old server for new items and current statements even if it claims a higher generation. An appointment gives no authority over the endpoint's other spaces, home identity or log.

The old writer loses the primary row and both journal heads. Restart must check the persisted designation before acquiring even a later lease. A returning server can still serve its unrelated spaces. No write to one database can instantly stop a process on an isolated copy. Keep that copy out of service until it has learned and durably recorded retirement. Endpoints that have adopted reject it regardless. A partitioned member cannot know about an appointment it has never seen. Liveness assumes crash faults. A malicious server can withhold or fork data. Detection depends on members comparing evidence (§18.5).

## When the checkpoint is behind

Do not serve from an unmodified primary beyond the anchor. Exclude that tail from accepted history on server and endpoints, preserve evidence separately and revalidate E1 work and claims. Recompute conditional writes, registers and spend from the surviving history. Retain burns, removals, revocations and other restrictions from independent authority. Never restore permission just because its withdrawal fell in the tail.

Reconcile E2 by lookup with the original external key. E3 attempts after the anchor and secret uses with discarded reservations become outcome unknown and need reconciliation. An evidence gap covers every E2 or E3 request that could have run since the last established head, including closed claims and offline executors. Report them as `outcome-unknown: evidence-gap` and never retry on that basis. Missing journal completeness invokes §19 closure. No appointment can undo an external effect.

Conflicting broker signatures require a common point strictly before the fork. Keep the contradiction and evidence, stop sending and automation, appoint the successor and visibly establish a fresh MLS group with the checkpoint-agreeing members before resuming. Clearing a flag on the existing group cannot do this. Unrelated contradictions remain blockers. Until reconstruction or reinitialization is available, refuse these cases even with a quorum.
