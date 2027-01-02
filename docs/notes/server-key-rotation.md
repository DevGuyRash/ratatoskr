# Broker and log signer replacement (§7.6, §23.4)

Checked 2026-12-30 against [C2SP tlog-checkpoint v1.1.0](https://c2sp.org/tlog-checkpoint@v1.1.0) and [C2SP tlog-witness v1.1.0](https://c2sp.org/tlog-witness@v1.1.0). The existing checkpoint signs an origin, tree size and root. A witness checks consistency from its own stored size. The following use of those interfaces is specific to Ratatoskr and awaits review.

Each transition has a separate single-leaf origin ending in the SHA-256 digest of its canonical record. Both log keys sign this tree through `RecordLog`. Both broker keys sign the same record as broker statements. The record names both pairs of keys and the unchanged VRF key. Members verify continuity against their installed pins. Witnesses verify continuity against their registered log key. Their last signed head remains the starting point for consistency even when it was issued before the change. New checkpoint submissions require the replacement key.

The private file retains the derived keys for data already on disk and replaces the seed from which both retired signers could be recovered. It also retains the audit heads and the exact digests of witnessed snapshots at each cut. This protects continuity on restart, including when no new checkpoint has been published. As before, the original private file and any backup containing it require protection against disclosure and rollback.

## Who takes a change

One rule decides it for devices, partner servers and custodians: `KeyNews::follow` in `rtk-broker/src/keys/rotation.rs`. Both keys have signed each step, the steps follow each other, and the line goes on from the log key that the reader knows. That key may be an earlier one or one from the middle of the line, so a reader who was away follows several changes at once.

Where the reader pins independent witnesses, both signatures are not enough, because a thief of the old key file can make them too. A cosignature isn't enough either. It covers the origin, the size and the root of a log and not the key that the head was shown under, so a thief could put a signature with their own new log key beside a genuine head. Therefore each change is an entry of the server's own transparency log. The server enters it when it starts after the change, and shows with its changes where each of them stands under its present head. The reader takes them when enough witnesses signed this head recently and every step is in the log under it. The witnesses only take a new log key from their own operators.

Where a server's log isn't pinned at all, or only its own operator witnesses it, both signatures decide, and the first change that a reader hears of wins. The space's label says then that it has no independent witnesses.

## A plan that names a replaced key

A succession plan names servers by the key of their day. The server keeps its signed changes and the audit heads at each cut in `key-line.rce`, beside its private keys. A replacement started on the same directory reads them there and puts them into its proposal, together with its own. Each member and each custodian holds them against the changes it already followed. A second change away from the same key is refused with `fenced`, so whoever kept the old key can't lead a plan elsewhere.

If the server was lost before a device heard of the change, that device takes it from the proposal where the server's own log key is all that confirms a change. With independent witnesses nobody can show their word any more. The device then answers `policy-input-stale`, and its operator takes the signed change with `rtkd server follow-keys`. A custodian in the same place refuses to move its secrets until it has been shown the witnessed change.

Anybody can read the signed changes and the log's head at `GET /v1/kt/key-changes`. An endpoint follows a partner's server through that path.

## Partners

A server files what it knows of a partner under the oldest key it met the partner by, so a change moves nothing. What it followed is kept in `peer-heads/partner-keys.rce`. The greeting between two servers carries each one's changes, and a partner that was away catches up over several at once. A second change away from the same key is refused with `fenced`. Where the partner's organization has independent witnesses, the change has to stand in the log that the entry pins. A server whose entry pins such witnesses, but not the log that the change belongs to, is not followed by itself. Its operator gives the signed change as a file for `key_changes`. A request can name a parent that was ordered under an earlier key of another server. Its proof then also shows that the earlier key had vouched for the position before it was replaced. Without that it is refused.

## Spending limits

A custodian reads the spend register of a secret from the positions that the server ordered. Those from before a change are signed with a replaced key, which whoever stole it can still use. So a device hands them over with the path that shows that the key had vouched for exactly this position, and asks the server for it where it doesn't have it yet. A receipt for a journaled attempt has no such path. The device has the server sign the same receipt again under its present key. The journal knows the attempt and enters nothing twice.

## The nodes of a cluster

Every node of a Raft cluster has a key of its own. Its member ID stays the one of its first key, because its vote and its leases are kept under that name. The nodes don't take each other's changes from the greeting. The operator stops them all, changes each one and names each signed change in `key_changes` of that node's entry on the others. The node that writes the log enters its own change and those it knows of the others.

## A server that members appointed

`rtkd server rotate-node-keys --config` also works on a server that took over conversations. Before the change it stores its acknowledgment and the receipt, signed with the key that the votes name. At the next start it moves the register of the designated broker, the fence of the files and an archive's lease to its new name. `rtkd server rotate-keys` is for a personal server and refuses an appointed one.

Members know an appointed server by its key, and by the name and key of its own log, which it signs when it takes the conversations over. A device or custodian follows its later changes as it follows the home's: the change must be in that log, and where the home has independent witnesses, the same ones must have signed the log's head. So name them in the file under `journal.witnessing` of the replacement before you change its keys. Each witness takes on the new log by its name. Without witnesses there, members don't follow by themselves, and the operator gives them the signed change for `rtkd server follow-keys`.

The nodes of a cluster that took conversations over share one key. Stop them all and change it on one node. On each other node run the same command with `--cluster-seed FIRST_DIR/sequencer-N/broker.seed`, where `FIRST_DIR` is the first node's state directory or a private copy of it. Use a copy of the directory and not of the single file, because the list of what the old key vouched for lies beside the seed. The node takes the new key from there and closes its own audit log under the old one. Start the nodes when all have changed.

## What is signed before the old key goes

Two files are written with the old key and read at the next start, so a stop in between loses nothing:

- `key-handovers.rce` holds the statement for readers of copies that the old key passes each conversation on to the new one.
- `custody-pages.rce` holds a last page for the custodians of each conversation with secrets. If the server is lost before it signs one under the new key, the members' appointment carries the old page, and the secrets can follow.

A server started with private keys older than its `key-line.rce` refuses to start with `fenced`. Put the present `broker.seed` back.
