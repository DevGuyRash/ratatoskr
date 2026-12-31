# Broker and log signer replacement (§7.6, §23.4)

Checked 2026-12-30 against [C2SP tlog-checkpoint v1.1.0](https://c2sp.org/tlog-checkpoint@v1.1.0) and [C2SP tlog-witness v1.1.0](https://c2sp.org/tlog-witness@v1.1.0). The existing checkpoint signs an origin, tree size and root. A witness checks consistency from its own stored size. The following use of those interfaces is specific to Ratatoskr and awaits review.

Each transition has a separate single-leaf origin ending in the SHA-256 digest of its canonical record. Both log keys sign this tree through `RecordLog`. Both broker keys sign the same record as broker statements. The record names both pairs of keys and the unchanged VRF key. Members verify continuity against their installed pins. Witnesses verify continuity against their registered log key. Their last signed head remains the starting point for consistency even when it was issued before the change. New checkpoint submissions require the replacement key.

The private file retains the derived keys for data already on disk and replaces the seed from which both retired signers could be recovered. It also retains the audit heads and the exact digests of witnessed snapshots at each cut. This protects continuity on restart, including when no new checkpoint has been published. As before, the original private file and any backup containing it require protection against disclosure and rollback.

## A plan that names a replaced key

A succession plan names servers by the key of their day. The server keeps its signed changes and the audit heads at each cut in `key-line.rce`, beside its private keys. A replacement started on the same directory reads them there and puts them into its proposal, together with its own. Each member and each custodian holds them against the changes it already followed. A second change away from the same key is refused with `fenced`, so whoever kept the old key can't lead a plan elsewhere.

If the server was lost before a device heard of the change, that device takes it from the proposal where the server's own log key is all that confirms a change. With independent witnesses nobody can show their word any more. The device then answers `policy-input-stale`, and its operator takes the signed change with `rtkd server follow-keys`. A custodian in the same place refuses to move its secrets until it has been shown the witnessed change.

A server started with private keys older than its `key-line.rce` refuses to start with `fenced`. Put the present `broker.seed` back.
