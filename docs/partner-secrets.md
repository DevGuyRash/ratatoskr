# Secrets in a partner space

Both administrators must agree to the partnership and peer the servers. Each installs the list signed by their own organization’s root. A server connection alone gives no authority. Space membership, the secret’s class, rights, consent and the recipient’s custody requirements still apply. A bridge cannot receive a secret.

Install the signed list on each device with `rtk install --partner-orgs LIST` or use the system installation’s `--partner-orgs SERVICE=LIST`. Restart the daemon and its custodian. On a separate custodian machine, first compare the home connection fingerprint independently and run `rtkd remote-custodian trust --state-dir STATE --connection FILE --fingerprint PRINT`. Run `rtkd remote-custodian partners --state-dir STATE --partner-orgs LIST` there and restart the custodian. Use the current pinned home root to sign. Replace the entire list on each machine to remove a partner. Install a signed empty list to remove all partners. A disconnected machine only learns of the change when updated.

The custodian checks the home root signature at startup. A listed partner may certify another recipient under its own log and witnesses. Only the home organization can certify this custodian’s device or its person’s deciding device. Each log keeps its own high-water mark across restarts.

For a space ordered elsewhere the custodian checks a completed admission against the installed keys. The device signed permission for that space and sequencer, the home server validated the device and the named server signed the admission. That historical evidence identifies the sequencer. It grants no present membership and supplies no revocation time. Each page must also answer this custodian’s own challenge under that sequencer’s signature. After withdrawal even a previously fresh partner page stops counting.

## What each operator learns

A request for a fresh list goes through the member’s own server to the space’s sequencer. Both servers and any forwarding server on that route can see the device, space, journal scopes and cursors, request timing and size, and the returned revocation identifiers, issuers and generation limits. A single-space query can reveal activity even without a new message. The query has a random challenge and no secret handle. The reply covers the journal, so it can name other ended secrets in that space. A membership upgrade also names the principal, organization, device certificate and designated sequencer.

The sequencer sees the space roster and public headers for all members. The other server sees the traffic it carries for its devices. Sealed gifts, acceptances and use records do not give either operator the value. The destination of an authorized bound use may receive it. A controller reveal opens only on the deciding device.

When a current list cannot be confirmed, use waits with `policy-input-stale`. Check the partner connection, the space server and the clocks. A retry continues from the custodian’s own last accepted cursor. A live notice can end a secret immediately, but cannot keep any other secret fresh.
