# A recovery that brings back the device that decides (PRD §4.6, §12.9, §20.1)

A person has one device that decides for them. When it is lost, the recovery code puts another in its place. This note says what the principal's identity journal accepts for that, and what somebody gains who holds one piece of it. The steps for the person are in `crates/rtkd-core/README.md`, "Replacing the device that decides for you".

## Evidence in a device history

The original certificate and its admitting key travel with a `DeviceProof` in `ChainEntry` and in the journal's `Admitted` record. For a recovery the journal carries the signed announcement and the countersigned code change together. A reader retains the announcement in the chain and verifies it with the admitted key on reconstruction. The authority retains proofs by device ID across restart and transfer. A derived current certificate after rotation has no new admission proof.

A linked device signs its offer. The stored evidence carries the org, both nonces, expiry and offer signature. The certificate supplies the principal, device IDs and new key, and the admitting signature identifies the approving key. The ceremony checks expiry. Later readers reconstruct the invitation digest and verify the offer regardless of their clock. Direct admissions use the device's signature over the issued certificate digest. The first device uses its self-signature or the enrollment authority's attestation after ticket verification.

Both device keys sign the same rotation body, including the principal from the surrounding record. Neither removal nor rotation releases a key. These development formats replace histories without the required proofs. They have no migration.

When an independent recovery role is used, its public two-way binding and detached authorization accompany the certificate or removal, and the code change. The signer names the exact action, a temporary key that signs the individual records and the new public code key. For an objection the signer names the digest and no new code. A journal reader checks the grant and action at sequencing. A later expiry leaves earlier uses in force.

A device replacing a lost code can countersign a rotation signed by the new code with the controller set’s change threshold. The chain carries the threshold-signed changes from enrollment. A journal reader also checks which set was in force and whether a contest was open.

An independent recovery role is checked against the controllers that were in force when they granted it. Everybody knows the enrolled controllers from the credential. If others granted the role, its evidence carries the authority's signed statement on the set in force (`ControllerStatus`), at the binding and in every use. Without it the binding is refused, because nobody could use the role. `rtk key list` shows `recovery_binding` for each live role, which is the file that a recovery needs. A role stays valid when the controllers change later, until they revoke it or it expires.

## What the journal accepts

| Statement | Who signs it | What it does |
|---|---|---|
| The recovery's announcement, which names the controller keys that take over (`RecoveryAnnouncement`, `ControllerRecovery`) | the new device and the recovery signer that admitted that same device | Opens the 72-hour window, counted from the journal's time. The old set stays in force until it ends. Then the named keys replace the whole set, whatever was changed in the meantime. It carries the change to the next code as well (`SpentCode`), so the used one is void for everybody who knows of the new device. |
| Where the new device stands, and that it holds each of those keys (`DeviceStanding`) | the new device and each key | Part of the same record. Without it the new device decides nothing. |
| An objection (`DeviceControllerVeto`, `RecoveryControllerVeto`) | a device that was in the set immediately before the recovery was announced, also after a device of that recovery removed it; or the recovery signer after the code was used | The named keys never take over. The new device and whatever it linked get no high-risk right, and from here on they remove, link and replace nothing. They go on reading and writing. No other recovery takes the controllers over until this is settled. |
| A settlement (`RecoverySettlement`) | a device that no recovery brought, together with the recovery code in force or a live independent recovery signer | Removes any other device, also one that objected or that decides, puts the next code in force, and settles every objection made before. |
| The removal of a recovered device that was objected to | a device that holds the controllers in force | Settles that objection. The code this recovery brought signs for nobody any more. |
| The authority's re-establishment of the set | the identity authority, for somebody else than itself | Settles it. |
| The removal of the new device before the window ends | another device of the principal | The controllers stay as they are. |

Only the first valid announcement of a device counts, by its place in the journal. A repetition in other bytes opens no window, takes no objection and brings nothing. One whose keys were taken out on the way is none. Keys that another than the recovery signer named are left out, and the recovery still opens its window. Controllers that the organization manages are never taken over: its authority refuses such a recovery, and its custody statement in the journal counts too. A contested set waits for the identity authority.

## What a thief can do

- **With the code alone:** everything, if nobody objects for 72 hours. §4.6 concedes that for a bearer secret. Until then they read and write as this person and can remove the other devices, except one that decides. A removed device can still object: the broker takes that from it without a session, and nothing else. After an objection they can remove nobody, and starting again brings them no controllers.
- **With the lost phone, unlocked:** they decide until the window ends and can object. The person's daemon and code together remove the phone, so an objection only delays them.
- **On the daemon's machine (an agent):** it can object or not pass texts on, so it can delay a recovery. It cannot complete or settle one, because that takes the code or a live independent signer. The code that the daemon made for itself is destroyed when the person's own device is linked.
- **With the code and the daemon's machine:** everything, at once in part and after 72 hours whole.
- **At the broker:** readers take its time as it is. A broker that helps whoever has the code can date the announcement back to the last entry of the journal, or keep it from the other devices (`docs/FOLLOWUPS.md`).

## Without a session

The broker ends the sessions of a removed device at once, and the person's own device never has one. `POST /v1/recovery` (`RecoveryAppeal`) takes three things, each signed by a device that the principal had immediately before the recovery was announced, with the key it had then or one it rotated to since:

- to read that recovery, what was objected to it, and every other change of the device set, because a device that was away checks a recovery against the changes before it;
- an objection to it, while its window is open; a later one is refused as expired;
- the removal of the device it brought, once somebody objected, from the device that holds the controllers in force. It carries the principal's credential. The one journal entry is also the device's revocation: its sessions end, peers are told, and members put it out of their spaces.

The broker keeps with each announcement which devices the transparency log named at that moment. A device that was removed before is not among them.

## Left as it is

- Members read the sentence of §4.6, "No device survived", also when the daemon's own device did. The PRD has no other sentence for this case.
- An objection opens the authority's re-establishment of the set only for somebody else than the authority's own principal. Otherwise an agent on a founder's machine could object and then establish keys of its own.
- The broker takes a settlement only after a recovery was announced. Before that it knows no recovery signer, and could not tell a stolen phone's removal by the person from one by an agent.
- A daemon that serves agents is no device that decides, also where it holds the controllers itself. A recovered device removes it at once, as somebody whose computer was stolen needs.
- The holder of the old code cannot object with it, because using it replaced the signer.
