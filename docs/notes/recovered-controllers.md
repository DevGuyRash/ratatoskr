# A recovery that brings back the device that decides (PRD §4.6, §12.9, §20.1)

A person has one device that decides for them. When it is lost, the recovery code puts another in its place. This note says what the principal's identity journal accepts for that, and what somebody gains who holds one piece of it. The steps for the person are in `crates/rtkd-core/README.md`, "Replacing the device that decides for you".

## What the journal accepts

| Statement | Who signs it | What it does |
|---|---|---|
| The recovery's announcement, which names the controller keys that take over (`RecoveryAnnouncement`, `ControllerRecovery`) | the new device and the recovery signer that admitted that same device | Opens the 72-hour window, counted from the journal's time. The old set stays in force until it ends. Then the named keys replace the whole set, whatever was changed in the meantime. |
| Where the new device stands, and that it holds each of those keys (`DeviceStanding`) | the new device and each key | Part of the same record. Without it the new device decides nothing. |
| An objection (`DeviceControllerVeto`, `RecoveryControllerVeto`) | a device of the principal, or its recovery signer after the code was used | The controllers stay as they are, and neither the new device nor one it linked gets a high-risk right. |
| The removal of the new device before the window ends | another device of the principal | The controllers stay as they are. |

Keys that are named without both signatures are left out, and the recovery still opens its window. The recovery signer's word counts once: the same statement journaled again changes nothing. Controllers that the organization manages are never taken over (its custody statement is in the journal), and neither is a contested set, which the identity authority re-establishes.

## What a thief can do

- **With the code alone:** everything, if nobody objects for 72 hours. §4.6 concedes that for a bearer secret. Until then: no high-risk right and no controller. A recovered device can remove the others at once, and a removed device's objection reaches the journal no more (`docs/FOLLOWUPS.md`).
- **With the lost phone, unlocked:** they decide until the window ends, as before. Changing the set quickly does not help them, because the recovery replaces whatever is in force. They can object and so stop the recovery. On an installed service root removes that device first; elsewhere the authority's re-identification remains.
- **On the daemon's machine (an agent):** it can object or not pass texts on, so it can prevent a recovery. It cannot complete one or slip its own keys in.
- **With the code and the daemon's machine:** everything after 72 hours. The owner hears of it only from members of their spaces.

## Left as it is

- Members read the sentence of §4.6, "No device survived", also when the daemon's own device did. The PRD has no other sentence for this case.
- An objection does not open the authority's re-establishment of the set. If it did, an agent on a founder's machine could object and then establish keys of its own.
- The holder of the old code cannot object with it, because using it replaced the signer.
