
### Naming a drop agent (§13.5)

The receiving member runs `rtk link create --args @offer.json` with the post verb, space, level, repeatable mode, exact expiry, uses and `receive_for` set to the creator's principal. For a secret box the receiving member also supplies its own `secret_intake`. This prepares a signed `drop_offer`. No link is published at this step. The creator repeats those public settings with the returned `drop_offer` in place of `receive_for` and without the receiver's intake. Only the creator supplies a link passphrase, shortener or gateway. The creator's usual rights and approvals apply. The agent checks the sealed declaration against its own offer and screens deposits with its own consent rules and sending authority. The creator never needs the receiving key.
