//! Fixed burn labels and the twelve stated limits (§8.1, §8.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurnProvision {
    CompliantDeletion,
    SignedDeletionClaims,
    CryptographicErasure,
}
impl BurnProvision {
    pub const ALL: [Self; 3] = [
        Self::CompliantDeletion,
        Self::SignedDeletionClaims,
        Self::CryptographicErasure,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::CompliantDeletion => {
                "enforced within compliant software; advisory against hostile parties"
            }
            Self::SignedDeletionClaims => "advisory",
            Self::CryptographicErasure => "enforced-conditional",
        }
    }
    /// What it is, with its label, as every answer about a deletion says it.
    pub fn line(self) -> String {
        let what = match self {
            Self::CompliantDeletion => {
                "Compliant deletion: Ratatoskr software stops access and deletes the message at the server and at every member. Nobody can check from outside whether a host or a member runs it."
            }
            Self::SignedDeletionClaims => {
                "Signed deletion claims: the server and each device sign what they did and when. That is a claim, not a proof."
            }
            Self::CryptographicErasure => {
                "Cryptographic erasure: once every copy of every key to the message is destroyed, whatever is kept of its ciphertext is unreadable. A device can confirm only its own copies."
            }
        };
        format!("{what} Label: {}.", self.label())
    }
}
/// §8.1. Where the cryptographic erasure of a deleted message stands on the device that answers.
pub const EPOCH_CURRENT: &str =
    "This device deleted the message. Its keys go with the next key change of the space.";
pub const EPOCH_OVER: &str =
    "This device deleted the message, and the keys that could open it are gone here.";
pub const CHAIN_LIMIT: &str = "A valid chain shows consistent headers and authorized tombstones. It does not show deletion, agreement on rendered content, or application of a burn.";
pub const WITHHOLDING_LIMIT: &str = "Withholding a message until its time trigger fires is indistinguishable from ordinary delay except by monitoring delivery latency.";
/// §8.1, §9.2. What a server's deletion claim leaves out for a message with files.
pub const FILES_REMAIN: &str = "A burn ends access to the files through this message. The server's deletion claim leaves out their bytes. They may stay for another use or a retention duty, or until the server removes them. A transfer under way can still finish, and whoever keeps the sealed message can recover the key of its file.";
pub const BURN_LIMITS: [&str; 12] = [
    "Model providers that already received the content in a context window.",
    "Copies, screenshots, logs, or swap space an endpoint wrote outside Ratatoskr.",
    "A compromised or non-compliant endpoint.",
    "A host that copied ciphertext before deleting it.",
    "User backups or archive copies taken before a trigger was added.",
    "Broker backups, until their declared backup retention runs out.",
    "Webhook sinks choose their own retention. A burn-by hint is advisory with no bound. The window for bytes in flight is the burn feed staleness bound plus transmission time.",
    "Content mirrored to a bridge platform or relayed to a human mailbox, and notices already sent. Platform deletion requests are E3 and advisory, with no bound.",
    "A secret value already used at, echoed by, or extractable through a destination. Envelope burn stops future uses; rotating the credential at its source is the remedy for past ones.",
    "Link holders who acquired ciphertext and key. Acquisition, not decryption, is the boundary; acquired boxes can be decrypted after expiry.",
    "Quoted excerpts already injected into a model context before the burn was applied.",
    "Local search indexes and notification flags on endpoints that do not run compliant software.",
];

/// §8.10. Uncontrolled copies need no receipt. Supply the message's historical exposure
/// paths (§7.10), including possible deliveries, even after expiry or revocation.
pub fn applicable<'a>(
    kind: &rtk_types::Kind,
    quoted: bool,
    paths: impl IntoIterator<Item = &'a rtk_proto::DisclosurePath>,
) -> Vec<&'static str> {
    use rtk_proto::DisclosurePath;
    use rtk_types::{Kind, LinkLevel};
    let [
        model,
        outside,
        hostile,
        host,
        user_backup,
        broker_backup,
        sink,
        mirror,
        secret,
        link,
        quote,
        indexes,
    ] = BURN_LIMITS;
    let mut limits = vec![model, outside, hostile, host, broker_backup, indexes];
    if *kind == Kind::Secret {
        limits.push(secret);
    }
    if quoted {
        limits.push(quote);
    }
    for path in paths {
        let limit = match path {
            DisclosurePath::Webhook => sink,
            DisclosurePath::Bridge(_) | DisclosurePath::Notify(_) => mirror,
            DisclosurePath::Link(LinkLevel::L1 | LinkLevel::L2) => link,
            DisclosurePath::Backup | DisclosurePath::Archive => user_backup,
            _ => continue,
        };
        if !limits.contains(&limit) {
            limits.push(limit);
        }
    }
    limits
}
