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
}
pub const CHAIN_LIMIT: &str = "A valid chain shows consistent headers and authorized tombstones. It does not show deletion, agreement on rendered content, or application of a burn.";
pub const WITHHOLDING_LIMIT: &str = "Withholding a message until its time trigger fires is indistinguishable from ordinary delay except by monitoring delivery latency.";
pub const RECIPIENT_COPY_LIMIT: &str = "Recipient-copy burn is local deletion, not cryptographic isolation. Independent access requires a separate MLS space.";
pub const BURN_LIMITS: [&str; 12] = [
    "Model providers that already received the content in a context window.",
    "Copies, screenshots, logs, or swap space an endpoint wrote outside Ratatoskr.",
    "A compromised or non-compliant endpoint.",
    "A host that copied ciphertext before deleting it.",
    "User backups or archive copies taken before a trigger was added.",
    "Broker backups, until their declared backup retention runs out.",
    "Webhook sinks that already received a delivery, including bytes in flight when a burn was sequenced.",
    "Content mirrored to a bridge platform or relayed to a human mailbox, and notices already sent. Platform deletion requests are E3 and advisory, with no bound.",
    "A secret value already used at, echoed by, or extractable through a destination. Envelope burn stops future uses; rotating the credential at its source is the remedy for past ones.",
    "Link holders who acquired ciphertext and key. Acquisition, not decryption, is the boundary; acquired boxes can be decrypted after expiry.",
    "Quoted excerpts already injected into a model context before the burn was applied.",
    "Local search indexes and notification flags on endpoints that do not run compliant software.",
];
