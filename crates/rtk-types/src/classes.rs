//! Classification enums that labels, cards, and decisions share: what a member can be
//! stopped from doing, how its secrets and controller keys are separated, how it is reached,
//! and how much evidence stands behind a claim (§3.5, §4.1, §7.11, §12.5, §12.6, §12.9,
//! §13.5, §17.1, §17.4, §23.2).

use crate::error::ParseError;
use crate::macros::{serde_via_str, string_enum};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

const MAX_PARTY_LEN: usize = 128;

string_enum! {
    /// Endpoint enforcement class (§12.6). Ordered weaker to stronger.
    pub enum EnforcementClass {
        /// Unmediated: authority claims are advisory, with no bound; S2 secrets are refused.
        X0 => "X0",
        /// Mediated tools: enforcement covers the mediated paths only.
        X1 => "X1",
        /// Confined: every effect path passes the gate; enforced-conditional on confinement.
        X2 => "X2",
    }
}

string_enum! {
    /// Custodian class (§7.11). Declaration order is SC-1 first: stronger to weaker.
    pub enum CustodianClass {
        /// Separated: another machine, an HSM, or a credential service. Enforced.
        Sc1 => "SC-1",
        /// Isolated on the same host. Enforced-conditional on that isolation.
        Sc2 => "SC-2",
        /// Co-located: "secret custody: none"; S2 is refused. Not enforced.
        Sc3 => "SC-3",
    }
}

string_enum! {
    /// Controller separation class (§12.9). Declaration order is CC-1 first: stronger to
    /// weaker.
    pub enum ControllerSeparation {
        /// Separated: the controller key is on a different device or service. Enforced.
        Cc1 => "CC-1",
        /// Protected on the same host behind a user-presence step. Enforced-conditional.
        Cc2 => "CC-2",
        /// Co-located and reachable: "controller separation: none". Not enforced.
        Cc3 => "CC-3",
    }
}

string_enum! {
    /// Delegate class (§12.5).
    pub enum DelegateClass {
        /// Scoped-plaintext delegate in a separate OS user or sandbox.
        D1 => "D1",
        /// Parent-state delegate: attribution only, no isolation.
        D2 => "D2",
        /// A member with its own device and MLS leaf.
        D3 => "D3",
        /// A gateway delegate, isolated by the gateway's process and network boundary.
        Gd => "GD",
    }
}

string_enum! {
    /// Why a device does not publish X2 for its agents (§12.6).
    pub enum X2Withheld {
        /// The daemon is not ready to judge its agents.
        Starting => "starting",
        /// The daemon runs in a container.
        Container => "container",
        /// The launcher's construction does not work on this host.
        Construction => "construction",
        /// An agent has no command that the daemon starts.
        NoCommand => "no-command",
        /// An agent is configured to run unconfined.
        Unconfined => "unconfined",
        /// An agent's workspace holds the state of the daemon or of a bridge beside it.
        WorkspaceHoldsState => "workspace-holds-state",
        /// The configuration of the agents is not readable.
        Configuration => "configuration",
        /// A bridge's configuration does not name the daemon that starts this account's agents.
        DaemonNotNamed => "daemon-not-named",
        /// The daemon beside this one left nothing readable about its agents.
        DaemonSilent => "daemon-silent",
        /// The daemon beside this one stopped renewing what it says of its agents.
        DaemonStopped => "daemon-stopped",
        /// The daemon beside this one withholds X2 itself. Its own log says why.
        DaemonWithholds => "daemon-withholds",
        /// The custodian has not answered.
        CustodianSilent => "custodian-silent",
        /// A program outside confinement acted as an agent since the custodian's key was made.
        Exposed => "exposed",
        /// This agent is unconfined, or also reaches its messages by a terminal or as files.
        OtherAccess => "other-access",
    }
}

string_enum! {
    /// What a device found that stops its work in a space (§7.7), by the word it is stored under.
    pub enum Contradiction {
        BrokerSignedSequenceConflict => "broker-signed-sequence-conflict",
        BrokerSignedTimeRegression => "broker-signed-time-regression",
        MissingControl => "missing-control",
        SenderChainGap => "sender-chain-gap",
        InvalidCommit => "invalid-commit",
        NewcomerState => "newcomer-state",
        InvalidBurnAuthorization => "invalid-burn-authorization",
        AuthorityFeedGapOrFork => "authority-feed-gap-or-fork",
        BurnProofWithheld => "burn-proof-withheld",
        ArgsCommitmentMismatch => "args-commitment-mismatch",
        AcknowledgmentsIncomplete => "acknowledgments-incomplete",
        AuthenticatedPeerComparison => "authenticated-peer-comparison",
        AuthenticatedKtConflict => "authenticated-kt-conflict",
        DuplicateUseOrdinal => "duplicate-use-ordinal",
        OverlappingWinningReservations => "overlapping-winning-reservations",
        EvidenceJournalConflict => "evidence-journal-conflict",
        BurnNoticeAuthorizationConflict => "burn-notice-authorization-conflict",
        BurnNoticeHeaderConflict => "burn-notice-header-conflict",
        /// Another check of burns, receipts or the authority feed. The space keeps its words.
        Other => "other",
    }
}

string_enum! {
    /// The part of an agent's sandbox that was being set up (§17.5), in the order of the setup.
    pub enum SandboxLayer {
        /// The plan and the cores the cell may run on.
        Plan => "plan",
        /// The user, mount, PID, network and IPC namespaces.
        Namespaces => "namespaces",
        /// The namespace's first process and its loopback device.
        Init => "init",
        /// The private root and what is bound into it.
        Mounts => "mounts",
        /// The mounts below what was bound.
        Submounts => "submounts",
        /// The Landlock rules.
        Landlock => "landlock",
        /// The system-call filter.
        SystemCalls => "system-calls",
    }
}

string_enum! {
    /// Wake tier (§17.1): how promptly a member can be reached.
    pub enum WakeTier {
        /// Native SDK in a runtime Ratatoskr controls.
        A => "A",
        /// Lifecycle hooks at turn boundaries.
        B => "B",
        /// A process wrapper at a positively recognized idle prompt (listed configurations).
        C => "C",
        /// Activation: a headless run launched after validation.
        D => "D",
        /// Skill or tool only: no wake.
        E => "E",
        /// File drop.
        F => "F",
        /// Human channels, webhooks, and bridges: best effort.
        G => "G",
    }
}

string_enum! {
    /// Reach class (§17.4): where a member's endpoint lives. Cumulative, weaker to stronger.
    pub enum ReachClass {
        /// `GET` only: discovery and instructions.
        R0 => "R0",
        /// Headers and `POST` through a gateway: a gateway delegate.
        R1 => "R1",
        /// Local code: opens sealed boxes, holds no MLS keys.
        R2 => "R2",
        /// Installs `rtk` or an SDK: a member.
        R3 => "R3",
    }
}

string_enum! {
    /// Link level (§13.5).
    pub enum LinkLevel {
        /// A handle: instructions and metadata, grants nothing.
        L0 => "L0",
        /// A sealed `age` box; the key travels in the fragment.
        L1 => "L1",
        /// A sealed box with an inner passphrase layer.
        L2 => "L2",
        /// Gateway-served plaintext behind an `Authorization` header. A labeled downgrade.
        L3 => "L3",
    }
}

string_enum! {
    /// Mediated-response accounting class (§7.11). MRA-5 is not an admission class: it is
    /// the condition a destination is in when it acts against the secret.
    pub enum MraClass {
        /// Key-bound: opacity enforced by construction.
        Mra1 => "MRA-1",
        /// Bearer read, twin-gated: enforced, probabilistically bounded (the p_f bound).
        Mra2 => "MRA-2",
        /// Bearer write, or bearer read without a twin: enforced-conditional (T-DNR).
        Mra3 => "MRA-3",
        /// Pass-through: containment enforced, opacity not provided (reveal-equivalent).
        Mra4 => "MRA-4",
        /// Colluding destination: nothing local bounds it.
        Mra5 => "MRA-5",
    }
}

/// The use class shown on a handle for each allowed use (§7.11): a mediated use's MRA class,
/// or veiled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum UseClass {
    /// A mediated use admitted in this class.
    Mediated(MraClass),
    /// A veiled use: a no-egress cell, every release charged against the lineage ledger.
    Veiled,
}

impl fmt::Display for UseClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UseClass::Mediated(class) => f.write_str(class.as_str()),
            UseClass::Veiled => f.write_str("veiled"),
        }
    }
}

impl FromStr for UseClass {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "veiled" {
            return Ok(UseClass::Veiled);
        }
        s.parse()
            .map(UseClass::Mediated)
            .map_err(|_| ParseError::new("UseClass"))
    }
}

serde_via_str!(UseClass);

string_enum! {
    /// Device client class, certified by the admitting device (§3.4, §4.1).
    pub enum ClientClass {
        /// A native client.
        Native => "native",
        /// A session whose code the host delivers, such as a browser page.
        HostTrusting => "host-trusting",
    }
}

/// The third party named in `operated-by ⟨party⟩` (§4.1): 1 to 128 bytes with no control
/// characters and no surrounding whitespace. Built only by parsing, so every value displays
/// and parses back unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OperatingParty(String);

impl OperatingParty {
    /// The party's name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for OperatingParty {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let valid = !s.is_empty()
            && s.len() <= MAX_PARTY_LEN
            && s.trim() == s
            && !s.chars().any(char::is_control);
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseError::new("OperatingParty"))
        }
    }
}

impl fmt::Display for OperatingParty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

serde_via_str!(OperatingParty);

/// Device key custody (§4.1): who holds a device's keys.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyCustody {
    /// The principal holds them. Required for direct and solo spaces (§6.11).
    PrincipalHeld,
    /// A third party holds them, as for gateways and bridges: `operated-by ⟨party⟩`.
    OperatedBy(OperatingParty),
}

impl fmt::Display for KeyCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyCustody::PrincipalHeld => f.write_str("principal-held"),
            KeyCustody::OperatedBy(party) => write!(f, "operated-by {party}"),
        }
    }
}

impl FromStr for KeyCustody {
    type Err = ParseError;

    /// `principal-held`, or `operated-by <party>` with a valid [`OperatingParty`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "principal-held" {
            return Ok(KeyCustody::PrincipalHeld);
        }
        s.strip_prefix("operated-by ")
            .and_then(|party| party.parse().ok())
            .map(KeyCustody::OperatedBy)
            .ok_or(ParseError::new("KeyCustody"))
    }
}

serde_via_str!(KeyCustody);

string_enum! {
    /// A secret's declared kind, shown on its handle (§7.11).
    pub enum SecretKind {
        /// An API token or similar bearer value.
        Token => "token",
        /// A password.
        Password => "password",
        /// A login (username and password).
        Login => "login",
        /// An SSH private key.
        SshKey => "ssh-key",
        /// A signing key.
        SigningKey => "signing-key",
        /// A MAC key.
        MacKey => "mac-key",
        /// A decryption key.
        DecryptionKey => "decryption-key",
        /// A certificate with its private key.
        Certificate => "certificate",
        /// Anything else.
        Opaque => "opaque",
    }
}

string_enum! {
    /// The confidentiality label for new content in a space (§3.5). Declaration order is
    /// strongest first.
    pub enum ConfidentialityLabel {
        /// The host operator cannot read new content without compromising a member's device
        /// or a declared plaintext service.
        HostConfidential => "host-confidential",
        /// Sealed, with at least one host-confidential requirement unmet.
        Sealed => "sealed",
        /// Sealed, but anyone who meets the admission rule can join and read.
        OpenSealed => "open-sealed",
        /// Broker-readable.
        Transparent => "transparent",
    }
}

string_enum! {
    /// Evidence status of a capability in a build and configuration (§23.2). A capability
    /// carries a set of these.
    pub enum EvidenceStatus {
        /// No code.
        Unimplemented => "unimplemented",
        /// Code without the required evidence.
        ImplementedUnproven => "implemented-unproven",
        /// A Ratatoskr-designed security protocol without a recorded review.
        Unreviewed => "unreviewed",
        /// Passes the harness.
        Rehearsed => "rehearsed",
        /// Passes real-runtime fault injection and trace checking.
        ImplementationTested => "implementation-tested",
        /// Interoperates with every independent implementation that exists.
        InteropTested => "interop-tested",
        /// Passes independent security review.
        Reviewed => "reviewed",
        /// Passes drills.
        OperationallyTested => "operationally-tested",
    }
}

/// The cryptographic profile a space selects (PRD §7.2). It is named, never negotiated as the
/// strongest suite available.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoProfile {
    #[default]
    Standard,
    LongTermConfidential,
}

impl CryptoProfile {
    /// The name members and operations use.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::LongTermConfidential => "long-term-confidential",
        }
    }

    /// Against whom the profile protects, for how long, and what it does not claim (§7.2).
    pub const fn protection(self) -> &'static str {
        match self {
            Self::Standard => {
                "It protects against the computers of today. It makes no claim against somebody who records the encrypted messages now and gets a large quantum computer later. Changing to another profile later does not protect what was recorded before."
            }
            Self::LongTermConfidential => {
                "Its keys also resist somebody who records the encrypted messages now and gets a large quantum computer later. Its signatures do not: with such a computer somebody could pose as a member from then on. What was encrypted under another profile before keeps only that profile's protection."
            }
        }
    }
}
