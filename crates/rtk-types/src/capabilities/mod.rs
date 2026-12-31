//! The capability registry (§23.4).
//!
//! A [`CapabilityId`] names exactly one semantics, permanently, including the security bounds
//! it depends on. It is not a product version: changed semantics get a new identifier, and
//! the old one may be withdrawn. Each [`CapabilityDef`] lists its identifier, its
//! [`CapabilityKind`], a one-sentence statement of its semantics, the registry parameters
//! whose bounds are part of that semantics, and whether it is withdrawn. A golden test
//! fails when an existing definition changes, including when a bound it names changes.
//!
//! Entries live in one file per domain so each owner appends to its own file. Identifiers
//! follow the PRD's examples (`link.l1`, `secret.s2.bound`, `register`).

mod bridges;
mod calls;
mod cli;
mod consent;
mod interop;
mod links;
mod mandatory;
mod reach;
mod secrets;
mod spaces;
mod store;
mod webhooks;

pub use bridges::BRIDGE_PLATFORMS;
pub use spaces::{FILE_USE, SPACE_BRIDGED_PAIR, SPACE_CONTROLS, SPACE_TRANSPARENT, WAKE_JOIN};
pub use store::STORE_E1;

use crate::defaults::Param;
use crate::error::ParseError;
use crate::macros::{serde_via_str, string_enum};
use crate::outcome::Outcome;
use std::fmt;
use std::str::FromStr;

const MAX_CAPABILITY_ID_LEN: usize = 128;

/// A stable capability identifier, such as `secret.s2.bound` or `register`.
///
/// Syntax: 1 to 128 bytes of lowercase ASCII letters, digits, `.`, `-`, `_`, `/`; starting
/// with a letter, ending with a letter or digit, with no empty `.`-separated segment.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CapabilityId(String);

impl CapabilityId {
    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_valid_capability_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    s.len() <= MAX_CAPABILITY_ID_LEN
        && first.is_ascii_lowercase()
        && (last.is_ascii_lowercase() || last.is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_' | b'/')
        })
        && !s.contains("..")
}

impl FromStr for CapabilityId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if is_valid_capability_id(s) {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseError::new("CapabilityId"))
        }
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

serde_via_str!(CapabilityId);

string_enum! {
    /// The three kinds of capability (§23.4).
    pub enum CapabilityKind {
        /// Every broker and endpoint supports it; it cannot be negotiated away.
        MandatorySecurity => "mandatory-security",
        /// A space feature a space's policy lists as required.
        SpaceRequired => "space-required",
        /// Everything else; absent at the point of use yields `capability-absent`.
        Optional => "optional",
    }
}

/// One registry entry. The definition is permanent once registered.
///
/// Only the registry in this module defines entries (the fields are private), and the
/// registry tests check every identifier, so each entry's identifier is a valid
/// [`CapabilityId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityDef {
    id: &'static str,
    kind: CapabilityKind,
    semantics: &'static str,
    bounds: &'static [Param],
    withdrawn: bool,
}

impl CapabilityDef {
    /// The identifier text.
    pub const fn id(&self) -> &'static str {
        self.id
    }

    /// The identifier as a typed value.
    pub fn capability_id(&self) -> CapabilityId {
        CapabilityId(self.id.to_owned())
    }

    /// Its kind.
    pub const fn kind(&self) -> CapabilityKind {
        self.kind
    }

    /// One sentence stating the semantics the identifier names.
    pub const fn semantics(&self) -> &'static str {
        self.semantics
    }

    /// Registry parameters whose bounds are part of the semantics (§3.9: a bound is part of
    /// the capability's identifier).
    pub const fn bounds(&self) -> &'static [Param] {
        self.bounds
    }

    /// Withdrawn identifiers are refused wherever they appear (§23.4).
    pub const fn is_withdrawn(&self) -> bool {
        self.withdrawn
    }

    /// The canonical one-line definition: identifier, kind, status, every bound with its
    /// current value, and the semantics. The golden test pins these lines.
    pub fn definition(&self) -> String {
        let status = if self.withdrawn {
            "withdrawn"
        } else {
            "active"
        };
        let bounds: Vec<String> = self
            .bounds
            .iter()
            .map(|p| format!("{} {}", p, p.spec().bound))
            .collect();
        format!(
            "{} | {} | {} | bounds: [{}] | {}",
            self.id,
            self.kind,
            status,
            bounds.join("; "),
            self.semantics
        )
    }
}

const DOMAINS: &[&[CapabilityDef]] = &[
    mandatory::ENTRIES,
    spaces::ENTRIES,
    links::ENTRIES,
    webhooks::ENTRIES,
    consent::ENTRIES,
    reach::ENTRIES,
    secrets::ENTRIES,
    bridges::ENTRIES,
    store::ENTRIES,
    calls::ENTRIES,
    cli::ENTRIES,
    interop::ENTRIES,
];

/// Every registered capability, active and withdrawn.
pub fn all() -> impl Iterator<Item = &'static CapabilityDef> {
    DOMAINS.iter().flat_map(|domain| domain.iter())
}

/// Finds a capability by identifier.
pub fn lookup(id: &str) -> Option<&'static CapabilityDef> {
    all().find(|def| def.id == id)
}

/// Resolves a capability that a session or space requires: a withdrawn identifier yields
/// `capability-withdrawn:<id>`, an unknown one `unsupported-requirement:<id>` (§23.4).
/// There is no fallback.
pub fn check_required(id: &CapabilityId) -> Result<&'static CapabilityDef, Outcome> {
    match lookup(id.as_str()) {
        Some(def) if def.withdrawn => Err(Outcome::CapabilityWithdrawn { id: id.clone() }),
        Some(def) => Ok(def),
        None => Err(Outcome::UnsupportedRequirement { id: id.clone() }),
    }
}
