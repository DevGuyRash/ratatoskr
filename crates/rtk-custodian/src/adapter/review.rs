//! PRD §22.3, §22.4, §25 E1: the independent reviews recorded for this exact build. A record
//! names what was reviewed, by whom and with what result, and counts only once the release
//! threshold signed it. The signers are compiled into the reviewed sources; the signed records
//! stay outside them, so that recording a review doesn't change the build it is about.
use super::review_identity;
use rtk_kt::{ReleaseArtifact, ReleaseSignature, ReleaseSignerSet};
use rtk_secrets::policy::{Destination, UseClause, UseForm};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The records an operator adds to a custodian's directory after a release.
pub const FILE: &str = "component-reviews.json";

/// What one review was about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "component", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Component {
    /// The custodian protocol itself: budgets, counts and spend registers (§22.3).
    Custody,
    /// One bound-use adapter: its grammar and the reflection declaration of its operations.
    Adapter { id: String },
    /// One contained surface: the paths below `path_prefix` that `method` may reach at `origin`,
    /// which moves pass-through there to MRA-3 (§7.11, MRA-4 upgrade path).
    Surface {
        origin: String,
        method: String,
        path_prefix: String,
    },
}

impl Component {
    /// The key a review of this component has in this build.
    fn identity(&self) -> String {
        match self {
            // No adapter id contains a colon.
            Self::Custody => review_identity("component:custody"),
            Self::Adapter { id } => review_identity(id),
            Self::Surface {
                origin,
                method,
                path_prefix,
            } => review_identity(&format!("surface:{method} {origin}{path_prefix}")),
        }
    }

    fn exists(&self) -> bool {
        match self {
            Self::Custody => true,
            Self::Adapter { id } => super::built(id).is_some(),
            Self::Surface {
                origin,
                method,
                path_prefix,
            } => {
                origin.starts_with("https://")
                    && rtk_net::Origin::parse(origin).is_ok_and(|parsed| parsed.as_str() == origin)
                    && !method.is_empty()
                    && path_prefix.starts_with('/')
            }
        }
    }
}

/// One independent review.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub component: Component,
    /// `adapter::review_identity` of the component in the build that was reviewed.
    pub build: String,
    pub reviewer: String,
    pub date: String,
    pub open_findings: Vec<String>,
    /// The reviewer read the declaration that nothing of the credential comes back.
    pub declaration_reviewed: bool,
    /// The harness ran every operation against a destination that reflects (§21.2).
    pub reflection_rehearsed: bool,
}

impl Review {
    /// A review of `component` in this build, without a verdict yet: what a reviewer fills in.
    pub fn of(component: Component) -> Self {
        Self {
            build: component.identity(),
            component,
            reviewer: String::new(),
            date: String::new(),
            open_findings: Vec::new(),
            declaration_reviewed: false,
            reflection_rehearsed: false,
        }
    }

    /// What the release signers sign.
    pub fn artifact(&self) -> crate::Result<ReleaseArtifact> {
        Ok(ReleaseArtifact {
            version: 1,
            digest: rtk_proto::tagged_digest("ratatoskr.component-review/1", self)?,
        })
    }

    fn passed(&self) -> bool {
        // The custodian's own protocol sends to no destination, so nothing can reflect.
        let reflects = self.component != Component::Custody;
        self.component.exists()
            && self.build == self.component.identity()
            && !self.reviewer.trim().is_empty()
            && !self.date.trim().is_empty()
            && self.open_findings.is_empty()
            && (!reflects || self.declaration_reviewed && self.reflection_rehearsed)
    }
}

/// A review and the signatures of the release threshold over it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub review: Review,
    pub signatures: Vec<ReleaseSignature>,
}

/// Whose signatures accept a review, and the release log they name.
#[derive(Deserialize)]
pub(super) struct Trust {
    pub signers: ReleaseSignerSet,
    pub log: String,
}

/// The release trust this build was compiled with; none in a build without release signers.
pub(super) fn trust() -> Option<Trust> {
    serde_json::from_str(include_str!("twin-signers.json")).ok()
}

/// The components of this build with an accepted independent review.
#[derive(Clone, Debug, Default)]
pub struct Reviews(BTreeSet<String>);

impl Reviews {
    /// The records of this release and those in `directory`, as far as the release threshold
    /// signed them. The log says of each, by its place, whether it counts; one that doesn't
    /// changes nothing.
    pub fn load(directory: &std::path::Path) -> crate::Result<Self> {
        let mut records: Vec<Acceptance> =
            serde_json::from_str(include_str!("../../component-reviews.json"))
                .map_err(|_| crate::Error::malformed("the release's component reviews"))?;
        match std::fs::read(directory.join(FILE)) {
            Ok(bytes) => records.extend(
                serde_json::from_slice::<Vec<Acceptance>>(&bytes)
                    .map_err(|_| crate::Error::malformed(FILE))?,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(crate::Error::failed("cannot read component-reviews.json")),
        }
        let reviews = match trust() {
            Some(trust) => Self::verified(&records, &trust.signers, &trust.log),
            None => {
                if !records.is_empty() {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Custodian,
                        "component reviews are ignored: this build names no release signers",
                        records = records.len()
                    );
                }
                Self::default()
            }
        };
        // Only a fixture build takes adapter names in place of signed records.
        #[cfg(feature = "adapter-reference")]
        let reviews = {
            let mut reviews = reviews;
            match std::fs::read_to_string(directory.join("reviewed-adapters")) {
                Ok(names) => reviews.0.extend(names.lines().map(review_identity)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(crate::Error::failed("cannot read reviewed-adapters")),
            }
            reviews
        };
        Ok(reviews)
    }

    /// The reviews among `records` that passed for this build and carry the threshold's
    /// signatures.
    pub fn verified(records: &[Acceptance], signers: &ReleaseSignerSet, log: &str) -> Self {
        let mut accepted = BTreeSet::new();
        for (index, record) in records.iter().enumerate() {
            let signed = !log.is_empty()
                && record.review.artifact().is_ok_and(|artifact| {
                    signers
                        .verify_release(log, &artifact, &record.signatures)
                        .is_ok()
                });
            let counts = signed && record.review.passed();
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Custodian,
                "component review checked",
                record = index,
                signed = signed,
                counts = counts
            );
            if counts {
                accepted.insert(record.review.component.identity());
            }
        }
        Self(accepted)
    }

    pub(crate) fn adapter(&self, id: &str) -> bool {
        self.0.contains(&review_identity(id))
    }

    pub(crate) fn custody(&self) -> bool {
        self.0.contains(&Component::Custody.identity())
    }

    /// Whether everything this contained clause may reach is a reviewed surface.
    pub(crate) fn surface(&self, clause: &UseClause) -> bool {
        let (
            UseForm::Contained {
                method: Some(method),
                path_prefix: Some(path_prefix),
                ..
            },
            Destination::Origin { origin, .. },
        ) = (&clause.form, &clause.destination)
        else {
            return false;
        };
        self.0.contains(
            &Component::Surface {
                origin: origin.clone(),
                method: method.clone(),
                path_prefix: path_prefix.clone(),
            }
            .identity(),
        )
    }

    /// Record a review by its key alone, which no shipped program can.
    #[cfg(feature = "test-support")]
    pub fn insert(&mut self, identity: String) {
        self.0.insert(identity);
    }
}

#[cfg(feature = "test-support")]
impl FromIterator<String> for Reviews {
    fn from_iter<I: IntoIterator<Item = String>>(identities: I) -> Self {
        Self(identities.into_iter().collect())
    }
}

#[cfg(feature = "test-support")]
impl Extend<String> for Reviews {
    fn extend<I: IntoIterator<Item = String>>(&mut self, identities: I) {
        self.0.extend(identities);
    }
}

#[cfg(feature = "test-support")]
impl<const N: usize> From<[String; N]> for Reviews {
    fn from(identities: [String; N]) -> Self {
        identities.into_iter().collect()
    }
}
