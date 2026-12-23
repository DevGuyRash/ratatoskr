//! Which messages of a space an egress webhook sends (PRD §17.3 "Egress webhook": "selected
//! messages"). The registrant's text is only ever read as this type, so what an approver is shown
//! of it is this grammar's own words.
use crate::Error;
use rtk_types::{Kind, PrincipalId, ThreadId};
use std::fmt;

/// Every term must match; `all` matches any message a member says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selector {
    thread: Option<ThreadId>,
    from: Option<PrincipalId>,
    /// Any of these kinds, or everything a member says when none is named.
    kinds: Vec<Kind>,
}

/// Whether a message of `kind` is something said, rather than traffic between endpoints (controls,
/// receipts, checkpoints) or content addressed past the space (reports, introductions, joins).
pub fn said(kind: &Kind) -> bool {
    !matches!(
        kind,
        Kind::Control
            | Kind::Checkpoint
            | Kind::Receipt
            | Kind::Report
            | Kind::Introduction
            | Kind::JoinRequest
    )
}

impl std::str::FromStr for Selector {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self, Error> {
        let mut selector = Self::default();
        let malformed = || {
            Error::malformed(
                "webhook selector: `all`, `thread:<id>`, `from:<principal>` or `kind:<kind>` for something a member says",
            )
        };
        let mut terms = 0;
        for term in text.split_whitespace() {
            terms += 1;
            match term.split_once(':') {
                None if term == "all" => {}
                Some(("thread", id)) if selector.thread.is_none() => {
                    selector.thread = Some(id.parse().map_err(|_| malformed())?);
                }
                Some(("from", id)) if selector.from.is_none() => {
                    selector.from = Some(id.parse().map_err(|_| malformed())?);
                }
                Some(("kind", kind)) => {
                    let kind: Kind = kind.parse().map_err(|_| malformed())?;
                    if !said(&kind) {
                        return Err(malformed());
                    }
                    selector.kinds.push(kind);
                }
                _ => return Err(malformed()),
            }
        }
        if terms == 0 {
            return Err(malformed());
        }
        Ok(selector)
    }
}
impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut terms = Vec::new();
        terms.extend(self.thread.map(|id| format!("thread:{id}")));
        terms.extend(self.from.map(|id| format!("from:{id}")));
        terms.extend(self.kinds.iter().map(|kind| format!("kind:{kind}")));
        if terms.is_empty() {
            terms.push("all".into());
        }
        f.write_str(&terms.join(" "))
    }
}
impl Selector {
    pub fn matches(&self, thread: ThreadId, author: PrincipalId, kind: &Kind) -> bool {
        self.thread.is_none_or(|wanted| wanted == thread)
            && self.from.is_none_or(|wanted| wanted == author)
            && said(kind)
            && (self.kinds.is_empty() || self.kinds.contains(kind))
    }
}
