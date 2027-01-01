//! Who asks something of this principal, in one line for the person who answers (PRD §13.9,
//! §20.1): one's own agent by the name it has here, anybody else with their org and with how far
//! their name is verified.

use rtk_proto::{Admitter, PrincipalKind};
use rtk_types::{OrgId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError, facts};

/// The names this installation's agents have here, by principal.
const OWN_AGENTS: &str = "own-agent-names";

/// Who somebody is, as far as this endpoint can tell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Who {
    pub principal: PrincipalId,
    /// Its kind and the org that vouches for it, from its verified credential.
    pub credential: Option<(PrincipalKind, OrgId)>,
    /// Whether that is the reader's org too.
    pub same_org: bool,
    pub name: Name,
    /// The member that added this agent (§4.2), by its credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_of: Option<AgentOf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentOf {
    /// The reader, on another device.
    Reader,
    /// Somebody else, with the name the key-transparency log confirmed, if it did.
    Member(PrincipalId, Option<String>),
}

/// What somebody is called, and on whose word.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Name {
    /// An agent of this device, with the name it has here.
    OwnAgent(String),
    /// An agent whose first device one of the reader's own devices admitted.
    Admitted,
    /// A handle of its org's domain that the key-transparency log gave it at that time.
    Logged(String, Timestamp),
    /// Any other handle: only its credential carries it, the log last did too long ago, or it
    /// has a domain that is not its org's.
    Unverified(String),
    None,
}

impl Who {
    pub(crate) fn of(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Self> {
        let mut who = Self::alone(ctx, principal)?;
        if let Some(parent) = crate::facts::load(ctx.tx, principal)?
            .and_then(|facts| facts.credential.statement.agent_of)
        {
            who.agent_of = Some(if ctx.principal().is_ok_and(|me| me == parent) {
                AgentOf::Reader
            } else {
                let name = match Self::alone(ctx, parent)?.name {
                    Name::Logged(name, _) | Name::OwnAgent(name) => Some(name),
                    _ => None,
                };
                AgentOf::Member(parent, name)
            });
        }
        Ok(who)
    }

    fn alone(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Self> {
        let known = facts::load(ctx.tx, principal)?;
        // A device that is still to be enrolled is nobody, and nobody is its own (§4.2).
        let own = match ctx.principal() {
            Ok(me) => facts::load(ctx.tx, me)?,
            Err(SdkError::Outcome(Outcome::NotAdmitted)) => None,
            Err(error) => return Err(error),
        };
        let here: Option<String> = ctx.tx.get(OWN_AGENTS, principal.as_bytes())?;
        let credential = known.as_ref().map(|facts| &facts.credential.statement);
        // A key of the reader's own signed the certificate of its first device. The ID of the device
        // that signed proves nothing: whoever writes the credential could name any.
        let sponsored = known.as_ref().zip(own.as_ref()).is_some_and(|(agent, own)| {
            agent.sponsored_admission().is_some()
                && agent.chain.first().is_some_and(|first| {
                    matches!(
                        first.certificate.statement.admitted_by,
                        Admitter::Device(device) if own.keys_of(device).any(|key| *key == first.signer)
                    )
                })
        });
        // Text that is no handle is not shown as one, and neither is one with characters that could
        // end the quotes around it: whoever chose it would write the rest of the line.
        let handle = |raw: &str| {
            rtk_identity::normalize_handle(raw).ok().filter(|name| {
                name.local
                    .chars()
                    .all(|c| !c.is_ascii_punctuation() || "._+-".contains(c))
            })
        };
        // An org names its own people only: the part after the `@` is the domain pinned with its
        // root (§13.9).
        let domain = match credential {
            Some(held) => crate::receive::verdict(crate::trust::root(ctx, held.org))?
                .ok()
                .and_then(|root| root.namespace().map(str::to_owned)),
            None => None,
        };
        let log = match credential {
            Some(held) => {
                let log = crate::partner::log_of(ctx.tx, &ctx.inner.trust, held.org);
                crate::receive::verdict(log)?.ok()
            }
            None => None,
        };
        let bound = ctx.bounds()?.kt_max_staleness();
        let logged = known
            .as_ref()
            .and_then(|facts| facts.logged_handle(ctx.now, bound, log.as_ref().map(|log| &log.kt)))
            .and_then(|(raw, at)| Some((handle(raw)?, at)));
        let same_org = credential
            .zip(own.as_ref())
            .is_some_and(|(held, own)| held.org == own.credential.statement.org);
        let name = if let Some(here) = here.filter(|_| same_org) {
            Name::OwnAgent(here)
        } else if same_org
            && sponsored
            && credential.is_some_and(|held| held.kind == PrincipalKind::Agent)
        {
            Name::Admitted
        } else {
            match logged {
                Some((name, Some(at))) if domain.as_ref() == Some(&name.org) => {
                    Name::Logged(name.as_str(), at)
                }
                Some((name, _)) => Name::Unverified(name.as_str()),
                None => credential
                    .and_then(|held| held.handle.as_deref())
                    .and_then(handle)
                    .map_or(Name::None, |name| Name::Unverified(name.as_str())),
            }
        };
        Ok(Self {
            principal,
            credential: credential.map(|held| (held.kind, held.org)),
            same_org,
            name,
            agent_of: None,
        })
    }
}

impl std::fmt::Display for AgentOf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reader => f.write_str("you added it"),
            Self::Member(parent, Some(name)) => write!(f, "added by `{name}` ({parent})"),
            Self::Member(parent, None) => write!(f, "added by {parent}"),
        }
    }
}

impl std::fmt::Display for Who {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let principal = self.principal;
        match &self.name {
            Name::OwnAgent(name) => {
                write!(f, "your own agent `{name}` ({principal})")?;
                // The person at this device reads whose it is where another agent of theirs added it.
                return match &self.agent_of {
                    Some(parent @ AgentOf::Member(..)) => write!(f, "; {parent}"),
                    _ => Ok(()),
                };
            }
            Name::Admitted => {
                return write!(
                    f,
                    "an agent that one of your own devices admitted ({principal}); it has no name on this device"
                );
            }
            Name::Logged(name, _) => write!(f, "`{name}` ({principal}), ")?,
            Name::Unverified(_) | Name::None => write!(f, "{principal}, ")?,
        }
        match self.credential {
            Some((kind, org)) => {
                f.write_str(match kind {
                    PrincipalKind::Human => "a person",
                    PrincipalKind::Agent => "an agent",
                    PrincipalKind::Service => "a service",
                    PrincipalKind::ExtensionHost => "an extension host",
                })?;
                if self.same_org {
                    write!(f, " of your own organization ({org})")?;
                } else {
                    write!(f, " of another organization ({org})")?;
                }
            }
            None => f.write_str("of an organization this device does not know")?,
        }
        if let Some(parent) = &self.agent_of {
            write!(f, "; {parent}")?;
        }
        match &self.name {
            Name::Logged(_, at) => write!(
                f,
                "; the key-transparency log confirmed the name at {}",
                at.rfc3339()
            ),
            Name::Unverified(name) => write!(
                f,
                "; unverified name: `{name}`, which the key-transparency log did not confirm for that organization"
            ),
            _ => f.write_str("; no verified name"),
        }
    }
}

impl Endpoint {
    /// Who `principal` is, for the person who decides about it.
    pub async fn who(&self, principal: PrincipalId) -> Result<Who> {
        self.run(move |ctx| Who::of(ctx, principal)).await
    }

    /// Remember what the reader calls an agent of its own on this device.
    pub async fn name_own_agent(&self, agent: PrincipalId, name: String) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(OWN_AGENTS, agent.as_bytes(), &name))
            .await
    }
}
