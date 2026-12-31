//! `rtk invite SPACE --link`: a join or enrollment link from a few words, what its creator is told,
//! and the short forms that show and end it (PRD §13.5, §13.8). The terms are those of `rtk link
//! create`, which stays the way to every other choice.

use crate::{Invocation, SurfaceError};
use rtk_api::{
    OperationId,
    dto::{
        LinkCreateRequest, LinkEnrollInput, LinkJoinInput, OrgTicketInput, Rce, TicketPrincipal,
    },
};
use rtk_types::{LinkId, LinkLevel, SpaceId, ThreadId, Timestamp};
use std::path::{Path, PathBuf};

#[derive(clap::Args, Debug)]
pub struct Terms {
    /// With `--link`: how long the link works, such as `30m` or `2d`. Defaults to 24h, at most 7d.
    #[arg(long, value_name = "TIME", requires = "link")]
    pub expires: Option<String>,
    /// With `--link`: how many may come in by it. One without this.
    #[arg(long, value_name = "N", requires = "link", value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub uses: Option<u32>,
    /// With `--link`: a thread its guests may write in; repeat for more. The main thread without
    /// this.
    #[arg(long = "thread", value_name = "THREAD", requires = "link")]
    pub threads: Vec<ThreadId>,
    /// With `--link`: admit whoever redeems it without comparing codes first. Anybody who gets
    /// the link then joins, your server's host included, and the space is open-sealed while the
    /// link works. The redeemer's server sees the ticket in cleartext.
    #[arg(long, requires = "link", conflicts_with = "enroll")]
    pub no_approval: bool,
    /// With `--link`: make somebody new of your organization instead of a guest: the machine that
    /// redeems the link gets an identity, and joins no space by it. You compare a code with it first.
    #[arg(long, value_name = "KIND", requires = "link", conflicts_with_all = ["uses", "threads"])]
    pub enroll: Option<Newcomer>,
    /// With `--enroll agent`: for an agent your organization manages, the file with the ticket its
    /// enrollment service issued to you. The link hands it over once you compared the code, and
    /// lasts no longer than the ticket.
    #[arg(long, value_name = "FILE", requires_all = ["enroll", "org_ticket_bearer_file"])]
    pub org_ticket: Option<PathBuf>,
    /// The file with the secret that opens that ticket.
    #[arg(long, value_name = "FILE", requires = "org_ticket")]
    pub org_ticket_bearer_file: Option<PathBuf>,
}

/// Whom an enrollment link makes.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Newcomer {
    Agent,
    /// A person, whose first device redeems it.
    Person,
}

/// What the creator was asked for, to be told again with the URL.
#[derive(Debug)]
pub struct Told {
    lifetime: String,
    uses: u32,
    threads: usize,
    approval: bool,
    enroll: Option<Newcomer>,
}

/// The `link.create` of a link into `space`, or of an enrollment link that `space` knows of.
pub fn invitation(space: SpaceId, terms: &Terms) -> Result<Invocation, SurfaceError> {
    use rtk_types::{
        Param,
        defaults::{TICKET_LIFETIME, Value},
    };
    if terms.org_ticket.is_some() && terms.enroll != Some(Newcomer::Agent) {
        return Err(SurfaceError::Malformed);
    }
    let ticket = terms.org_ticket.as_deref().map(org_ticket).transpose()?;
    let (mut lifetime, mut length) = match &terms.expires {
        Some(text) => (
            text.clone(),
            crate::link::parse_expiry(text).ok_or(SurfaceError::Malformed)?,
        ),
        None => (
            format!("{}h", TICKET_LIFETIME.as_millis() / 3_600_000),
            TICKET_LIFETIME,
        ),
    };
    Param::TicketLifetime
        .check(Value::Duration(length))
        .map_err(|_| SurfaceError::BoundViolated(Param::TicketLifetime))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .ok_or(SurfaceError::Malformed)?;
    if let Some((_, end)) = &ticket {
        let left = end.saturating_since(Timestamp::from_millis(now));
        if left < length {
            length = left;
            lifetime = format!("{} minutes", left.as_millis() / 60_000);
        }
    }
    let mut uploads = Vec::new();
    let org_ticket = match (ticket, &terms.org_ticket_bearer_file) {
        (Some((ticket, _)), Some(bearer)) => {
            let (id, upload) = crate::command::org_ticket_bearer(bearer)?;
            uploads.push(upload);
            Some(OrgTicketInput {
                ticket,
                bearer_transfer: id,
            })
        }
        _ => None,
    };
    let uses = terms.uses.unwrap_or(1);
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: terms.enroll.is_none().then_some(uses),
        shortener: None,
        space,
        level: LinkLevel::L1,
        verb: match terms.enroll {
            None => rtk_policy::LinkVerb::JoinGuest,
            Some(_) => rtk_policy::LinkVerb::Enroll,
        },
        mode: Some(if uses == 1 {
            rtk_policy::RetrievalMode::Once
        } else {
            rtk_policy::RetrievalMode::Repeatable
        }),
        messages: Vec::new(),
        expiry: Some(Timestamp::from_millis(now).saturating_add(length)),
        rights: Vec::new(),
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: terms.enroll.is_none().then(|| LinkJoinInput {
            threads: terms.threads.clone(),
            approve_on_redeem: !terms.no_approval,
            projection: None,
        }),
        enroll: terms.enroll.map(|who| LinkEnrollInput {
            principal: match who {
                Newcomer::Agent => TicketPrincipal::Agent,
                Newcomer::Person => TicketPrincipal::Human,
            },
            approve_on_redeem: true,
            org_ticket,
        }),
    };
    let mut invocation = Invocation::new(
        OperationId::LinkCreate,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.uploads = uploads;
    invocation.invited = Some(Told {
        lifetime,
        uses,
        threads: terms.threads.len(),
        approval: !terms.no_approval,
        enroll: terms.enroll,
    });
    Ok(invocation)
}

/// The organization's ticket in `file`, as its service issued it, and when it ends.
fn org_ticket(
    file: &Path,
) -> Result<(Rce<rtk_identity::EnrollmentTicket>, Timestamp), SurfaceError> {
    let text = std::fs::read_to_string(file).map_err(|_| SurfaceError::Malformed)?;
    let ticket: Rce<rtk_identity::EnrollmentTicket> = serde_json::from_str(&text)
        .or_else(|_| serde_json::from_value(text.trim().into()))
        .map_err(|_| SurfaceError::Malformed)?;
    let expiry = ticket.decode().map_err(|_| SurfaceError::Malformed)?.expiry;
    Ok((ticket, expiry))
}

impl Told {
    pub(crate) fn warning(&self) -> Option<&'static str> {
        (!self.approval && self.enroll.is_none()).then_some("The redeemer's server sees the ticket in cleartext and could use it to join without your approval.")
    }

    /// What the creator of link `link`, shared as `url`, reads.
    pub fn text(&self, link: &str, url: &str) -> String {
        let lifetime = &self.lifetime;
        let mut text = match self.enroll {
            None => self.guests(link, url),
            Some(who) => {
                let (who, run) = match who {
                    Newcomer::Agent => (
                        "a new agent",
                        "On its machine, connected to your server (`rtk connect`) and without an \
                         identity: `rtk --start-daemon enroll --link '<the link>'`, and the same \
                         again once you said yes.",
                    ),
                    Newcomer::Person => (
                        "a new person",
                        "On a computer of theirs where no agent runs, connected to your server \
                         (`rtk connect`), with the link in a file: `rtkd device enroll --state-dir \
                         DIRECTORY --invitation FILE`.",
                    ),
                };
                format!(
                    "{url}\n\n\
                     Whom it makes: {who} of your organization, on the one machine that uses it \
                     first. They join no space by it: invite them afterwards.\n\
                     Until: {lifetime} from now. `rtk link revoke {link}` ends it sooner.\n\n\
                     {run}"
                )
            }
        };
        if self.approval {
            text.push_str(&format!(
                " It shows them a code, and nothing happens until you say yes:\n\
                 1. `rtk link get {link}` shows who waits, their code and a proposal.\n\
                 2. Compare the code with them in person or on a call.\n\
                 3. Confirm on a device of yours that your agents cannot reach: give what \
                 `rtk --json proposal get --args '{{\"proposal\":\"PROPOSAL\"}}'` prints to \
                 `rtkd device confirm` there, then run `rtk confirm --args @FILE` with its answer.\n\
                 No such device yet: run `rtk enroll --add-device` here and `rtkd device join` on \
                 another machine of yours."
            ));
        } else if let Some(warning) = self.warning() {
            text.push(' ');
            text.push_str(warning);
            text.push_str(
                " They are in without asking you, so anybody who gets this link can join, and \
                 the space shows as open-sealed while it works.",
            );
        }
        text
    }

    fn guests(&self, link: &str, url: &str) -> String {
        let who = if self.uses == 1 {
            "one person".to_owned()
        } else {
            format!("up to {} people", self.uses)
        };
        let threads = match self.threads {
            0 => "the main thread",
            1 => "the thread you named",
            _ => "the threads you named",
        };
        format!(
            "{url}\n\n\
             Who can join: {who} with this link and an identity on your server or an approved partner's.\n\
             As what: a guest, who reads every thread from then on and writes in {threads} only.\n\
             Until: {lifetime} from now. `rtk link revoke {link}` ends it sooner, and \
             `--remove-guests` also removes who came by it.\n\n\
             They run `rtk join '<the link>'`. A person then accepts the space in \
             `rtk airlock list`.",
            lifetime = self.lifetime,
        )
    }
}

#[derive(clap::Args, Debug)]
#[command(group = clap::ArgGroup::new("which").required(true).args(["link", "args"]))]
pub struct LinkArgs {
    /// The link's ID, as its creation printed it.
    pub link: Option<LinkId>,
    /// The complete JSON request instead; `@FILE` reads caller-owned data.
    #[arg(long = "args")]
    pub args: Option<String>,
}

#[derive(clap::Args, Debug)]
#[command(group = clap::ArgGroup::new("which").required(true).args(["link", "args"]))]
pub struct RevokeArgs {
    /// The link's ID, as its creation printed it.
    pub link: Option<LinkId>,
    /// Also remove everybody who joined through the link.
    #[arg(long, requires = "link")]
    pub remove_guests: bool,
    /// The complete JSON request instead; `@FILE` reads caller-owned data.
    #[arg(long = "args")]
    pub args: Option<String>,
}
