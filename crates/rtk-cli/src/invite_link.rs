//! `rtk invite SPACE --link`: a join link from a few words, what its creator is told, and the
//! short forms that show and end it (PRD §13.5, §13.8). The terms are those of `rtk link create`,
//! which stays the way to every other choice.

use crate::{Invocation, SurfaceError};
use rtk_api::{
    OperationId,
    dto::{LinkCreateRequest, LinkJoinInput},
};
use rtk_types::{LinkId, LinkLevel, SpaceId, ThreadId, Timestamp};

/// Whether joining by link has been shown to work with the shipped programs. While it is not,
/// `rtk invite SPACE --link` says so and makes nothing, and the README does not show it.
const READY: bool = false;

/// The longest a join link works.
const LONGEST: &str = "24h";

#[derive(clap::Args, Debug)]
pub struct Terms {
    /// With `--link`: how long the link works, such as `30m` or `12h`. At most 24h, which is also
    /// what it gets without this.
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
    /// link works.
    #[arg(long, requires = "link")]
    pub no_approval: bool,
}

/// What the creator was asked for, to be told again with the URL.
#[derive(Debug)]
pub struct Told {
    lifetime: String,
    uses: u32,
    threads: usize,
    approval: bool,
}

/// The `link.create` of a join link into `space`.
pub fn invitation(space: SpaceId, terms: &Terms) -> Result<Invocation, SurfaceError> {
    if !READY {
        return Err(SurfaceError::JoinLinksNotReady);
    }
    let lifetime = terms.expires.clone().unwrap_or_else(|| LONGEST.to_owned());
    let length = crate::link::parse_expiry(&lifetime).ok_or(SurfaceError::Malformed)?;
    if crate::link::parse_expiry(LONGEST).is_none_or(|longest| length > longest) {
        return Err(SurfaceError::BoundViolated(
            rtk_types::Param::TicketLifetime,
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .ok_or(SurfaceError::Malformed)?;
    let uses = terms.uses.unwrap_or(1);
    let request = LinkCreateRequest {
        passphrase_transfer: None,
        uses: Some(uses),
        shortener: None,
        space,
        level: LinkLevel::L1,
        verb: rtk_policy::LinkVerb::JoinGuest,
        mode: if uses == 1 {
            rtk_policy::RetrievalMode::Once
        } else {
            rtk_policy::RetrievalMode::Repeatable
        },
        messages: Vec::new(),
        expiry: Timestamp::from_millis(now).saturating_add(length),
        rights: Vec::new(),
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: Some(LinkJoinInput {
            threads: terms.threads.clone(),
            approve_on_redeem: !terms.no_approval,
            projection: None,
        }),
        enroll: None,
    };
    let mut invocation = Invocation::new(
        OperationId::LinkCreate,
        serde_json::to_vec(&request).map_err(|_| SurfaceError::Malformed)?,
    );
    invocation.invited = Some(Told {
        lifetime,
        uses,
        threads: terms.threads.len(),
        approval: !terms.no_approval,
    });
    Ok(invocation)
}

impl Told {
    /// What the creator of link `link`, shared as `url`, reads.
    pub fn text(&self, link: &str, url: &str) -> String {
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
        let mut text = format!(
            "{url}\n\n\
             Who can join: {who} with this link and an identity on your server.\n\
             As what: a guest, who reads every thread from then on and writes in {threads} only.\n\
             Until: {lifetime} from now. `rtk link revoke {link}` ends it sooner, and \
             `--remove-guests` also removes who came by it.\n\n\
             They run `rtk join '<the link>'`.",
            lifetime = self.lifetime,
        );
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
        } else {
            text.push_str(
                " They are in without asking you, so anybody who gets this link can join, and \
                 the space shows as open-sealed while it works.",
            );
        }
        text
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
