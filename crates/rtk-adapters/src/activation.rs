//! Tier D lazy activation and the bounded process-launch seam.

use rtk_types::{MessageRef, SecretHandle, UseClass};
use rtk_wake::{ActivationLimiter, NotificationFlags};

use crate::AdapterError;

const MAX_BRIEFING_ITEMS: usize = 256;
const MAX_BRIEFING_TEXT: usize = 16 * 1024;

/// The seven pieces of context a dormant agent receives on a validated wake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Briefing {
    /// Unread message summaries and references.
    pub unread_messages: Vec<BriefingMessage>,
    /// Active notices.
    pub active_notices: Vec<String>,
    /// Open requests.
    pub open_requests: Vec<String>,
    /// Current values of the registers the agent follows.
    pub followed_registers: Vec<RegisterValue>,
    /// Secret handles and use classes, never secret values.
    pub secret_handles: Vec<SecretHandleInfo>,
    /// Inherited constraints.
    pub inherited_constraints: Vec<String>,
    /// Locally computed flags.
    pub flags: NotificationFlags,
}

impl Briefing {
    /// Constructs an empty briefing that a driver can populate from its durable inbox.
    pub fn empty() -> Self {
        Self {
            unread_messages: Vec::new(),
            active_notices: Vec::new(),
            open_requests: Vec::new(),
            followed_registers: Vec::new(),
            secret_handles: Vec::new(),
            inherited_constraints: Vec::new(),
            flags: NotificationFlags::default(),
        }
    }

    /// Checks the bounded fields before passing the briefing to a process launcher.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.unread_messages.len() > MAX_BRIEFING_ITEMS
            || self.active_notices.len() > MAX_BRIEFING_ITEMS
            || self.open_requests.len() > MAX_BRIEFING_ITEMS
            || self.followed_registers.len() > MAX_BRIEFING_ITEMS
            || self.secret_handles.len() > MAX_BRIEFING_ITEMS
            || self.inherited_constraints.len() > MAX_BRIEFING_ITEMS
        {
            return Err(AdapterError::RecordTooLarge);
        }
        for value in self
            .active_notices
            .iter()
            .chain(self.open_requests.iter())
            .chain(self.inherited_constraints.iter())
        {
            if value.len() > MAX_BRIEFING_TEXT
                || value
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(AdapterError::InvalidInput("briefing text"));
            }
        }
        for message in &self.unread_messages {
            if message.summary.len() > MAX_BRIEFING_TEXT
                || message
                    .summary
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(AdapterError::InvalidInput("briefing message"));
            }
        }
        for register in &self.followed_registers {
            if register.name.len() > MAX_BRIEFING_TEXT
                || register.name.chars().any(char::is_control)
                || register.value.len() > MAX_BRIEFING_TEXT
                || register
                    .value
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(AdapterError::InvalidInput("briefing register"));
            }
        }
        Ok(())
    }

    /// Renders a bounded, human-readable briefing. Secret values never appear: only handles,
    /// kinds and use classes are included.
    pub fn render(&self) -> Result<String, AdapterError> {
        self.validate()?;
        let mut output = String::new();
        output.push_str("Unread messages:\n");
        for message in &self.unread_messages {
            output.push_str("- ");
            output.push_str(&format!(
                "space={} seq={} header={}",
                message.message.space, message.message.seq.0, message.message.header_digest
            ));
            output.push_str(": ");
            output.push_str(&message.summary);
            output.push('\n');
        }
        output.push_str("Active notices:\n");
        for notice in &self.active_notices {
            output.push_str("- ");
            output.push_str(notice);
            output.push('\n');
        }
        output.push_str("Open requests:\n");
        for request in &self.open_requests {
            output.push_str("- ");
            output.push_str(request);
            output.push('\n');
        }
        output.push_str("Followed registers:\n");
        for register in &self.followed_registers {
            output.push_str("- ");
            output.push_str(&register.name);
            output.push_str(" = ");
            output.push_str(&register.value);
            output.push('\n');
        }
        output.push_str("Secret handles:\n");
        for secret in &self.secret_handles {
            output.push_str("- ");
            output.push_str(&secret.handle.id().to_string());
            output.push_str(" (use class: ");
            output.push_str(&secret.use_class.to_string());
            output.push_str(")\n");
        }
        output.push_str("Inherited constraints:\n");
        for constraint in &self.inherited_constraints {
            output.push_str("- ");
            output.push_str(constraint);
            output.push('\n');
        }
        output.push_str(&format!(
            "Flags: mentioned={}, replied-to={}\n",
            self.flags.mentioned, self.flags.replied_to
        ));
        Ok(output)
    }
}

/// One unread message entry in a Tier D briefing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BriefingMessage {
    /// The stable message reference.
    pub message: MessageRef,
    /// A bounded, already-rendered untrusted summary.
    pub summary: String,
}

/// One followed register value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterValue {
    /// The register's display name.
    pub name: String,
    /// The current value as a bounded, untrusted rendering.
    pub value: String,
}

/// A secret handle plus the use class the policy grants to the activated agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretHandleInfo {
    /// The non-secret handle.
    pub handle: SecretHandle,
    /// The policy class shown beside the handle.
    pub use_class: UseClass,
}

/// The command a daemon is asked to launch for a dormant member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationCommand {
    /// Executable or configured headless harness command.
    pub program: String,
    /// Arguments supplied as distinct argv values.
    pub args: Vec<String>,
}

impl ActivationCommand {
    /// Builds a command and rejects shell-control characters and empty programs.
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = String>,
    ) -> Result<Self, AdapterError> {
        let program = program.into();
        let args: Vec<_> = args.into_iter().collect();
        if program.is_empty()
            || program.len() > MAX_BRIEFING_TEXT
            || program.chars().any(char::is_control)
        {
            return Err(AdapterError::InvalidInput("activation program"));
        }
        if args.len() > MAX_BRIEFING_ITEMS
            || args
                .iter()
                .any(|arg| arg.len() > MAX_BRIEFING_TEXT || arg.chars().any(char::is_control))
        {
            return Err(AdapterError::InvalidInput("activation argument"));
        }
        Ok(Self { program, args })
    }
}

/// A validated or unvalidated activation request. The daemon sets `validated` only after the
/// signed-message, admission, header-honesty and wake-right gates have passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationRequest {
    /// The command to run.
    pub command: ActivationCommand,
    /// The briefing for this run.
    pub briefing: Briefing,
    /// Whether the endpoint completed its validation pipeline.
    pub validated: bool,
}

/// The narrow launch seam implemented by the daemon. It owns the process handle and later calls
/// [`ActivationAdapter::finish`] when the run ends.
pub trait ProcessLauncher {
    /// The daemon's process handle type.
    type Handle;

    /// Launches one headless run with an already validated briefing.
    fn launch(
        &mut self,
        command: &ActivationCommand,
        briefing: &Briefing,
    ) -> Result<Self::Handle, AdapterError>;
}

/// Result of a successful launch.
#[derive(Debug)]
pub struct Activation<H> {
    /// The daemon-owned process handle.
    pub handle: H,
    /// The exact briefing sent to the launcher.
    pub briefing: Briefing,
}

/// Tier D adapter with a hard concurrent-launch cap.
#[derive(Debug)]
pub struct ActivationAdapter<L> {
    launcher: L,
    limiter: ActivationLimiter,
    active: usize,
}

impl<L> ActivationAdapter<L> {
    /// Creates a Tier D adapter with at most `concurrency_cap` active runs.
    pub const fn new(launcher: L, concurrency_cap: usize) -> Self {
        Self {
            launcher,
            limiter: ActivationLimiter::new(concurrency_cap),
            active: 0,
        }
    }

    /// Attempts one validated lazy activation. Excess wake work returns `overloaded` before the
    /// process launcher is called.
    pub fn activate(
        &mut self,
        request: ActivationRequest,
    ) -> Result<Activation<L::Handle>, AdapterError>
    where
        L: ProcessLauncher,
    {
        if !request.validated {
            return Err(AdapterError::NotValidated);
        }
        request.briefing.validate()?;
        self.limiter
            .try_start()
            .map_err(|_| AdapterError::Overloaded)?;
        self.active = self.active.saturating_add(1);
        let briefing = request.briefing;
        match self.launcher.launch(&request.command, &briefing) {
            Ok(handle) => Ok(Activation { handle, briefing }),
            Err(error) => {
                self.limiter.finish();
                self.active = self.active.saturating_sub(1);
                Err(error)
            }
        }
    }

    /// Releases a launch slot after the daemon observes process termination.
    pub fn finish(&mut self) {
        self.limiter.finish();
        self.active = self.active.saturating_sub(1);
    }

    /// The number of active launch slots currently reserved.
    pub fn active_slots(&self) -> usize {
        self.active
    }

    /// Returns the daemon launcher after stopping use of this adapter.
    pub fn into_launcher(self) -> L {
        self.launcher
    }
}
