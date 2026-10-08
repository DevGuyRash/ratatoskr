//! Tier D lazy activation and the bounded process-launch seam.

use std::collections::BTreeMap;
use std::io::{Seek, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, OnceLock};

use rtk_proto::DispatchableMessage;
use rtk_types::{MessageRef, PrincipalId, SecretHandle, UseClass, WakeLevel};
use rtk_wake::NotificationFlags;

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
            push_briefing_text(&mut output, &message.summary);
            output.push('\n');
        }
        output.push_str("Active notices:\n");
        for notice in &self.active_notices {
            output.push_str("- ");
            push_briefing_text(&mut output, notice);
            output.push('\n');
        }
        output.push_str("Open requests:\n");
        for request in &self.open_requests {
            output.push_str("- ");
            push_briefing_text(&mut output, request);
            output.push('\n');
        }
        output.push_str("Followed registers:\n");
        for register in &self.followed_registers {
            output.push_str("- ");
            output.push_str(&crate::pty::strip_terminal_controls(&register.name));
            output.push_str(" = ");
            push_briefing_text(&mut output, &register.value);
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
            push_briefing_text(&mut output, constraint);
            output.push('\n');
        }
        output.push_str(&format!(
            "Flags: mentioned={}, replied-to={}\n",
            self.flags.mentioned, self.flags.replied_to
        ));
        Ok(output)
    }
}

fn push_briefing_text(output: &mut String, value: &str) {
    let clean = crate::pty::strip_terminal_controls(value);
    for (index, line) in clean.split('\n').enumerate() {
        if index != 0 {
            output.push_str("\n  | ");
        }
        output.push_str(line);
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
    program: String,
    /// Arguments supplied as distinct argv values.
    args: Vec<String>,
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

/// Context assembled by the endpoint for one dormant agent. The dispatch evidence is passed
/// separately to `activate`; there is no caller-set validation flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationRequest {
    pub agent: PrincipalId,
    pub command: ActivationCommand,
    pub briefing: Briefing,
}

/// A single-use completion token owned by the caller. It cannot be cloned or fabricated.
///
/// ```compile_fail
/// use rtk_adapters::activation::{Activation, ActivationAdapter};
/// fn finish_twice(adapter: &mut ActivationAdapter, run: Activation) {
///     adapter.finish(run).unwrap();
///     adapter.finish(run).unwrap(); // the completion token was consumed
/// }
/// ```
#[derive(Debug)]
pub struct Activation {
    agent: PrincipalId,
    token: Arc<OnceLock<ExitStatus>>,
}

/// Tier D process owner. One run per principal, bounded globally; repeated wakes for a running
/// principal stay in the durable inbox and return `None`. The runtime is responsible for
/// confinement and credentials; this launcher grants neither an enforcement nor custody class.
/// This adapter exclusively owns/reaps its direct children; the embedding daemon must not
/// globally reap them or ignore SIGCHLD. An unknown wait failure retains its slot fail-closed.
#[derive(Debug)]
pub struct ActivationAdapter {
    concurrency_cap: usize,
    running: BTreeMap<PrincipalId, (Arc<OnceLock<ExitStatus>>, Child)>,
}

impl ActivationAdapter {
    pub fn new(concurrency_cap: usize) -> Self {
        Self {
            concurrency_cap,
            running: BTreeMap::new(),
        }
    }

    /// Launches only a normal/urgent dispatch addressed to this agent. Program and arguments
    /// are passed directly to `Command`, with no shell and only basic identity/locale variables.
    /// The briefing is an anonymous file on stdin, avoiding a blocking pipe write when a harness
    /// delays reading it. Failed starts reserve no slot.
    pub fn activate(
        &mut self,
        request: ActivationRequest,
        wake: &DispatchableMessage,
    ) -> Result<Option<Activation>, AdapterError> {
        if !matches!(wake.level(), WakeLevel::Normal | WakeLevel::Urgent)
            || !wake
                .message()
                .header()
                .statement
                .wake_targets
                .contains(&request.agent)
        {
            return Err(AdapterError::NotValidated);
        }
        // Reap before admission even when a caller lost its completion token. Status lives
        // with any surviving token, so finishing an old run cannot release a newer run's slot.
        let mut wait_error = None;
        self.running
            .retain(|_, (token, child)| match child.try_wait() {
                Ok(Some(status)) => {
                    let _ = token.set(status);
                    false
                }
                Ok(None) => true,
                Err(error) => {
                    wait_error.get_or_insert(error);
                    true
                }
            });
        if let Some(error) = wait_error {
            return Err(error.into());
        }
        if self.running.contains_key(&request.agent) {
            return Ok(None);
        }
        if self.running.len() >= self.concurrency_cap {
            return Err(AdapterError::Overloaded);
        }
        let briefing = request.briefing.render()?;
        let mut stdin = tempfile::tempfile()?;
        stdin.write_all(briefing.as_bytes())?;
        stdin.rewind()?;
        let mut command = Command::new(&request.command.program);
        command
            .args(&request.command.args)
            .env_clear()
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for name in ["PATH", "HOME", "USER", "LANG", "LC_ALL"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let child = command.spawn()?;
        let token = Arc::new(OnceLock::new());
        self.running
            .insert(request.agent, (Arc::clone(&token), child));
        Ok(Some(Activation {
            agent: request.agent,
            token,
        }))
    }

    /// Polls the exact owned child without blocking. A completed child is reaped and its slot is
    /// released; the one-use token can still be passed to [`Self::finish`] for the same status.
    pub fn try_finish(
        &mut self,
        activation: &Activation,
    ) -> Result<Option<ExitStatus>, AdapterError> {
        if let Some(status) = activation.token.get() {
            return Ok(Some(*status));
        }
        let status = {
            let (token, child) = self
                .running
                .get_mut(&activation.agent)
                .ok_or(AdapterError::InvalidInput("unknown activation"))?;
            if !Arc::ptr_eq(token, &activation.token) {
                return Err(AdapterError::InvalidInput("foreign activation"));
            }
            match child.try_wait()? {
                Some(status) => {
                    let _ = token.set(status);
                    Some(status)
                }
                None => None,
            }
        };
        if status.is_some() {
            self.running.remove(&activation.agent);
        }
        Ok(status)
    }

    /// Waits for the exact owned child and consumes its slot once. A token from another adapter
    /// cannot release a slot here. Calling this twice for one activation is a compile-time error.
    pub fn finish(&mut self, activation: Activation) -> Result<ExitStatus, AdapterError> {
        if let Some(status) = activation.token.get() {
            return Ok(*status);
        }
        let (token, child) = self
            .running
            .get_mut(&activation.agent)
            .ok_or(AdapterError::InvalidInput("unknown activation"))?;
        if !Arc::ptr_eq(token, &activation.token) {
            return Err(AdapterError::InvalidInput("foreign activation"));
        }
        let status = child.wait()?;
        let _ = token.set(status);
        self.running.remove(&activation.agent);
        Ok(status)
    }
}

impl Drop for ActivationAdapter {
    fn drop(&mut self) {
        for (_, mut child) in std::mem::take(&mut self.running).into_values() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
