//! Tier C's bounded PTY wrapper.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use rtk_kt::{
    ListingStatement, ReleaseSignerSet, TestedListing, TransparencyPublicKey, WitnessPolicy,
};
use rtk_proto::DispatchableMessage;
use rtk_types::{DurationMs, Timestamp, WakeLevel};
use serde::{Deserialize, Serialize};

use crate::AdapterError;
use sha2::{Digest, Sha256};

/// The terminal environment required by the Tier C listing decision.
pub const REQUIRED_TERM: &str = "xterm-256color";
/// The fixed terminal width.
pub const REQUIRED_COLS: u16 = 120;
/// The fixed terminal height.
pub const REQUIRED_ROWS: u16 = 40;
/// Bracketed paste begin sequence.
pub const BRACKETED_PASTE_BEGIN: &str = "\x1b[200~";
/// Bracketed paste end sequence.
pub const BRACKETED_PASTE_END: &str = "\x1b[201~";

const MAX_HARNESS_FIELD: usize = 128;
const MAX_PATTERN_FIELDS: usize = 8;
const MAX_MATCH_STEPS: usize = 8192;
const MAX_PATTERN_BYTES: usize = REQUIRED_COLS as usize * REQUIRED_ROWS as usize * 4;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_LISTING_SIGNATURES: usize = 16;

/// The terminal mode in a Tier C signed listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalMode {
    /// The terminal type exported as TERM.
    pub term: String,
    /// PTY rows.
    pub rows: u16,
    /// PTY columns.
    pub cols: u16,
    /// Whether the wrapper sends bracketed-paste delimiters.
    pub bracketed_paste: bool,
    /// Whether a multiplexer is in use.
    pub multiplexer: bool,
}

impl TerminalMode {
    /// The only terminal mode Ratatoskr lists for Tier C.
    pub fn fixed() -> Self {
        Self {
            term: REQUIRED_TERM.to_owned(),
            rows: REQUIRED_ROWS,
            cols: REQUIRED_COLS,
            bracketed_paste: true,
            multiplexer: false,
        }
    }

    /// Checks the fixed E2 envelope.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.term != REQUIRED_TERM
            || self.rows != REQUIRED_ROWS
            || self.cols != REQUIRED_COLS
            || !self.bracketed_paste
            || self.multiplexer
        {
            return Err(AdapterError::EnvelopeMismatch);
        }
        Ok(())
    }
}

/// How a harness in its tested envelope signs in to its provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Authentication {
    /// With the login the harness stored itself.
    Stored,
    /// With the credential in this environment variable, which the wrapper passes on. Without it
    /// the harness is not started.
    Environment(String),
}

/// The non-terminal parts of a Tier C tested configuration envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierCEnvelope {
    /// Locale supplied by the wrapper.
    pub locale: String,
    /// How the harness signs in.
    pub authentication: Authentication,
    /// Exact tested arguments, passed as argv. They are the configuration profile the wrapper
    /// supplies: a setting it does not pass is not part of what was tested.
    pub args: Vec<String>,
    /// The fixed terminal mode.
    pub terminal_mode: TerminalMode,
}

impl TierCEnvelope {
    /// Constructs an envelope and validates its bounded fields and terminal mode.
    pub fn new(locale: impl Into<String>, args: Vec<String>) -> Result<Self, AdapterError> {
        let envelope = Self {
            locale: locale.into(),
            authentication: Authentication::Stored,
            args,
            terminal_mode: TerminalMode::fixed(),
        };
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.locale.is_empty()
            || self.locale.len() > MAX_HARNESS_FIELD
            || self.locale.chars().any(char::is_control)
            || self.args.len() > 256
            || self
                .args
                .iter()
                .any(|arg| arg.len() > MAX_MESSAGE_BYTES || arg.contains('\0'))
            || matches!(&self.authentication, Authentication::Environment(name)
                if name.is_empty()
                    || name.len() > MAX_HARNESS_FIELD
                    || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
        {
            return Err(AdapterError::InvalidInput("Tier C envelope field"));
        }
        self.terminal_mode.validate()
    }
}

/// A declared variable in a whole-screen idle signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableField {
    /// Maximum captured bytes.
    pub max_len: usize,
    /// Whether the variable may span terminal rows.
    pub allow_newlines: bool,
}

impl VariableField {
    /// A single-row field with a caller-selected bound.
    pub const fn single_line(max_len: usize) -> Self {
        Self {
            max_len,
            allow_newlines: false,
        }
    }
}

/// A whole-screen pattern. Variables use the explicit {{name}} syntax and must be declared in
/// fields; matching always consumes the entire normalized screen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenPattern {
    /// The complete screen template.
    pub template: String,
    /// Variable declarations keyed by placeholder name.
    pub fields: BTreeMap<String, VariableField>,
}

impl ScreenPattern {
    /// Creates a literal whole-screen pattern.
    pub fn literal(screen: impl Into<String>) -> Result<Self, AdapterError> {
        Self::new(screen, BTreeMap::new())
    }

    /// Creates a pattern with explicitly declared variable fields.
    pub fn new(
        template: impl Into<String>,
        fields: BTreeMap<String, VariableField>,
    ) -> Result<Self, AdapterError> {
        let pattern = Self {
            template: template.into(),
            fields,
        };
        pattern.validate()?;
        Ok(pattern)
    }

    /// Convenience constructor that declares every {{name}} field as a bounded single-line
    /// variable. Callers that need a multi-line field should use ScreenPattern::new.
    pub fn from_template(
        template: impl Into<String>,
        max_field_len: usize,
    ) -> Result<Self, AdapterError> {
        let template = template.into();
        let names = placeholder_names(&template)?;
        let fields = names
            .into_iter()
            .map(|name| (name, VariableField::single_line(max_field_len)))
            .collect();
        Self::new(template, fields)
    }

    /// Validates the template syntax and declaration coverage.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.template.is_empty()
            || self.template.len() > MAX_PATTERN_BYTES
            || self.fields.len() > MAX_PATTERN_FIELDS
        {
            return Err(AdapterError::InvalidInput("idle screen pattern"));
        }
        let parts = parse_parts(&self.template, &self.fields)?;
        if parts.len() > MAX_PATTERN_FIELDS * 2 + 1 {
            return Err(AdapterError::InvalidInput("too many idle screen fields"));
        }
        let mut used = BTreeSet::new();
        for part in parts {
            if let PatternPart::Variable(name) = part {
                used.insert(name);
            }
        }
        if used.len() != self.fields.len() {
            return Err(AdapterError::InvalidInput("idle screen field declaration"));
        }
        for (name, field) in &self.fields {
            if name.is_empty() || name.len() > 64 || !valid_field_name(name) || field.max_len == 0 {
                return Err(AdapterError::InvalidInput("idle screen variable"));
            }
            if field.max_len > MAX_PATTERN_BYTES {
                return Err(AdapterError::RecordTooLarge);
            }
        }
        Ok(())
    }

    /// Matches the entire normalized screen and returns the declared variable captures.
    pub fn matches(&self, screen: &str) -> Option<BTreeMap<String, String>> {
        self.validate().ok()?;
        if screen.len() > MAX_PATTERN_BYTES {
            return None;
        }
        let parts = parse_parts(&self.template, &self.fields).ok()?;
        let mut captures = BTreeMap::new();
        let mut budget = MAX_MATCH_STEPS;
        match_parts(&parts, &self.fields, screen, 0, &mut captures, &mut budget).then_some(captures)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PatternPart {
    Literal(String),
    Variable(String),
}

fn parse_parts(
    template: &str,
    fields: &BTreeMap<String, VariableField>,
) -> Result<Vec<PatternPart>, AdapterError> {
    let mut parts = Vec::new();
    let mut rest = template;
    loop {
        let Some(open) = rest.find("{{") else {
            if !rest.is_empty() {
                parts.push(PatternPart::Literal(rest.to_owned()));
            }
            break;
        };
        if open > 0 {
            parts.push(PatternPart::Literal(rest[..open].to_owned()));
        }
        let after_open = &rest[open + 2..];
        let close = after_open
            .find("}}")
            .ok_or(AdapterError::InvalidInput("idle screen placeholder"))?;
        let name = &after_open[..close];
        if !fields.contains_key(name) || name.is_empty() || !valid_field_name(name) {
            return Err(AdapterError::InvalidInput(
                "idle screen placeholder declaration",
            ));
        }
        if matches!(parts.last(), Some(PatternPart::Variable(_))) {
            return Err(AdapterError::InvalidInput("adjacent idle screen variables"));
        }
        parts.push(PatternPart::Variable(name.to_owned()));
        rest = &after_open[close + 2..];
    }
    Ok(parts)
}

fn placeholder_names(template: &str) -> Result<BTreeSet<String>, AdapterError> {
    let mut fields = BTreeSet::new();
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        let after_open = &rest[open + 2..];
        let close = after_open
            .find("}}")
            .ok_or(AdapterError::InvalidInput("idle screen placeholder"))?;
        let name = &after_open[..close];
        if name.is_empty() || !valid_field_name(name) || !fields.insert(name.to_owned()) {
            return Err(AdapterError::InvalidInput("idle screen placeholder"));
        }
        rest = &after_open[close + 2..];
    }
    Ok(fields)
}

fn valid_field_name(name: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn match_parts(
    parts: &[PatternPart],
    fields: &BTreeMap<String, VariableField>,
    screen: &str,
    offset: usize,
    captures: &mut BTreeMap<String, String>,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some((part, rest)) = parts.split_first() else {
        return offset == screen.len();
    };
    let Some(remainder) = screen.get(offset..) else {
        return false;
    };
    match part {
        PatternPart::Literal(literal) => {
            remainder.starts_with(literal)
                && match_parts(
                    rest,
                    fields,
                    screen,
                    offset + literal.len(),
                    captures,
                    budget,
                )
        }
        PatternPart::Variable(name) => {
            let Some(field) = fields.get(name) else {
                return false;
            };
            if let Some(PatternPart::Literal(next)) = rest.first() {
                for (end, _) in remainder.match_indices(next) {
                    if end > field.max_len
                        || (!field.allow_newlines && remainder[..end].contains('\n'))
                    {
                        break;
                    }
                    if *budget == 0 {
                        break;
                    }
                    *budget -= 1;
                    let value = &remainder[..end];
                    let previous = captures.get(name);
                    if previous.is_some_and(|old| old != value) {
                        continue;
                    }
                    let inserted = previous.is_none();
                    if inserted {
                        captures.insert(name.clone(), value.to_owned());
                    }
                    if match_parts(rest, fields, screen, offset + end, captures, budget) {
                        return true;
                    }
                    if inserted {
                        captures.remove(name);
                    }
                }
                false
            } else {
                if remainder.len() > field.max_len
                    || (!field.allow_newlines && remainder.contains('\n'))
                    || captures.get(name).is_some_and(|old| old != remainder)
                {
                    return false;
                }
                captures.insert(name.clone(), remainder.to_owned());
                match_parts(rest, fields, screen, screen.len(), captures, budget)
            }
        }
    }
}

/// Result of the actual PTY write, never a claim that a model read the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TierCDecision {
    Injected {
        receipt: rtk_proto::ReceiptKind,
    },
    /// No bytes were written; the caller leaves the message unread in its durable inbox for D/E.
    Fallback,
}

/// The adapter-specific fields bound to a threshold-signed `rtk_kt::TestedListing`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierCListing {
    /// Harness name, such as Claude Code or Codex CLI.
    pub harness: String,
    /// Exact installed harness version.
    pub version: String,
    /// SHA-256 digest of the installed artifact.
    pub build_digest: [u8; 32],
    /// Tested launch envelope.
    pub envelope: TierCEnvelope,
    /// Whole-screen idle signature.
    pub idle_screen: ScreenPattern,
    /// Date of the release-channel record.
    pub signed_at: Timestamp,
}

impl TierCListing {
    /// Digest used as `TestedListing::envelope_digest` by release tooling. It binds the exact
    /// version, argv, locale, terminal mode, whole-screen pattern, artifact and record date.
    pub fn release_envelope_digest(&self) -> Result<[u8; 32], AdapterError> {
        self.validate_unsigned()?;
        Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&(
            "ratatoskr.tier-c-listing",
            self,
        ))?))
    }

    /// What the release signers sign of this listing, and the release log keeps.
    pub fn statement(&self) -> Result<ListingStatement, AdapterError> {
        Ok(ListingStatement {
            component: self.harness.clone(),
            build_digest: self.build_digest,
            envelope_digest: self.release_envelope_digest()?,
            hosted: false,
            last_pass: self.signed_at,
        })
    }

    fn validate_unsigned(&self) -> Result<(), AdapterError> {
        if self.harness.is_empty()
            || self.version.is_empty()
            || self.harness.len() > MAX_HARNESS_FIELD
            || self.version.len() > MAX_HARNESS_FIELD
            || self.harness.chars().any(char::is_control)
            || self.version.chars().any(char::is_control)
        {
            return Err(AdapterError::InvalidInput("Tier C listing field"));
        }
        self.envelope.validate()?;
        self.idle_screen.validate()
    }

    /// Streams the digest from one open regular file and returns its canonical absolute path.
    /// Path-based spawn still has a residual replacement race; the installation directory must
    /// be protected from writes by the agent. No signature or log authority is inferred here.
    pub fn verify_artifact(&self, artifact: impl AsRef<Path>) -> Result<PathBuf, AdapterError> {
        if !artifact.as_ref().is_absolute() {
            return Err(AdapterError::InvalidInput("absolute harness path required"));
        }
        let path = fs::canonicalize(artifact)?;
        let mut file = File::open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(AdapterError::InvalidInput(
                "regular harness artifact required",
            ));
        }
        if metadata.len() > MAX_ARTIFACT_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
        let mut hash = Sha256::new();
        let mut total = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            total = total.saturating_add(count as u64);
            if total > MAX_ARTIFACT_BYTES {
                return Err(AdapterError::RecordTooLarge);
            }
            hash.update(&buffer[..count]);
        }
        let digest: [u8; 32] = hash.finalize().into();
        if digest != self.build_digest {
            return Err(AdapterError::ArtifactDigestMismatch);
        }
        Ok(path)
    }
}

/// A wrapper qualified by a threshold-signed listing included in a fresh witnessed release log.
#[derive(Clone, Debug)]
pub struct TierCWrapper {
    listing: TierCListing,
    #[cfg(all(feature = "pty", unix))]
    artifact: PathBuf,
}

/// Inputs used to qualify a Tier C wrapper against a signed release listing and trust policy.
pub struct TierCWrapperInputs<'a> {
    /// The adapter listing for the harness and its tested envelope.
    pub listing: TierCListing,
    /// The installed harness artifact to hash and bind to the listing.
    pub artifact: &'a Path,
    /// The threshold-signed release-channel record for the listing.
    pub release: &'a TestedListing,
    /// The release signer set trusted by this caller.
    pub signers: &'a ReleaseSignerSet,
    /// The release-log witness policy trusted by this caller.
    pub witnesses: &'a WitnessPolicy,
    /// The expected release-log origin.
    pub release_origin: &'a str,
    /// The release-log transparency key trusted by this caller.
    pub release_log_key: &'a TransparencyPublicKey,
    /// The caller's current time for release freshness checks.
    pub now: Timestamp,
    /// The maximum accepted age of the witnessed release record.
    pub max_staleness: DurationMs,
    /// The wake level supported by the wrapper.
    pub wake_level: WakeLevel,
}

impl TierCWrapper {
    /// Trust anchors and policy come from the release-channel configuration, never the listing.
    pub fn new(inputs: TierCWrapperInputs<'_>) -> Result<Self, AdapterError> {
        let TierCWrapperInputs {
            listing,
            artifact,
            release,
            signers,
            witnesses,
            release_origin,
            release_log_key,
            now,
            max_staleness,
            wake_level,
        } = inputs;
        if wake_level == WakeLevel::Interrupt {
            return Err(AdapterError::InterruptNotSupported);
        }
        if release.signatures.len() > MAX_LISTING_SIGNATURES {
            return Err(AdapterError::RecordTooLarge);
        }
        if release.statement() != listing.statement()? {
            return Err(AdapterError::EnvelopeMismatch);
        }
        release.verify(
            signers,
            witnesses,
            now,
            max_staleness,
            release_origin,
            release_log_key,
        )?;
        let artifact = listing.verify_artifact(artifact)?;
        #[cfg(not(all(feature = "pty", unix)))]
        let _ = artifact;
        Ok(Self {
            listing,
            #[cfg(all(feature = "pty", unix))]
            artifact,
        })
    }

    pub fn listing(&self) -> &TierCListing {
        &self.listing
    }
    pub fn envelope(&self) -> &TierCEnvelope {
        &self.listing.envelope
    }
}

/// Sanitizes a message for terminal injection by removing CSI, OSC, ESC and C0 controls while
/// preserving normal text, spaces and line breaks.
pub fn strip_terminal_controls(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == 0x1b {
            index += 1;
            if index >= bytes.len() {
                break;
            }
            match bytes[index] {
                b'[' => {
                    index += 1;
                    while index < bytes.len() {
                        let current = bytes[index];
                        index += 1;
                        if (0x40..=0x7e).contains(&current) {
                            break;
                        }
                    }
                }
                b']' => {
                    index += 1;
                    while index < bytes.len() {
                        let current = bytes[index];
                        index += 1;
                        if current == 0x07 {
                            break;
                        }
                        if current == 0x1b && bytes.get(index) == Some(&b'\\') {
                            index += 1;
                            break;
                        }
                    }
                }
                _ => index += 1,
            }
            continue;
        }
        if byte == b'\n' || byte == b'\t' {
            output.push(byte as char);
        } else if (0x20..0x7f).contains(&byte) || byte >= 0x80 {
            if byte < 0x80 {
                output.push(byte as char);
            } else if let Some(character) = input.get(index..).and_then(|rest| rest.chars().next())
            {
                if !character.is_control()
                    && !matches!(
                        character,
                        '\u{061c}'
                            | '\u{200b}'..='\u{200f}'
                            | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}'
                            | '\u{feff}'
                            | '\u{e0000}'..='\u{e007f}'
                    )
                {
                    output.push(character);
                }
                index += character.len_utf8().saturating_sub(1);
            }
        }
        index += 1;
    }
    output
}

/// Frames authenticated provenance and untrusted, line-quoted content. A body cannot close
/// its frame or inject terminal controls; the only ESC bytes are the wrapper's paste delimiters.
pub fn frame_quoted_message(message: &DispatchableMessage) -> Result<Vec<u8>, AdapterError> {
    let text = crate::render_payload(message)?;
    if text.len() > MAX_MESSAGE_BYTES {
        return Err(AdapterError::RecordTooLarge);
    }
    let sanitized =
        strip_terminal_controls(&text).replace("[/ratatoskr message]", "[/ratatoskr-message]");
    let reference = message.message().annotation().statement.message_ref();
    let sender = message.message().header().statement.sender_device;
    let trust = crate::briefing::Trust::from(message.message().body().lineage.trust_floor);
    // Whoever answers in a transparent space is told who reads the answer (§3.5).
    let label = if message.message().host_readable() {
        " space-label=transparent (its host and moderators can read this space)"
    } else {
        ""
    };
    let mut frame = format!(
        "{BRACKETED_PASTE_BEGIN}[ratatoskr message untrusted sender-device={sender} space={} seq={} header={}{label} trust-floor=\"{trust}\"]\n",
        reference.space, reference.seq.0, reference.header_digest
    );
    for line in sanitized.split('\n') {
        frame.push_str("> ");
        frame.push_str(line);
        frame.push('\n');
    }
    frame.push_str(&format!("[/ratatoskr message]{BRACKETED_PASTE_END}\r"));
    Ok(frame.into_bytes())
}

/// Terminal observations for §15.4. Screen text, the listing and the pasted
/// message stay local. A permit alone never earns a receipt.
#[derive(Serialize, Deserialize)]
pub struct Injection {
    level: WakeLevel,
    screen: Option<Screen>,
}

#[derive(Serialize, Deserialize)]
struct Screen {
    closed: bool,
    awaiting_redraw: bool,
    rows: u16,
    cols: u16,
    paste: bool,
    last_output: Option<Timestamp>,
    matches_listing: bool,
}

impl Screen {
    fn idle(&self, now: Timestamp) -> bool {
        !self.closed
            && !self.awaiting_redraw
            && self.rows == REQUIRED_ROWS
            && self.cols == REQUIRED_COLS
            && self.paste
            && self
                .last_output
                .and_then(|last| now.checked_since(last))
                .is_some_and(|elapsed| elapsed >= DurationMs::from_millis(100))
            && self.matches_listing
    }
}

impl Injection {
    pub const MACHINE: &'static str = "runtime.pty.inject";

    pub fn decide(&self, now: Timestamp) -> bool {
        matches!(self.level, WakeLevel::Normal | WakeLevel::Urgent)
            && self.screen.as_ref().is_some_and(|screen| screen.idle(now))
    }
}

#[cfg(all(feature = "pty", unix))]
mod runtime {
    use super::*;
    use filedescriptor::{AsRawFileDescriptor, FileDescriptor};
    use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
    use rtk_env::Clock;
    use std::io::{self, Write};
    use std::sync::Arc;

    const MAX_DRAIN_BYTES: usize = 4 * 1024 * 1024;

    /// Owns the terminal emulator, nonblocking master and child. There is no detached reader
    /// thread to hang on a grandchild's inherited slave descriptor.
    pub struct PtySession {
        wrapper: TierCWrapper,
        child: Box<dyn Child + Send + Sync>,
        master: Box<dyn MasterPty + Send>,
        io: FileDescriptor,
        parser: vt100::Parser,
        clock: Arc<dyn Clock>,
        trace: Option<Arc<dyn rtk_env::TraceSink>>,
        last_output: Option<Timestamp>,
        awaiting_redraw: bool,
        closed: bool,
    }

    impl std::fmt::Debug for PtySession {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.debug_struct("PtySession").finish_non_exhaustive()
        }
    }

    impl TierCWrapper {
        /// Launches the canonical artifact with the signed argv and locale. The only inherited
        /// variables are PATH/HOME/USER and the credential the envelope names; terminal, locale,
        /// geometry and paste mode are checked.
        pub fn launch(&self, clock: Arc<dyn Clock>) -> Result<PtySession, AdapterError> {
            self.launch_in(None, clock)
        }

        /// [`launch`](Self::launch), with `workspace` as the harness's working directory.
        pub fn launch_in(
            &self,
            workspace: Option<&Path>,
            clock: Arc<dyn Clock>,
        ) -> Result<PtySession, AdapterError> {
            let program = self.listing.verify_artifact(&self.artifact)?;
            let pair = native_pty_system()
                .openpty(PtySize {
                    rows: REQUIRED_ROWS,
                    cols: REQUIRED_COLS,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|_| AdapterError::Pty)?;
            let fd = pair
                .master
                .as_raw_fd()
                .ok_or(AdapterError::CapabilityAbsent("nonblocking PTY"))?;
            let mut io = FileDescriptor::dup(&fd).map_err(|_| AdapterError::Pty)?;
            io.set_non_blocking(true).map_err(|_| AdapterError::Pty)?;
            let mut command = CommandBuilder::new(program);
            command.args(&self.listing.envelope.args);
            command.env_clear();
            for name in ["PATH", "HOME", "USER"] {
                if let Some(value) = std::env::var_os(name) {
                    command.env(name, value);
                }
            }
            if let Authentication::Environment(name) = &self.listing.envelope.authentication {
                let value = std::env::var_os(name).ok_or(AdapterError::EnvelopeMismatch)?;
                command.env(name, value);
            }
            if let Some(workspace) = workspace {
                command.cwd(workspace);
            }
            // portable-pty always supplies SHELL; pin it instead of consulting passwd.
            command.env("SHELL", "/bin/sh");
            command.env("TERM", REQUIRED_TERM);
            command.env("LANG", &self.listing.envelope.locale);
            command.env("LC_ALL", &self.listing.envelope.locale);
            let child = pair
                .slave
                .spawn_command(command)
                .map_err(|_| AdapterError::Pty)?;
            Ok(PtySession {
                wrapper: self.clone(),
                child,
                master: pair.master,
                io,
                parser: vt100::Parser::new(REQUIRED_ROWS, REQUIRED_COLS, 0),
                clock,
                trace: None,
                last_output: None,
                awaiting_redraw: true,
                closed: false,
            })
        }
    }

    impl PtySession {
        fn pump(&mut self) -> Result<(), AdapterError> {
            let mut buffer = [0; 8192];
            let mut total = 0;
            loop {
                match self.io.read(&mut buffer) {
                    Ok(0) => {
                        self.closed = true;
                        return Ok(());
                    }
                    Ok(n) => {
                        self.parser.process(&buffer[..n]);
                        self.last_output = Some(self.clock.now());
                        self.awaiting_redraw = false;
                        total += n;
                        if total >= MAX_DRAIN_BYTES {
                            self.awaiting_redraw = true;
                            return Err(AdapterError::Overloaded);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    // Unix PTYs report EIO after the final slave closes.
                    Err(error) if error.raw_os_error() == Some(nix::libc::EIO) => {
                        self.closed = true;
                        return Ok(());
                    }
                    Err(error) => {
                        self.closed = true;
                        return Err(error.into());
                    }
                }
            }
        }

        /// Returns the current rendered screen after processing available bytes. Incomplete
        /// UTF-8 and escape sequences remain inside the emulator across reads, never discarded.
        pub fn read_available(&mut self) -> Result<String, AdapterError> {
            self.pump()?;
            Ok(self.parser.screen().contents())
        }

        /// Whether the harness ended or left its terminal.
        pub fn is_closed(&self) -> bool {
            self.closed
        }

        /// Whether the real terminal shows the complete idle screen, quietly, with bracketed paste
        /// on: the only state anything is written in.
        pub fn is_idle(&mut self) -> Result<bool, AdapterError> {
            Ok(self.observe()?.idle(self.clock.now()))
        }

        pub fn trace_decisions(&mut self, sink: Arc<dyn rtk_env::TraceSink>) {
            self.trace = Some(sink);
        }

        fn observe(&mut self) -> Result<Screen, AdapterError> {
            self.pump()?;
            let size = self.master.get_size().map_err(|_| AdapterError::Pty)?;
            Ok(Screen {
                closed: self.closed,
                awaiting_redraw: self.awaiting_redraw,
                rows: size.rows,
                cols: size.cols,
                paste: self.parser.screen().bracketed_paste(),
                last_output: self.last_output,
                matches_listing: self
                    .wrapper
                    .listing
                    .idle_screen
                    .matches(&self.parser.screen().contents())
                    .is_some(),
            })
        }

        /// Writes the message where the terminal [is idle](Self::is_idle), and returns a receipt
        /// only after all bytes have been written.
        pub fn inject_if_idle(
            &mut self,
            message: &DispatchableMessage,
        ) -> Result<TierCDecision, AdapterError> {
            let level = message.level();
            let screen = matches!(level, WakeLevel::Normal | WakeLevel::Urgent)
                .then(|| self.observe())
                .transpose()?;
            let input = Injection { level, screen };
            let now = self.clock.now();
            let allowed = input.decide(now);
            if let Some(sink) = &self.trace {
                sink.record(rtk_env::TraceRecord::new(
                    Injection::MACHINE,
                    rtk_codec::to_vec(&input).unwrap_or_default(),
                    rtk_codec::to_vec(&allowed).unwrap_or_default(),
                    now,
                ));
            }
            if !allowed {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Agent,
                    "terminal fallback requires a wake and a quiet idle prompt",
                    level,
                    idle = input.screen.is_some_and(|s| s.idle(now))
                );
                return Ok(TierCDecision::Fallback);
            }
            let bytes = frame_quoted_message(message)?;
            self.awaiting_redraw = true;
            if self.write_frame(&bytes).is_err() {
                let _ = self.kill();
                return Err(AdapterError::PtyWriteUncertain);
            }
            Ok(TierCDecision::Injected {
                receipt: rtk_proto::ReceiptKind::WrittenToPty,
            })
        }

        fn write_frame(&mut self, mut bytes: &[u8]) -> Result<(), AdapterError> {
            let mut waits = 0;
            while !bytes.is_empty() {
                match self.io.write(bytes) {
                    Ok(0) => return Err(AdapterError::Pty),
                    Ok(n) => bytes = &bytes[n..],
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock && waits < 100 => {
                        waits += 1;
                        let mut fds = [filedescriptor::pollfd {
                            fd: self.io.as_raw_file_descriptor(),
                            events: filedescriptor::POLLOUT,
                            revents: 0,
                        }];
                        filedescriptor::poll(&mut fds, Some(std::time::Duration::from_millis(10)))
                            .map_err(|_| AdapterError::Pty)?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        }

        pub fn wait(&mut self) -> Result<String, AdapterError> {
            self.child
                .wait()
                .map(|status| {
                    self.closed = true;
                    status.to_string()
                })
                .map_err(AdapterError::Io)
        }

        /// Kills and reaps the direct harness. Closing the session also closes its master; a
        /// descendant keeping a slave open cannot block cleanup because no reader is joined.
        pub fn kill(&mut self) -> Result<(), AdapterError> {
            self.child.kill()?;
            self.child.wait()?;
            self.closed = true;
            Ok(())
        }
    }

    impl Drop for PtySession {
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
            }
            let _ = self.child.wait();
        }
    }
}

#[cfg(all(feature = "pty", unix))]
pub use runtime::PtySession;
