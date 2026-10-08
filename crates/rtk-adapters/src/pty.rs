//! Tier C's bounded PTY wrapper.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey, sha256};
use rtk_proto::DispatchableMessage;
use rtk_types::{Timestamp, WakeLevel};
use serde::{Deserialize, Serialize};

use crate::{AdapterError, TierCFallbackReason};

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
/// Domain-separated release statement for a Tier C listing.
pub const TIER_C_LISTING_STATEMENT: StatementClass =
    StatementClass::new("ratatoskr.tier-c-listing", KeyClass::ReleaseSigner);

const MAX_HARNESS_FIELD: usize = 128;
const MAX_PATTERN_FIELDS: usize = 8;
const MAX_MATCH_STEPS: usize = 8192;
const MAX_PATTERN_BYTES: usize = REQUIRED_COLS as usize * REQUIRED_ROWS as usize * 4;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_PENDING: usize = 256;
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

/// The non-terminal parts of a Tier C tested configuration envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierCEnvelope {
    /// Locale supplied by the wrapper.
    pub locale: String,
    /// Authentication mode supplied by the wrapper.
    pub authentication_mode: String,
    /// Configuration profile supplied by the wrapper.
    pub configuration_profile: String,
    /// The fixed terminal mode.
    pub terminal_mode: TerminalMode,
}

impl TierCEnvelope {
    /// Constructs an envelope and validates its bounded fields and terminal mode.
    pub fn new(
        locale: impl Into<String>,
        authentication_mode: impl Into<String>,
        configuration_profile: impl Into<String>,
    ) -> Result<Self, AdapterError> {
        let envelope = Self {
            locale: locale.into(),
            authentication_mode: authentication_mode.into(),
            configuration_profile: configuration_profile.into(),
            terminal_mode: TerminalMode::fixed(),
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Validates all envelope fields.
    pub fn validate(&self) -> Result<(), AdapterError> {
        for value in [
            &self.locale,
            &self.authentication_mode,
            &self.configuration_profile,
        ] {
            if value.is_empty()
                || value.len() > MAX_HARNESS_FIELD
                || value.chars().any(char::is_control)
            {
                return Err(AdapterError::InvalidInput("Tier C envelope field"));
            }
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

/// The result of classifying the complete screen region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenState {
    /// The listed idle signature matched the complete region.
    Idle,
    /// The user has partially typed input.
    PartialInput,
    /// A permission prompt is visible.
    PermissionPrompt,
    /// A confirmation prompt is visible.
    ConfirmationPrompt,
    /// The harness is streaming output.
    Streaming,
    /// No listed signature matched.
    Unrecognized,
}

/// The receipt emitted by Tier C after a successful write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectionReceipt {
    /// Bytes were written to the harness PTY.
    WrittenToPty,
}

/// A pure Tier C injection decision. Fallback decisions queue the message in the wrapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TierCDecision {
    /// A framed, sanitized block ready for the PTY writer.
    Injected {
        /// The exact bytes to write.
        bytes: Vec<u8>,
        /// The only Tier C receipt allowed by the contract.
        receipt: InjectionReceipt,
    },
    /// No bytes were written; the message remains queued for D/E handling.
    Fallback {
        /// Why injection was refused.
        reason: TierCFallbackReason,
    },
}

/// A threshold-signed Tier C release listing.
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
    /// Minimum number of distinct release signatures required.
    pub threshold: u8,
    /// Release signatures over the unsigned listing fields.
    pub signatures: Vec<ListingSignature>,
}

/// One release signature on a Tier C listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingSignature {
    /// Release signer public key.
    pub signer: VerifyingKey,
    /// Signature over the listing payload.
    pub signature: Signature,
}

impl TierCListing {
    /// Creates a one-signature listing.
    pub fn sign(
        harness: impl Into<String>,
        version: impl Into<String>,
        build_digest: [u8; 32],
        envelope: TierCEnvelope,
        idle_screen: ScreenPattern,
        signed_at: Timestamp,
        signer: &SigningKey,
    ) -> Result<Self, AdapterError> {
        let mut listing = Self::unsigned(
            harness,
            version,
            build_digest,
            envelope,
            idle_screen,
            signed_at,
            1,
        )?;
        listing.signatures.push(ListingSignature {
            signer: signer.verifying_key(),
            signature: signer.sign(TIER_C_LISTING_STATEMENT, &listing.payload())?,
        });
        Ok(listing)
    }

    /// Creates a threshold-signed listing from distinct release signers.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_threshold(
        harness: impl Into<String>,
        version: impl Into<String>,
        build_digest: [u8; 32],
        envelope: TierCEnvelope,
        idle_screen: ScreenPattern,
        signed_at: Timestamp,
        threshold: u8,
        signers: &[&SigningKey],
    ) -> Result<Self, AdapterError> {
        if threshold == 0 || usize::from(threshold) > signers.len() {
            return Err(AdapterError::ListingThreshold);
        }
        let mut listing = Self::unsigned(
            harness,
            version,
            build_digest,
            envelope,
            idle_screen,
            signed_at,
            threshold,
        )?;
        let mut seen = BTreeSet::new();
        let mut signatures = Vec::with_capacity(signers.len());
        for signer in signers {
            if !seen.insert(signer.verifying_key().to_bytes()) {
                return Err(AdapterError::ListingThreshold);
            }
            signatures.push(ListingSignature {
                signer: signer.verifying_key(),
                signature: signer.sign(TIER_C_LISTING_STATEMENT, &listing.payload())?,
            });
        }
        listing.signatures = signatures;
        Ok(listing)
    }

    fn unsigned(
        harness: impl Into<String>,
        version: impl Into<String>,
        build_digest: [u8; 32],
        envelope: TierCEnvelope,
        idle_screen: ScreenPattern,
        signed_at: Timestamp,
        threshold: u8,
    ) -> Result<Self, AdapterError> {
        let listing = Self {
            harness: harness.into(),
            version: version.into(),
            build_digest,
            envelope,
            idle_screen,
            signed_at,
            threshold,
            signatures: Vec::new(),
        };
        listing.validate_unsigned()?;
        Ok(listing)
    }

    fn payload(&self) -> ListingPayload<'_> {
        ListingPayload {
            harness: &self.harness,
            version: &self.version,
            build_digest: self.build_digest,
            envelope: &self.envelope,
            idle_screen: &self.idle_screen,
            signed_at: self.signed_at,
            threshold: self.threshold,
        }
    }

    fn validate_unsigned(&self) -> Result<(), AdapterError> {
        if self.harness.is_empty()
            || self.version.is_empty()
            || self.harness.len() > MAX_HARNESS_FIELD
            || self.version.len() > MAX_HARNESS_FIELD
            || self.harness.chars().any(char::is_control)
            || self.version.chars().any(char::is_control)
            || self.threshold == 0
        {
            return Err(AdapterError::InvalidInput("Tier C listing field"));
        }
        self.envelope.validate()?;
        self.idle_screen.validate()
    }

    /// Verifies the release signature threshold and all listing fields.
    pub fn verify(&self) -> Result<(), AdapterError> {
        self.validate_unsigned()?;
        if self.signatures.len() > MAX_LISTING_SIGNATURES
            || usize::from(self.threshold) > self.signatures.len()
        {
            return Err(AdapterError::ListingThreshold);
        }
        let mut seen = BTreeSet::new();
        let mut valid = 0usize;
        for signature in &self.signatures {
            if !seen.insert(signature.signer.to_bytes()) {
                return Err(AdapterError::ListingThreshold);
            }
            if signature
                .signer
                .verify(
                    TIER_C_LISTING_STATEMENT,
                    &self.payload(),
                    &signature.signature,
                )
                .is_ok()
            {
                valid = valid.saturating_add(1);
            }
        }
        if valid < usize::from(self.threshold) {
            return Err(AdapterError::ListingSignatureInvalid);
        }
        Ok(())
    }

    /// Verifies the signed record and the digest of the installed harness artifact.
    pub fn verify_artifact(&self, artifact: impl AsRef<Path>) -> Result<(), AdapterError> {
        self.verify()?;
        let artifact = artifact.as_ref();
        let metadata = fs::metadata(artifact)?;
        if metadata.len() > MAX_ARTIFACT_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
        let bytes = fs::read(artifact)?;
        if sha256(&bytes) != self.build_digest {
            return Err(AdapterError::ArtifactDigestMismatch);
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct ListingPayload<'a> {
    harness: &'a str,
    version: &'a str,
    build_digest: [u8; 32],
    envelope: &'a TierCEnvelope,
    idle_screen: &'a ScreenPattern,
    signed_at: Timestamp,
    threshold: u8,
}

/// A Tier C wrapper after its listing, artifact digest and runtime envelope have been verified.
#[derive(Clone, Debug)]
pub struct TierCWrapper {
    listing: TierCListing,
    envelope: TierCEnvelope,
    pending: VecDeque<String>,
}

impl TierCWrapper {
    /// Verifies a listing, artifact and envelope before allowing any injection.
    pub fn new(
        listing: TierCListing,
        artifact: impl AsRef<Path>,
        envelope: TierCEnvelope,
        wake_level: WakeLevel,
    ) -> Result<Self, AdapterError> {
        if wake_level == WakeLevel::Interrupt {
            return Err(AdapterError::InterruptNotSupported);
        }
        listing.verify_artifact(artifact)?;
        if listing.envelope != envelope {
            return Err(AdapterError::EnvelopeMismatch);
        }
        envelope.validate()?;
        Ok(Self {
            listing,
            envelope,
            pending: VecDeque::new(),
        })
    }

    /// The verified listing.
    pub fn listing(&self) -> &TierCListing {
        &self.listing
    }

    /// The runtime envelope.
    pub fn envelope(&self) -> &TierCEnvelope {
        &self.envelope
    }

    /// The number of messages waiting for a Tier D/E fallback.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Matches the complete screen against the listing's idle signature.
    pub fn recognize(&self, screen: &str) -> ScreenState {
        if self.listing.idle_screen.matches(screen).is_some() {
            ScreenState::Idle
        } else {
            ScreenState::Unrecognized
        }
    }

    /// Decides whether a message may be injected for an explicit screen state. No bytes are
    /// written by this pure method; PtySession::inject_if_idle performs the write.
    pub fn decide(
        &mut self,
        state: ScreenState,
        screen: &str,
        message: &DispatchableMessage,
    ) -> Result<TierCDecision, AdapterError> {
        let idle = state == ScreenState::Idle && self.listing.idle_screen.matches(screen).is_some();
        if idle {
            return Ok(TierCDecision::Injected {
                bytes: frame_quoted_message(message)?,
                receipt: InjectionReceipt::WrittenToPty,
            });
        }
        let reason = match state {
            ScreenState::PartialInput => TierCFallbackReason::PartialInput,
            ScreenState::PermissionPrompt => TierCFallbackReason::PermissionPrompt,
            ScreenState::ConfirmationPrompt => TierCFallbackReason::ConfirmationPrompt,
            ScreenState::Streaming => TierCFallbackReason::Streaming,
            ScreenState::Idle | ScreenState::Unrecognized => {
                TierCFallbackReason::UnrecognizedScreen
            }
        };
        if self.pending.len() >= MAX_PENDING {
            return Err(AdapterError::Overloaded);
        }
        self.pending.push_back(crate::render_payload(message)?);
        Ok(TierCDecision::Fallback { reason })
    }

    /// Recognizes the complete screen and applies the fail-closed decision.
    pub fn decide_for_screen(
        &mut self,
        screen: &str,
        message: &DispatchableMessage,
    ) -> Result<TierCDecision, AdapterError> {
        let state = self.recognize(screen);
        self.decide(state, screen, message)
    }

    /// Takes the next queued message for a Tier D/E adapter.
    pub fn pop_pending(&mut self) -> Option<String> {
        self.pending.pop_front()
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
                    && !matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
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
    let mut frame = format!(
        "{BRACKETED_PASTE_BEGIN}[ratatoskr message untrusted sender-device={sender} space={} seq={} header={}]\n",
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

#[cfg(feature = "pty")]
mod runtime {
    use super::*;
    use portable_pty::{Child, CommandBuilder, PtySize, native_pty_system};
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

    #[derive(Debug, Default)]
    struct ReaderState {
        bytes: Vec<u8>,
        overflowed: bool,
    }

    /// A live wrapper-owned PTY session.
    pub struct PtySession {
        wrapper: TierCWrapper,
        child: Box<dyn Child + Send + Sync>,
        writer: Box<dyn Write + Send>,
        reader_state: Arc<Mutex<ReaderState>>,
        reader_join: Option<JoinHandle<()>>,
    }

    impl std::fmt::Debug for PtySession {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.debug_struct("PtySession").finish_non_exhaustive()
        }
    }

    impl TierCWrapper {
        /// Launches the listed harness in the fixed 120x40, bracketed-paste PTY envelope.
        pub fn launch(
            &self,
            program: impl AsRef<Path>,
            args: &[String],
        ) -> Result<PtySession, AdapterError> {
            if args.len() > 256 || args.iter().any(|arg| arg.len() > MAX_MESSAGE_BYTES) {
                return Err(AdapterError::InvalidInput("PTY argument"));
            }
            self.listing.verify_artifact(program.as_ref())?;
            let pty_system = native_pty_system();
            let pair = pty_system
                .openpty(PtySize {
                    rows: REQUIRED_ROWS,
                    cols: REQUIRED_COLS,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|_| AdapterError::Pty)?;
            let program = program.as_ref();
            let mut command = CommandBuilder::new(program);
            command.args(args);
            command.env("TERM", REQUIRED_TERM);
            command.env("RTK_BRACKETED_PASTE", "1");
            command.env_remove("TMUX");
            command.env_remove("STY");
            command.env("RTK_LOCALE", &self.envelope.locale);
            command.env(
                "RTK_AUTHENTICATION_MODE",
                &self.envelope.authentication_mode,
            );
            command.env(
                "RTK_CONFIGURATION_PROFILE",
                &self.envelope.configuration_profile,
            );
            let child = pair
                .slave
                .spawn_command(command)
                .map_err(|_| AdapterError::Pty)?;
            let reader = pair
                .master
                .try_clone_reader()
                .map_err(|_| AdapterError::Pty)?;
            let writer = pair.master.take_writer().map_err(|_| AdapterError::Pty)?;
            let reader_state = Arc::new(Mutex::new(ReaderState::default()));
            let thread_state = Arc::clone(&reader_state);
            let reader_join = thread::Builder::new()
                .name("rtk-adapters-pty-reader".to_owned())
                .spawn(move || read_loop(reader, thread_state))
                .map_err(AdapterError::Io)?;
            Ok(PtySession {
                wrapper: self.clone(),
                child,
                writer,
                reader_state,
                reader_join: Some(reader_join),
            })
        }
    }

    fn read_loop(mut reader: Box<dyn Read + Send>, state: Arc<Mutex<ReaderState>>) {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let Ok(mut state) = state.lock() else {
                        break;
                    };
                    if state.bytes.len().saturating_add(read) > MAX_CAPTURE_BYTES {
                        state.overflowed = true;
                        let keep_from = state
                            .bytes
                            .len()
                            .saturating_add(read)
                            .saturating_sub(MAX_CAPTURE_BYTES);
                        if keep_from < state.bytes.len() {
                            state.bytes.drain(..keep_from);
                        } else {
                            state.bytes.clear();
                        }
                    }
                    state.bytes.extend_from_slice(&chunk[..read]);
                }
            }
        }
    }

    impl PtySession {
        /// Returns and clears bytes read since the last call.
        pub fn read_available(&self) -> Result<String, AdapterError> {
            let mut state = self.reader_state.lock().map_err(|_| AdapterError::Pty)?;
            if state.overflowed {
                state.overflowed = false;
                return Err(AdapterError::RecordTooLarge);
            }
            let bytes = std::mem::take(&mut state.bytes);
            String::from_utf8(bytes).map_err(|_| AdapterError::InvalidInput("PTY output UTF-8"))
        }

        /// Decides and, on a positive idle recognition, writes the framed message to the PTY.
        pub fn inject_if_idle(
            &mut self,
            screen: &str,
            message: &DispatchableMessage,
        ) -> Result<TierCDecision, AdapterError> {
            let decision = self.wrapper.decide_for_screen(screen, message)?;
            if let TierCDecision::Injected { bytes, .. } = &decision {
                self.writer.write_all(bytes)?;
                self.writer.flush()?;
            }
            Ok(decision)
        }

        /// Takes the next fallback message for a Tier D/E adapter.
        pub fn pop_pending(&mut self) -> Option<String> {
            self.wrapper.pop_pending()
        }

        /// Waits for the wrapped harness to exit.
        pub fn wait(&mut self) -> Result<String, AdapterError> {
            self.child
                .wait()
                .map(|status| status.to_string())
                .map_err(AdapterError::Io)
        }

        /// Terminates the wrapped harness.
        pub fn kill(&mut self) -> Result<(), AdapterError> {
            self.child.kill().map_err(AdapterError::Io)
        }
    }

    impl Drop for PtySession {
        fn drop(&mut self) {
            let _ = self.child.kill();
            if let Some(join) = self.reader_join.take() {
                let _ = join.join();
            }
        }
    }

    pub use PtySession as PublicPtySession;
}

#[cfg(feature = "pty")]
pub use runtime::PublicPtySession as PtySession;
