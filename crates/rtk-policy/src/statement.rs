//! Controller statements in words (PRD §12.9, §20.1): what a person reads on their own device
//! before the controllers sign, or an organization approves, exactly this.
use crate::PolicyError;
use rtk_proto::{
    BindingRole, BridgeTarget, ConsentAction, ConsentDecision, ConsentManifest, ConsentRule,
    ConsentScope, ConsentSubject, ControllerSetChange, ControllerStatement,
    ControllerStatementBody, DerivativePolicy, DerivativeValue, KeyMaterial,
};
use std::fmt::Write;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// A key by its kind and the ID under which every surface lists it.
pub fn render_key(material: &KeyMaterial) -> Result<String, PolicyError> {
    let kind = match material {
        KeyMaterial::Ed25519(_) => "Ed25519 key",
        KeyMaterial::CloudKms { .. } => "cloud KMS key",
        KeyMaterial::ExternalEd25519(_) => "externally held Ed25519 key",
        KeyMaterial::Ssh(_) => "SSH key",
        KeyMaterial::OpenPgp { .. } => "OpenPGP key",
        KeyMaterial::Passkey { .. } => "passkey",
        KeyMaterial::X509 { .. } => "S/MIME key",
    };
    let fingerprint = match material {
        KeyMaterial::CloudKms { .. } => format!(
            " ({})",
            material.signer_disclosure(None).unwrap_or_default()
        ),
        KeyMaterial::OpenPgp { fingerprint, .. } => {
            format!(" with fingerprint {}", hex(fingerprint))
        }
        _ => String::new(),
    };
    Ok(format!(
        "{kind} {}{fingerprint}",
        hex(material.id()?.as_bytes())
    ))
}

/// What a person has to know before a file of theirs goes to `platform`, where a burn does not take
/// it back whole (PRD §17.6 "Burn"): `None` where the file goes with the message.
pub fn files_after_burn(platform: &str) -> Option<&'static str> {
    Some(match platform {
        "github" => {
            "A burn removes a file from the current state of the repository, and the file stays in the repository's history."
        }
        "teams" => {
            "A burn does not remove files: Microsoft Teams gives a bridge no request for that, so they stay there."
        }
        "matrix" => {
            "A burn removes a file from the conversation, and the Matrix homeserver may keep the uploaded file."
        }
        _ => return None,
    })
}
fn files_note(target: &BridgeTarget) -> String {
    let BridgeTarget::Platform { platform, .. } = target else {
        return " Files it carries to GitHub or Microsoft Teams stay there after a burn, and a Matrix homeserver may keep them.".into();
    };
    files_after_burn(platform).map_or_else(String::new, |note| format!(" {note}"))
}
fn bridge(target: &BridgeTarget) -> String {
    match target {
        BridgeTarget::Attachment(attachment) => format!("the bridge attachment {attachment}"),
        BridgeTarget::Platform { platform, operator } => {
            format!("every {platform:?} bridge that {operator:?} operates")
        }
    }
}

fn derivatives(policy: &DerivativePolicy) -> String {
    format!(
        "quotes {:?}, cross-posts {:?}, link snapshots {:?}, webhook content {:?}, projections {:?}, mirrored to platforms {:?}",
        policy.quote,
        policy.cross_post,
        policy.snapshot,
        policy.webhook,
        policy.project,
        policy.bridge_platforms
    )
}

fn rule(rule: &ConsentRule) -> String {
    let decision = match rule.decision() {
        ConsentDecision::Allow => "Allow",
        ConsentDecision::Ask => "Ask about",
        ConsentDecision::Deny => "Deny",
    };
    let action = match rule.action() {
        ConsentAction::Contact => "first contact",
        ConsentAction::Admission => "admission to a space",
        ConsentAction::Wake => "waking",
        ConsentAction::Mention => "mentions",
        ConsentAction::ReplyNotification => "reply notifications",
        ConsentAction::Dispatch => "operations executed on request",
        ConsentAction::Secrets => "secrets",
        ConsentAction::Derivatives => "derivatives of messages",
        ConsentAction::Observation => "observation",
        ConsentAction::SpacePosture => "the posture of a space",
    };
    let subject = match rule.subject() {
        ConsentSubject::Principal(principal) => format!("principal {principal}"),
        ConsentSubject::Role { space, role } => format!("role {role:?} of space {space}"),
        ConsentSubject::Org(org) => format!("organization {org}"),
        ConsentSubject::Anyone => "anyone".into(),
        ConsentSubject::ViaBridge => "anyone through a bridge".into(),
        ConsentSubject::Unknown => "an unknown party".into(),
        other => crate::format_consent_subject(other),
    };
    let scope = match rule.scope() {
        ConsentScope::Global => "everywhere".into(),
        ConsentScope::Space(space) => format!("in space {space}"),
        ConsentScope::Thread(space, thread) => format!("in thread {thread} of space {space}"),
    };
    let mut text = format!("{decision} {action} from {subject}, {scope}");
    if let Some(ceiling) = rule.ceiling() {
        let _ = write!(text, ", at most at level {ceiling:?}");
    }
    if let Some(target) = rule.bridge() {
        let _ = write!(text, ", through {}", bridge(target));
    }
    if let Some(policy) = rule.derivative() {
        let _ = write!(text, ", with {}", derivatives(policy));
    }
    if rule.reveal() {
        text.push_str(", and tell the sender this decision");
    }
    match rule.expiry() {
        Some(expiry) => {
            let _ = write!(text, ", until {}", expiry.rfc3339());
        }
        None => text.push_str(", with no end"),
    }
    text
}

fn manifest(verb: &str, manifest: &ConsentManifest) -> String {
    let base = manifest.base_version.map_or_else(
        || "no earlier version".into(),
        |base| format!("version {base}"),
    );
    let mut text = format!(
        "{verb} the consent rules of principal {}: version {} replaces {base}, and these are all of its {} rules:\n",
        manifest.principal,
        manifest.version,
        manifest.rules.len()
    );
    for held in &manifest.rules {
        let _ = writeln!(text, "- {}.", rule(held));
    }
    text
}

/// `statement` in fixed words made from its typed fields alone. Free text in it is quoted, so
/// that no name can pass for a sentence of its own. A statement whose subject cannot be shown from
/// it is refused, and so is a sealed consent without its opening.
pub fn render_statement(statement: &ControllerStatement) -> Result<String, PolicyError> {
    let body = render_statement_body(&statement.body)?;
    Ok(format!(
        "Controller statement for principal {}, dated {}.\n{body}",
        statement.principal,
        statement.signed_at.rfc3339()
    ))
}

/// Render the decision before it is dated and signed. The caller shows
/// the principal separately and binds both to its confirmation code.
pub fn render_statement_body(body: &ControllerStatementBody) -> Result<String, PolicyError> {
    let body = match body.opened() {
        ControllerStatementBody::ConsentNarrow(next) => manifest("Narrow", next),
        ControllerStatementBody::ConsentLoosen(next) => manifest("Loosen", next),
        ControllerStatementBody::ConsentReplace(next) => manifest("Replace", next),
        ControllerStatementBody::ConsentReset { follows, manifest } => {
            let last = follows.map_or_else(
                || "nothing was decided there before".into(),
                |last| format!("the last such statement there is {}", hex(&last)),
            );
            let mut text = format!(
                "Start the consent rules of principal {} anew. Every rule that its controllers decided until now ends, whether or not a device of it still knows that rule: whoever they blocked is not blocked any more, unless a rule below or a device's own block says so. It counts only while nothing else about consent is in the principal's journal: {last}. These are all of its {} rules:\n",
                manifest.principal,
                manifest.rules.len()
            );
            for held in &manifest.rules {
                let _ = writeln!(text, "- {}.", rule(held));
            }
            text
        }
        ControllerStatementBody::ControllerChange {
            base_version,
            change,
            proposed_at,
        } => {
            let change = match change {
                ControllerSetChange::AddKey(new) => format!("add the {}", render_key(new)?),
                ControllerSetChange::RemoveKey(old) => {
                    format!("remove the key {}", hex(old.as_bytes()))
                }
                ControllerSetChange::ReplaceKey { old, new } => format!(
                    "remove the key {} and add the {}",
                    hex(old.as_bytes()),
                    render_key(new)?
                ),
                ControllerSetChange::SetThresholds {
                    use_threshold,
                    change_threshold,
                } => format!(
                    "need {use_threshold} signatures to use the controller and {change_threshold} to change it at once"
                ),
            };
            format!(
                "Change version {base_version} of the controller set, which decides for this principal: {change}. Proposed {}.\n",
                proposed_at.rfc3339()
            )
        }
        ControllerStatementBody::DerivativeRelax { target, policy } => format!(
            "Relax what others may derive from now on from message {} of space {}, whose header digest is {}: {}.\n",
            target.seq.0,
            target.space,
            hex(target.header_digest.as_bytes()),
            derivatives(policy)
        ),
        ControllerStatementBody::LiftThread {
            space,
            generation,
            thread,
            position,
            digest,
        } => format!(
            "Remove only the copy restrictions for thread {thread} from the signed publication at position {} ({}) of space {space}, policy generation {}. Other threads, other publications, message limits and bridge opt-ins stay unchanged.\n",
            position.0,
            hex(digest),
            generation.0
        ),
        ControllerStatementBody::DerivativeLoosen { space, base, value } => {
            let opened = match value {
                DerivativeValue::Allow => {
                    "leave it: agents may read it through a gateway, and members may quote, cross-post and snapshot it elsewhere and pass it to webhooks. That also holds again for what was sent there while an earlier decision allowed it. Bridges still need an opt-in of their own"
                }
                DerivativeValue::WithinSpace => "be quoted there, and not leave it",
                DerivativeValue::Deny => return Err(PolicyError::PolicyDenied),
            };
            format!(
                "Take back decision {base} of this principal about its messages in space {space}. What it sends there from now on may {opened}. If anything was decided after decision {base}, this does nothing.\n"
            )
        }
        ControllerStatementBody::MentionPull {
            space,
            sender,
            device,
            base: _,
            expiry,
        } => format!(
            "Let mentions by principal {sender} reach this principal, at its device {device}, also in threads of space {space} that it does not follow, until {}. What else is decided about mentions and wakes still holds.\n",
            expiry.rfc3339()
        ),
        ControllerStatementBody::BridgeOptIn {
            target,
            space,
            expiry,
        } => format!(
            "Let {} carry this principal's messages from {} to its platform, until {}.{}\n",
            bridge(target),
            space.map_or_else(|| "every space".into(), |space| format!("space {space}")),
            expiry.rfc3339(),
            files_note(target)
        ),
        // This one does not say what it is about at all.
        ControllerStatementBody::ConsentSealed(_) => return Err(PolicyError::PolicyDenied),
        // These name what they are about by an ID alone, and an ID tells a person nothing. Each is
        // decided where its subject can be shown: an answer on its own proposal, a veto by any
        // device of the principal, a reveal on the device that generates its key.
        ControllerStatementBody::AskAnswer { .. }
        | ControllerStatementBody::Veto { .. }
        | ControllerStatementBody::RevealAllow { .. }
        | ControllerStatementBody::DispatchAllow { .. }
        | ControllerStatementBody::Approval { .. }
        | ControllerStatementBody::Reveal { .. } => return Err(PolicyError::PolicyDenied),
        ControllerStatementBody::RoleBinding(binding) => {
            let role = match binding.role {
                BindingRole::IdentityAttestation => {
                    "attest to this principal’s control at signing time only, with no role"
                }
                BindingRole::Controller => "decide for this principal as a controller",
                BindingRole::RecoverySigner => "recover this principal",
                BindingRole::MailEncryption => "receive this principal's encrypted mail",
                BindingRole::MailSigning => "sign inbound mail as this principal",
            };
            format!(
                "Let the {} {role}, from {} until {}. Its status is read from {:?}.\n",
                render_key(&binding.key)?,
                binding.validity_start.rfc3339(),
                binding.expiry.rfc3339(),
                binding.status_sources
            )
        }
    };
    Ok(body)
}
