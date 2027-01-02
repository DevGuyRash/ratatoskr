//! A rule change that carries its own proof (PRD §18.4). Roles, a member's limits, the space's
//! settings, the end of reporting and stops are sequenced messages. Their sender signed the header,
//! which commits to the body (§9.4), and the server signed the position. Whoever holds the opening
//! can show all of it to somebody who was never in that epoch, as in a report to a moderator.
//!
//! A removal cannot be shown like that. It stands in the MLS commit alone, whose signed header
//! commits to no body.
use super::past::{self, Change, Later, Settings, Taking};
use crate::{
    Result, SdkError,
    endpoint::Ctx,
    governance::Conferral,
    space::{self, SpacePolicy},
    store::{Tx, seq_key},
};
use rtk_proto::{SealedBody, SignedAnnotation, SignedHeader};
use rtk_retention::{integrity::DeviceAuthority, report::FrankedReport};
use rtk_types::{Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde_bytes::ByteBuf;

/// The opened messages that changed a space's rules, by position.
const SIGNED: &str = "space-change-signed";

fn provable(name: &str) -> bool {
    [
        crate::governance::ROLE_CONTROL,
        crate::authority::CONTROL,
        crate::space_management::CONTROL,
        crate::reporting::CONTROL,
        crate::andon::ANDON_CONTROL,
        crate::andon::LEGACY_ANDON_CONTROL,
    ]
    .contains(&name)
}

/// Keep the message if the space could go on elsewhere one day.
pub(crate) fn keep(
    ctx: &Ctx<'_>,
    name: &str,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<()> {
    let of = &annotation.statement;
    if !provable(name) || space::load(ctx.tx, of.space)?.policy.succession.is_none() {
        return Ok(());
    }
    let report = FrankedReport::from_parts(
        body.encode()?,
        rtk_crypto::FrankingKey::from_bytes(*body.franking_key.expose_secret()),
        header.clone(),
        annotation.clone(),
    )?;
    let bytes = ByteBuf::from(report.encode()?.to_vec());
    ctx.tx.put(SIGNED, &seq_key(of.space, of.seq), &bytes)?;
    let held = ctx
        .tx
        .keys_after(SIGNED, of.space.as_bytes(), &[], past::KEPT + 1)?;
    if held.len() > past::KEPT
        && let Some(oldest) = held.first()
    {
        ctx.tx.delete(SIGNED, oldest)?;
    }
    Ok(())
}

/// The messages that made `changes`, each once.
pub(super) fn of(tx: &Tx<'_>, space: SpaceId, changes: &[Later]) -> Result<Vec<ByteBuf>> {
    let mut found = Vec::new();
    for (_, bytes) in tx.scan::<ByteBuf>(SIGNED, space.as_bytes())? {
        let report = FrankedReport::decode(&bytes)?;
        let seq = report.annotation().statement.seq;
        let (name, body) = opened(&report)?;
        let made = |later: &Later| {
            matches!(&later.change, Change::Taken(taking)
                if seq <= later.position && says(&name, &body, taking).is_some())
        };
        if changes.iter().any(made) {
            found.push(bytes);
        }
    }
    Ok(found)
}

fn opened(report: &FrankedReport) -> Result<(String, Vec<u8>)> {
    let mut framed = Vec::new();
    rtk_codec::write_bytes(&mut framed, report.plaintext());
    let body = SealedBody::from_plaintext(&framed)?;
    let (name, bytes) = crate::state_control::of(&body.payload).ok_or(Outcome::Malformed)?;
    Ok((name.to_owned(), bytes.to_vec()))
}

/// What the sender of a change needed for it.
enum Need {
    /// The signer named in it, and a right in the whole space.
    Editor(PrincipalId, &'static str),
    Right(&'static str),
    Creator,
}

/// Whether the message `name` with `body` is the one that took away `taking`.
fn says(name: &str, body: &[u8], taking: &Taking) -> Option<Need> {
    match taking {
        Taking::Role(after) if name == crate::governance::ROLE_CONTROL => {
            let edit = rtk_codec::from_slice::<Conferral<crate::RoleEdit>>(body).ok()?;
            let edit = edit.statement.statement;
            (edit == *after).then(|| Need::Editor(edit.editor, edit.mutation.right()))
        }
        Taking::Limits(person, after) if name == crate::authority::CONTROL => {
            let said = rtk_codec::from_slice::<Conferral<crate::AuthoritySnapshot>>(body).ok()?;
            let said = said.statement.statement;
            (said.principal == *person && past::same_limits(&past::limits(said.rules), after))
                .then_some(Need::Creator)
        }
        Taking::Settings(after) if name == crate::space_management::CONTROL => {
            let (policy, group) = crate::space_management::named_rules(body).ok()?;
            (Settings::of(&policy, &group) == *after).then_some(Need::Right("space:admin"))
        }
        Taking::Deadline(rule) if name == crate::space_management::CONTROL => {
            let (policy, _) = crate::space_management::named_rules(body).ok()?;
            policy
                .tightenings
                .contains(rule)
                .then_some(Need::Right("space:admin"))
        }
        Taking::Reporting if name == crate::reporting::CONTROL => {
            let said: crate::ReportingPolicy = rtk_codec::from_slice(body).ok()?;
            said.recipient
                .is_none()
                .then_some(Need::Right("space:admin"))
        }
        Taking::Stop(scope, raised)
            if [
                crate::andon::ANDON_CONTROL,
                crate::andon::LEGACY_ANDON_CONTROL,
            ]
            .contains(&name) =>
        {
            let (of, control, state) = rtk_proto::custody::change(name, body).ok()?;
            let mut said = crate::andon::Andon::default();
            said.update(control, state);
            let all = (said.pause_dispatch || !raised.pause_dispatch)
                && (said.stop_execution || !raised.stop_execution);
            (of == *scope && all).then_some(Need::Right("andon"))
        }
        _ => None,
    }
}

/// The rules at the agreed position and who was in the space there.
pub(super) struct Before {
    pub space: SpaceId,
    pub at: Seq,
    pub policy: SpacePolicy,
    pub devices: rtk_broker::succession::Devices,
    /// The messages up to `at`, read once for all proofs.
    pub earlier: std::cell::OnceCell<std::collections::BTreeSet<rtk_types::HeaderDigest>>,
}

impl Before {
    fn earlier(
        &self,
        ctx: &Ctx<'_>,
    ) -> Result<&std::collections::BTreeSet<rtk_types::HeaderDigest>> {
        if let Some(known) = self.earlier.get() {
            return Ok(known);
        }
        let mut known = std::collections::BTreeSet::new();
        for n in 1..=self.at.0 {
            if let Some(shown) = crate::receive::shown(ctx.tx, self.space, Seq(n))? {
                known.insert(shown.statement.header_digest);
            }
        }
        Ok(self.earlier.get_or_init(|| known))
    }
}

/// The position of the message among `proofs` that shows that somebody who could do it at the
/// agreed position took `later` away after it. A proof that does not hold proves nothing, and the change stays the word of
/// whoever brought it.
pub(super) fn holds(
    ctx: &Ctx<'_>,
    before: &Before,
    later: &Later,
    proofs: &[ByteBuf],
) -> Result<Option<Seq>> {
    let Change::Taken(taking) = &later.change else {
        return Ok(None);
    };
    for bytes in proofs {
        match shows(ctx, before, later.position, taking, bytes) {
            Ok(Some(seq)) => return Ok(Some(seq)),
            Ok(None) => {}
            // A fault of this device's own store is no verdict about the proof.
            Err(error @ SdkError::Store(_)) => return Err(error),
            Err(_) => {}
        }
    }
    Ok(None)
}

fn shows(
    ctx: &Ctx<'_>,
    before: &Before,
    position: Seq,
    taking: &Taking,
    bytes: &[u8],
) -> Result<Option<Seq>> {
    let report = FrankedReport::decode(bytes)?;
    let of = report.annotation().statement.clone();
    if of.space != before.space || of.seq <= before.at || of.seq > position {
        return Ok(None);
    }
    let (name, body) = opened(&report)?;
    let Some(need) = says(&name, &body, taking) else {
        return Ok(None);
    };
    let sender = report.header().statement.sender_device;
    let Some((person, key)) = before.devices.get(&sender) else {
        return Ok(None);
    };
    let roster = [(
        sender,
        DeviceAuthority {
            principal: *person,
            key: *key,
        },
    )]
    .into();
    let sequencer = crate::sequencer::key_of(ctx, report.annotation())?;
    rtk_retention::report::verify_signed_report(&report, &roster, &sequencer)?;
    // An older message that the lost server numbered once more.
    if before.earlier(ctx)?.contains(&of.header_digest) {
        return Ok(None);
    }
    Ok(able(&before.policy, *person, &need, of.delivered_at).then_some(of.seq))
}

fn able(policy: &SpacePolicy, person: PrincipalId, need: &Need, at: Timestamp) -> bool {
    match need {
        Need::Editor(named, right) => *named == person && policy.holds_at(person, right, at),
        Need::Right(right) => policy.holds_at(person, right, at),
        Need::Creator => policy.creator == person,
    }
}
