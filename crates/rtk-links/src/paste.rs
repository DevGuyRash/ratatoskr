//! An attributed note-to-self message and an ordinary ledgered L1/L2 snapshot.
use crate::{
    Error, LinkVerb, Result,
    linkbox::{self, Provenance},
    machine::*,
    urls::{Fragment, PublicLinkUrl},
};
use rtk_crypto::{Argon2Params, ComputePool, EffectKey, Passphrase, SigningKey};
use rtk_types::{LinkLevel, MessageRef, PrincipalId, Timestamp};
use std::future::Future;
use zeroize::Zeroizing;

/// The SDK's existing note-to-self message path. Persist the real message in the owner's
/// solo MLS space and return its authenticated reference, derivative consent and effective
/// burn limits. The link must inherit the actual note's limits; errors prevent creation.
pub trait PasteNotes: Sync {
    fn store_note(
        &self,
        owner: PrincipalId,
        content: Zeroizing<Vec<u8>>,
    ) -> impl Future<Output = Result<SnapshotSource>> + Send;
}
pub struct PasteDraft {
    pub plan: CreationPlan,
    pub message: MessageRef,
    fragment: Fragment,
    ciphertext: Vec<u8>,
}
pub struct CreatedPaste {
    pub message: MessageRef,
    pub row: NewLink,
    pub url: Zeroizing<String>,
}

/// Store the note first, resolve its scope, and prepare an age box on the bounded compute
/// pool. The returned draft still needs its signed disclosure journal acknowledgment.
#[allow(clippy::too_many_arguments)]
pub async fn prepare<N: PasteNotes>(
    notes: &N,
    mut spec: CreateSpec,
    authority: &CreationAuthority,
    content: Zeroizing<Vec<u8>>,
    passphrase: Option<Passphrase>,
    fragment: Fragment,
    signer: SigningKey,
    compute: &ComputePool,
    now: Timestamp,
    rates: crate::discovery::RateDecision,
    registry: &rtk_policy::OperationRegistry,
) -> Result<PasteDraft> {
    if !rates.allowed() {
        return Err(Error::new(
            rtk_types::Outcome::Overloaded,
            "paste rate limit",
        ));
    }
    if content.len() > linkbox::MAX_BOX_BYTES - 8192
        || !spec.sources.is_empty()
        || spec.verb != LinkVerb::View
        || spec.receiver.is_some()
        || spec.join_target.is_some()
    {
        return Err(Error::denied());
    }
    spec.level = if passphrase.is_some() {
        LinkLevel::L2
    } else {
        LinkLevel::L1
    };
    // Check rights and bounds before the first persistent operation.
    let preliminary = CreationAuthority {
        approval_required: false,
        approved_scope: Some(rtk_proto::ApprovalScope::Resolved(vec![]).digest()?),
        confirmed_scope: Some(rtk_proto::ApprovalScope::Resolved(vec![]).digest()?),
        ..authority.clone()
    };
    crate::machine::prepare(spec.clone(), &preliminary, now, registry)?;
    let note = notes.store_note(spec.creator, content.clone()).await?;
    let message = note.message;
    if message.space != spec.space || !note.derivative_allowed {
        return Err(Error::denied());
    }
    spec.sources = vec![note];
    let plan = crate::machine::prepare(spec, authority, now, registry)?;
    let d = plan.declaration();
    let provenance = Provenance {
        link: d.link,
        creator: d.creator,
        device: d.device,
        created_at: now,
        source_label: d.source_label,
        level: d.level,
        content_digest: [0; 32],
    };
    let (fragment, ciphertext) = compute
        .submit(move || {
            let boxed = linkbox::seal(
                &fragment,
                passphrase.as_ref().map(|p| (p, Argon2Params::DEFAULT)),
                provenance,
                &content,
                &signer,
                &mut rtk_crypto::OsRng,
            )?;
            Ok::<_, Error>((fragment, boxed))
        })?
        .await??;
    Ok(PasteDraft {
        plan,
        message,
        fragment,
        ciphertext,
    })
}
impl PasteDraft {
    pub fn finish(
        self,
        ledger: &rtk_labels::DisclosureLedger,
        key: &EffectKey,
        now: Timestamp,
    ) -> Result<CreatedPaste> {
        let public =
            PublicLinkUrl::new(self.fragment.origin().clone(), self.plan.declaration().link)?;
        let url = self.fragment.share(public.as_str())?;
        let live = self.plan.activate(ledger, key, now)?;
        let row = NewLink::new(live, Some(self.ciphertext), None)?;
        Ok(CreatedPaste {
            message: self.message,
            row,
            url,
        })
    }
}
