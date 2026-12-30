//! The holder's side (PRD §13.4, §13.5): fetch a box with only the public URL, decrypt it
//! locally with the fragment (and passphrase), and accept it only once its provenance verifies:
//! against a creator device this endpoint already knows from an authenticated chain, or, for a
//! creator it never met, against the device the pinned key-transparency log shows, as the native
//! `rtk open` does.
use super::mapped;
use crate::{Endpoint, Result, SdkError};
use rtk_links::{
    dropbox::OpenedDropBox,
    linkbox::{self, OpenedBox},
    urls::{OpenUrl, PublicLinkUrl},
};
use rtk_types::*;
use zeroize::Zeroizing;

/// A box this endpoint fetched, decrypted and authenticated.
pub struct OpenedLink {
    link: LinkId,
    origin: String,
    opened: OpenedBox,
}

impl OpenedLink {
    pub fn link(&self) -> LinkId {
        self.link
    }

    pub fn level(&self) -> LinkLevel {
        self.opened.provenance.statement.level
    }

    pub fn creator(&self) -> PrincipalId {
        self.opened.provenance.statement.creator
    }

    /// The view kind authenticated by the creating device, if recorded.
    pub fn view_kind(&self) -> Option<linkbox::ViewKind> {
        self.opened.provenance.statement.view_kind
    }

    /// The authenticated content: a snapshot (see [`rtk_links::snapshot`]), pasted bytes, or a
    /// drop box descriptor.
    pub fn content(&self) -> &[u8] {
        &self.opened.content
    }
}

/// What a poster needs of a drop box after opening it: where it is and who receives. The bearer
/// factor stays in this endpoint's private store.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DropBoxInfo {
    pub level: LinkLevel,
    pub link: LinkId,
    pub receiver: rtk_links::machine::DropReceiver,
    pub origin: String,
}

pub(crate) fn certificate_of(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<rtk_proto::DeviceCertificate> {
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, device)
        .map_err(|error| match error.outcome() {
            Outcome::NotAdmitted => SdkError::Outcome(Outcome::PolicyInputStale),
            _ => error,
        })?;
    crate::facts::load(ctx.tx, principal)?
        .and_then(|facts| {
            facts
                .chain
                .into_iter()
                .map(|entry| entry.certificate.statement)
                .find(|certificate| certificate.device == device && certificate.device_key == key)
        })
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
}

impl Endpoint {
    /// Fetch and open the box behind `url` (its fragment is never sent anywhere). A `once` box
    /// needs `redeem`: `GET` shows instructions and consumes nothing.
    pub async fn open_link(
        &self,
        url: &str,
        passphrase: Option<Zeroizing<Vec<u8>>>,
        redeem: bool,
        network: &rtk_net::Network,
    ) -> Result<OpenedLink> {
        self.open_box(url, passphrase, redeem, network, false).await
    }

    /// Ask the broker to serve only messages and verify the creator signed that kind.
    pub async fn open_snapshot(
        &self,
        url: &str,
        passphrase: Option<Zeroizing<Vec<u8>>>,
        redeem: bool,
        network: &rtk_net::Network,
    ) -> Result<rtk_links::snapshot::Snapshot> {
        let opened = self
            .open_box(url, passphrase, redeem, network, true)
            .await?;
        if opened.view_kind() != Some(linkbox::ViewKind::Snapshot) {
            return Err(Outcome::TargetMismatch.into());
        }
        rtk_links::snapshot::Snapshot::decode(opened.content()).map_err(mapped)
    }

    async fn open_box(
        &self,
        url: &str,
        passphrase: Option<Zeroizing<Vec<u8>>>,
        redeem: bool,
        network: &rtk_net::Network,
        snapshot_only: bool,
    ) -> Result<OpenedLink> {
        // The URL hides the level. Check the requested opening before a
        // one-time redemption, then the authenticated level before handoff.
        let level = if passphrase.is_some() {
            LinkLevel::L2
        } else {
            LinkLevel::L1
        };
        self.run(move |ctx| super::require_level(ctx.tx, level))
            .await?;
        let mut open = OpenUrl::parse(url).map_err(mapped)?;
        rtk_links::client::resolve_box(network, &mut open)
            .await
            .map_err(mapped)?;
        let public = PublicLinkUrl::parse(open.destination().url()).map_err(mapped)?;
        let origin = public.origin().as_str().to_owned();
        let passphrase = passphrase
            .map(|bytes| {
                String::from_utf8(bytes.to_vec())
                    .map(rtk_crypto::Passphrase::new)
                    .map_err(|_| SdkError::from(Outcome::Malformed))
            })
            .transpose()?;
        let boxed = if snapshot_only {
            rtk_links::client::fetch_snapshot_box(network, &mut open, redeem).await?
        } else {
            rtk_links::client::fetch_box(network, &mut open, redeem).await?
        };
        let fragment = open.fragment;
        let id = public.id();
        let (unverified, known) = self
            .run(move |ctx| {
                let unverified =
                    linkbox::decrypt(&boxed, &fragment, passphrase.as_ref()).map_err(mapped)?;
                let (principal, device) = unverified.creator_hint();
                let known = match crate::facts::load(ctx.tx, principal)? {
                    Some(_) => Some(certificate_of(ctx, principal, device)?),
                    None => None,
                };
                Ok((unverified, known))
            })
            .await?;
        let proof = match &known {
            Some(_) => None,
            None => Some(
                crate::transparency::fetch_proof(network, &origin, unverified.creator_hint().0)
                    .await?,
            ),
        };
        let opened = self
            .run(move |ctx| {
                if let Some(certificate) = known {
                    return unverified.verify(&certificate, id).map_err(mapped);
                }
                let proof = proof.ok_or(Outcome::PolicyInputStale)?;
                let trust = &ctx.inner.trust.kt;
                let freshness = rtk_kt::evaluate_freshness(
                    &proof.checkpoint,
                    None,
                    &[],
                    &trust.witnesses,
                    ctx.now,
                    rtk_types::defaults::KT_MAX_STALENESS,
                    &trust.origin,
                    &trust.log_key,
                )?;
                unverified
                    .verify_online(&freshness, &proof.lookup, trust.vrf, id, ctx.now)
                    .map_err(mapped)
            })
            .await?;
        let verified = opened.provenance.statement.level;
        self.run(move |ctx| super::require_level(ctx.tx, verified))
            .await?;
        Ok(OpenedLink {
            link: id,
            origin,
            opened,
        })
    }

    /// Open a drop box and remember what posting to it needs (its receiver and bearer factor).
    pub async fn open_drop_box(
        &self,
        url: &str,
        passphrase: Option<Zeroizing<Vec<u8>>>,
        network: &rtk_net::Network,
    ) -> Result<DropBoxInfo> {
        let opened = self.open_link(url, passphrase, false, network).await?;
        let level = opened.level();
        let descriptor = OpenedDropBox::from_verified(opened.opened).map_err(mapped)?;
        let info = DropBoxInfo {
            level,
            link: opened.link,
            receiver: descriptor.receiver.clone(),
            origin: opened.origin,
        };
        self.remember_drop_box(info.clone(), &descriptor.credential)
            .await?;
        Ok(info)
    }

    /// The drop boxes this endpoint opened and may post to.
    pub async fn known_drop_box(&self, link: LinkId) -> Result<Option<DropBoxInfo>> {
        self.run(move |ctx| ctx.tx.get(super::dropbox::DESCRIPTOR, link.as_bytes()))
            .await
    }
}
