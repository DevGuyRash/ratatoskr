//! Files of mirrored messages that a provider fetches instead of taking (PRD §17.6 "attachments by
//! MMS"). Twilio's messaging API has no file upload: a message names HTTPS addresses, and Twilio
//! reads each one, after it has accepted the message and as often as it likes.
//!
//! The bridge serves them itself, from the HTTPS endpoint the operator already runs for the
//! provider's calls, so no further party holds the plaintext. An address is 256 random bits, named
//! only in the message to the provider. It is kept before the message that names it is planned,
//! and it answers until its message burns, its attachment ends or the provider's time to fetch it
//! is over.
use crate::bridge::Bridge;
use crate::error::mapped;
use crate::outbound::{Delivery, File};
use crate::registration::Registration;
use crate::store::{get, key, put};
use crate::{Error, Result};
use rtk_types::{DurationMs, MessageRef, Outcome, RegistrationId, Timestamp};
use serde::{Deserialize, Serialize};

/// How long an address answers: as long as the message that names it may still be tried, and the
/// ten hours Twilio may then keep it queued.
const LIFETIME: DurationMs =
    DurationMs::from_millis(rtk_types::defaults::RETRY_HORIZON.as_millis() + 10 * 60 * 60 * 1000);
/// Files held at once; a message past it goes out saying that a file is left out.
const MAX_HELD: usize = 256;
/// Files Twilio takes with one message.
const MAX_PER_MESSAGE: usize = 10;
/// The media types Twilio carries by MMS. It refuses a whole message over a file of any other.
const CARRIED: &[&str] = &[
    "image/jpeg",
    "image/jpg",
    "image/gif",
    "image/png",
    "image/heic",
    "image/heif",
    "image/tiff",
    "image/bmp",
    "video/mpeg4",
    "video/mp4",
    "video/mpeg",
    "video/webm",
    "video/quicktime",
    "video/3gpp",
    "video/3gpp2",
    "video/h261",
    "video/h263",
    "video/h264",
    "video/h265",
    "audio/ogg",
    "audio/mpeg",
    "audio/mp4",
    "audio/mp3",
    "audio/3gpp",
    "audio/3gpp2",
    "audio/basic",
    "audio/l24",
    "audio/ac3",
    "audio/webm",
    "audio/amr",
    "audio/amr-nb",
    "audio/vnd.wave",
    "text/vcard",
    "text/x-vcard",
    "text/csv",
    "text/rtf",
    "text/richtext",
    "text/calendar",
    "application/pdf",
    "application/vcard",
];

/// One held file: where it is kept, and what it belongs to.
#[derive(Clone, Serialize, Deserialize)]
struct Held {
    address: [u8; 32],
    registration: RegistrationId,
    message: MessageRef,
    until: Timestamp,
}

fn index() -> Result<Vec<u8>> {
    key("media-index", &())
}
fn place(address: &[u8; 32]) -> Result<Vec<u8>> {
    key("media-file", address)
}

impl<T> Bridge<T> {
    /// Serve the files of mirrored messages under `base`, for a provider that fetches them.
    pub fn with_media(mut self, base: Option<String>) -> Self {
        self.media = base;
        self
    }

    /// Give each file of `delivery` an address the provider can fetch it from, where the provider
    /// takes no files itself. A file it does not carry is left out, and the text says so.
    pub(crate) async fn host_media(
        &self,
        registration: &Registration,
        message: MessageRef,
        delivery: Delivery,
    ) -> Result<Delivery> {
        let Some(base) = &self.media else {
            return Ok(delivery);
        };
        if delivery.files().is_empty() {
            return Ok(delivery);
        }
        let mut addresses = Vec::new();
        let mut hosted = Vec::new();
        for file in delivery.files() {
            let media_type = file
                .media_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if hosted.len() == MAX_PER_MESSAGE || !CARRIED.contains(&media_type.as_str()) {
                addresses.push(None);
                continue;
            }
            let mut token = [0u8; 32];
            rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut token);
            addresses.push(Some(format!(
                "{base}/{}",
                data_encoding::BASE64URL_NOPAD.encode(&token)
            )));
            hosted.push((
                Held {
                    // The store holds no address, only what one hashes to.
                    address: rtk_crypto::sha256(&token),
                    registration: registration.config().id,
                    message,
                    until: self.clock.now().saturating_add(LIFETIME),
                },
                File {
                    media_type,
                    ..file.clone()
                },
            ));
        }
        let kept = self
            .store
            .transaction(move |tx| {
                let mut all: Vec<Held> = get(tx, &index()?)?.unwrap_or_default();
                if all.len() + hosted.len() > MAX_HELD {
                    return Ok(false);
                }
                for (held, file) in hosted {
                    put(tx, &place(&held.address)?, &file)?;
                    all.push(held);
                }
                put(tx, &index()?, &all)?;
                Ok(true)
            })
            .await?;
        if !kept {
            addresses.iter_mut().for_each(|address| *address = None);
        }
        delivery.with_mms_media(registration, addresses)
    }

    /// The file at `token`, while the message it belongs to may still be shown to the provider.
    pub async fn media(&self, token: &str) -> Result<File> {
        let missing = || Error(Outcome::NotFound);
        let token: [u8; 32] = data_encoding::BASE64URL_NOPAD
            .decode(token.as_bytes())
            .ok()
            .and_then(|token| token.try_into().ok())
            .ok_or_else(missing)?;
        let address = rtk_crypto::sha256(&token);
        let now = self.clock.now();
        let held = self
            .store
            .get::<Vec<Held>>(index()?)
            .await?
            .unwrap_or_default()
            .into_iter()
            .find(|held| held.address == address && now < held.until)
            .ok_or_else(missing)?;
        // A burn, a detach and the bridge's own removal all end it, whatever the sweep has done.
        if !self
            .registration(held.registration)
            .await?
            .is_live(now)
            .await
        {
            return Err(missing());
        }
        // A bridge that cannot learn what burned serves nothing that may have (PRD §8.5).
        self.endpoint
            .require_fresh_authority_in(held.message.space)
            .await
            .map_err(mapped)?;
        self.endpoint
            .message_facts(held.message)
            .await
            .map_err(mapped)?;
        self.store.get(place(&address)?).await?.ok_or_else(missing)
    }

    /// Forget every file whose time is over, whose attachment has ended or whose message burned.
    /// It belongs to no attachment's own pass: a file outlives its attachment, and a pass that
    /// waits for a provider's answer must not keep one either.
    pub(crate) async fn sweep_media(&self) -> Result<()> {
        let all: Vec<Held> = self.store.get(index()?).await?.unwrap_or_default();
        if all.is_empty() {
            return Ok(());
        }
        // What is known already is dropped even while the broker cannot say what else burned.
        let synchronized = self.client.synchronize_burns().await.map_err(mapped);
        let now = self.clock.now();
        let mut gone = std::collections::BTreeSet::new();
        for held in all {
            let ended = match self.registration(held.registration).await {
                Ok(registration) => !registration.is_live(now).await,
                Err(error) => error.0 == Outcome::NotFound,
            };
            if ended
                || now >= held.until
                || matches!(
                    self.endpoint.message_facts(held.message).await,
                    Err(rtk_sdk::SdkError::Outcome(Outcome::TargetBurned))
                )
            {
                gone.insert(held.address);
            }
        }
        if !gone.is_empty() {
            self.store
                .transaction(move |tx| {
                    let mut kept: Vec<Held> = get(tx, &index()?)?.unwrap_or_default();
                    kept.retain(|held| !gone.contains(&held.address));
                    for address in &gone {
                        tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [place(address)?])
                            .map_err(|_| Error(Outcome::Failed))?;
                    }
                    put(tx, &index()?, &kept)
                })
                .await?;
        }
        synchronized
    }
}
