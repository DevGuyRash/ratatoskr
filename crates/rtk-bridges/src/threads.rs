//! A thread of the platform is a thread of the space (PRD §17.6 "Threads map to threads"), and so is a
//! further channel of Discord's, whose threads are channels as well ("Channels map to threads").
use crate::ingest::InboundMessage;
use crate::store::{BridgeStore, key};
use crate::{Platform, Result};
use rtk_types::{RegistrationId, SpaceId, ThreadId, Timestamp};

/// The space's thread for the platform's own that `message` answers in. `None` is the main thread:
/// what is said straight in the conversation, and in private, where a thread only tells whom the
/// answer is for. A mail that answers one of the bridge's belongs where that one came from.
pub(crate) async fn of(
    store: &BridgeStore,
    registration: RegistrationId,
    message: &InboundMessage,
) -> Result<Option<ThreadId>> {
    for mail in &message.answers {
        if let Some(thread) = store.get(key("mail-root", &(registration, mail))?).await? {
            return Ok(Some(thread));
        }
    }
    let Some(native) = named(message) else {
        return Ok(None);
    };
    Ok(Some(derived(registration, native)?))
}

fn derived(registration: RegistrationId, native: &str) -> Result<ThreadId> {
    // Derived, so that an interrupted bridge comes to the same thread again.
    let digest = rtk_crypto::sha256(&key("space-thread", &(registration, native))?);
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(ThreadId::from_bytes(id))
}

/// Open the platform's thread that [`of`] names, unless the space has it, and keep where its answers go.
pub(crate) async fn open(
    store: &BridgeStore,
    endpoint: &rtk_sdk::Endpoint,
    registration: RegistrationId,
    space: SpaceId,
    message: &InboundMessage,
) -> Result<()> {
    let Some(native) = named(message) else {
        return Ok(());
    };
    let thread = derived(registration, native)?;
    store
        .put(
            key("native-thread", &(registration, thread))?,
            native.to_owned(),
        )
        .await?;
    endpoint
        .ensure_thread(space, thread, title(message, native))
        .await
        .map_err(crate::error::mapped)
}

/// The platform's own thread behind `thread`, if it came from there.
pub(crate) async fn native(
    store: &BridgeStore,
    registration: RegistrationId,
    thread: ThreadId,
) -> Result<Option<String>> {
    store
        .get(key("native-thread", &(registration, thread))?)
        .await
}

fn named(message: &InboundMessage) -> Option<&str> {
    (matches!(
        message.account.platform,
        Platform::Slack | Platform::Discord
    ) && !message.direct
        && message.thread != message.channel)
        .then_some(message.thread.as_str())
}

/// Nothing anybody wrote in it: a title stays when the message it would quote is burned. Slack names
/// a thread by the time of its first message, in seconds. Discord's channels have names.
fn title(message: &InboundMessage, native: &str) -> String {
    if message.account.platform == Platform::Discord {
        let name = message.place.as_ref().and_then(|place| place.name.as_ref());
        return name.map_or_else(
            || format!("Discord channel {native}"),
            |name| format!("Discord channel {name:?}"),
        );
    }
    native
        .split('.')
        .next()
        .and_then(|seconds| seconds.parse::<u64>().ok()?.checked_mul(1000))
        .map_or_else(
            || "Slack thread".into(),
            |at| format!("Slack thread of {}", Timestamp::from_millis(at).rfc3339()),
        )
}
