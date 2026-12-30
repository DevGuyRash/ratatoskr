//! Private use channel to the installed service supervisor (§17.5, B2).
use crate::{Result, SdkError};
use rtk_custodian::protocol::{GateCall, InstalledReply, InstalledUse};
use rtk_types::Outcome;
use std::{path::Path, time::Duration};

/// Authenticate the local supervisor before disclosing the capability or passport.
/// Each connection carries exactly one call. An interrupted exchange is never retried here.
pub async fn exchange(
    state: &Path,
    published: Option<[u8; 32]>,
    call: GateCall,
) -> Result<InstalledReply> {
    let unavailable = || SdkError::Outcome(Outcome::TargetUnavailable);
    let mut peer = rtk_ipc::connect_stream(state.join("use.sock"))
        .await
        .map_err(|_| unavailable())?;
    if rtk_ipc::peer_credentials(&peer)
        .map_err(|_| unavailable())?
        .uid
        != rtk_ipc::current_user_id()
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let bytes = rtk_codec::to_vec(&InstalledUse { published, call })?;
    let result = tokio::time::timeout(Duration::from_secs(75), async {
        rtk_ipc::write_frame(&mut peer, &bytes, rtk_ipc::MAX_FRAME_SIZE).await?;
        rtk_ipc::read_frame(&mut peer, rtk_ipc::MAX_FRAME_SIZE).await
    })
    .await;
    let Ok(Ok(bytes)) = result else {
        return Err(Outcome::OutcomeUnknown { reason: None }.into());
    };
    Ok(rtk_codec::from_slice(&bytes)?)
}
