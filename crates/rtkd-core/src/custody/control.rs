//! Local use sessions (§7.11, §17.5). A ready guest asks its gate once,
//! on the connection that owns the pending use. No transferable guest ID.
use crate::{Error, Result, delegates::Live, ops::DispatchContext, secret_state::Usable};
use rtk_custodian::{
    cells::GateReply,
    protocol::{GateFacts, UseAnswer},
};
use rtk_ipc::{ClientToken, LocalStream, PeerListener, TokenRegistry};
use rtk_types::{EnforcementClass, HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use tokio::sync::oneshot;

pub(crate) const WAIT: Duration = Duration::from_secs(30);

pub(crate) async fn connect(socket: &Path, uid: u32, token: ClientToken) -> Result<LocalStream> {
    let mut stream = rtk_ipc::connect_stream(socket).await?;
    if rtk_ipc::peer_credentials(&stream)?.uid != uid {
        return Err(Error::denied("custodian peer"));
    }
    rtk_ipc::write_frame(
        &mut stream,
        token.authorization_header().as_str().as_bytes(),
        256,
    )
    .await?;
    Ok(stream)
}

pub(crate) async fn accept(listener: &PeerListener, tokens: &TokenRegistry) -> Result<LocalStream> {
    tokio::time::timeout(WAIT, async {
        let (mut stream, _) = listener.accept().await?;
        let token = rtk_ipc::read_secret_frame(&mut stream, 256).await?;
        let header =
            std::str::from_utf8(&token).map_err(|_| Error::denied("gate authentication"))?;
        tokens.verify_authorization(header)?;
        Ok(stream)
    })
    .await
    .map_err(|_| Error::refused(Outcome::TimedOut, "gate accept"))?
}

pub(crate) async fn write<T: Serialize>(stream: &mut LocalStream, value: &T) -> Result<()> {
    let bytes = rtk_codec::to_vec(value).map_err(super::domain)?;
    tokio::time::timeout(
        WAIT,
        rtk_ipc::write_frame(stream, &bytes, rtk_custodian::protocol::MAX_CALL_BYTES),
    )
    .await
    .map_err(|_| Error::refused(Outcome::TimedOut, "use control write"))??;
    Ok(())
}
pub(crate) async fn read<T: for<'de> Deserialize<'de> + Serialize>(
    stream: &mut LocalStream,
    wait: Duration,
) -> Result<T> {
    let bytes = tokio::time::timeout(
        wait,
        rtk_ipc::read_frame(stream, rtk_custodian::protocol::MAX_CALL_BYTES),
    )
    .await
    .map_err(|_| Error::refused(Outcome::TimedOut, "use control read"))??;
    rtk_codec::from_slice_with_limits(
        &bytes,
        rtk_codec::Limits {
            max_size: rtk_custodian::protocol::MAX_CALL_BYTES,
            max_depth: 48,
            max_seq_len: 65536,
        },
    )
    .map_err(|_| Error::malformed("use control record"))
}

pub(crate) struct Gate<'a> {
    pub context: &'a DispatchContext,
    pub record: &'a Usable,
    pub name: &'a str,
    pub enforcement: EnforcementClass,
    pub behalf: Option<&'a Live>,
}

impl Gate<'_> {
    async fn refresh(self) -> Result<GateFacts> {
        let runtime = self.context.endpoint()?;
        let endpoint = runtime.endpoint();
        runtime
            .sequencer()
            .await?
            .refresh_secret_authority(self.record.space)
            .await
            .map_err(crate::secret_reception::feed_error)?;
        let record = crate::bound_use::usable(self.context, self.record.gift.handle).await?;
        if record.gift != self.record.gift || record.space != self.record.space {
            return Err(Error::denied("secret changed during guest startup"));
        }
        let clause = record
            .policy
            .clause(self.name)
            .map_err(crate::ops::domain)?;
        crate::bound_use::require_path(
            endpoint,
            record.space,
            clause,
            record.policy.budget.mode,
            self.enforcement,
        )
        .await?;
        let revoked = runtime.revoked_among(record.sources.clone()).await?;
        let state = endpoint
            .secret_use_state(record.gift)
            .await
            .map_err(crate::ops::domain)?;
        state.require().map_err(crate::ops::domain)?;
        if let Some(live) = self.behalf {
            live.require_active()?;
        }
        if self
            .context
            .caller
            .is_some_and(|caller| !self.context.tokens.is_active(caller.token))
        {
            return Err(Error::denied("the caller has ended"));
        }
        Ok(GateFacts {
            model_reservation: None,
            caller_is_agent: state.caller_is_agent,
            enforcement: self.enforcement,
            authority_allowed: state.authority_allowed,
            approvals_satisfied: state.approvals_satisfied,
            andon_clear: state.andon_clear,
            revoked: [state.revoked, revoked].concat(),
            revocation_as_of: state.revocation_as_of,
            grant: record.grant(self.name).cloned(),
            confirmed: None,
        })
    }
}

#[derive(Serialize, Deserialize)]
enum Progress {
    Ready,
    Complete(Box<UseAnswer>),
}

type Decision = std::result::Result<GateFacts, Outcome>;

/// The custodian side. A dropped connection drops the reply sender, so an
/// unused guest cannot run even if its original admission succeeded.
pub(crate) async fn complete(
    stream: &mut LocalStream,
    ready: Option<oneshot::Receiver<GateReply>>,
    answer: impl Future<Output = UseAnswer>,
) -> Result<()> {
    if let Some(ready) = ready {
        let checking = async {
            if let Ok(reply) = ready.await {
                write(stream, &Progress::Ready).await?;
                let decision: Decision = read(stream, WAIT).await?;
                let _ = reply.send(decision);
            }
            Ok::<_, Error>(())
        };
        // Poll the use while waiting for readiness. A refusal before boot
        // drops the sender without ever asking for a second decision.
        let ((), answer) = tokio::try_join!(checking, async { Ok(answer.await) })?;
        return write(stream, &Progress::Complete(Box::new(answer))).await;
    }
    write(stream, &answer.await).await
}

/// The daemon side. Finish reading the signed refusal even when this gate
/// denied the use, so it can be published like any other use ledger entry.
pub(crate) async fn receive(
    stream: &mut LocalStream,
    wait: Duration,
    gate: Option<Gate<'_>>,
) -> Result<UseAnswer> {
    let Some(gate) = gate else {
        return read(stream, wait).await;
    };
    let exchange = async {
        if let Progress::Complete(answer) = read(stream, wait).await? {
            return Ok(*answer);
        }
        let decision = gate.refresh().await.map_err(|error| error.outcome());
        write(stream, &decision).await?;
        match read(stream, wait).await? {
            Progress::Complete(answer) => Ok(*answer),
            Progress::Ready => Err(Error::malformed("repeated guest readiness")),
        }
    };
    tokio::time::timeout(wait, exchange)
        .await
        .map_err(|_| Error::refused(Outcome::TimedOut, "guest authorization"))?
}
