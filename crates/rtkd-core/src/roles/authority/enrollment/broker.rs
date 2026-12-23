//! Supervised native broker and its bounded authority channel (§4.2, §17.5).
use super::{AuthorityResponse, BROKER, LISTING, STANDING, Secret, protocol};
use crate::{Error, Result as DaemonResult};
use rtk_broker::{BrokerError, BrokerResult, DeviceCodeReply, Listing, Pending};
use rtk_types::{Outcome, PrincipalId};
use zeroize::Zeroizing;

/// The parent only relays the broker's three private message types. It never
/// accepts an authority operation chosen by a network client.
pub(crate) async fn relay(
    authority: &crate::supervisor::RoleHandle,
    channel: &mut rtk_ipc::AuthenticatedStream,
) -> DaemonResult<()> {
    loop {
        let request = channel.recv_secret(8192 + 33).await?;
        if !matches!(request.first(), Some(&BROKER | &STANDING | &LISTING)) {
            return Err(Error::malformed("broker request"));
        }
        let reply = match authority.call_private(request).await {
            Ok(bytes) => bytes,
            Err(error) => protocol::reply_frame(&protocol::Reply::Refused(error.into()), None)?,
        };
        channel.send(&reply).await?;
    }
}

struct Call {
    body: Secret,
    response: tokio::sync::oneshot::Sender<Secret>,
}

struct DeviceCodeService(tokio::sync::mpsc::Sender<Call>);

impl DeviceCodeService {
    async fn call(&self, body: Secret) -> BrokerResult<Secret> {
        let (response, received) = tokio::sync::oneshot::channel();
        self.0
            .try_send(Call { body, response })
            .map_err(|e| match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => BrokerError::Overloaded {
                    retry_after: rtk_types::DurationMs::from_secs(1),
                },
                _ => BrokerError::refused(Outcome::TargetUnavailable),
            })?;
        received
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))
    }
}

/// The broker owns TLS and its stores in a separate supervised process (§17.5).
pub async fn enrollment_broker(mut context: crate::supervisor::RoleContext) -> DaemonResult<()> {
    let state = context
        .state_directory
        .as_deref()
        .ok_or_else(|| Error::malformed("broker state"))?;
    let config = rtk_broker::BrokerConfig::load(&state.join("authority/enrollment-broker.toml"))
        .map_err(super::super::domain)?;
    let (send, mut queue) = tokio::sync::mpsc::channel::<Call>(8);
    let broker = rtk_broker::launch_with_enrollment(
        &config,
        false,
        Some(std::sync::Arc::new(DeviceCodeService(send))),
    )
    .await
    .map_err(super::super::domain)?;
    let cancellation = context.cancellation.clone();
    let serving = async {
        context.ready()?;
        while let Some(call) = queue.recv().await {
            if call.response.is_closed() {
                continue;
            }
            context.channel.send(&call.body).await?;
            let reply = context.channel.recv_secret(protocol::MAX_FRAME).await?;
            let _ = call.response.send(reply);
        }
        Ok(())
    };
    let result = tokio::select! {
        result = serving => result,
        () = cancellation.cancelled() => Ok(()),
    };
    drop(queue);
    broker.shutdown().await;
    result
}

impl rtk_broker::DeviceCodeService for DeviceCodeService {
    fn active(
        &self,
        principal: PrincipalId,
        device: rtk_types::DeviceId,
    ) -> Pending<'_, BrokerResult<bool>> {
        Box::pin(async move {
            let mut request = Zeroizing::new(vec![STANDING]);
            request.extend(rtk_codec::to_vec(&(principal, device))?);
            let body = self.call(request).await?;
            match protocol::decode_reply(&body) {
                Ok((AuthorityResponse::Done, None)) => Ok(true),
                Err(e) if matches!(e.outcome, Outcome::NotAdmitted | Outcome::NotFound) => {
                    Ok(false)
                }
                Err(e) => Err(BrokerError::from_outcome(&e)),
                _ => Err(BrokerError::refused(Outcome::Malformed)),
            }
        })
    }
    fn listing(
        &self,
        principal: PrincipalId,
        device: rtk_types::DeviceId,
    ) -> Pending<'_, BrokerResult<Option<Listing>>> {
        Box::pin(async move {
            let mut request = Zeroizing::new(vec![LISTING]);
            request.extend(rtk_codec::to_vec(&(principal, device))?);
            let body = self.call(request).await?;
            match protocol::decode_reply(&body) {
                Ok((
                    AuthorityResponse::Listing {
                        authority,
                        entry,
                        recovery,
                    },
                    None,
                )) => Ok(Some(Listing {
                    authority: *authority,
                    device,
                    entry: *entry,
                    recovery: recovery.map(|record| *record),
                })),
                Err(e) if matches!(e.outcome, Outcome::NotAdmitted | Outcome::NotFound) => Ok(None),
                Err(e) => Err(BrokerError::from_outcome(&e)),
                _ => Err(BrokerError::refused(Outcome::Malformed)),
            }
        })
    }
    fn exchange(
        &self,
        address: std::net::IpAddr,
        body: bytes::Bytes,
    ) -> Pending<'_, BrokerResult<DeviceCodeReply>> {
        Box::pin(async move {
            let mut request = Zeroizing::new(Vec::with_capacity(33 + body.len()));
            request.push(BROKER);
            let quota = match address.to_canonical() {
                std::net::IpAddr::V4(ip) => rtk_crypto::sha256(&ip.octets()),
                std::net::IpAddr::V6(ip) => rtk_crypto::sha256(&ip.octets()[..8]),
            };
            request.extend_from_slice(&quota);
            request.extend_from_slice(&body);
            let body = self.call(request).await?;
            let admission =
                match protocol::unframe(&body).map_err(|e| BrokerError::from_outcome(&e))? {
                    (
                        protocol::Reply::Completed(AuthorityResponse::DeviceCodeAdmission {
                            result,
                            authority,
                            proof,
                        }),
                        None,
                    ) => Some(Listing {
                        authority: *authority,
                        device: result.certificate.statement.device,
                        entry: proof.lookup.entry,
                        recovery: None,
                    }),
                    (
                        protocol::Reply::Completed(AuthorityResponse::MemberDeclared {
                            posture,
                            entry,
                        }),
                        None,
                    ) => posture.statement.issued.map(|issued| Listing {
                        authority: issued.authority,
                        device: posture.statement.device,
                        entry: *entry,
                        recovery: None,
                    }),
                    (
                        protocol::Reply::Completed(AuthorityResponse::Certified {
                            renewal,
                            device,
                            entry,
                        }),
                        None,
                    ) => Some(Listing {
                        authority: renewal.authority,
                        device,
                        entry: *entry,
                        recovery: None,
                    }),
                    _ => None,
                };
            Ok(DeviceCodeReply { body, admission })
        })
    }
}
