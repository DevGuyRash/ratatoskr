//! Supervised native broker and its bounded authority channel (§4.2, §17.5).
use super::{
    AuthorityResponse, BROKER, JOURNAL, LISTING, STANDING, Secret, journal::JournalStep, protocol,
};
use crate::{Error, Result as DaemonResult};
use rtk_broker::{BrokerError, BrokerResult, DeviceCodeReply, Listing, Pending};
use rtk_types::{Outcome, PrincipalId};
use zeroize::Zeroizing;

/// The longest message but a page of a journal: an enrollment step with who asks.
const STEP: usize = 8192 + 33;

/// The parent only relays the broker's four private message types. It never
/// accepts an authority operation chosen by a network client.
pub(crate) async fn relay(
    authority: &crate::supervisor::RoleHandle,
    channel: &mut rtk_ipc::AuthenticatedStream,
) -> DaemonResult<()> {
    loop {
        let request = channel.recv_secret(protocol::MAX_FRAME).await?;
        let known = match request.first() {
            Some(&JOURNAL) => true,
            Some(&BROKER | &STANDING | &LISTING) => request.len() <= STEP,
            _ => false,
        };
        if !known {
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

struct DeviceCodeService {
    queue: tokio::sync::mpsc::Sender<Call>,
    /// Anybody can make the broker ask for a listing. The questions about devices that are
    /// connected wait in the same queue, so only this many listings are in it at once.
    listings: tokio::sync::Semaphore,
}
const LISTINGS: usize = 2;

impl DeviceCodeService {
    async fn call(&self, body: Secret) -> BrokerResult<Secret> {
        let (response, received) = tokio::sync::oneshot::channel();
        self.queue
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

impl DeviceCodeService {
    async fn ask(&self, step: &JournalStep) -> BrokerResult<AuthorityResponse> {
        let mut request = Zeroizing::new(vec![JOURNAL]);
        request.extend(rtk_codec::to_vec(step)?);
        let body = self.call(request).await?;
        match protocol::decode_reply(&body) {
            Ok((response, None)) => Ok(response),
            Err(error) => Err(BrokerError::from_outcome(&error)),
            _ => Err(BrokerError::refused(Outcome::Malformed)),
        }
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
        Some(std::sync::Arc::new(DeviceCodeService {
            queue: send,
            listings: tokio::sync::Semaphore::new(LISTINGS),
        })),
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
            let _turn = self
                .listings
                .try_acquire()
                .map_err(|_| BrokerError::Overloaded {
                    retry_after: rtk_types::DurationMs::from_secs(1),
                })?;
            let mut request = Zeroizing::new(vec![LISTING]);
            request.extend(rtk_codec::to_vec(&(principal, device))?);
            let body = self.call(request).await?;
            match protocol::decode_reply(&body) {
                Ok((
                    AuthorityResponse::Listing {
                        authority,
                        entry,
                        recoveries,
                    },
                    None,
                )) => Ok(Some(Listing {
                    authority: *authority,
                    device,
                    entry: *entry,
                    recoveries,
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
            let mut unread = None;
            let admission =
                match protocol::unframe(&body).map_err(|e| BrokerError::from_outcome(&e))? {
                    (
                        protocol::Reply::Completed(AuthorityResponse::DeviceCodeAdmission {
                            result,
                            authority,
                            proof,
                            recoveries,
                        }),
                        None,
                    ) => Some(Listing {
                        authority: *authority,
                        device: result.certificate.statement.device,
                        entry: proof.lookup.entry,
                        recoveries,
                    }),
                    (
                        protocol::Reply::Completed(AuthorityResponse::MemberDeclared {
                            posture,
                            entry,
                            recoveries,
                        }),
                        None,
                    ) => posture.statement.issued.map(|issued| Listing {
                        authority: issued.authority,
                        device: posture.statement.device,
                        entry: *entry,
                        recoveries,
                    }),
                    // Journaled and listed before the device has the answer (§4.6).
                    (
                        protocol::Reply::Completed(AuthorityResponse::Recovered {
                            approval,
                            authority,
                            entry,
                            recoveries,
                        }),
                        None,
                    ) => Some(Listing {
                        authority: *authority,
                        device: approval.certificate.statement.device,
                        entry: *entry,
                        recoveries,
                    }),
                    (
                        protocol::Reply::Completed(AuthorityResponse::Certified {
                            renewal,
                            device,
                            entry,
                            recoveries,
                        }),
                        None,
                    ) => Some(Listing {
                        authority: renewal.authority,
                        device,
                        entry: *entry,
                        recoveries,
                    }),
                    (protocol::Reply::Completed(AuthorityResponse::Unread(principal)), None) => {
                        unread = Some(principal);
                        None
                    }
                    _ => None,
                };
            Ok(DeviceCodeReply {
                body,
                admission,
                unread,
            })
        })
    }
    fn follow(
        &self,
        principal: PrincipalId,
        page: rtk_broker::JournalPage,
    ) -> Pending<'_, BrokerResult<Option<rtk_broker::Followed>>> {
        Box::pin(async move {
            let step = JournalStep::Follow {
                principal,
                after: page.after,
                through: page.through,
                head: page.head,
                entries: page.entries,
            };
            match self.ask(&step).await {
                Ok(AuthorityResponse::Followed { through, news }) => {
                    let news = news.map(|news| rtk_broker::News {
                        authority: news.authority,
                        entry: news.entry,
                        recoveries: news.recoveries,
                        declarations: news.declarations,
                        expelled: news.expelled,
                    });
                    Ok(Some(rtk_broker::Followed { through, news }))
                }
                Err(BrokerError::Refused(Outcome::NotAdmitted | Outcome::NotFound)) => Ok(None),
                Err(error) => Err(error),
                Ok(_) => Err(BrokerError::refused(Outcome::Malformed)),
            }
        })
    }
    fn revoked(&self, from: u64) -> Pending<'_, BrokerResult<(u64, Vec<PrincipalId>)>> {
        Box::pin(async move {
            match self.ask(&JournalStep::Revoked(from)).await? {
                AuthorityResponse::RevokedSince { next, principals } => Ok((next, principals)),
                _ => Err(BrokerError::refused(Outcome::Malformed)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_broker::DeviceCodeService as _;

    /// Listings that anybody can cause leave room for the questions about who is connected.
    #[tokio::test]
    async fn listings_do_not_fill_the_queue() {
        let (send, mut queue) = tokio::sync::mpsc::channel(8);
        let service = std::sync::Arc::new(DeviceCodeService {
            queue: send,
            listings: tokio::sync::Semaphore::new(LISTINGS),
        });
        let device = rtk_types::DeviceId::from_bytes([1; 16]);
        let principal = PrincipalId::from_bytes([2; 16]);
        let asked: Vec<_> = (0..LISTINGS)
            .map(|_| {
                let service = service.clone();
                tokio::spawn(async move { service.listing(principal, device).await.is_ok() })
            })
            .collect();
        let mut waiting = Vec::new();
        for _ in 0..LISTINGS {
            waiting.push(queue.recv().await.unwrap());
        }
        assert!(matches!(
            service.listing(principal, device).await,
            Err(BrokerError::Overloaded { .. })
        ));
        let standing = tokio::spawn({
            let service = service.clone();
            async move { service.active(principal, device).await }
        });
        let question = queue.recv().await.unwrap();
        assert_eq!(question.body.first(), Some(&STANDING));
        drop((question, waiting));
        assert!(standing.await.unwrap().is_err());
        for listing in asked {
            assert!(!listing.await.unwrap());
        }
    }
}
