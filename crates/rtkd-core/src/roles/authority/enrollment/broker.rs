//! Supervised native broker and its bounded authority channel (§4.2, §17.5).
use super::{
    AuthorityResponse, BROKER, JOURNAL, LISTING, STANDING, Secret, journal::JournalStep, protocol,
};
use crate::{Error, Result as DaemonResult};
use rtk_broker::{BrokerError, BrokerResult, DeviceCodeReply, Listing, Pending};
use rtk_types::{Outcome, PrincipalId};
use zeroize::Zeroizing;

/// Limit on standing and listing requests. Journal pages and encrypted backups use the IPC frame bound.
const STEP: usize = rtk_broker::ENROLLMENT_REQUEST_BYTES + 33;

/// The parent only relays the broker's four private message types. It never
/// accepts an authority operation chosen by a network client.
pub(crate) async fn relay(
    authority: &crate::supervisor::RoleHandle,
    channel: &mut rtk_ipc::AuthenticatedStream,
) -> DaemonResult<()> {
    loop {
        let request = channel.recv_secret(protocol::MAX_FRAME).await?;
        let known = match request.first() {
            Some(&JOURNAL | &BROKER) => true,
            Some(&STANDING | &LISTING) => request.len() <= STEP,
            _ => false,
        };
        if !known {
            return Err(Error::malformed("broker request"));
        }
        // A role call has its own reply channel. Limit the wait including time
        // in the supervisor queue. The role may still finish a journal step,
        // just as when a broker restarts. Enrollment has separate semantics.
        let bounded = matches!(request.first(), Some(&JOURNAL | &STANDING));
        let call = authority.call_private(request);
        let result = if bounded {
            bounded_call(call).await
        } else {
            call.await
        };
        let reply = match result {
            Ok(bytes) => bytes,
            Err(error) => protocol::reply_frame(&protocol::Reply::Refused(error.into()), None)?,
        };
        channel.send(&reply).await?;
    }
}

fn check_budget() -> std::time::Duration {
    // Standing and journal lookups do not wait for a custodian exchange.
    std::time::Duration::from_secs(10)
}

async fn bounded_call(call: impl Future<Output = DaemonResult<Secret>>) -> DaemonResult<Secret> {
    tokio::time::timeout(check_budget(), call)
        .await
        .unwrap_or_else(|_| {
            Err(Error::refused(
                Outcome::TargetUnavailable,
                "authority deadline",
            ))
        })
}

struct Call {
    body: Secret,
    response: tokio::sync::oneshot::Sender<Secret>,
}

struct DeviceCodeService {
    queue: tokio::sync::mpsc::Sender<Call>,
    standing: tokio::sync::mpsc::Sender<Call>,
    /// Public listings must leave room for journal and enrollment requests.
    listings: tokio::sync::Semaphore,
    transparency: tokio::sync::Semaphore,
    feed_reads: tokio::sync::Mutex<()>,
    witnesses: Option<(rtk_sdk::KtTrust, rtk_net::Network)>,
}
const LISTINGS: usize = 2;

struct Calls {
    queue: tokio::sync::mpsc::Receiver<Call>,
    standing: tokio::sync::mpsc::Receiver<Call>,
    prefer_standing: bool,
}

impl Calls {
    // Both senders live together. Alternate when both queues have work so a
    // flood of action checks cannot starve the revocation feed either.
    async fn recv(&mut self) -> Option<Call> {
        loop {
            let (first, second) = if self.prefer_standing {
                (&mut self.standing, &mut self.queue)
            } else {
                (&mut self.queue, &mut self.standing)
            };
            let call = tokio::select! {
                biased;
                call = first.recv() => call,
                call = second.recv() => call,
            }?;
            if !call.response.is_closed() {
                self.prefer_standing = call.body.first() != Some(&STANDING);
                return Some(call);
            }
        }
    }
}

impl DeviceCodeService {
    fn channel() -> (Self, Calls) {
        let (queue, requests) = tokio::sync::mpsc::channel(8);
        let (standing, checks) = tokio::sync::mpsc::channel(8);
        (
            Self {
                queue,
                standing,
                listings: tokio::sync::Semaphore::new(LISTINGS),
                transparency: tokio::sync::Semaphore::new(2),
                feed_reads: tokio::sync::Mutex::new(()),
                witnesses: None,
            },
            Calls {
                queue: requests,
                standing: checks,
                prefer_standing: true,
            },
        )
    }

    async fn call(&self, body: Secret) -> BrokerResult<Secret> {
        let (response, received) = tokio::sync::oneshot::channel();
        let queue = if body.first() == Some(&STANDING) {
            &self.standing
        } else {
            &self.queue
        };
        queue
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
    fn check_log(&self, note: &rtk_kt::CheckpointNote) -> BrokerResult<()> {
        if let Some((trust, _)) = &self.witnesses {
            if note.head().origin != trust.origin {
                return Err(BrokerError::refused(Outcome::PolicyInputStale));
            }
            note.verify_log_signature(&trust.log_key)?;
        }
        Ok(())
    }

    // Run the witness requests here, outside the authority's serial IPC
    // loop. Only the log itself can prove growth from a witness's last head.
    async fn checkpoint(&self, note: rtk_kt::CheckpointNote) -> BrokerResult<Vec<u8>> {
        let Some((trust, network)) = &self.witnesses else {
            return Ok(note.as_bytes().to_vec());
        };
        self.check_log(&note)?;
        let signed = rtk_broker::witnessing::cosign(
            network,
            &trust.witnesses,
            &trust.log_key,
            note,
            || rtk_env::Clock::now(&rtk_env::SystemClock),
            || Ok(()),
            |old| async move {
                let query = rtk_broker::TransparencyQuery::Consistency {
                    size: old.size,
                    root: old.root,
                };
                match self.ask(&JournalStep::Transparency(query)).await? {
                    AuthorityResponse::Consistency(proof) => Ok(proof),
                    _ => Err(BrokerError::refused(Outcome::TargetUnavailable)),
                }
            },
        )
        .await?;
        Ok(signed.as_bytes().to_vec())
    }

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
    let mut config =
        rtk_broker::BrokerConfig::load(&state.join("authority/enrollment-broker.toml"))
            .map_err(super::super::domain)?;
    let (mut service, mut queue) = DeviceCodeService::channel();
    let path = state.join("authority/connection.toml");
    if path.try_exists()? {
        let connection = crate::connection::read(&path)?;
        if !connection.kt.witnesses.is_member_operated() {
            let source = connection
                .kt_source(std::sync::Arc::new(rtk_env::SystemClock))
                .map_err(super::super::domain)?;
            service.witnesses = Some((connection.kt, source.network));
            config.state.member_operated_log = false;
        }
    }
    let broker =
        rtk_broker::launch_with_enrollment(&config, false, Some(std::sync::Arc::new(service)))
            .await
            .map_err(super::super::domain)?;
    let cancellation = context.cancellation.clone();
    let serving = async {
        context.ready()?;
        while let Some(call) = queue.recv().await {
            // Always drain an in-flight reply, even if its caller timed out.
            // This stream has no request IDs.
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
    ) -> Pending<'_, BrokerResult<Option<bool>>> {
        Box::pin(async move {
            let mut request = Zeroizing::new(vec![STANDING]);
            request.extend(rtk_codec::to_vec(&(principal, device))?);
            // Include time behind an outstanding journal exchange in the
            // supervisor's usual call budget. Silence is not a busy reply.
            let body = tokio::time::timeout(check_budget(), self.call(request))
                .await
                .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??;
            match protocol::decode_reply(&body) {
                Ok((AuthorityResponse::Done, None)) => Ok(Some(true)),
                Err(e) if e.outcome == Outcome::NotAdmitted => Ok(Some(false)),
                Err(e) if e.outcome == Outcome::NotFound => Ok(None),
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
            let mut status = None;
            let admission =
                match protocol::unframe(&body).map_err(|e| BrokerError::from_outcome(&e))? {
                    (
                        protocol::Reply::Completed(AuthorityResponse::DeviceCodeAdmission {
                            status: signed,
                            result,
                            authority,
                            proof,
                            recoveries,
                        }),
                        None,
                    ) => {
                        status = signed.map(|value| *value);
                        Some(Listing {
                            authority: *authority,
                            device: result.certificate.statement.device,
                            entry: proof.lookup.entry,
                            recoveries,
                        })
                    }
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
                status,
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
                Ok(AuthorityResponse::Followed {
                    through,
                    status,
                    news,
                }) => {
                    let news = news.map(|news| rtk_broker::News {
                        authority: news.authority,
                        entry: news.entry,
                        recoveries: news.recoveries,
                        declarations: news.declarations,
                        expelled: news.expelled,
                    });
                    Ok(Some(rtk_broker::Followed {
                        through,
                        news,
                        status: status.map(|status| *status),
                    }))
                }
                Err(BrokerError::Refused(Outcome::NotAdmitted | Outcome::NotFound)) => Ok(None),
                Err(error) => Err(error),
                Ok(_) => Err(BrokerError::refused(Outcome::Malformed)),
            }
        })
    }
    fn transparency(
        &self,
        query: rtk_broker::TransparencyQuery,
    ) -> Pending<'_, BrokerResult<Option<Vec<u8>>>> {
        Box::pin(async move {
            let _turn = self
                .transparency
                .try_acquire()
                .map_err(|_| BrokerError::Overloaded {
                    retry_after: rtk_types::DurationMs::from_secs(1),
                })?;
            match self.ask(&JournalStep::Transparency(query)).await? {
                AuthorityResponse::Lookup(result) => match *result {
                    rtk_kt::LookupResult::Found(lookup) => Ok(Some(rtk_codec::to_vec(&*lookup)?)),
                    rtk_kt::LookupResult::NotFound => Ok(None),
                },
                AuthorityResponse::Checkpoint(Some(note)) => self.checkpoint(*note).await.map(Some),
                AuthorityResponse::Consistency(proof) => Ok(Some(proof)),
                _ => Err(BrokerError::refused(Outcome::TargetUnavailable)),
            }
        })
    }
    fn feed_head(&self) -> Pending<'_, Option<rtk_kt::LogHead>> {
        Box::pin(async {
            // One relay slot at most. No witness calls on the feed path. A
            // broker-signed head cannot replace direct witness observations.
            let _turn = self.feed_reads.lock().await;
            let step = JournalStep::Transparency(rtk_broker::TransparencyQuery::Checkpoint);
            let AuthorityResponse::Checkpoint(Some(note)) = self.ask(&step).await.ok()? else {
                return None;
            };
            self.check_log(&note).ok()?;
            Some(note.head().clone())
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
        let (service, mut queue) = DeviceCodeService::channel();
        let service = std::sync::Arc::new(service);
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

    #[tokio::test]
    async fn public_log_reads_leave_room_for_the_revocation_feed() {
        let (service, mut queue) = DeviceCodeService::channel();
        let mut reads: Vec<_> = (0..2)
            .map(|_| service.transparency(rtk_broker::TransparencyQuery::Checkpoint))
            .collect();
        for read in &mut reads {
            assert!(futures::poll!(read).is_pending());
        }
        let third = service.transparency(rtk_broker::TransparencyQuery::Checkpoint);
        assert!(matches!(
            futures::poll!(third),
            std::task::Poll::Ready(Err(BrokerError::Overloaded { .. }))
        ));
        // A feed may still ask the private relay for the existing checkpoint.
        let mut head = service.feed_head();
        assert!(futures::poll!(&mut head).is_pending());
        let mut revoked = service.revoked(0);
        assert!(futures::poll!(&mut revoked).is_pending());
        let _held: Vec<_> = (0..4).map(|_| queue.queue.try_recv().unwrap()).collect();
    }

    #[tokio::test]
    async fn standing_has_a_turn_and_a_deadline_behind_a_journal() {
        let (service, mut calls) = DeviceCodeService::channel();
        let device = rtk_types::DeviceId::from_bytes([1; 16]);
        let principal = PrincipalId::from_bytes([2; 16]);
        let mut journal = service.revoked(0);
        assert!(futures::poll!(&mut journal).is_pending());
        let held = calls.recv().await.unwrap();
        assert_eq!(held.body.first(), Some(&JOURNAL));

        let mut waiting: Vec<_> = (1..=8).map(|from| service.revoked(from)).collect();
        for request in &mut waiting {
            assert!(futures::poll!(request).is_pending());
        }
        assert!(matches!(
            service.revoked(9).await,
            Err(BrokerError::Overloaded { .. })
        ));
        // The serial relay has not returned. A full journal queue must not
        // turn this check into an indefinite series of busy responses.
        let (silent, result) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(
                service.active(principal, device),
                bounded_call(std::future::pending()),
            )
        })
        .await
        .unwrap();
        assert!(matches!(
            silent,
            Err(BrokerError::Refused(Outcome::TargetUnavailable))
        ));
        let refusal = protocol::Reply::Refused(result.expect_err("relay deadline").into());
        assert!(
            held.response
                .send(protocol::reply_frame(&refusal, None).unwrap())
                .is_ok()
        );
        assert!(matches!(
            journal.await,
            Err(BrokerError::Refused(Outcome::TargetUnavailable))
        ));

        let mut check = service.active(principal, device);
        assert!(futures::poll!(&mut check).is_pending());
        let next = calls.recv().await.unwrap();
        assert_eq!(next.body.first(), Some(&STANDING));
        let busy = protocol::Reply::Refused(Error::refused(Outcome::Overloaded, "busy").into());
        assert!(
            next.response
                .send(protocol::reply_frame(&busy, None).unwrap())
                .is_ok()
        );
        assert!(matches!(check.await, Err(BrokerError::Overloaded { .. })));

        let mut again = service.active(principal, device);
        assert!(futures::poll!(&mut again).is_pending());
        assert_eq!(calls.recv().await.unwrap().body.first(), Some(&JOURNAL));
        let next = calls.recv().await.unwrap();
        assert_eq!(next.body.first(), Some(&STANDING));
        let done = protocol::Reply::Completed(AuthorityResponse::Done);
        assert!(
            next.response
                .send(protocol::reply_frame(&done, None).unwrap())
                .is_ok()
        );
        assert_eq!(again.await.unwrap(), Some(true));
    }
}
