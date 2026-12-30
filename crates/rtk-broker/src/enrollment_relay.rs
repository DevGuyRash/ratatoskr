//! The way of an enrolling or recovering device to its organization's identity authority (PRD
//! §4.2, §4.6).
//!
//! The authority is the operator's daemon, which reaches this broker as any member does and accepts
//! no connection itself. A device that has no identity yet posts its request here; the authority
//! takes it at its next poll and answers through its own session, and the device's connection
//! carries the answer back. A member's signed notice that a space stopped (§7.7) takes the same way
//! to the operator. The broker decides nothing: a ticket's bearer token is sealed to the
//! authority and bound to the request, and the device checks the answer against the organization's
//! root. It holds a bounded number of requests for a bounded time, so a device whose
//! connection ends asks again; the authority answers a repeated request the same way.
//! A Raft cluster relays polls over pinned links. Each connection and its
//! waiting request stay together on the accepting node, including across an authority reconnect.

#[cfg(feature = "postgres")]
pub(crate) mod postgres;

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use rtk_proto::BrokerId;
use rtk_types::{OrgId, Outcome};
use tokio::sync::oneshot;

use crate::error::{BrokerError, BrokerResult};
use crate::wire::{EnrollmentAnswer, EnrollmentRequest};

/// The largest request or answer relayed.
pub(crate) const MAX_BODY: usize = 64 * 1024;
/// Requests held for one organization.
const HELD: usize = 64;
const RETRY: std::time::Duration = std::time::Duration::from_secs(4);
/// Requests handed over at once, so that a page of them fits a frame.
pub(crate) const PAGE: usize = 8;

struct Waiting {
    request: Vec<u8>,
    offered: Option<tokio::time::Instant>,
    answer: oneshot::Sender<Vec<u8>>,
}

#[derive(Default)]
struct Queue {
    next: u64,
    waiting: BTreeMap<u64, Waiting>,
    order: VecDeque<u64>,
}

/// What waits for each organization's authority.
#[derive(Default)]
pub(crate) struct Relay(Mutex<BTreeMap<OrgId, Queue>>);

/// A request in the relay, which leaves it when the device's connection ends.
pub(crate) struct Held<'a> {
    relay: &'a Relay,
    org: OrgId,
    id: u64,
    pub(crate) answer: oneshot::Receiver<Vec<u8>>,
}
impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut queues = self.relay.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(queue) = queues.get_mut(&self.org) {
            queue.waiting.remove(&self.id);
            queue.order.retain(|id| *id != self.id);
            if queue.waiting.is_empty() {
                queues.remove(&self.org);
            }
        }
    }
}

impl Relay {
    pub(crate) async fn post(
        &self,
        leases: &crate::Leases,
        keys: &crate::BrokerKeys,
        post: crate::wire::EnrollmentPost,
        wait_ms: u64,
    ) -> BrokerResult<Vec<u8>> {
        #[cfg(feature = "postgres")]
        if let Some(pool) = leases.postgres_pool() {
            return postgres::post(pool, keys, post, wait_ms).await;
        }
        #[cfg(not(feature = "postgres"))]
        let _ = (leases, keys, wait_ms);
        let mut held = self.hold(post.org, post.body)?;
        (&mut held.answer)
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))
    }

    /// Hold a device's request for `org`'s authority.
    pub(crate) fn hold(&self, org: OrgId, request: Vec<u8>) -> BrokerResult<Held<'_>> {
        let mut queues = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let queue = queues.entry(org).or_insert_with(|| Queue {
            // An answer to an earlier request must not reach a later one with its number.
            next: {
                let mut start = [0; 8];
                rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut start[2..]);
                u64::from_be_bytes(start)
            },
            ..Queue::default()
        });
        if queue.waiting.len() >= HELD {
            return Err(BrokerError::Overloaded {
                retry_after: rtk_types::DurationMs::from_secs(5),
            });
        }
        let id = queue.next;
        queue.next += 1;
        let (answer, received) = oneshot::channel();
        queue.waiting.insert(
            id,
            Waiting {
                request,
                offered: None,
                answer,
            },
        );
        queue.order.push_back(id);
        Ok(Held {
            relay: self,
            org,
            id,
            answer: received,
        })
    }

    /// Deliver the authority's answers and hand over what waits for it.
    pub(crate) fn exchange(
        &self,
        broker: BrokerId,
        org: OrgId,
        answers: Vec<EnrollmentAnswer>,
        limit: usize,
    ) -> BrokerResult<Vec<EnrollmentRequest>> {
        if limit > PAGE
            || answers.len() > PAGE
            || answers
                .iter()
                .any(|answer| answer.broker != broker || answer.body.len() > MAX_BODY)
        {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let mut queues = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(queue) = queues.get_mut(&org) else {
            return Ok(Vec::new());
        };
        for answer in answers {
            if let Some(waiting) = queue.waiting.remove(&answer.id) {
                // The device may have gone away meanwhile; it asks again.
                let _ = waiting.answer.send(answer.body);
            }
        }
        let mut page = Vec::new();
        // Rotate once through the queue. A lost poll or reply must not consume
        // the claim, but give the authority time to answer before offering it again.
        for _ in 0..queue.order.len() {
            if page.len() == limit {
                break;
            }
            let Some(id) = queue.order.pop_front() else {
                break;
            };
            if let Some(waiting) = queue.waiting.get_mut(&id) {
                queue.order.push_back(id);
                if waiting.offered.is_some_and(|at| at.elapsed() < RETRY) {
                    continue;
                }
                waiting.offered = Some(tokio::time::Instant::now());
                page.push(EnrollmentRequest {
                    broker,
                    id,
                    body: waiting.request.clone(),
                });
            }
        }
        Ok(page)
    }
}
