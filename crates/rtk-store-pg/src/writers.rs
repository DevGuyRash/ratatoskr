//! PRD §15.2. Schedule sequenced writes before they take pool connections.
//! One holder per row per broker. PostgreSQL still fences other brokers.

use rtk_store::{StoreError, StoreResult};
use rtk_types::{Outcome, SpaceId};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::oneshot;

pub(crate) struct Writers {
    capacity: usize,
    weights: BTreeMap<SpaceId, NonZeroU16>,
    queue: Mutex<Queue>,
}

#[derive(Default)]
struct Queue {
    active: BTreeSet<SpaceId>,
    waiting: VecDeque<(SpaceId, oneshot::Sender<Turn>)>,
    // Virtual finish times for active and backlogged flows, in units of 1/weight.
    finish: BTreeMap<SpaceId, u128>,
    now: u128,
}

pub(crate) struct Turn {
    writers: Option<Arc<Writers>>,
    space: SpaceId,
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(writers) = self.writers.take() {
            let mut queue = writers.queue.lock().unwrap_or_else(PoisonError::into_inner);
            queue.active.remove(&self.space);
            if !queue.waiting.iter().any(|(id, _)| *id == self.space) {
                queue.finish.remove(&self.space);
            }
            writers.dispatch(&mut queue);
        }
    }
}

impl Writers {
    pub(crate) fn new(capacity: usize, weights: BTreeMap<SpaceId, NonZeroU16>) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            weights,
            queue: Mutex::default(),
        })
    }

    pub(crate) async fn enter(self: &Arc<Self>, space: SpaceId) -> StoreResult<Turn> {
        let (send, receive) = oneshot::channel();
        {
            let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if queue.waiting.len() >= 4096 {
                queue.waiting.retain(|(_, sender)| !sender.is_closed());
                let Queue {
                    active,
                    waiting,
                    finish,
                    ..
                } = &mut *queue;
                finish.retain(|id, _| {
                    active.contains(id) || waiting.iter().any(|(other, _)| id == other)
                });
            }
            if queue.waiting.len() >= 4096 {
                return Err(StoreError::Refused(Outcome::Overloaded));
            }
            let now = queue.now;
            queue.finish.entry(space).or_insert(now);
            queue.waiting.push_back((space, send));
            self.dispatch(&mut queue);
        }
        receive.await.map_err(|_| StoreError::Unavailable)
    }

    fn dispatch(self: &Arc<Self>, queue: &mut Queue) {
        while queue.active.len() < self.capacity {
            let Some((index, finish)) = queue
                .waiting
                .iter()
                .enumerate()
                .filter(|(_, (id, _))| !queue.active.contains(id))
                .map(|(index, (id, _))| {
                    let weight = self.weights.get(id).map_or(1, |w| w.get());
                    let start = queue.finish.get(id).copied().unwrap_or(queue.now);
                    (index, start + (1_u128 << 48) / u128::from(weight))
                })
                .min_by_key(|&(_, finish)| finish)
            else {
                break;
            };
            let Some((space, sender)) = queue.waiting.remove(index) else {
                break;
            };
            let turn = Turn {
                writers: Some(self.clone()),
                space,
            };
            if let Err(mut cancelled) = sender.send(turn) {
                // Cancellation raced admission. Do not re-enter this lock.
                cancelled.writers = None;
                if !queue.waiting.iter().any(|(id, _)| *id == space) {
                    queue.finish.remove(&space);
                }
                continue;
            }
            queue.active.insert(space);
            queue.now = queue.now.max(finish);
            queue.finish.insert(space, finish);
        }
    }
}
