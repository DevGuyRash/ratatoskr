//! A finite virtual network. Every submitted packet ends in delivery or a typed timeout;
//! drops, duplicates and partitions remain observable in the transcript.
use crate::Error;
use rtk_crypto::Rng;
use rtk_env::{Clock, ManualClock};
use rtk_types::{DeviceId, DurationMs, Outcome, RequestId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFaults {
    pub delay: bool,
    pub drop: bool,
    pub reorder: bool,
    pub duplicate: bool,
    pub partition: bool,
}
impl NetworkFaults {
    pub const ALL: Self = Self {
        delay: true,
        drop: true,
        reorder: true,
        duplicate: true,
        partition: true,
    };
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packet {
    pub request: RequestId,
    pub from: DeviceId,
    pub to: DeviceId,
    pub bytes: Vec<u8>,
    pub deadline: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkEvent {
    Delayed {
        request: RequestId,
        until: Timestamp,
    },
    Dropped(RequestId),
    Duplicated(RequestId),
    Partitioned(RequestId),
    Delivered(Packet),
    TimedOut(RequestId),
}
#[derive(Clone)]
struct Pending {
    packet: Packet,
    at: Timestamp,
    order: u64,
}
pub struct Network {
    pending: Vec<Pending>,
    outstanding: BTreeMap<RequestId, Timestamp>,
    delivered: BTreeSet<RequestId>,
    events: Vec<NetworkEvent>,
}
impl Default for Network {
    fn default() -> Self {
        Self::new()
    }
}
impl Network {
    pub fn new() -> Self {
        Self {
            pending: vec![],
            outstanding: BTreeMap::new(),
            delivered: BTreeSet::new(),
            events: vec![],
        }
    }
    pub fn send(
        &mut self,
        packet: Packet,
        clock: &ManualClock,
        rng: &mut dyn Rng,
        faults: NetworkFaults,
    ) -> Result<(), Error> {
        if packet.bytes.len() > rtk_proto::MAX_FRAME_LEN
            || packet.deadline <= clock.now()
            || self.outstanding.contains_key(&packet.request)
            || self.delivered.contains(&packet.request)
        {
            return Err(Error::Malformed);
        }
        self.outstanding.insert(packet.request, packet.deadline);
        if faults.drop {
            self.outstanding.remove(&packet.request);
            self.events.push(NetworkEvent::Dropped(packet.request));
            return Ok(());
        }
        if faults.partition {
            self.events.push(NetworkEvent::Partitioned(packet.request));
        }
        let delay = if faults.delay {
            rng.next_u64() % 31 + 1
        } else {
            0
        };
        let at = if faults.partition {
            packet.deadline
        } else {
            clock.now().saturating_add(DurationMs::from_millis(delay))
        };
        if faults.delay {
            self.events.push(NetworkEvent::Delayed {
                request: packet.request,
                until: at,
            });
        }
        let order = if faults.reorder {
            rng.next_u64()
        } else {
            self.pending.len() as u64
        };
        self.pending.push(Pending {
            packet: packet.clone(),
            at,
            order,
        });
        if faults.duplicate {
            self.events.push(NetworkEvent::Duplicated(packet.request));
            self.pending.push(Pending {
                packet,
                at,
                order: rng.next_u64(),
            });
        }
        Ok(())
    }
    /// Advance to all queued events and their deadlines; bounded by the submitted packet count.
    pub fn finish(&mut self, clock: &ManualClock) -> Vec<NetworkEvent> {
        self.pending.sort_by_key(|p| (p.at, p.order));
        for p in self.pending.drain(..) {
            clock.set(clock.now().max(p.at));
            if p.at < p.packet.deadline {
                self.outstanding.remove(&p.packet.request);
                self.delivered.insert(p.packet.request);
                self.events.push(NetworkEvent::Delivered(p.packet));
            }
        }
        for (request, deadline) in std::mem::take(&mut self.outstanding) {
            clock.set(clock.now().max(deadline));
            self.events.push(NetworkEvent::TimedOut(request));
        }
        std::mem::take(&mut self.events)
    }
    pub fn outcome(events: &[NetworkEvent], request: RequestId) -> Option<Result<(), Outcome>> {
        if events
            .iter()
            .any(|e| matches!(e, NetworkEvent::Delivered(p) if p.request == request))
        {
            Some(Ok(()))
        } else if events.iter().any(
            |e| matches!(e, NetworkEvent::TimedOut(r) | NetworkEvent::Dropped(r) if *r == request),
        ) {
            Some(Err(Outcome::TimedOut))
        } else {
            None
        }
    }
}
