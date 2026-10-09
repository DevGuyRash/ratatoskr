//! Scripted DNS answers for §21.2 rebinding and mixed-address scenarios.
use rtk_net::{Dns, Error, ErrorKind};
use std::{
    collections::VecDeque,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Returns one answer set per resolution, retaining the final set for later calls.
/// Use two sets for rebinding, one mixed set for public/private records, and an empty
/// script for resolver failure. URL-level decimal-address tests use the real URL parser.
pub struct FakeDns {
    answers: Mutex<VecDeque<Vec<IpAddr>>>,
    /// Number of resolutions, including failed resolutions.
    pub calls: AtomicUsize,
}
impl FakeDns {
    pub fn new(answers: Vec<Vec<IpAddr>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into()),
            calls: AtomicUsize::new(0),
        })
    }
    pub fn loopback() -> Arc<Self> {
        Self::new(vec![vec!["127.0.0.1".parse().unwrap()]])
    }
}
impl Dns for FakeDns {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, Error>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut answers = self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = if answers.len() > 1 {
            answers.pop_front()
        } else {
            answers.front().cloned()
        };
        Box::pin(async move { result.ok_or_else(|| Error::new(ErrorKind::Dns)) })
    }
}
