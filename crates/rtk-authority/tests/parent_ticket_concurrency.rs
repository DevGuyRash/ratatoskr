//! Concurrent replay protection for parent-authorized enrollment tickets.
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_identity::EnrollmentMode;
use rtk_proto::*;
use rtk_store::*;
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

type SA = Authority<SqlitePrimaryStore, SqliteJournalStore, MemoryKeyStore>;

async fn open(f: &Fixture) -> SA {
    f.open(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await
}

fn parent_request(
    parent: &EnrollmentResult,
    key: &SigningKey,
    plan: &EnrollmentPlan,
    nonce: u64,
    now: Timestamp,
) -> Signed<ParentTicketRequest> {
    let mut n = [0u8; 16];
    n[..8].copy_from_slice(&nonce.to_be_bytes());
    Signed::sign(
        ParentTicketRequest {
            parent: parent.credential.statement.principal_id,
            device: parent.certificate.statement.device,
            nonce: n,
            expiry: now.saturating_add(DurationMs::from_millis(60_000)),
            request: IssueTicket {
                admitting_device: None,
                plan: plan.clone(),
                mode: EnrollmentMode::AgentTicket,
                lifetime: DurationMs::from_hours(1),
            },
        },
        key,
    )
    .unwrap()
}

/// Replay protection: two concurrent submissions of one signed parent-ticket request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_parent_ticket_request_is_single_use_under_concurrency() {
    let mut f = Fixture::new();
    let a = Arc::new(open(&f).await);
    let (parent, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let plan = f.plan(9, PrincipalKind::Agent);

    for n in 0..60u64 {
        let request = parent_request(&parent, &key, &plan, n, f.clock.now());
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let mut threads = vec![];
        for t in 0..2u64 {
            let a = a.clone();
            let request = request.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let mut rng = SeededRng::from_u64(1000 * n + t + 1);
                    barrier.wait();
                    a.issue_parent_ticket(request, &mut rng)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.outcome())
                })
            }));
        }
        let outcomes: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(
            outcomes.iter().filter(|result| result.is_ok()).count(),
            1,
            "{outcomes:?}"
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|result| **result == Err(Outcome::CasConflict))
                .count(),
            1,
            "{outcomes:?}"
        );
        f.clock.advance(DurationMs::from_millis(61_000));
    }
}
