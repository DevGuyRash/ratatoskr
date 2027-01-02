//! Bounded HTTP CONNECT/TLS server owned by `rtkd custodian`. The daemon's EffectRunner
//! supplies a fresh passport through the authorization channel for every intercepted request.
use super::{HttpOutput, HttpUse, MAX_HEADER_BYTES, MAX_HTTP_BYTES};
use crate::protocol::{UseAnswer, UseCall};
use crate::{Custodian, Error, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use rtk_crypto::VerifyingKey;
use rtk_env::log::{Step, note};
use rtk_proto::UseResult;
use rtk_secrets::policy::{ContainedForm, Destination, UseForm};
use rtk_types::{Outcome, SecretHandleId, Timestamp};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

const MAX_CONNECTIONS: usize = 32;
const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
type Body = Full<Bytes>;

/// A pending credential use. The receiver belongs to the daemon's gate, which checks the
/// caller, journals through EffectRunner, signs the exact content digest and replies once.
/// The tool's request itself never leaves custody (§17.5): only its origin and content digests
/// reach the gate, and for a typed use its parameters.
pub struct PendingUse {
    pub handle: SecretHandleId,
    pub use_name: String,
    pub cell_key: VerifyingKey,
    /// The intercepted origin; empty for a typed use.
    pub origin: String,
    /// The use's exact `content`: the credential-free request for a pass-through use, the
    /// adapter's own request for an adapter-backed one, a typed use's document if it has one.
    /// It stays in custody: the custodian side of the gate channel uses it, and never forwards
    /// it.
    pub content: Option<Vec<u8>>,
    /// SHA-256 of `content`, signed into the passport for this run.
    pub content_digest: Option<[u8; 32]>,
    /// Journal binding across runs. Only the designated credential slot is run-specific.
    pub approval_digest: Option<[u8; 32]>,
    /// Set where a person has to confirm this very request: the one part of a request that leaves
    /// custody, because somebody has to read it.
    pub change: Option<crate::protocol::AuthorityChange>,
    /// A typed use's parameters, as the confined tool asked (§7.11 `secret.use{handle, use,
    /// parameters}`); `None` for an intercepted request, whose parameters are the gate's.
    pub parameters: Option<crate::adapter::ParamMap>,
    pub credential_required: bool,
    pub authorize: oneshot::Sender<Result<ProxyPermit>>,
    /// Only a veiled use asks for fresh authority once its guest is ready.
    pub ready: Option<oneshot::Receiver<crate::cells::GateReply>>,
    /// Receive the signed use-ledger result so the gate can finish EffectRunner's outcome.
    pub completed: oneshot::Receiver<UseAnswer>,
}
/// Per-request authorization from the trusted gate. Public requests never open an envelope.
pub enum ProxyPermit {
    Credential(Box<UseCall>),
    Public(rtk_delivery::CallPermit),
}

pub fn authorization_channel() -> (mpsc::Sender<PendingUse>, mpsc::Receiver<PendingUse>) {
    mpsc::channel(MAX_CONNECTIONS)
}

/// The only session material given to the confined tool: an address, a public CA certificate,
/// and a placeholder. It contains neither a provider key nor a private CA key.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ProxyInfo {
    pub address: SocketAddr,
    pub ca_der: Vec<u8>,
    pub placeholder: String,
    veiled: bool,
}

impl ProxyInfo {
    /// Keep the tool and both ends of the control channel open for the cell's
    /// startup and run budgets, with five seconds for the surrounding work.
    pub fn request_deadline(&self) -> std::time::Duration {
        request_deadline(self.veiled)
    }
}

fn request_deadline(veiled: bool) -> std::time::Duration {
    if veiled {
        crate::cells::VEILED_USE_WAIT
    } else {
        REQUEST_DEADLINE
    }
}

/// How a session's credential requests reach the destination.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    /// Pass-through (MRA-4): the custodian substitutes the credential at the declared position.
    Substitute,
    /// The AWS SigV4 adapter (§25 E1): the custodian re-signs the tool's request, admitted only
    /// within the pinned S3 model, and returns the adapter's projection.
    #[cfg(feature = "adapter-aws")]
    Resign,
    /// Any other reveal-equivalent bound use, or a veiled use: the tool sends typed uses to the
    /// session's own address ([`TYPED_USE_PATH`]), and none of its own requests carries the
    /// credential.
    Typed,
}

/// Where the confined tool of a typed session sends `secret.use{use, parameters}`: a `POST` to
/// its session's own address, which only the tool's network namespace reaches.
pub const TYPED_USE_PATH: &str = "/secret.use";

struct Session {
    on_behalf_of: Option<rtk_types::PrincipalId>,
    custodian: Custodian,
    handle: SecretHandleId,
    use_name: String,
    route: Route,
    slot: Option<(ContainedForm, String)>,
    cell_key: VerifyingKey,
    origin: String,
    intercept: std::collections::BTreeSet<rtk_net::Origin>,
    /// The placeholder and its encodings, which a public request leaves custody without.
    placeholder_scrubber: crate::scrub::Scrubber,
    /// The value, its components and their common encodings, without the placeholder: what
    /// no tool-originated byte leaving custody may contain.
    output_scrubber: crate::scrub::Scrubber,
    /// The value is Tier L (§7.11): every comparison of bytes the tool supplied with it is a
    /// check that N_try and the rate must admit first, and its result shows only as a whole.
    tier_l: bool,
    /// The uses a typed session's tool may name: every reveal-equivalent operation of the
    /// mounted adapter the policy allows (§7.11 bound uses). Other sessions name their own.
    uses: std::collections::BTreeMap<String, rtk_secrets::policy::UseClause>,
    /// The session's uses are veiled: each answers one charged symbol, and none takes a
    /// document (§7.11 veiled uses).
    veiled: bool,
    /// What the tool sends and prints is compared with the value.
    compared: bool,
    /// `secret-echo-detected` records of what the tool sent, each committed when its check
    /// matched; the tool's output reports them.
    echoes: Mutex<Vec<rtk_proto::Signed<crate::UseLedgerEntry>>>,
    /// The tool's requests for the credential that never reached the gate.
    refused: Mutex<Refused>,
    /// Credential uses the custodian admitted and performed in this session. The tool's output
    /// is returned only as part of such a use (§7.11 step 7).
    admitted: AtomicU64,
    expires: Timestamp,
    placeholder: String,
    ca: Arc<Mutex<CertifiedIssuer<'static, KeyPair>>>,
    authorize: mpsc::Sender<PendingUse>,
}
/// Why requests for the credential never reached the gate: the kind of each refusal alone, and
/// nothing of the request.
#[derive(Default)]
struct Refused {
    /// Every reason once, in the order they first came.
    reasons: Vec<Outcome>,
    /// The latest request could not be checked, or the session had run out. A later one that
    /// reaches the gate takes its place.
    unchecked: Option<Outcome>,
}
impl Session {
    /// A mounted session already authenticated its cell. Keep the rejection in
    /// custody and in the durable queue read by the endpoint, before any effect.
    async fn deny(&self, name: &str, error: Error) -> Error {
        let recorded = self
            .custodian
            .transact(|txn, durable| {
                let cell = durable
                    .state
                    .cells
                    .values()
                    .find(|cell| cell.key == self.cell_key && !cell.destroyed)
                    .ok_or_else(|| Error::denied("proxy cell ended"))?;
                let record = txn.handle(&self.handle).ok_or(Outcome::NotFound)?;
                let entry = record.refusal(
                    cell.principal,
                    self.on_behalf_of,
                    name,
                    error.outcome.clone(),
                    self.custodian.now(),
                );
                let signed = txn.record(&self.custodian.inner.keys, entry)?;
                txn.put_unposted(signed.statement.seq, cell.principal);
                Ok(())
            })
            .await;
        if let Err(failure) = recorded {
            note!(
                Error,
                Step::Custodian,
                "a refused mounted use is missing from the ledger",
                handle = self.handle,
                outcome = failure.outcome
            );
        }
        error
    }

    fn refused(&self) -> std::sync::MutexGuard<'_, Refused> {
        self.refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Refuse a request once the wall clock passed the session's end. The timer that closes the
    /// session is monotonic and may still run then.
    fn require_live(&self, credential_required: bool) -> Result<()> {
        if self.custodian.now() < self.expires {
            return Ok(());
        }
        let outcome = Outcome::PolicyInputStale;
        if credential_required {
            self.refused().unchecked = Some(outcome.clone());
        }
        Err(outcome.into())
    }

    /// The adapter's own grammar, before the gate journals an attempt or a use is spent.
    fn check_grammar(
        &self,
        clause: &rtk_secrets::policy::UseClause,
        parameters: &crate::adapter::ParamMap,
        content: Option<&[u8]>,
    ) -> Result<()> {
        crate::adapter::check_grammar(
            clause,
            parameters,
            content,
            self.custodian.now(),
            self.expires,
        )
    }

    /// A request without the credential is made of the tool's own bytes. No budget covers them
    /// once the cell holds a projection that no one certified (CI-1′).
    async fn require_unpriced(&self) -> Result<()> {
        self.custodian
            .read(|state, _| {
                let (id, cell) = state
                    .cells
                    .iter()
                    .find(|(_, cell)| cell.key == self.cell_key && !cell.destroyed)
                    .ok_or_else(|| Error::denied("proxy cell ended"))?;
                state.releases.supply(
                    *id,
                    cell.fence,
                    rtk_secrets::ReleaseId([0; 16]),
                    None,
                    &Default::default(),
                    &mut Default::default(),
                )?;
                Ok(())
            })
            .await
    }

    /// Hand a request to the gate. One for the credential takes the place of any refused before
    /// it. Requests overlap, so it does so here and not where its check ended, and under the lock,
    /// so that both follow one order.
    /// `handed` tells the caller's [`kept`] that it got there.
    fn hand_to_gate(&self, request: PendingUse, handed: &AtomicBool) -> Result<()> {
        let credential_required = request.credential_required;
        let mut refused = self.refused();
        self.authorize
            .try_send(request)
            .map_err(|_| Error::from(Outcome::Overloaded))?;
        handed.store(true, Ordering::SeqCst);
        if credential_required {
            refused.unchecked = None;
        }
        Ok(())
    }
}

/// Perform one of the tool's requests. If it needs the credential and is refused before the gate
/// learns of it, the session keeps the reason, whatever the tool or a later request makes of it.
async fn kept<T>(
    session: &Session,
    credential_required: bool,
    request: impl AsyncFnOnce(&AtomicBool) -> Result<T>,
) -> Result<T> {
    let handed = AtomicBool::new(false);
    let result = request(&handed).await;
    if let Err(error) = &result
        && credential_required
        && !handed.load(Ordering::SeqCst)
    {
        let mut refused = session.refused();
        if !refused.reasons.contains(&error.outcome) {
            refused.reasons.push(error.outcome.clone());
        }
    }
    result
}
/// A confined tool's stdout and stderr after its session scrubbed them, and the use-ledger
/// records of `secret-echo-detected` of its session: what it sent, and the output itself.
pub struct ToolOutput {
    pub output: Vec<u8>,
    pub echoes: Vec<rtk_proto::Signed<crate::UseLedgerEntry>>,
    /// The refusal the run ends with. The tool's latest request for the credential could not be
    /// checked, as while the revocation feed is stale, or came after the session's end: the output
    /// is then withheld unchecked. Or none was admitted, and this is why the last new kind was not.
    pub refused: Option<Outcome>,
    /// Every reason for which a request for the credential was refused before the gate learned of
    /// it, once each, also where another request was admitted.
    pub refusals: Vec<Outcome>,
}

/// Collects a confined tool's stdout and stderr inside its custodian-owned session (§7.11
/// scrubbing, §17.5: the endpoint never receives a value). The output is returned, scrubbed, only
/// as part of a credential use the custodian admitted in this session, under its live
/// reveal-equivalent clause. Against a Tier L value checking it is one comparison counted against
/// N_try and the rate and made in the transaction that releases the output, whose result shows
/// only as a whole: output holding the value anywhere is replaced by the handle as a whole and
/// ends the lineage's comparisons, and once they ended the output is withheld uncompared. So the
/// collector is no comparison service.
#[derive(Clone)]
pub struct OutputCollector(Arc<Session>);
impl OutputCollector {
    /// Read the tool's output to its end, at most [`crate::protocol::MAX_TOOL_OUTPUT`] bytes,
    /// and return it scrubbed: the value and its common encodings are replaced by the handle.
    pub async fn collect(
        &self,
        mut output: impl tokio::io::AsyncRead + Unpin,
    ) -> Result<ToolOutput> {
        use tokio::io::AsyncReadExt;
        let limit = crate::protocol::MAX_TOOL_OUTPUT;
        let mut captured = zeroize::Zeroizing::new(Vec::new());
        let mut buffer = zeroize::Zeroizing::new([0u8; 8192]);
        loop {
            let count = output
                .read(&mut buffer[..])
                .await
                .map_err(|_| Error::failed("tool output"))?;
            if count == 0 {
                break;
            }
            if captured.len() + count > limit {
                return Err(Error::new(Outcome::Overloaded, "tool output bounds"));
            }
            captured.extend_from_slice(&buffer[..count]);
        }
        let session = &self.0;
        // The records of what the tool sent, committed when their checks matched.
        let reported = || {
            std::mem::take(
                &mut *session
                    .echoes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        };
        let admitted = session.admitted.load(Ordering::SeqCst) != 0;
        let (refused, refusals) = {
            let refused = session.refused();
            let last = refused.reasons.last().filter(|_| !admitted);
            (
                refused.unchecked.as_ref().or(last).cloned(),
                refused.reasons.clone(),
            )
        };
        if captured.is_empty() || refused.is_some() {
            return Ok(ToolOutput {
                output: Vec::new(),
                echoes: reported(),
                refused,
                refusals,
            });
        }
        if !admitted {
            return Err(Error::new(
                Outcome::SecretUseDenied { reason: None },
                "tool output without an admitted use",
            ));
        }
        // The tool of a veiled session, or of a reviewed adapter's, never held the value:
        // comparing what it prints with the value would be an uncharged oracle (§7.11).
        if !session.compared {
            return Ok(ToolOutput {
                output: captured.to_vec(),
                echoes: reported(),
                refused: None,
                refusals,
            });
        }
        let placeholder = session.placeholder.as_bytes();
        let checked = session
            .custodian
            .check_value(session.handle, &session.use_name, "tool output", || {
                if session.tier_l {
                    session
                        .output_scrubber
                        .found_whole(&[&captured], placeholder)
                } else {
                    session
                        .output_scrubber
                        .found_outside(&captured, placeholder)
                }
            })
            .await?;
        let handle = session.handle.to_string();
        let mut echoes = reported();
        let output = match checked {
            Checked::Clean => captured.to_vec(),
            // Withheld whole, uncompared, once a Tier L lineage's comparisons ended.
            Checked::Ended => handle.into_bytes(),
            Checked::Found(record) => {
                echoes.push(*record);
                if session.tier_l {
                    handle.into_bytes()
                } else {
                    let (output, _) = session.output_scrubber.scrub_outside(
                        &captured,
                        handle.as_bytes(),
                        placeholder,
                    );
                    output
                }
            }
        };
        if output.len() > 2 * limit {
            return Err(Error::new(Outcome::Overloaded, "scrubbed output bounds"));
        }
        Ok(ToolOutput {
            output,
            echoes,
            refused: None,
            refusals,
        })
    }
}

/// The result of one check of agent-supplied bytes against a session's value.
enum Checked {
    /// Nothing matched; the bytes are released as they are.
    Clean,
    /// The value was there: recorded as `secret-echo-detected`.
    Found(Box<rtk_proto::Signed<crate::UseLedgerEntry>>),
    /// The Tier L lineage's comparisons had ended: nothing was compared.
    Ended,
}

impl Custodian {
    /// One check of agent-supplied bytes against a session's value, in one transaction (§7.11):
    /// admitted first by rtk-secrets for the live reveal-equivalent clause (free at Tier H and
    /// M; at Tier L one attempt against N_try and the rate, refused once they are spent), then
    /// made with `found`. A match is recorded as `secret-echo-detected`, with the handle's echo
    /// state, and ends a Tier L lineage's comparisons, all before anything of it can show. Once
    /// a Tier L lineage's comparisons ended, including by a detected restore, nothing is
    /// compared: the caller withholds a release and refuses anything else.
    async fn check_value(
        &self,
        handle: SecretHandleId,
        use_name: &str,
        destination: &str,
        found: impl Fn() -> bool,
    ) -> Result<Checked> {
        let now = self.now();
        let keys = &self.inner.keys;
        self.transact(|txn, _| {
            let mut record = txn
                .handle(&handle)
                .cloned()
                .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
            self.check_feed(&record, self.now())?;
            let lineage = record.lineage;
            if crate::usepath::comparisons_ended(txn, lineage) {
                return Ok(Checked::Ended);
            }
            let mut ledger = txn
                .registry()
                .ledgers()
                .get(&lineage)
                .cloned()
                .ok_or_else(|| Error::denied("lineage ledger missing"))?;
            let policy = record.bundle.policy.clone();
            record.state.admit_comparison(
                &policy,
                keys.named_in(&policy),
                use_name,
                now,
                &mut ledger,
            )?;
            if ledger.tier() == rtk_secrets::ledger::Tier::L {
                txn.registry_mut().ledgers_mut().insert(lineage, ledger);
                txn.put_handle(handle, record.clone());
            }
            if !found() {
                return Ok(Checked::Clean);
            }
            if let Some(record) = txn.handle_mut(&handle) {
                record.state.record_echo();
                record.echoes += 1;
            }
            crate::usepath::end_comparisons(txn, lineage);
            Ok(Checked::Found(Box::new(txn.record(
                keys,
                crate::UseLedgerEntry {
                    receipt: None,
                    readers: crate::state::ledger_readers(&policy),
                    scope: None,
                    seq: 0,
                    use_class: None,
                    handle,
                    event: crate::LedgerEvent::Echo,
                    use_name: use_name.to_owned(),
                    destination: destination.to_owned(),
                    stamp: None,
                    at: now,
                    outcome: None,
                    reveal_equivalent: false,
                    echo_detected: true,
                    attempt: None,
                    on_behalf_of: None,
                },
            )?)))
        })
        .await
    }
}

/// Characters a placeholder is spelled with: lowercase letters and digits.
const PLACEHOLDER_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
/// A placeholder's length: over 200 random bits.
const PLACEHOLDER_LEN: usize = 40;

/// A session's placeholder: random, and independent of the value, so it tells nothing of it
/// however many sessions are opened. It may by chance contain an encoding of a short value:
/// custody checks what the tool sends and releases around its exact occurrences, which are never
/// part of a match.
fn placeholder(custodian: &Custodian) -> String {
    // Rejection sampling keeps every character uniform over the alphabet.
    let limit = 256 - 256 % PLACEHOLDER_ALPHABET.len();
    let mut placeholder = String::with_capacity(PLACEHOLDER_LEN);
    while placeholder.len() < PLACEHOLDER_LEN {
        for byte in custodian.random::<32>() {
            let byte = usize::from(byte);
            if byte < limit && placeholder.len() < PLACEHOLDER_LEN {
                placeholder.push(char::from(
                    PLACEHOLDER_ALPHABET[byte % PLACEHOLDER_ALPHABET.len()],
                ));
            }
        }
    }
    placeholder
}

/// Where the confined tool's connections come from.
pub enum ToolConnections {
    /// A loopback listener in the tool's own network.
    Listener(tokio::net::TcpListener),
    /// The streams of a machine without a network, and the address the tool knows them by.
    Machine {
        address: std::net::SocketAddr,
        opened: mpsc::Receiver<tokio::io::DuplexStream>,
    },
}
impl ToolConnections {
    fn address(&self) -> Result<std::net::SocketAddr> {
        match self {
            Self::Listener(listener) => listener
                .local_addr()
                .map_err(|_| Error::failed("proxy listener")),
            Self::Machine { address, .. } => Ok(*address),
        }
    }
    /// Serve the next connection. A machine that ended makes none.
    async fn next(
        &mut self,
        session: &Arc<Session>,
    ) -> futures::future::BoxFuture<'static, Result<()>> {
        match self {
            Self::Listener(listener) => {
                let (stream, _) = crate::serve::accept_tcp(listener).await;
                Box::pin(connect(stream, session.clone()))
            }
            Self::Machine { opened, .. } => match opened.recv().await {
                Some(stream) => Box::pin(connect(stream, session.clone())),
                None => std::future::pending().await,
            },
        }
    }
}

/// A custodian-owned proxy session. Dropping `serve` cancels its JoinSet and closes all client
/// connections. The caller owns the task running `serve` and its shutdown future.
pub struct EgressProxy {
    tool: ToolConnections,
    session: Arc<Session>,
    info: ProxyInfo,
}
impl EgressProxy {
    /// Serve the connections of a tool that has no other network path. The
    /// supervisor supplies the gate channel; the only mutable authority is a per-request passport.
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        custodian: Custodian,
        tool: ToolConnections,
        handle: SecretHandleId,
        use_name: String,
        cell_key: VerifyingKey,
        expires: Timestamp,
        on_behalf_of: Option<rtk_types::PrincipalId>,
        authorize: mpsc::Sender<PendingUse>,
    ) -> Result<Self> {
        let now = custodian.now();
        let (origin, record, route, tier_l, uses) = custodian
            .read(|state, _| {
                let record = state
                    .handles
                    .get(&handle)
                    .ok_or_else(|| Error::from(Outcome::NotFound))?;
                // A revoked, burned or expired secret opens no session (§7.11 revoke and burn).
                custodian.check_feed(record,custodian.now())?;
                record.state.live(&record.bundle.policy, now, now)?;
                let clause = record.bundle.policy.clause(&use_name)?;
                let cell = state
                    .cells
                    .values()
                    .find(|c| c.key == cell_key && !c.destroyed && c.valid_until >= expires)
                    .ok_or_else(|| Error::denied("unknown proxy cell"))?;
                if now >= expires
                    || expires > record.bundle.policy.expires
                    || !record
                        .bundle
                        .policy
                        .recipients
                        .iter()
                        .any(|r| r.principal == cell.principal)
                {
                    return Err(Error::denied("proxy session lifetime or principal"));
                }
                let route = match &clause.form {
                    UseForm::Contained { .. } => Route::Substitute,
                    #[cfg(feature = "adapter-aws")]
                    UseForm::Bound {
                        adapter, operation, ..
                    } if adapter == "aws-sigv4" && operation == "request" => Route::Resign,
                    // The tool sends typed uses. What a reviewed adapter answers holds nothing of
                    // the credential; a reveal-equivalent use's session is scrubbed.
                    UseForm::Bound { .. } => Route::Typed,
                    // A veiled use's tool never holds the value: it names the use, the value
                    // goes into a fresh T-CELL cell, and one charged symbol comes back.
                    UseForm::Veiled { .. } | UseForm::VeiledAt { .. }
                        if clause.class == rtk_types::UseClass::Veiled =>
                    {
                        Route::Typed
                    }
                    _ => return Err(crate::adapter::schema::outside()),
                };
                // A typed session routes none of the tool's own requests to the credential.
                let origin = match (&clause.destination, route) {
                    (_, Route::Typed) => None,
                    (Destination::Origin { origin, .. }, _) => {
                        Some(rtk_net::Origin::parse(origin)?)
                    }
                    _ => return Err(crate::adapter::schema::outside()),
                };
                let tier_l = state
                    .registry
                    .ledgers()
                    .get(&record.lineage)
                    .ok_or_else(|| Error::denied("lineage ledger missing"))?
                    .tier()
                    == rtk_secrets::ledger::Tier::L;
                let uses = match (&clause.form, route) {
                    (UseForm::Bound { adapter, .. }, Route::Typed) => record
                        .bundle
                        .policy
                        .uses
                        .iter()
                        .filter(|other| {
                            matches!(&other.form, UseForm::Bound { adapter: own, .. } if own == adapter)
                                && pass_through(other) == pass_through(clause)
                        })
                        .map(|other| (other.name.clone(), other.clone()))
                        .collect(),
                    // Every veiled use of the policy.
                    (_, Route::Typed) => record
                        .bundle
                        .policy
                        .uses
                        .iter()
                        .filter(|other| {
                            other.form.is_veiled()
                                && other.class == rtk_types::UseClass::Veiled
                        })
                        .map(|other| (other.name.clone(), other.clone()))
                        .collect(),
                    _ => std::collections::BTreeMap::from([(clause.name.clone(), clause.clone())]),
                };
                Ok((origin, record.clone(), route, tier_l, uses))
            })
            .await?;
        let mounted = record.bundle.policy.clause(&use_name)?;
        let form = &mounted.form;
        let veiled = form.is_veiled();
        let compared = !veiled && (route != Route::Typed || pass_through(mounted));
        let slot = match form {
            UseForm::Contained { form, position, .. } => Some((*form, position.clone())),
            _ => None,
        };
        let mut intercept: std::collections::BTreeSet<_> = origin.iter().cloned().collect();
        let origin = origin
            .map(|origin| origin.as_str().to_owned())
            .unwrap_or_default();
        if let Some(network) = &custodian.inner.network {
            intercept.extend(network.policy.allowed_origins.iter().cloned());
            intercept.extend(
                network
                    .policy
                    .internal_destinations
                    .iter()
                    .map(|entry| entry.origin.clone()),
            );
        }
        let mut hosts = std::collections::BTreeSet::new();
        for origin in &intercept {
            hosts.insert(
                rtk_net::Destination::parse(origin.as_str())?
                    .host()
                    .to_owned(),
            );
        }
        let permitted_subtrees: Vec<_> = hosts
            .into_iter()
            .map(|host| match host.parse::<std::net::IpAddr>() {
                Ok(ip) => rcgen::GeneralSubtree::IpAddress(rcgen::CidrSubnet::from_addr_prefix(
                    ip,
                    if ip.is_ipv4() { 32 } else { 128 },
                )),
                Err(_) => rcgen::GeneralSubtree::DnsName(host),
            })
            .collect();
        let mut excluded_subtrees = Vec::new();
        if !permitted_subtrees
            .iter()
            .any(|name| matches!(name, rcgen::GeneralSubtree::IpAddress(_)))
        {
            excluded_subtrees.extend([
                rcgen::GeneralSubtree::IpAddress(rcgen::CidrSubnet::from_v4_prefix([0; 4], 0)),
                rcgen::GeneralSubtree::IpAddress(rcgen::CidrSubnet::from_v6_prefix([0; 16], 0)),
            ]);
        }
        if !permitted_subtrees
            .iter()
            .any(|name| matches!(name, rcgen::GeneralSubtree::DnsName(_)))
        {
            excluded_subtrees.push(rcgen::GeneralSubtree::DnsName(String::new()));
        }
        let issuer = custodian
            .compute(move || {
                let mut params = CertificateParams::new(Vec::<String>::new())
                    .map_err(|_| Error::failed("proxy CA parameters"))?;
                params
                    .distinguished_name
                    .push(rcgen::DnType::CommonName, "Ratatoskr per-run proxy CA");
                params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
                params.name_constraints = Some(rcgen::NameConstraints {
                    permitted_subtrees,
                    excluded_subtrees,
                });
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                let key = KeyPair::generate().map_err(|_| Error::failed("proxy CA key"))?;
                CertifiedIssuer::self_signed(params, key)
                    .map_err(|_| Error::failed("proxy CA certificate"))
            })
            .await??;
        let value = custodian
            .open_envelope(
                record
                    .envelope
                    .ok_or_else(|| Error::denied("proxy credential burned"))?,
                record.bundle.policy.clone(),
            )
            .await?;
        let kind = record.bundle.policy.evidence.kind;
        let output_scrubber = credential_scrubber(&value, kind, route)?;
        if tier_l && !output_scrubber.comparable() {
            return Err(crate::scrub::incomparable());
        }
        let placeholder = placeholder(&custodian);
        let placeholder_scrubber = crate::scrub::Scrubber::new(placeholder.as_bytes());
        let info = ProxyInfo {
            veiled,
            address: tool.address()?,
            ca_der: issuer.der().to_vec(),
            placeholder: placeholder.clone(),
        };
        Ok(Self {
            tool,
            session: Arc::new(Session {
                on_behalf_of,
                custodian,
                handle,
                use_name,
                route,
                slot,
                cell_key,
                origin,
                intercept,
                placeholder_scrubber,
                output_scrubber,
                tier_l,
                uses,
                veiled,
                compared,
                echoes: Mutex::new(Vec::new()),
                refused: Mutex::default(),
                admitted: AtomicU64::new(0),
                expires,
                placeholder,
                ca: Arc::new(Mutex::new(issuer)),
                authorize,
            }),
            info,
        })
    }
    pub fn info(&self) -> &ProxyInfo {
        &self.info
    }
    /// The collector of this session's tool output: the only way that output leaves custody.
    pub fn output_collector(&self) -> OutputCollector {
        OutputCollector(self.session.clone())
    }
    pub async fn serve(mut self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let mut tasks = JoinSet::new();
        let lifetime = self
            .session
            .expires
            .saturating_since(self.session.custodian.now());
        let expiry = tokio::time::sleep(std::time::Duration::from_millis(lifetime.as_millis()));
        tokio::pin!(expiry);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                () = &mut expiry => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                connection = self.tool.next(&self.session), if tasks.len() < MAX_CONNECTIONS => {
                    tasks.spawn(async move { let _ = connection.await; });
                }
            }
        }
        tasks.shutdown().await;
        Ok(())
    }
}

async fn connect(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    session: Arc<Session>,
) -> Result<()> {
    let (upgrade_tx, upgrade_rx) = oneshot::channel();
    let upgrade_tx = Arc::new(Mutex::new(Some(upgrade_tx)));
    let deadline = request_deadline(session.veiled);
    let connection_session = session.clone();
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        let tx = upgrade_tx.clone();
        let session = connection_session.clone();
        async move {
            if request.method() == http::Method::POST
                && request.uri().authority().is_none()
                && request.uri().path() == TYPED_USE_PATH
            {
                let result = tokio::time::timeout(
                    deadline,
                    kept(&session, true, async |handed| {
                        typed_use(request, session.clone(), handed).await
                    }),
                )
                .await;
                return Ok::<_, Infallible>(match result {
                    Ok(Ok(response)) => response,
                    Ok(Err(error)) => refusal(error.outcome),
                    Err(_) => refusal(Outcome::OutcomeUnknown { reason: None }),
                });
            }
            let origin = request
                .uri()
                .authority()
                .and_then(|authority| rtk_net::Origin::parse(&format!("https://{authority}")).ok());
            let Some(origin) = origin.filter(|o| {
                request.method() == http::Method::CONNECT
                    && !o.as_str().contains(&session.placeholder)
                    && session.intercept.contains(o)
            }) else {
                return Ok(refusal(Outcome::SecretUseDenied { reason: None }));
            };
            let Some(network) = session.custodian.network(None) else {
                return Ok(refusal(Outcome::CapabilityAbsent));
            };
            let allowed = match rtk_net::Destination::parse(origin.as_str()) {
                Ok(target) => network
                    .validate(target, rtk_net::Limits::default())
                    .await
                    .is_ok(),
                Err(_) => false,
            };
            if !allowed {
                return Ok(refusal(Outcome::PolicyDenied));
            }
            let sender = tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let Some(sender) = sender else {
                return Ok(refusal(Outcome::PolicyDenied));
            };
            let _ = sender.send((hyper::upgrade::on(&mut request), origin.as_str().to_owned()));
            Ok(hyper::Response::new(Full::new(Bytes::new())))
        }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::time::timeout(deadline, connection)
        .await
        .map_err(|_| Error::from(Outcome::TimedOut))?
        .map_err(|_| Error::malformed("proxy CONNECT"))?;
    let (upgrade, origin) = upgrade_rx
        .await
        .map_err(|_| Error::malformed("proxy CONNECT missing"))?;
    let upgraded = upgrade
        .await
        .map_err(|_| Error::malformed("proxy upgrade"))?;
    let host = rtk_net::Destination::parse(&origin)?.host().to_owned();
    let ca = session.ca.clone();
    let identity = session
        .custodian
        .compute(move || {
            let mut params = CertificateParams::new(vec![host])
                .map_err(|_| Error::failed("proxy leaf parameters"))?;
            // DNS/IP identities live only in SAN. A common name containing an IP is treated
            // as DNS by OpenSSL's legacy name-constraint check and conflicts with an IP-only CA.
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::OrganizationName, "Ratatoskr proxy leaf");
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let key = KeyPair::generate().map_err(|_| Error::failed("proxy leaf key"))?;
            let issuer = ca.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let cert = params
                .signed_by(&key, &*issuer)
                .map_err(|_| Error::failed("proxy leaf certificate"))?;
            rtk_net::tls::TlsIdentity::from_pkcs8(
                vec![cert.der().clone()],
                zeroize::Zeroizing::new(key.serialize_der()),
            )
            .map_err(Error::from)
        })
        .await??;
    let tls = rtk_net::tls::server_config(&identity, None, session.custodian.inner.clock.clone())?;
    let tls = tokio::time::timeout(
        REQUEST_DEADLINE,
        tokio_rustls::TlsAcceptor::from(tls).accept(TokioIo::new(upgraded)),
    )
    .await
    .map_err(|_| Error::from(Outcome::TimedOut))?
    .map_err(|_| Error::failed("proxy TLS"))?;
    let service = service_fn(move |request| {
        let session = session.clone();
        let origin = origin.clone();
        async move {
            let result = tokio::time::timeout(
                REQUEST_DEADLINE,
                kept(&session, origin == session.origin, async |handed| {
                    request_use(request, session.clone(), origin.clone(), handed).await
                }),
            )
            .await;
            Ok::<_, Infallible>(match result {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => refusal(error.outcome),
                Err(_) => refusal(Outcome::OutcomeUnknown { reason: None }),
            })
        }
    });
    hyper::server::conn::http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES)
        .serve_connection(TokioIo::new(tls), service)
        .await
        .map_err(|_| Error::failed("proxy HTTP"))?;
    Ok(())
}

async fn request_use(
    request: hyper::Request<Incoming>,
    session: Arc<Session>,
    origin: String,
    handed: &AtomicBool,
) -> Result<hyper::Response<Body>> {
    let credential_required = origin == session.origin;
    session.require_live(credential_required)?;
    let (parts, incoming) = request.into_parts();
    let host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(crate::adapter::schema::outside)?;
    if !rtk_net::Origin::parse(&format!("https://{host}")).is_ok_and(|o| o.as_str() == origin)
        || parts.uri.scheme().is_some()
        || parts.uri.authority().is_some()
    {
        return Err(crate::adapter::schema::outside());
    }
    let body = read_body(incoming).await?;
    let headers = parts
        .headers
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "host" | "content-length" | "connection" | "transfer-encoding"
            )
        })
        .map(|(name, value)| {
            Ok((
                name.to_string(),
                value
                    .to_str()
                    .map_err(|_| Error::malformed("proxy header"))?
                    .to_owned(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let request = HttpUse {
        origin: origin.clone(),
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .into(),
        headers,
        body,
        placeholder: session.placeholder.clone(),
    };
    // A request whose method, path, headers or body carries the value, a component of it or an
    // encoding of either is refused here, before any part of it leaves custody, and recorded as
    // an echo (§7.11 scrubbing). The origin and the placeholder are the session's own. Checking
    // is comparing the tool's bytes with the value, so it is admitted first, and nothing of its
    // result shows before. A Tier L value is compared with no request (each comparison would
    // spend one of N_try, §7.11 Tier L): its credential request reaches only the pinned origin,
    // which receives the credential itself, and any request reaches the gate only as its origin
    // and digest; one elsewhere leaves custody only on the gate's permit, without the
    // placeholder, and carries nothing custody put in it.
    if !session.tier_l {
        let mut fields: Vec<&[u8]> = vec![request.method.as_bytes(), request.path.as_bytes()];
        for (name, value) in &request.headers {
            fields.extend([name.as_bytes(), value.as_bytes()]);
        }
        fields.push(&request.body);
        refuse_carried(&session, &session.use_name, credential_required, &fields).await?;
    }
    rtk_env::failpoints::rendezvous("custodian.session.before_gate").await;
    let resigned = credential_required && session.route != Route::Substitute;
    let content = if resigned {
        adapter_request(&request)?
    } else {
        request.encode()?
    };
    if credential_required {
        let clause = session
            .uses
            .get(&session.use_name)
            .ok_or_else(crate::adapter::schema::outside)?;
        let checked = if resigned {
            let digest = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&content));
            let signed = std::collections::BTreeMap::from([(
                "content_sha256".to_owned(),
                rtk_secrets::policy::Parameter::Text(digest),
            )]);
            session.check_grammar(clause, &signed, Some(&content))
        } else {
            super::check_request(&content, clause)
        };
        if let Err(error) = checked {
            session.refused().unchecked = Some(error.outcome.clone());
            return Err(session.deny(&session.use_name, error).await);
        }
    } else {
        session.require_unpriced().await?;
    }
    let content_digest = rtk_crypto::sha256(&content);
    let change = if resigned {
        authority_change(&content)?
    } else {
        None
    };
    // A Tier L value is compared with no request, so nothing of one may be shown.
    if change.is_some() && session.tier_l {
        return Err(Error::denied(
            "a change of who may do what with a guessable value",
        ));
    }
    let approval_digest = if let Some(change) = &change {
        change.digest()?
    } else if resigned {
        content_digest
    } else {
        let slot = if credential_required {
            session.slot.as_ref()
        } else {
            None
        };
        // Invalid slots still follow the normal use refusal path. They cannot
        // match a normalized approval.
        let slot = slot.map(|(form, position)| request.slot(*form, position));
        slot.transpose()
            .and_then(|slot| request.approval_digest(slot.as_ref()))
            .unwrap_or(content_digest)
    };
    let original = request;
    let (authorize, permit) = oneshot::channel();
    let (completion, completed) = oneshot::channel();
    session.hand_to_gate(
        PendingUse {
            handle: session.handle,
            use_name: session.use_name.clone(),
            cell_key: session.cell_key,
            origin: origin.clone(),
            content: Some(content.clone()),
            content_digest: Some(content_digest),
            approval_digest: Some(approval_digest),
            change,
            parameters: None,
            credential_required,
            authorize,
            ready: None,
            completed,
        },
        handed,
    )?;
    let permit = permit
        .await
        .map_err(|_| Error::from(Outcome::JournalUnavailable))??;
    let answer = match permit {
        ProxyPermit::Credential(mut call) if credential_required => {
            // The gate signed the digest only; the exact content joins the call in custody,
            // where the use checks it against that digest.
            if call.passport.statement.cell_key != session.cell_key
                || call.passport.statement.handle != session.handle
                || call.passport.statement.use_name != session.use_name
                || call.content.is_some()
            {
                return Err(Outcome::HeaderMismatch.into());
            }
            call.content = Some(content.into());
            call.taken_in = Some(approval_digest);
            let answer = session.custodian.use_secret(*call).await;
            admitted(&session, &answer);
            answer
        }
        ProxyPermit::Public(permit) if !credential_required => {
            match forward_public(&session, original, permit).await {
                Ok(output) => UseAnswer {
                    result: UseResult::Done {
                        output: rtk_codec::to_vec(&output)?,
                        echo_detected: false,
                        ledger_ordinal: 0,
                    },
                    ledger: None,
                    reserve: None,
                    retry_ready: false,
                    before_call: false,
                },
                Err(error) => UseAnswer {
                    result: UseResult::Refused(error.outcome),
                    ledger: None,
                    reserve: None,
                    retry_ready: false,
                    before_call: false,
                },
            }
        }
        _ => return Err(Outcome::PolicyDenied.into()),
    };
    let _ = completion.send(answer.clone());
    let UseResult::Done { output, .. } = answer.result else {
        let UseResult::Refused(outcome) = answer.result else {
            return Err(Outcome::Failed.into());
        };
        return Err(outcome.into());
    };
    let output: HttpOutput = if resigned {
        projected_response(&output)?
    } else {
        rtk_codec::from_slice(&output).map_err(|_| Error::malformed("proxy output"))?
    };
    let mut response = hyper::Response::builder().status(output.status);
    for (name, value) in output.headers {
        response = response.header(name, value);
    }
    response
        .body(Full::new(Bytes::from(output.body)))
        .map_err(|_| Error::malformed("proxy output headers"))
}
/// Count a use the custodian performed in this session.
fn admitted(session: &Session, answer: &UseAnswer) {
    if matches!(answer.result, UseResult::Done { .. }) {
        session.admitted.fetch_add(1, Ordering::SeqCst);
    }
}

/// Refuse what the tool sent if any of `fields` carries the value, a component of it or an
/// encoding of either, outside the session's placeholder. The check is admitted before it is
/// made (§7.11 Tier L: one attempt against N_try and the rate for all of `fields`), so its result
/// shows only within N_try and the rate, and only as a whole; a match is recorded as
/// `secret-echo-detected` and ends a Tier L lineage's comparisons in the same transaction,
/// before the refusal shows.
async fn refuse_carried(
    session: &Session,
    use_name: &str,
    credential_required: bool,
    fields: &[&[u8]],
) -> Result<()> {
    let placeholder = session.placeholder.as_bytes();
    let checked = session
        .custodian
        .check_value(session.handle, use_name, "tool request", || {
            if session.tier_l {
                session.output_scrubber.found_whole(fields, placeholder)
            } else {
                fields
                    .iter()
                    .any(|field| session.output_scrubber.found_outside(field, placeholder))
            }
        })
        .await
        .inspect_err(|error| {
            if credential_required {
                session.refused().unchecked = Some(error.outcome.clone());
            }
        })?;
    match checked {
        Checked::Clean => Ok(()),
        Checked::Ended => Err(Error::new(
            Outcome::BoundViolated {
                parameter: rtk_types::Param::NTry,
            },
            "comparisons ended",
        )),
        Checked::Found(record) => {
            session
                .echoes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(*record);
            Err(Error::new(
                Outcome::SecretUseDenied { reason: None },
                "the request carries the secret value",
            ))
        }
    }
}

/// A request body, at most [`MAX_HTTP_BYTES`].
async fn read_body(mut incoming: Incoming) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|_| Error::malformed("proxy body"))?;
        if let Ok(bytes) = frame.into_data() {
            if bytes.len() > MAX_HTTP_BYTES.saturating_sub(body.len()) {
                return Err(Outcome::Malformed.into());
            }
            body.extend_from_slice(&bytes);
        }
    }
    Ok(body)
}

/// A typed use as the confined tool sends it (JSON): the session's use, its parameters and, for
/// an operation that consumes a document, the document.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TypedUse {
    #[serde(rename = "use")]
    use_name: String,
    parameters: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    content_base64: Option<String>,
}

/// `secret.use{handle, use, parameters}` from a typed session's confined tool (§7.11 "Using a
/// secret"). Like an intercepted request it reaches the gate only as its decoded parameters and
/// the digest of its document, which stays in custody, and is refused here if what would cross
/// carries the value; the gate journals and authorizes it, and the reply is the adapter's typed
/// projection, or a veiled run's one charged symbol.
async fn typed_use(
    request: hyper::Request<Incoming>,
    session: Arc<Session>,
    handed: &AtomicBool,
) -> Result<hyper::Response<Body>> {
    use rtk_secrets::policy::Parameter;
    if session.route != Route::Typed {
        return Err(crate::adapter::schema::outside());
    }
    session.require_live(true)?;
    let body = read_body(request.into_body()).await?;
    let typed: TypedUse =
        serde_json::from_slice(&body).map_err(|_| Error::malformed("typed secret use"))?;
    // Any operation of the mounted adapter the policy allows; the gate and the passport carry
    // the one named.
    let Some(clause) = session.uses.get(&typed.use_name) else {
        return Err(session
            .deny(&typed.use_name, crate::adapter::schema::outside())
            .await);
    };
    let parameters = match crate::adapter::typed_parameters(typed.parameters) {
        Err(error) if matches!(error.outcome, Outcome::SecretUseDenied { .. }) => {
            return Err(session.deny(&typed.use_name, error).await);
        }
        result => result?,
    };
    let content = typed
        .content_base64
        .map(|content| data_encoding::BASE64.decode(content.as_bytes()))
        .transpose()
        .map_err(|_| Error::malformed("typed secret use content"))?;
    // A veiled use takes nothing from the tool: its program and arguments are the policy's.
    if session.veiled && (content.is_some() || !parameters.is_empty()) {
        return Err(session
            .deny(&typed.use_name, crate::adapter::schema::outside())
            .await);
    }
    // What crosses to the gate are the decoded parameter names and values, as the gate signs
    // and journals them, so those are what is checked: JSON escapes are already undone here.
    // The document stays in custody and goes only to the adapter; like a Tier L credential
    // request it is checked only where checking costs no N_try.
    let rendered: Vec<Vec<u8>> = parameters
        .values()
        .map(|value| match value {
            Parameter::Text(text) => text.as_bytes().to_vec(),
            Parameter::Integer(number) => number.to_string().into_bytes(),
            Parameter::Boolean(flag) => flag.to_string().into_bytes(),
        })
        .collect();
    let mut fields: Vec<&[u8]> = parameters.keys().map(|name| name.as_bytes()).collect();
    fields.extend(rendered.iter().map(Vec::as_slice));
    if !session.tier_l
        && let Some(content) = &content
    {
        fields.push(content);
    }
    // Nothing crosses from a tool that never held the value; a comparison would only be an
    // uncharged oracle.
    if session.compared {
        refuse_carried(&session, &typed.use_name, true, &fields).await?;
    }
    let content_digest = content.as_deref().map(rtk_crypto::sha256);
    let mut signed = parameters.clone();
    if let Some(digest) = &content_digest {
        signed.insert(
            "content_sha256".into(),
            Parameter::Text(data_encoding::HEXLOWER.encode(digest)),
        );
    }
    let grammar = clause
        .validate_before_reservation(&signed)
        .map_err(Error::from)
        .and_then(|()| session.check_grammar(clause, &signed, content.as_deref()));
    if let Err(error) = grammar {
        session.refused().unchecked = Some(error.outcome.clone());
        return Err(session.deny(&typed.use_name, error).await);
    }
    let (authorize, permit) = oneshot::channel();
    let (completion, completed) = oneshot::channel();
    let (gate, ready) = session.veiled.then(oneshot::channel).unzip();
    session.hand_to_gate(
        PendingUse {
            handle: session.handle,
            use_name: typed.use_name.clone(),
            cell_key: session.cell_key,
            origin: String::new(),
            content: content.clone(),
            content_digest,
            approval_digest: content_digest,
            change: None,
            parameters: Some(parameters),
            credential_required: true,
            authorize,
            ready,
            completed,
        },
        handed,
    )?;
    let ProxyPermit::Credential(mut call) = permit
        .await
        .map_err(|_| Error::from(Outcome::JournalUnavailable))??
    else {
        return Err(Outcome::PolicyDenied.into());
    };
    // The gate signed exactly the tool's parameters, the document's digest and, for a provider
    // call, the digest of the reservation it carries; the document joins the call in custody.
    if let Some(reservation) = &call.facts.model_reservation {
        signed.insert(
            "reservation_sha256".into(),
            Parameter::Text(reservation.digest()?),
        );
    }
    let statement = &call.passport.statement;
    if statement.cell_key != session.cell_key
        || statement.handle != session.handle
        || statement.use_name != typed.use_name
        || call.content.is_some()
        || rtk_codec::from_slice::<crate::adapter::ParamMap>(&statement.parameters).ok()
            != Some(signed)
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    call.content = content.map(Into::into);
    let answer = match gate {
        Some(gate) => session.custodian.use_with_gate(*call, gate).await,
        None => session.custodian.use_secret(*call).await,
    };
    admitted(&session, &answer);
    let _ = completion.send(answer.clone());
    match answer.result {
        UseResult::Done { output, .. } => {
            let output = if session.veiled {
                veiled_reply(&output)?
            } else {
                crate::adapter::readable(clause, &output)
                    .ok_or_else(|| Error::unknown("a charged answer that names no result"))?
            };
            hyper::Response::builder()
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(output)))
                .map_err(|_| Error::malformed("typed secret use output"))
        }
        UseResult::Refused(outcome) => Err(outcome.into()),
    }
}

/// Whether a use is reveal-equivalent (MRA-4), as every use of an unreviewed adapter is.
fn pass_through(clause: &rtk_secrets::policy::UseClause) -> bool {
    clause.class == rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4)
}

/// A veiled run's released symbol as the tool reads it.
fn veiled_reply(observable: &[u8]) -> Result<Vec<u8>> {
    let symbol = crate::cells::released_symbol(observable)?;
    serde_json::to_vec(&serde_json::json!({ "symbol": symbol }))
        .map_err(|_| Error::malformed("veiled observable"))
}

/// The value and its common encodings, and a structured credential's components on their own:
/// what the session scrubs from what it returns and refuses in what it forwards.
fn credential_scrubber(
    value: &crate::value::SecretValue,
    kind: rtk_types::SecretKind,
    route: Route,
) -> Result<crate::scrub::Scrubber> {
    let scrubber = crate::scrub::Scrubber::for_kind(value.expose(), kind);
    match route {
        Route::Substitute | Route::Typed => Ok(scrubber),
        #[cfg(feature = "adapter-aws")]
        Route::Resign => {
            let mut scrubber = scrubber;
            crate::adapter::aws::extend_scrubber(&mut scrubber, value)?;
            Ok(scrubber)
        }
    }
}

/// The adapter's own request for a re-signed use: the tool's request without any credential,
/// signature or transport framing. The custodian signs everything that remains.
#[cfg(feature = "adapter-aws")]
fn adapter_request(request: &HttpUse) -> Result<Vec<u8>> {
    let mut headers = std::collections::BTreeMap::new();
    for (name, value) in &request.headers {
        let name = name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "authorization"
                | "host"
                | "x-amz-date"
                | "x-amz-content-sha256"
                | "x-amz-security-token"
                // The custodian's own date is the one that counts, and these two only number the
                // tool's attempts. Each run sends others, and an approval is of what stays.
                | "date"
                | "amz-sdk-invocation-id"
                | "amz-sdk-request"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-connection"
                | "user-agent"
        ) {
            continue;
        }
        if headers.insert(name, value.clone()).is_some() {
            return Err(crate::adapter::schema::outside());
        }
    }
    Ok(rtk_codec::to_vec(&crate::adapter::aws::Request {
        method: request.method.clone(),
        path: request.path.clone(),
        headers,
        body: request.body.clone(),
    })?)
}
#[cfg(all(test, feature = "adapter-aws"))]
#[test]
fn a_repeated_request_that_is_signed_again_is_the_same_request() {
    let sent = |date: &str, attempt: &str, body: &[u8]| {
        adapter_request(&HttpUse {
            origin: "https://storage.test".into(),
            method: "PUT".into(),
            path: "/bucket/object".into(),
            headers: vec![
                ("Date".into(), date.into()),
                ("amz-sdk-invocation-id".into(), attempt.into()),
                ("content-type".into(), "text/plain".into()),
            ],
            body: body.to_vec(),
            placeholder: "placeholder-placeholder".into(),
        })
        .unwrap()
    };
    let first = sent("Thu, 01 Jan 2026 00:00:00 GMT", "one", b"text");
    assert_eq!(first, sent("Thu, 01 Jan 2026 00:10:00 GMT", "two", b"text"));
    assert_ne!(
        first,
        sent("Thu, 01 Jan 2026 00:00:00 GMT", "one", b"other")
    );
}

#[cfg(feature = "adapter-aws")]
fn authority_change(content: &[u8]) -> Result<Option<crate::protocol::AuthorityChange>> {
    crate::adapter::aws::change(&rtk_codec::from_slice(content)?)
}
#[cfg(not(feature = "adapter-aws"))]
fn authority_change(_: &[u8]) -> Result<Option<crate::protocol::AuthorityChange>> {
    Ok(None)
}
#[cfg(not(feature = "adapter-aws"))]
fn adapter_request(_: &HttpUse) -> Result<Vec<u8>> {
    Err(crate::adapter::schema::outside())
}

/// The adapter's projection (`status`, `body_base64`) as the tool's response: nothing else
/// of the destination's response is returned.
fn projected_response(output: &[u8]) -> Result<HttpOutput> {
    let projection: serde_json::Value =
        serde_json::from_slice(output).map_err(|_| Error::malformed("adapter projection"))?;
    let status = projection["status"]
        .as_u64()
        .and_then(|status| u16::try_from(status).ok())
        .ok_or_else(|| Error::malformed("adapter projection status"))?;
    let body = data_encoding::BASE64
        .decode(
            projection["body_base64"]
                .as_str()
                .ok_or_else(|| Error::malformed("adapter projection body"))?
                .as_bytes(),
        )
        .map_err(|_| Error::malformed("adapter projection body"))?;
    Ok(HttpOutput {
        status,
        headers: Vec::new(),
        body,
    })
}

fn refusal(outcome: Outcome) -> hyper::Response<Body> {
    let mut response = hyper::Response::new(Full::new(Bytes::from(outcome.to_string())));
    *response.status_mut() = http::StatusCode::FORBIDDEN;
    response
}

// Public requests still need EffectRunner's permit. They carry no secret use or value;
// their outcome goes back to the gate for the ordinary external-effect journal.
async fn forward_public(
    session: &Session,
    request: HttpUse,
    permit: rtk_delivery::CallPermit,
) -> Result<HttpOutput> {
    let scrubber = &session.placeholder_scrubber;
    let (body, _) = scrubber.scrub(&request.body, b"");
    let (path, _) = scrubber.scrub(request.path.as_bytes(), b"");
    let path = String::from_utf8(path).map_err(|_| Error::malformed("public proxy path"))?;
    let mut headers = Vec::new();
    for (name, value) in request.headers {
        if scrubber.scrub(value.as_bytes(), b"").1 {
            continue;
        }
        headers.push((
            http::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Error::malformed("public proxy header"))?,
            http::HeaderValue::from_str(&value)
                .map_err(|_| Error::malformed("public proxy header"))?,
        ));
    }
    headers.push((
        http::HeaderName::from_static("idempotency-key"),
        http::HeaderValue::from_str(&data_encoding::HEXLOWER.encode(&permit.ext_key.0))
            .map_err(|_| Error::malformed("public effect key"))?,
    ));
    headers.push((
        http::HeaderName::from_static("fencing-token"),
        permit.claim_generation.0.into(),
    ));
    let plan = crate::adapter::HttpPlan {
        method: request
            .method
            .parse()
            .map_err(|_| Error::malformed("public proxy method"))?,
        path: path.clone(),
        headers,
        body: Vec::new(),
        credential: false,
    };
    let network = session
        .custodian
        .network(None)
        .ok_or_else(|| Error::from(Outcome::CapabilityAbsent))?;
    let target = rtk_net::Destination::parse(&format!("{}{path}", request.origin))?;
    if target.origin().as_str() != request.origin {
        return Err(Outcome::PolicyDenied.into());
    }
    let response = super::send_raw(&network, target, &plan, zeroize::Zeroizing::new(body)).await?;
    let headers = response
        .headers
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "connection" | "transfer-encoding" | "content-length" | "set-cookie"
            )
        })
        .map(|(k, v)| {
            Ok((
                k.to_string(),
                v.to_str()
                    .map_err(|_| Error::malformed("public response header"))?
                    .to_owned(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(HttpOutput {
        status: response.status.as_u16(),
        headers,
        body: response.body.to_vec(),
    })
}
