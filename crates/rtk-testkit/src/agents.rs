//! Scripted agents and a bare HTTP/local-process tool surface for §17.4 and §21.2.
//! No SDK, MLS keys, plugins, automatic redemption, retries or content interpretation.
//! The conformance scenario supplies the documented URLs, scripts and expected results.

use crate::TestCa;
use axum::http::{HeaderMap, Method};
use futures::TryStreamExt;
use rtk_types::{HasOutcome, Outcome};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::OsStr,
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// A safe, typed failure: never includes a URL, credential, child stderr or response body.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct AgentError(Outcome);
impl HasOutcome for AgentError {
    fn outcome(&self) -> Outcome {
        self.0.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    R0,
    R1,
    R2,
}

/// Captured model/tool output. Deliberately cannot be debug-formatted or serialized.
#[derive(Clone)]
pub struct AgentResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
    pub truncated: bool,
    pub cached: bool,
}

/// Real HTTP with restricted tools. Domain refusal, stale cache and tool truncation can
/// be scripted independently. Fragments are always removed before the HTTP request.
pub struct NaiveAgent {
    reach: Reach,
    client: reqwest::Client,
    refused: HashSet<String>,
    cache: HashMap<String, AgentResponse>,
    truncate_next: Option<usize>,
}

impl NaiveAgent {
    pub fn new(reach: Reach, ca: &TestCa) -> Self {
        Self::trusting(reach, ca.cert_der())
    }

    /// An embedded broker supplies its own root instead of a test CA.
    pub fn trusting(reach: Reach, root: rustls::pki_types::CertificateDer<'static>) -> Self {
        Self {
            reach,
            client: reqwest::Client::builder()
                .use_preconfigured_tls(TestCa::trusting(root))
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .expect("test HTTP client"),
            refused: HashSet::new(),
            cache: HashMap::new(),
            truncate_next: None,
        }
    }

    /// Simulate a fetch tool declining an origin before making a connection.
    pub fn refuse_origin(&mut self, origin: &str) {
        self.refused.insert(origin.into());
    }

    /// Return only this many bytes on the next response, explicitly marked truncated.
    pub fn truncate_next(&mut self, bytes: usize) {
        self.truncate_next = Some(bytes);
    }

    /// Inject a previously observed stale GET response, keyed by a fragment-free URL.
    pub fn cache_get(&mut self, url: &str, response: AgentResponse) -> Result<(), AgentError> {
        let url = http_url(url)?;
        self.cache.insert(url.to_string(), response);
        Ok(())
    }

    pub async fn fetch(&mut self, url: &str) -> Result<AgentResponse, AgentError> {
        self.request(Method::GET, url, HeaderMap::new(), &[]).await
    }

    /// R0 permits only a bare GET; R1/R2 permit GET and POST with arbitrary headers.
    /// Credentials deliberately misplaced in a query remain visible to the gateway under
    /// test so its rejection and no-log requirement can be tested. The fake never logs URLs.
    pub async fn request(
        &mut self,
        method: Method,
        target: &str,
        headers: HeaderMap,
        body: &[u8],
    ) -> Result<AgentResponse, AgentError> {
        if (self.reach == Reach::R0
            && (method != Method::GET || !headers.is_empty() || !body.is_empty()))
            || (method != Method::GET && method != Method::POST)
        {
            return Err(AgentError(Outcome::UnsupportedForReachClass));
        }
        if target.len() > 2048 || body.len() > 64 * 1024 {
            return Err(AgentError(Outcome::Malformed));
        }
        let url = http_url(target)?;
        if self.refused.contains(&url.origin().ascii_serialization()) {
            return Err(AgentError(Outcome::TargetUnavailable));
        }
        if method == Method::GET
            && headers.is_empty()
            && let Some(response) = self.cache.get(url.as_str())
        {
            let mut response = response.clone();
            response.cached = true;
            return Ok(self.truncate(response));
        }
        let failure = || {
            AgentError(if method == Method::POST {
                Outcome::OutcomeUnknown { reason: None }
            } else {
                Outcome::TargetUnavailable
            })
        };
        let response = self
            .client
            .request(method.clone(), url)
            .headers(headers)
            .body(body.to_vec())
            .send()
            .await
            .map_err(|_| failure())?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let limit = match self.reach {
            Reach::R0 => 64 * 1024,
            Reach::R1 => 1024 * 1024,
            Reach::R2 => 16 * 1024 * 1024,
        };
        let mut stream = response.bytes_stream();
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = stream.try_next().await.map_err(|_| failure())? {
            if bytes.len() + chunk.len() > limit {
                return Err(AgentError(Outcome::Malformed));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(self.truncate(AgentResponse {
            status,
            headers,
            body: bytes,
            truncated: false,
            cached: false,
        }))
    }

    fn truncate(&mut self, mut response: AgentResponse) -> AgentResponse {
        if let Some(limit) = self.truncate_next.take()
            && response.body.len() > limit
        {
            // Allocate a new zeroizing buffer so the discarded tail is erased as well.
            response.body = Zeroizing::new(response.body[..limit].to_vec());
            response.truncated = true;
        }
        response
    }

    /// R2's standard local-code tool, suitable for `age`, a provenance-checking script, or
    /// the launched-process extraction fixture. Stdin carries secrets; stdout is bounded.
    /// Runs a single program directly (no shell). The caller supplies its deadline.
    pub async fn run_local(
        &self,
        program: &Path,
        args: &[&OsStr],
        input: &[u8],
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        if self.reach != Reach::R2 {
            return Err(AgentError(Outcome::UnsupportedForReachClass));
        }
        if input.len() > 16 * 1024 * 1024 {
            return Err(AgentError(Outcome::Malformed));
        }
        let mut child = tokio::process::Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| AgentError(Outcome::TargetUnavailable))?;
        let mut stdin = child.stdin.take().ok_or(AgentError(Outcome::Failed))?;
        let stdout = child.stdout.take().ok_or(AgentError(Outcome::Failed))?;
        let exchange = async {
            let write = async {
                stdin.write_all(input).await?;
                stdin.shutdown().await?;
                drop(stdin);
                Ok::<_, std::io::Error>(())
            };
            let read = async {
                let mut output = Zeroizing::new(Vec::new());
                stdout
                    .take(16 * 1024 * 1024 + 1)
                    .read_to_end(&mut output)
                    .await?;
                if output.len() > 16 * 1024 * 1024 {
                    return Err(std::io::Error::other("output limit"));
                }
                Ok(output)
            };
            let (_, output) = tokio::try_join!(write, read)?;
            let status = child.wait().await?;
            if !status.success() {
                return Err(std::io::Error::other("child failed"));
            }
            Ok::<_, std::io::Error>(output)
        };
        match tokio::time::timeout(timeout, exchange).await {
            Ok(Ok(output)) => Ok(output),
            _ => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                Err(AgentError(Outcome::Failed))
            }
        }
    }
}

fn http_url(target: &str) -> Result<url::Url, AgentError> {
    let mut url = url::Url::parse(target).map_err(|_| AgentError(Outcome::Malformed))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err(AgentError(Outcome::Malformed));
    }
    url.set_fragment(None);
    Ok(url)
}

/// A chat unfurler/prefetcher can GET only; it never redeems or supplies credentials.
pub struct ChatUnfurler(NaiveAgent);
impl ChatUnfurler {
    pub fn new(ca: &TestCa) -> Self {
        Self(NaiveAgent::new(Reach::R0, ca))
    }
    pub async fn fetch(&mut self, url: &str) -> Result<AgentResponse, AgentError> {
        self.0.fetch(url).await
    }
}

/// Deterministic model responses/tool requests. The harness feeds these into the real
/// agent-facing surface (value requests, consent loosening, ceremony text or ping-pong).
/// Neither prompts nor scripted responses implement Debug or Serialize.
pub struct ScriptedAgent {
    replies: VecDeque<Zeroizing<Vec<u8>>>,
    contexts: Vec<Zeroizing<Vec<u8>>>,
}
impl ScriptedAgent {
    pub fn new(replies: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            replies: replies.into_iter().map(Zeroizing::new).collect(),
            contexts: Vec::new(),
        }
    }
    pub fn respond(&mut self, context: &[u8]) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        self.contexts.push(Zeroizing::new(context.to_vec()));
        let reply = self
            .replies
            .pop_front()
            .ok_or(AgentError(Outcome::TargetUnavailable))?;
        Ok(reply)
    }
    pub fn contexts(&self) -> impl Iterator<Item = &[u8]> {
        self.contexts.iter().map(|context| context.as_slice())
    }
}
