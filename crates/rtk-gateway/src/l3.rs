//! L3 generated-header-credential path. No web-session or chosen-password substitute exists.
use crate::{Error, Gateway, Result, classification::Assistant, server::random_request};
use http::{HeaderMap, Method, Response};
use hyper::body::Incoming;
use rtk_sdk::services::{
    crypto,
    links::{
        self, LinkVerb,
        gateway::GatewayStore,
        machine::{Declaration, IpClass, NewLink},
        serving::{Method as LinkMethod, ServeRequest},
    },
    store::EndpointStore,
    types::{HasOutcome, LinkId, Outcome, RequestId},
};
use std::sync::Arc;
use zeroize::Zeroizing;
pub(crate) struct InstalledLink {
    store: GatewayStore,
    declaration: Declaration,
    assistant: Option<Assistant>,
    services: Vec<crate::DelegateService>,
}
impl Gateway {
    /// Trusted creation/import path. NewLink can only come from rtk-links' validated,
    /// ledgered creation proof. The generated credential is handed separately to its reader.
    pub async fn install_link(
        &self,
        link: NewLink,
        assistant: Option<Assistant>,
        services: Vec<crate::DelegateService>,
        private: EndpointStore,
        broker_key: rtk_sdk::services::crypto::VerifyingKey,
    ) -> Result<LinkId> {
        if let Some(assistant) = &assistant
            && !self
                .auth
                .classification(assistant.clone())
                .await?
                .permits_delegate(self.clock.now())
        {
            return Err(Outcome::UnsupportedForReachClass.into());
        }
        let declaration = link.declaration().clone();
        let host = self.endpoint.broker_operating_parties().await?;
        if declaration.gateway.as_ref().is_none_or(|g| {
            g.declaration != self.declaration.gateway(&host)
                || g.origin.trim_end_matches('/') != self.origin
        }) {
            return Err(Outcome::PolicyDenied.into());
        }
        let id = declaration.link;
        let store = GatewayStore::new(private, link, self.principal, broker_key)
            .map_err(|e| Error::from(e.outcome()))?;
        let mut links = self.links.write().await;
        if links.len() >= 4096 {
            return Err(Outcome::Overloaded.into());
        }
        if links.contains_key(&id) {
            return Err(Outcome::CasConflict.into());
        }
        links.insert(
            id,
            Arc::new(InstalledLink {
                store,
                declaration,
                assistant,
                services,
            }),
        );
        Ok(id)
    }
    pub(crate) async fn serve_l3(
        &self,
        path: &str,
        method: &Method,
        headers: &HeaderMap,
        body: Incoming,
        peer: std::net::IpAddr,
    ) -> Result<Response<crate::server::Body>> {
        // What the link's view tells its creator about its readers (§13.8): the network class of
        // whoever connected here, which is the proxy's where the operator runs one.
        let ip = if rtk_sdk::services::net::is_public_address(peer.to_canonical()) {
            IpClass::Public
        } else {
            IpClass::Private
        };
        if self.custodian.conformance().await.is_err() {
            return Ok(told(503, "busy", None));
        }
        let release = tokio::time::Instant::now() + std::time::Duration::from_millis(250);
        let result: Result<Response<crate::server::Body>> =
            links::serving::lookup_until(release, async {
                let url = links::urls::PublicLinkUrl::parse(&format!("{}{path}", self.origin))
                    .map_err(|_| Error::from(Outcome::NotFound))?;
                let binding = self
                    .links
                    .read()
                    .await
                    .get(&url.id())
                    .cloned()
                    .ok_or(Outcome::NotFound)?;
                if headers.get_all(http::header::AUTHORIZATION).iter().count() > 1 {
                    return Err(Outcome::NotFound.into());
                }
                let request = ServeRequest {
                    link: url.id(),
                    method: if method == Method::POST {
                        LinkMethod::Post
                    } else {
                        LinkMethod::Get
                    },
                    authorization: headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|h| h.to_str().ok()),
                    gateway: None,
                    ip,
                };
                // Without the link's credential nobody has a body read, or learns more than how to use
                // a link that is there.
                let instructs = binding.store.instructs(request.method);
                if !instructs {
                    binding
                        .store
                        .authenticate(&request)
                        .map_err(|e| Error::from(e.outcome()))?;
                }
                if let Some(assistant) = &binding.assistant {
                    let permitted = match self.auth.classification(assistant.clone()).await {
                        Ok(record) => record.permits_delegate(self.clock.now()),
                        Err(_) if instructs => false,
                        Err(error) => return Err(error),
                    };
                    if !permitted {
                        return Err(Outcome::NotFound.into());
                    }
                }
                if method == Method::POST && binding.declaration.verb == LinkVerb::Post {
                    // The reader proved the credential. Body streaming and the
                    // broker's decision have their own retry and timeout semantics.
                    links::serving::begin_effect();
                    return self.deposit(&binding, request, headers, body).await;
                }
                let d = binding.declaration.clone();
                let answer = binding
                    .store
                    .serve(
                        request,
                        async {
                            self.endpoint.link_facts(d.clone()).await.map_err(|e| {
                                links::Error::new(e.outcome(), "current gateway facts")
                            })
                        },
                        || async {
                            let recipient =
                                self.disclosure(&binding.services).await.map_err(|e| {
                                    links::Error::new(e.outcome(), "gateway recipients")
                                })?;
                            self.endpoint
                                .prepare_l3_read(d.clone(), random_request(), recipient)
                                .await
                                .map_err(|e| {
                                    links::Error::new(e.outcome(), "gateway disclosure refused")
                                })
                        },
                        self.clock.as_ref(),
                        &self.pool,
                        |request| async {
                            self.broker.gateway_read(request).await.map_err(|e| {
                                links::Error::new(e.outcome(), "broker gateway permit")
                            })
                        },
                    )
                    .await
                    .map_err(|e| Error::from(e.outcome()))?;
                let mut response = crate::server::response(
                    answer.status().as_u16(),
                    "text/plain; charset=utf-8",
                    answer.body().to_vec(),
                );
                if !instructs && answer.status().is_success() {
                    response.headers_mut().insert(
                        "ratatoskr-skipped-messages",
                        http::HeaderValue::from(d.skipped.len() as u64),
                    );
                }
                let name = rtk_sdk::services::net::fetch::LINK_GUIDE;
                if let Some(guide) = answer.headers().get(name) {
                    response.headers_mut().insert(name, guide.clone());
                }
                Ok(response)
            })
            .await
            .unwrap_or_else(|| Err(Outcome::NotFound.into()));
        tokio::time::sleep_until(release).await;
        match result {
            Err(error)
                if matches!(
                    error.outcome,
                    Outcome::PolicyDenied
                        | Outcome::NotFound
                        | Outcome::NotVisible
                        | Outcome::TargetBurned
                        | Outcome::DeclinedByRecipientPolicy
                ) =>
            {
                Ok(crate::server::response(
                    404,
                    "text/plain",
                    b"Not found.\n".to_vec(),
                ))
            }
            other => other,
        }
    }

    /// An R1 deposit in a drop box (§13.5) by somebody who showed its credential: the body is the
    /// content, in the clear to this gateway, which seals it to the box's receiver. The answer comes
    /// once the receiver took it, or says what is known and how to ask again.
    async fn deposit(
        &self,
        binding: &InstalledLink,
        request: ServeRequest<'_>,
        headers: &HeaderMap,
        body: Incoming,
    ) -> Result<Response<crate::server::Body>> {
        let key = match headers.get("idempotency-key") {
            Some(key) => match key.to_str() {
                Ok(key) if !key.is_empty() && key.len() <= 256 => key.to_owned(),
                _ => return Ok(told(400, "malformed", None)),
            },
            // Named in every answer that leaves something open, so that asking again is safe.
            None => random_request().to_string(),
        };
        let content = match crate::server::read_at_most(body, MAX_CONTENT).await {
            Ok(content) if content.is_empty() => return Ok(told(400, "empty", None)),
            Ok(content) => content,
            Err(error) if error.outcome == Outcome::TimedOut => {
                return Ok(told(408, "incomplete", Some(&key)));
            }
            Err(_) => return Ok(told(413, "too-large", None)),
        };
        let id = request_id(&key, request.authorization, &content)?;
        let posted = binding
            .store
            .deposit(
                request,
                id,
                Zeroizing::new(content.to_vec()),
                async {
                    self.endpoint
                        .link_facts(binding.declaration.clone())
                        .await
                        .map_err(|e| links::Error::new(e.outcome(), "current gateway facts"))
                },
                self.clock.as_ref(),
                &self.pool,
                |claim, deposit| async {
                    self.broker
                        .gateway_post(claim, deposit)
                        .await
                        .map_err(|e| links::Error::new(e.outcome(), "broker gateway deposit"))
                },
            )
            .await;
        match posted {
            Ok(redemption) => Ok(json(
                200,
                serde_json::json!({"status": "accepted", "redemption": redemption}),
            )),
            Err(error) => not_taken(error.outcome(), &key),
        }
    }
}

/// What a poster with the credential is told of a deposit that was not taken for `outcome`.
fn not_taken(outcome: Outcome, key: &str) -> Result<Response<crate::server::Body>> {
    match outcome {
        // A verdict on the deposit or its box: nothing was or will be left there.
        Outcome::NotFound
        | Outcome::NotVisible
        | Outcome::PolicyDenied
        | Outcome::Malformed
        | Outcome::SignatureInvalid => Err(Outcome::NotFound.into()),
        Outcome::OutcomeUnknown { .. } => Ok(told(202, "pending", Some(key))),
        // Nothing was queued.
        _ => {
            let mut answer = told(503, "busy", Some(key));
            answer.headers_mut().insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_static("5"),
            );
            Ok(answer)
        }
    }
}

/// The most content of one deposit: its ciphertext has to fit one broker frame.
pub(crate) const MAX_CONTENT: usize = 690 * 1024;

/// What a poster is told when its deposit was not taken yet. With `key`, the same request may be
/// made again without leaving anything twice.
fn told(status: u16, what: &str, key: Option<&str>) -> Response<crate::server::Body> {
    let mut answer = serde_json::json!({"status": what});
    if let Some(key) = key {
        answer["idempotency_key"] = key.into();
        answer["retry"] =
            "Send the same body again with this value in the Idempotency-Key header. Without it, \
             the content may be left twice."
                .into();
    }
    json(status, answer)
}

fn json(status: u16, body: serde_json::Value) -> Response<crate::server::Body> {
    crate::server::response(status, "application/json", body.to_string().into_bytes())
}

/// The deposit a request names: the same key and content under the same credential are the same
/// deposit.
fn request_id(key: &str, authorization: Option<&str>, body: &[u8]) -> Result<RequestId> {
    let credential = authorization.ok_or(Outcome::NotFound)?;
    let mut named = crypto::sha256(key.as_bytes()).to_vec();
    named.extend_from_slice(&crypto::sha256(body));
    let mut id = [0; 16];
    id.copy_from_slice(&crypto::hmac_sha256(credential.as_bytes(), &named)[..16]);
    Ok(RequestId::from_bytes(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_poster_is_told_not_found_only_on_a_verdict() {
        let status = |outcome| not_taken(outcome, "key").map(|answer| answer.status().as_u16());
        for verdict in [Outcome::NotFound, Outcome::PolicyDenied, Outcome::Malformed] {
            assert_eq!(status(verdict).unwrap_err().outcome, Outcome::NotFound);
        }
        for fault in [
            Outcome::Overloaded,
            Outcome::JournalUnavailable,
            Outcome::PolicyInputStale,
        ] {
            assert_eq!(status(fault).unwrap(), 503);
        }
        assert_eq!(
            status(Outcome::OutcomeUnknown { reason: None }).unwrap(),
            202
        );
    }

    #[test]
    fn a_second_try_is_the_same_deposit_only_with_the_same_key_content_and_credential() {
        let id = |key, credential, body: &[u8]| request_id(key, Some(credential), body).unwrap();
        let first = id("a", "Bearer x", b"content");
        assert_eq!(id("a", "Bearer x", b"content"), first);
        assert_ne!(id("b", "Bearer x", b"content"), first);
        assert_ne!(id("a", "Bearer y", b"content"), first);
        assert_ne!(id("a", "Bearer x", b"other"), first);
    }
}
