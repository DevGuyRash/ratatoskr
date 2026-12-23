//! L3 generated-header-credential path. No web-session or chosen-password substitute exists.
use crate::{Error, Gateway, Result, classification::Assistant};
use http::{HeaderMap, Method, Response};
use rtk_sdk::services::{
    links::{
        self,
        gateway::GatewayStore,
        machine::{Declaration, IpClass, NewLink},
        serving::{Method as LinkMethod, ServeRequest},
    },
    store::EndpointStore,
    types::{HasOutcome, LinkId, Outcome},
};
use rtk_sdk::{DelegateContext, DelegatedEndpoint};
use std::sync::Arc;
pub(crate) struct InstalledLink {
    store: GatewayStore,
    declaration: Declaration,
    delegated: DelegatedEndpoint,
    assistant: Option<Assistant>,
    services: Vec<crate::DelegateService>,
}
impl Gateway {
    /// Trusted creation/import path. NewLink can only come from rtk-links' validated,
    /// ledgered creation proof. The generated credential is handed separately to its reader.
    pub async fn install_link(
        &self,
        link: NewLink,
        context: DelegateContext,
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
                delegated: self.endpoint.delegate(context),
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
    ) -> Result<Response<crate::server::Body>> {
        let release = tokio::time::Instant::now() + std::time::Duration::from_millis(25);
        let result: Result<Response<crate::server::Body>> = async {
            self.custodian.conformance().await?;
            let url = links::urls::PublicLinkUrl::parse(&format!("{}{path}", self.origin))
                .map_err(|_| Error::from(Outcome::NotFound))?;
            let binding = self
                .links
                .read()
                .await
                .get(&url.id())
                .cloned()
                .ok_or(Outcome::NotFound)?;
            if let Some(assistant) = &binding.assistant
                && !self
                    .auth
                    .classification(assistant.clone())
                    .await?
                    .permits_delegate(self.clock.now())
            {
                return Err(Outcome::NotFound.into());
            }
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
                ip: IpClass::Public,
            };
            let d = binding.declaration.clone();
            let recipient = self.disclosure(&binding.services).await?;
            let answer =
                binding
                    .store
                    .serve(
                        request,
                        async {
                            binding.delegated.link_facts(d.clone()).await.map_err(|e| {
                                links::Error::new(e.outcome(), "current gateway facts")
                            })
                        },
                        || async {
                            binding
                                .delegated
                                .prepare_l3_read(d.clone(), recipient)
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
            Ok(crate::server::response(
                answer.status().as_u16(),
                "text/plain; charset=utf-8",
                answer.body().to_vec(),
            ))
        }
        .await;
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
}
