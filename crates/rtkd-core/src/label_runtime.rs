//! Fetch signed broker operator declarations for live labels (PRD §3.5 input 3 and §3.8).
use crate::{Result, endpoint::EndpointRuntime, ops::domain};
use rtk_types::SpaceId;
use std::sync::Arc;
impl EndpointRuntime {
    pub async fn refresh_operator_labels(&self, space: SpaceId) -> Result<()> {
        let (origin, certificate, addresses) = self.broker_http_parameters().await?;
        let mut url =
            url::Url::parse(&origin).map_err(|_| crate::Error::malformed("broker origin"))?;
        url.set_path("/v1/operator-statement");
        let destination = rtk_net::Destination::parse(url.as_str()).map_err(domain)?;
        let mut policy = rtk_net::NetworkPolicy::default();
        policy.allowed_ports.clear();
        policy
            .allowed_ports
            .insert((rtk_net::Protocol::Https, destination.port()));
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin: destination.origin().clone(),
                addresses: addresses.into_iter().collect(),
            });
        let tls = rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Private(vec![certificate.into()]),
            None,
            None,
            Arc::new(rtk_env::SystemClock),
        )
        .map_err(domain)?;
        let network = rtk_net::Network::new(
            policy,
            Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
            tls,
        );
        let response = network
            .send(
                rtk_net::HttpRequest::new(
                    http::Method::GET,
                    destination,
                    zeroize::Zeroizing::new(Vec::new()),
                ),
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(domain)?;
        if !response.status.is_success() {
            return Err(crate::Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "operator statement",
            ));
        }
        let signed: rtk_kt::SignedOperatorStatement =
            rtk_codec::from_slice(&response.body).map_err(domain)?;
        // This daemon has no configured witnessed release-log trust for this HTTP read. The
        // SDK flags this signature-authenticated record as unlogged instead of claiming inclusion.
        self.endpoint()
            .record_operator_statement(space, signed, None, None)
            .await
            .map_err(domain)
    }
}
