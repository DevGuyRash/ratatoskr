//! Fetch signed broker operator declarations for live labels (PRD §3.5 input 3 and §3.8).
use crate::{Result, endpoint::EndpointRuntime, ops::domain};
use rtk_types::SpaceId;
use std::{future::Future, sync::Arc};

/// Wait for the next PRD §7.10 / §25 C1 retirement pass while observing operator facts (§3.8).
/// Observation never extends the fixed deadline; an unfinished read is dropped at the tick.
/// The caller runs durable retirement outside this cancellable observation phase.
pub async fn wait_for_label_maintenance_tick<S: Future>(
    observation: impl Future<Output = ()>,
    deadline: tokio::time::Instant,
    shutdown: S,
) -> Option<S::Output> {
    let tick = tokio::time::sleep_until(deadline);
    tokio::pin!(observation, tick, shutdown);
    tokio::select! {
        biased;
        result = &mut shutdown => Some(result),
        _ = &mut tick => None,
        _ = &mut observation => {
            tokio::select! {
                biased;
                result = shutdown => Some(result),
                _ = tick => None,
            }
        }
    }
}

impl EndpointRuntime {
    pub async fn refresh_operator_labels(&self, space: SpaceId) -> Result<()> {
        self.endpoint().space_info(space).await.map_err(domain)?;
        self.refresh_broker_operator_labels().await
    }
    /// Monitor the attached broker once per pass, rather than fetching once per space.
    /// The SDK projects the authenticated observation into every space's history (§3.8).
    pub async fn refresh_broker_operator_labels(&self) -> Result<()> {
        let (origin, certificate, addresses) = self.broker_http_parameters().await?;
        let mut url =
            url::Url::parse(&origin).map_err(|_| crate::Error::malformed("broker origin"))?;
        url.set_path("/v1/operator-statement");
        let settings = self
            .endpoint()
            .operational_defaults()
            .await
            .map_err(domain)?;
        let destination =
            rtk_net::Destination::parse_with_defaults(url.as_str(), &settings).map_err(domain)?;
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
                rtk_net::Limits::webhook_with_defaults(&settings).map_err(domain)?,
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(|error| {
                // This is an observation GET, not an effect. A bounded read failure has a
                // known cause even after request bytes were written (§3.9, §25 C1).
                if error.kind == rtk_net::ErrorKind::ResponseTooLarge {
                    crate::Error::refused(
                        rtk_types::Outcome::BoundViolated {
                            parameter: rtk_types::Param::ResponseBodyReadMax,
                        },
                        "operator statement response limit",
                    )
                } else {
                    domain(error)
                }
            })?;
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
            .record_broker_operator_statement(signed, None, None)
            .await
            .map_err(domain)
    }
}
