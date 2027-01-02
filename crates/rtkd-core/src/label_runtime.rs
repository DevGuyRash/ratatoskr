//! Fetch signed broker operator declarations for live labels (PRD §3.5 input 3 and §3.8).
use crate::{Result, endpoint::EndpointRuntime, ops::domain};
use rtk_env::log::{Step, note};
use rtk_types::{HasOutcome, SpaceId};
use std::future::Future;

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
        let route = self.refresh_forwarders(space).await;
        if self
            .endpoint()
            .uses_space_session(space)
            .await
            .map_err(domain)?
        {
            self.observe_operator(Some(space)).await?;
        } else {
            self.refresh_broker_operator_labels().await?;
        }
        route
    }
    /// The server that sequences the space knows who forwarded for it.
    pub(crate) async fn refresh_forwarders(&self, space: SpaceId) -> Result<()> {
        let client = self.sequencer_for(space).await?;
        self.endpoint()
            .refresh_forwarders(&client, space)
            .await
            .map_err(domain)
    }
    /// Monitor the broker at the provisioned address once per pass. A
    /// replacement's signed observation applies only to its appointed space (§3.8).
    pub async fn refresh_broker_operator_labels(&self) -> Result<()> {
        for space in self.endpoint().succession_routes().await.map_err(domain)? {
            if self
                .endpoint()
                .pair_service(space)
                .await
                .map_err(domain)?
                .is_some()
            {
                if let Err(error) = self.observe_operator(Some(space)).await {
                    note!(
                        Debug,
                        Step::Broker,
                        "pair statement unavailable",
                        space,
                        outcome = error.outcome()
                    );
                }
                continue;
            }
            if self
                .endpoint()
                .uses_space_session(space)
                .await
                .map_err(domain)?
            {
                // The replacement now occupies this provisioned address. Its
                // statement can only describe this conversation.
                return self.observe_operator(Some(space)).await;
            }
        }
        self.observe_operator(None).await
    }

    async fn observe_operator(&self, successor: Option<SpaceId>) -> Result<()> {
        let (origin, network) = if let Some(space) = successor {
            self.successor_network(space).await?
        } else {
            let origin = self.broker_origin().await?;
            self.endpoint()
                .record_broker_origin(&origin)
                .await
                .map_err(domain)?;
            (origin, self.broker_network().await?)
        };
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
        match successor {
            Some(space) => {
                self.endpoint()
                    .record_successor_operator(space, signed, origin)
                    .await
            }
            None => {
                self.endpoint()
                    .record_broker_operator_statement(signed, None, None)
                    .await
            }
        }
        .map_err(domain)
    }
}
