//! PRD §5 and §25 A4: transport for the named unauthenticated reads, with a
//! disclosure before each direct request and no silent fallback from a failed relay.

use crate::{
    Destination, Error, ErrorKind, HttpRequest, HttpResponse, Limits, Network, Origin, SendProgress,
};
use rtk_env::Clock;
use std::sync::Arc;

/// Public KT quota refusals. No caller identifier crosses the relay.
pub const KT_ADDRESS_LIMIT: &[u8] = b"kt-lookup-address-limit";
pub const KT_RELAY_LIMIT: &[u8] = b"kt-lookup-relay-limit";

/// Non-consuming guidance alongside a repeatable object (PRD §13.8).
pub const LINK_GUIDE: &str = "ratatoskr-link";

pub const DIRECT_FETCH_DISCLOSURE: &str = "The host sees the fetch IP.";

/// The same for a read through a relay somebody entered by hand (§25 A4). It hides nothing that
/// anybody vouches for, and whoever reads this can tell it from a read without a relay.
pub const USER_SET_DISCLOSURE: &str = "The host sees the fetch IP. Relay: user-set. It was entered by hand and is on no signed list, so nobody vouches that it hides you.";

pub struct DirectFetchNotice {
    origin: Origin,
    text: &'static str,
}
pub struct DirectFetchPermit {
    pub(crate) origin: Origin,
}
impl DirectFetchNotice {
    pub fn new(origin: Origin) -> Self {
        Self {
            origin,
            text: DIRECT_FETCH_DISCLOSURE,
        }
    }
    #[cfg(feature = "ohttp")]
    fn through_a_relay_of_the_user(origin: Origin) -> Self {
        Self {
            origin,
            text: USER_SET_DISCLOSURE,
        }
    }
    pub fn text(&self) -> &'static str {
        self.text
    }
    /// Call only after the CLI/UI has displayed this notice, or the local API caller
    /// has acknowledged a response containing it.
    pub fn displayed(self) -> DirectFetchPermit {
        DirectFetchPermit {
            origin: self.origin,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchProtection {
    ObliviousConditional,
    UserSet,
    Direct,
}
impl FetchProtection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ObliviousConditional => {
                "enforced-conditional on the relay and the broker not colluding"
            }
            Self::UserSet => "user-set",
            Self::Direct => "direct-fetch",
        }
    }
}
pub struct FetchResponse {
    pub response: HttpResponse,
    pub protection: FetchProtection,
}

/// One fetcher's accepted route. Authenticated sessions never use this connector.
pub struct UnauthenticatedClient {
    network: Network,
    #[cfg(feature = "ohttp")]
    clock: Arc<dyn Clock>,
    #[cfg(feature = "ohttp")]
    route: Option<ObliviousRoute>,
}
#[cfg(feature = "ohttp")]
struct ObliviousRoute {
    relay: crate::oblivious::SelectedRelay,
    gateway: crate::oblivious::AcceptedGatewayConfig,
    network: Network,
    pool: Arc<rtk_crypto::ComputePool>,
}
impl UnauthenticatedClient {
    pub fn new(network: Network, clock: Arc<dyn Clock>) -> Self {
        #[cfg(not(feature = "ohttp"))]
        let _ = clock;
        Self {
            network,
            #[cfg(feature = "ohttp")]
            clock,
            #[cfg(feature = "ohttp")]
            route: None,
        }
    }
    #[cfg(feature = "ohttp")]
    pub fn with_oblivious(
        mut self,
        relay: crate::oblivious::SelectedRelay,
        gateway: crate::oblivious::AcceptedGatewayConfig,
        network: Network,
        pool: Arc<rtk_crypto::ComputePool>,
    ) -> Self {
        self.route = Some(ObliviousRoute {
            relay,
            gateway,
            network,
            pool,
        });
        self
    }
    pub async fn get(
        &self,
        destination: Destination,
        limits: Limits,
        disclose: impl FnOnce(DirectFetchNotice) -> Result<DirectFetchPermit, Error>,
    ) -> Result<FetchResponse, Error> {
        self.send(
            HttpRequest::new(
                http::Method::GET,
                destination,
                zeroize::Zeroizing::new(Vec::new()),
            ),
            limits,
            disclose,
        )
        .await
    }
    /// The disclosure callback runs before direct network I/O. Returning an error
    /// performs no direct request. Each use rechecks day, staleness and suspension.
    pub async fn send(
        &self,
        request: HttpRequest,
        limits: Limits,
        disclose: impl FnOnce(DirectFetchNotice) -> Result<DirectFetchPermit, Error>,
    ) -> Result<FetchResponse, Error> {
        check_read(&request)?;
        request.check(limits)?;
        #[cfg(feature = "ohttp")]
        if let Some(route) = &self.route {
            use crate::oblivious::RelayProtection;
            let (relay, config, network, pool) =
                (&route.relay, &route.gateway, &route.network, &route.pool);
            if relay.protection() == RelayProtection::ObliviousConditional {
                let response = network
                    .oblivious_request(
                        relay,
                        config,
                        &request,
                        self.clock.now(),
                        limits,
                        None,
                        pool,
                    )
                    .await?;
                return Ok(FetchResponse {
                    response,
                    protection: FetchProtection::ObliviousConditional,
                });
            }
            let origin = request.destination.origin().clone();
            let user_set = relay.protection() == RelayProtection::UserSet;
            let permit = disclose(if user_set {
                DirectFetchNotice::through_a_relay_of_the_user(origin)
            } else {
                DirectFetchNotice::new(origin)
            })?;
            if &permit.origin != request.destination.origin() {
                return Err(Error::new(ErrorKind::DirectFetchDisclosureRequired));
            }
            let response = network
                .oblivious_request(
                    relay,
                    config,
                    &request,
                    self.clock.now(),
                    limits,
                    Some(&permit),
                    pool,
                )
                .await?;
            return Ok(FetchResponse {
                response,
                protection: if user_set {
                    FetchProtection::UserSet
                } else {
                    FetchProtection::Direct
                },
            });
        }
        let permit = disclose(DirectFetchNotice::new(request.destination.origin().clone()))?;
        if &permit.origin != request.destination.origin() {
            return Err(Error::new(ErrorKind::DirectFetchDisclosureRequired));
        }
        let response = self
            .network
            .send(request, limits, SendProgress::default())
            .await?;
        Ok(FetchResponse {
            response,
            protection: FetchProtection::Direct,
        })
    }
}

pub(crate) fn check_read(request: &HttpRequest) -> Result<(), Error> {
    let path = request.destination.url.path();
    let get = request.method == http::Method::GET && request.body.is_empty();
    let permitted = (get
        && (path.starts_with("/l/")
            || path.starts_with("/l0/")
            || path == "/r"
            || path.starts_with("/r/")
            || path == "/v1/directory"
            || path == "/v1/kt/checkpoint"
            || path == "/v1/kt/consistency"))
        || (request.method == http::Method::POST
            && (path == "/v1/kt/lookup" && request.body.len() <= 4096
                || path.starts_with("/l/") && request.body.is_empty()));
    if !permitted || !request.headers.is_empty() {
        return Err(Error::new(ErrorKind::InvalidRequest));
    }
    Ok(())
}
