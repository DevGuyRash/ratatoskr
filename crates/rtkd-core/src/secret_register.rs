//! Daemon gate transport for the shared §7.11 spend register.
use crate::{Result, ops::domain};
use rtk_sdk::secret_driver::register;
pub(crate) use rtk_sdk::secret_driver::register::ROUNDS;
use rtk_types::{Seq, SpaceId};

pub(crate) async fn publish(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    space: SpaceId,
    proposal: &rtk_proto::Signed<rtk_secrets::sealed_register::SpendProposal>,
) -> Result<Seq> {
    register::publish(endpoint, client, space, proposal)
        .await
        .map_err(domain)
}

pub(crate) async fn page(
    endpoint: &rtk_sdk::Endpoint,
    space: SpaceId,
    after: Seq,
    terminal: Seq,
) -> Result<Vec<rtk_custodian::protocol::ReserveProofItem>> {
    register::page(endpoint, space, after, terminal)
        .await
        .map_err(domain)
}

#[cfg(any(feature = "notify", all(target_os = "linux", feature = "egress-proxy")))]
pub(crate) async fn win(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    gate: &impl crate::bound_use::UseGate,
    space: SpaceId,
    passport: &rtk_proto::Signed<rtk_proto::UseRequest>,
) -> Result<()> {
    struct Transport<'a, G>(&'a G);
    impl<G: crate::bound_use::UseGate> rtk_sdk::secret_driver::Gate for Transport<'_, G> {
        async fn ask(
            &self,
            call: rtk_custodian::protocol::GateCall,
        ) -> rtk_sdk::Result<rtk_custodian::protocol::GateAnswer> {
            use rtk_types::HasOutcome;
            self.0
                .ask(call)
                .await
                .map_err(|error| error.outcome().into())
        }
    }
    register::win(endpoint, client, &Transport(gate), space, passport)
        .await
        .map_err(domain)
}
