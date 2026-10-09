use super::*;

pub async fn dispatch(
    operation: OperationId,
    _request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let (_space, info) = endpoint.ensure_solo().await?;
    let mut proposal_input = b"rtkd.recovery-proposal".to_vec();
    proposal_input.extend_from_slice(endpoint.principal().as_bytes());
    let proposal = rtk_types::ProposalId::from_bytes(
        rtk_crypto::sha256(&proposal_input)[..16]
            .try_into()
            .map_err(|_| Error::malformed("recovery proposal"))?,
    );
    crate::api::completed(
        operation,
        rtk_api::dto::UpResult {
            principal: endpoint.principal(),
            device: endpoint.device(),
            solo: super::space_view(&info),
            embedded_broker: context.embedded_broker,
            recovery_proposal: proposal,
            classes: context.classes.clone(),
        },
    )
}
