//! An org's root as this endpoint trusts it (PRD §18.6). A statement proves itself against the
//! pinned root and its signers, and the people who signed it confirmed it where they hold those
//! keys ([`crate::org_root`]), so applying one asks nobody again.
use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    let org = match request {
        Request::OrgRootGet(input) => match input.org {
            Some(org) => org,
            None => {
                endpoint
                    .identity()
                    .await
                    .map_err(domain)?
                    .credential
                    .statement
                    .org
            }
        },
        Request::OrgRootApply(input) => {
            let statement = input
                .statement
                .decode()
                .map_err(|_| Error::malformed("org root statement"))?;
            let org = statement.org();
            endpoint
                .publish_org_root(&*runtime.sequencer().await?, statement)
                .await
                .map_err(domain)?;
            org
        }
        _ => return Err(Error::malformed("org root operation mismatch")),
    };
    let root = endpoint.org_root(org).await.map_err(domain)?;
    let hex = |key: &rtk_crypto::VerifyingKey| data_encoding::HEXLOWER.encode(&key.to_bytes());
    crate::api::completed(
        operation,
        rtk_api::dto::OrgRootView {
            org,
            root: hex(&root.key()),
            generation: root.generation(),
            compromised_since: root.compromised_since(),
            signers: root
                .signers()
                .map(|signers| signers.keys.iter().map(hex).collect())
                .unwrap_or_default(),
            signer_threshold: root.signers().map_or(0, |signers| signers.threshold),
        },
    )
}
