//! Operator commands for the separate identity authority (PRD §4.2, §4.7, §20.1).
use crate::{
    Error, Result,
    ops::domain,
    org_root::{confirmed, print},
    roles::{AuthorityRequest, AuthorityResponse},
    secret_confirmation::DeviceInput,
};
use rtk_crypto::{KeyClass, KeyStore, SigningKey};
use rtk_proto::RevocationTarget;
use rtk_types::{DeviceId, Outcome, PrincipalId};
use std::path::Path;

const OPERATOR: &str = "org-operator";

/// Print only the public key to take to the offline root.
pub fn create(directory: &Path) -> Result<()> {
    let key = crate::org_root::made(directory, OPERATOR, KeyClass::Controller)?;
    print(&serde_json::json!({"key": key.verifying_key()}))
}

fn operator(state: &Path, directory: &Path) -> Result<(rtk_types::OrgId, SigningKey)> {
    let config = crate::roles::authority_provisioning(state)?
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "authority service"))?;
    let signer = crate::custody::key_store(directory)?
        .signing_key(OPERATOR)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "operator key"))?;
    if !config
        .organization
        .statement
        .operators
        .contains(&signer.verifying_key())
    {
        return Err(Error::denied("organization operator"));
    }
    Ok((config.organization.statement.org, signer))
}

async fn call(
    state: &Path,
    request: AuthorityRequest,
) -> Result<(AuthorityResponse, Option<crate::roles::AuthoritySecret>)> {
    let token = crate::api::shared_token(state).ok_or_else(|| {
        Error::refused(
            Outcome::TargetUnavailable,
            "run the authority daemon with --share-token",
        )
    })?;
    crate::roles::call_local_authority(
        &state.join("api/rtkd.sock"),
        rtk_ipc::current_user_id(),
        &token,
        &request,
        None,
    )
    .await
    .map_err(domain)
}

/// Confirm the exact scope before signing the journal-first revocation.
pub async fn revoke(
    state: &Path,
    directory: &Path,
    principal: PrincipalId,
    device: Option<DeviceId>,
) -> Result<()> {
    let (org, signer) = operator(state, directory)?;
    let (target, who) = match device {
        Some(device) => (
            RevocationTarget::Device { principal, device },
            format!("device {device} of {principal}"),
        ),
        None => (
            RevocationTarget::Principal(principal),
            format!("every device of {principal}"),
        ),
    };
    confirmed(&mut DeviceInput::stdin(), format!("Revoke {who} in organization {org}. Sessions end and members remove the affected devices from their spaces. This is permanent.")).await?;
    let mut id = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut id);
    id[0] &= 0x7f;
    let action = rtk_authority::Revoke {
        id: rtk_proto::RevocationId::from_bytes(id),
        target,
        compromised_since: None,
    };
    let command = crate::identity_authority::command(
        org,
        &signer,
        action,
        rtk_env::Clock::now(&rtk_env::SystemClock),
    )?;
    let (AuthorityResponse::Revoked(event), None) =
        call(state, AuthorityRequest::Revoke(command)).await?
    else {
        return Err(Error::malformed("authority revocation reply"));
    };
    print(&serde_json::json!({"revoked": event}))
}
