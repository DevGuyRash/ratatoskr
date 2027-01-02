//! This endpoint's custodian key (PRD §4.5, §7.4): reading it, and rotating it to end every
//! envelope sealed to it so far.
use super::*;
use rtk_env::log::{Step, note};

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian"))?;
    let hex = |key: &rtk_crypto::X25519Public| data_encoding::HEXLOWER.encode(&key.to_bytes());
    let mut info = custodian.describe().await?;
    match request {
        Request::CustodianGet(_) => {}
        Request::CustodianRotate(input) => {
            context.require_secret_owner().await?;
            let present = hex(&info.identity.custodian_key);
            let replace = input.replace.unwrap_or_else(|| present.clone());
            if replace == present {
                let _exclusive = crate::secret_state::ROTATION.write().await;
                let current = custodian.describe().await?;
                if current.identity.custodian_key != info.identity.custodian_key {
                    return Err(Error::refused(
                        Outcome::CasConflict,
                        "custodian key changed during rotation",
                    ));
                }
                let mut directories = context.agents.rotation_directories().await?;
                directories.push((runtime.principal(), context.state_dir.clone()));
                let mut unopened = Vec::new();
                let mut bytes = 0;
                for (principal, state) in directories {
                    crate::secret_state::unopened(
                        &state,
                        info.identity.custodian_key,
                        &mut unopened,
                        &mut bytes,
                    )
                    .map_err(|error| Error::Explained {
                        outcome: error.outcome(),
                        reason: format!(
                            "Cannot collect sealed secrets for {principal}: {}",
                            error.reason().unwrap_or("unreadable agent state")
                        ),
                    })?;
                }
                custodian.provision(&runtime).await?;
                info = custodian.rotate(&runtime, unopened).await?;
            } else if !info.identity.earlier.iter().any(|key| hex(key) == replace) {
                return Err(Error::refused(
                    Outcome::NotFound,
                    "this custodian never had the key to replace",
                ));
            }
            // Others seal to what KT carries: until it carries the new key, what they seal is
            // refused here and has to be sent again.
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows,
                feature = "remote-custodian"
            ))]
            if runtime.separated_custodian().is_some()
                && let Err(error) = crate::identity::maintain(&runtime).await
            {
                note!(
                    Warn,
                    Step::Custodian,
                    "the new custodian key waits for the next publication",
                    outcome = error.outcome()
                );
            }
        }
        _ => return Err(Error::malformed("custodian operation mismatch")),
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows,
        feature = "remote-custodian"
    ))]
    let published = runtime
        .separated_custodian()
        .map(|custodian| custodian.carries(&info));
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows,
        feature = "remote-custodian"
    )))]
    let published = None;
    crate::api::completed(
        operation,
        rtk_api::dto::CustodianKeyView {
            key: hex(&info.identity.custodian_key),
            statement_key: data_encoding::HEXLOWER.encode(&info.identity.statement_key.to_bytes()),
            earlier: info.identity.earlier.iter().map(hex).collect(),
            published,
        },
    )
}
