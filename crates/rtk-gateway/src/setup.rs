//! Bringing a gateway into service (PRD §4.2, §17.4, B2): its operator records the declaration,
//! and the gateway enrolls as a principal of its own with a ticket of its organization that names
//! the same operator. Its device and controller keys are made here and never leave.
use crate::{
    Declaration, Error, Result, declaration,
    launch::GatewayConfig,
    session::{Trust, signing_key},
};
use rtk_sdk::services::{
    api::dto::Rce,
    crypto::{self, ComputePool, KeyClass, KeyStore, VerifyingKey},
    env::{Clock, SystemClock},
    identity::LinkApproval,
    proto::{ControllerSet, KeyMaterial, Signed},
    types::{HasOutcome, KeyCustody, OperatingParty, Outcome},
};
use rtk_sdk::{Endpoint, TicketHandoff, TicketPresented};
use std::{path::Path, sync::Arc};

/// The key the operator's declaration is signed with; it is also the working controller of the
/// gateway's principal, so the same operator stands behind both.
const CONTROLLER: &str = "gateway-controller";
const RECOVERY_CONTROLLER: &str = "gateway-recovery-controller";
const DECLARATION: &str = "declaration.json";

/// One process's hold on a gateway's state: its keys, trust and endpoint.
pub(crate) struct Installation {
    pub trust: Trust,
    pub keys: Arc<dyn KeyStore>,
    pub endpoint: Endpoint,
    pub pool: Arc<ComputePool>,
    pub clock: Arc<dyn Clock>,
    /// Released when the process that opened the state ends, however it ends.
    _lock: std::fs::File,
}

impl Installation {
    pub async fn open(config: &GatewayConfig) -> Result<Self> {
        crate::custodian::secure_dir(&config.state)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(config.state.join("gateway.lock"))
            .map_err(|_| Error::new(Outcome::Failed, "gateway state directory"))?;
        lock.try_lock()
            .map_err(|_| Error::new(Outcome::CasConflict, "this gateway is already running"))?;
        let trust = Trust::load(&config.connection)?;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let pool = Arc::new(ComputePool::new(
            2.try_into().map_err(|_| Error::from(Outcome::Malformed))?,
            128.try_into()
                .map_err(|_| Error::from(Outcome::Malformed))?,
        )?);
        let path = config.state.join("endpoint-keys");
        crate::custodian::secure_dir(&path)?;
        let keys: Arc<dyn KeyStore> = Arc::new(
            pool.submit(move || crypto::FileKeyStore::open_device(&path.join("keys")))?
                .await?
                .map_err(|error| {
                    use rtk_sdk::services::env::log::{Step, note};
                    note!(
                        Error,
                        Step::Gateway,
                        "the gateway could not open its own keys in endpoint-keys",
                        outcome = error.outcome()
                    );
                    Error::new(
                        error.outcome(),
                        format!("opening the gateway's own keys in `endpoint-keys`: {error}"),
                    )
                })?,
        );
        let endpoint = trust
            .endpoint(&config.state, keys.clone(), pool.clone(), clock.clone())
            .await?;
        Ok(Self {
            trust,
            keys,
            endpoint,
            pool,
            clock,
            _lock: lock,
        })
    }

    /// The mediated endpoint is X1. A delegate's external tools remain unmediated.
    pub(crate) async fn state_gate(&self, client: &rtk_sdk::BrokerClient) -> Result<()> {
        let mut keys = Vec::new();
        for name in [CONTROLLER, RECOVERY_CONTROLLER] {
            keys.extend(
                self.keys
                    .signing_key(name)
                    .map_err(|e| Error::from(e.outcome()))?,
            );
        }
        let principal = self
            .endpoint
            .identity()
            .await?
            .certificate
            .statement
            .principal;
        self.endpoint
            .state_standing(
                client,
                rtk_sdk::services::custodian::host_mark(principal),
                Some(rtk_sdk::services::identity::DeviceClasses {
                    device: self.endpoint.device(),
                    enforcement: rtk_sdk::services::types::EnforcementClass::X1,
                    unmediated_paths: [rtk_sdk::GATEWAY_UNMEDIATED_PATH.to_owned()].into(),
                    wake_tier: rtk_sdk::services::types::WakeTier::E,
                }),
                keys,
            )
            .await?;
        Ok(())
    }

    fn operator_key(&self) -> Result<VerifyingKey> {
        Ok(signing_key(self.keys.as_ref(), CONTROLLER, KeyClass::Controller)?.verifying_key())
    }

    /// The declaration the operator recorded for this device.
    pub fn declaration(&self, config: &GatewayConfig) -> Result<Declaration> {
        let recorded = recorded(&config.state)?;
        Declaration::verify(
            recorded.as_ref(),
            &self.operator_key()?,
            self.endpoint.device(),
            self.clock.now(),
        )
    }
}

fn recorded(state: &Path) -> Result<Option<Signed<Declaration>>> {
    match std::fs::read(state.join(DECLARATION)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| Error::new(Outcome::Malformed, "recorded declaration")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::new(Outcome::Failed, "recorded declaration")),
    }
}

/// Whether anybody recorded a declaration, for a refusal that comes before anything is opened.
pub(crate) fn declared(state: &Path) -> Result<()> {
    recorded(state)?.map(drop).ok_or_else(declaration::missing)
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let failed = |_| Error::new(Outcome::Failed, "gateway state directory");
    let pending = path.with_extension("new");
    let _ = std::fs::remove_file(&pending);
    let mut file = crypto::private_fs::create(&pending).map_err(failed)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(failed)?;
    drop(file);
    std::fs::rename(&pending, path).map_err(failed)
}

/// Record who operates this gateway and on whose infrastructure. The operator is part of the
/// gateway's certificate, so it is fixed once the gateway is enrolled; the infrastructure may
/// change, and members learn the change when the gateway next runs.
pub async fn declare(
    config: &GatewayConfig,
    operator: &str,
    infrastructure: &str,
) -> Result<serde_json::Value> {
    let party = |name: &str, what| {
        name.parse::<OperatingParty>()
            .map_err(|_| Error::new(Outcome::Malformed, what))
    };
    let operator = party(operator, "operator name")?;
    let infrastructure = party(infrastructure, "infrastructure name")?;
    let installation = Installation::open(config).await?;
    if let Ok(identity) = installation.endpoint.identity().await
        && identity.certificate.statement.key_custody != KeyCustody::OperatedBy(operator.clone())
    {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "this gateway is enrolled under another operator",
        ));
    }
    let declaration = Declaration {
        device: installation.endpoint.device(),
        operator,
        infrastructure,
        at: installation.clock.now(),
    };
    let key = signing_key(installation.keys.as_ref(), CONTROLLER, KeyClass::Controller)?;
    let signed = Signed::sign(declaration.clone(), &key)
        .map_err(|_| Error::new(Outcome::Failed, "operator declaration signature"))?;
    let bytes = serde_json::to_vec(&signed).map_err(|_| Error::from(Outcome::Malformed))?;
    write(&config.state.join(DECLARATION), &bytes)?;
    Ok(serde_json::json!({
        "device": declaration.device,
        "operator": declaration.operator,
        "infrastructure": declaration.infrastructure,
        "connection_fingerprint": installation.trust.fingerprint()?,
    }))
}

/// Present the organization's ticket with this gateway's keys; returns the claim to carry back
/// to whoever issued it. The ticket must name the declared operator: the certificate tells every
/// member who holds these keys.
pub async fn present(config: &GatewayConfig, handoff: &str) -> Result<serde_json::Value> {
    let TicketHandoff { ticket, bearer } = TicketHandoff::parse(handoff)
        .map_err(|_| Error::new(Outcome::Malformed, "enrollment ticket"))?;
    let installation = Installation::open(config).await?;
    let declaration = installation.declaration(config)?;
    if ticket.custody != KeyCustody::OperatedBy(declaration.operator) {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "the ticket does not name the declared operator",
        ));
    }
    let controller = |name| -> Result<KeyMaterial> {
        Ok(KeyMaterial::Ed25519(
            signing_key(installation.keys.as_ref(), name, KeyClass::Controller)?.verifying_key(),
        ))
    };
    let controllers = ControllerSet::new(
        1,
        vec![controller(CONTROLLER)?, controller(RECOVERY_CONTROLLER)?],
        1,
        2,
    )
    .map_err(|_| Error::new(Outcome::Failed, "controller keys"))?;
    let TicketPresented::Presentation(presentation) = installation
        .endpoint
        .present_enrollment_ticket(ticket, controllers, None, None, None)
        .await
        .map_err(|e| Error::new(e.outcome(), "enrollment ticket"))?
    else {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "the ticket is for a human's device",
        ));
    };
    let claim =
        Rce::new(&bearer.claim(*presentation)?).map_err(|_| Error::from(Outcome::Malformed))?;
    Ok(serde_json::json!({ "claim": claim }))
}

/// Install the identity the organization certified for this gateway's claim. `approval` is the
/// approval itself or the whole reply of the `rtk enroll` that redeemed the claim.
pub async fn install(config: &GatewayConfig, approval: &str) -> Result<serde_json::Value> {
    let malformed = || Error::new(Outcome::Malformed, "enrollment approval");
    let text = approval.trim();
    let value: serde_json::Value = if text.starts_with(['{', '"']) {
        serde_json::from_str(text).map_err(|_| malformed())?
    } else {
        serde_json::Value::String(text.to_owned())
    };
    let value = value
        .pointer("/reply/result/approval")
        .or_else(|| value.get("approval"))
        .unwrap_or(&value)
        .clone();
    let approval: Rce<LinkApproval> = serde_json::from_value(value).map_err(|_| malformed())?;
    let approval = approval.decode().map_err(|_| malformed())?;
    let installation = Installation::open(config).await?;
    let declaration = installation.declaration(config)?;
    if approval.certificate.statement.key_custody
        != KeyCustody::OperatedBy(declaration.operator.clone())
    {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "the approval names another operator",
        ));
    }
    let identity =
        installation
            .endpoint
            .install_link(approval)
            .await
            .map_err(|error| match error {
                rtk_sdk::SdkError::ClocksApart => error.into(),
                _ => Error::new(error.outcome(), "enrollment approval"),
            })?;
    Ok(serde_json::json!({
        "principal": identity.certificate.statement.principal,
        "device": declaration.device,
        "operator": declaration.operator,
    }))
}
