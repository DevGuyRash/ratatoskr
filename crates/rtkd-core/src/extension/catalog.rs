//! The operator's catalog of extension modules for one endpoint (PRD §16.4, §16.7).
//!
//! The operator signs modules with a key they pin here and records each module's content hash
//! separately. Nothing a request, a guest or an API caller supplies can add a module, change a
//! signer, or widen a budget.
use super::read_provision;
use crate::operator_files::{OperatorFile, Writer};
use crate::{Error, Result};
use rtk_crypto::{KeyClass, SigningKey, VerifyingKey};
use rtk_policy::{OperationDescriptor, OperationRegistry, Right};
use rtk_types::{DurationMs, EffectClass, HasOutcome, OperationalDefaults};
use rtk_wasm::{Budgets, Capability, ExtensionPackage, Manifest, Runtime, Side};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr, path::Path, sync::Arc};

pub(crate) const FILE: &str = "extensions.rce";

/// A signed module and the independent hash the operator pinned for it.
#[derive(Clone, Serialize, Deserialize)]
pub struct PinnedPackage {
    pub package: ExtensionPackage,
    pub pin: [u8; 32],
}

/// Operator-authorized exceptions to the public-address-only network policy of §17.3. Empty
/// means public addresses over public roots, with no internal destination.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct NetworkProvision {
    /// DER certificates of the private CAs that vouch for the internal destinations.
    pub ca: Vec<Vec<u8>>,
    /// Exact internal origins and the addresses each may resolve to.
    pub internal: Vec<(String, Vec<IpAddr>)>,
}

/// What an operator provisions in an endpoint's state directory.
#[derive(Clone, Serialize, Deserialize)]
pub struct EndpointProvision {
    pub signer: VerifyingKey,
    pub runtime: Runtime,
    pub budgets: Budgets,
    /// The first package of a namespace is the one installed; later ones are swap targets and
    /// must define exactly the same operations.
    pub packages: Vec<PinnedPackage>,
    pub network: NetworkProvision,
}

/// A provision whose every package verified under the signer and its pin.
pub(crate) struct Catalog {
    provision: EndpointProvision,
}
fn declares_nothing(schema: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(schema)
        .is_ok_and(|schema| schema.is_empty())
}
fn refused(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "extension catalog")
}
impl Catalog {
    pub(crate) fn load(state_dir: &Path) -> Result<Option<Arc<Self>>> {
        read_provision::<EndpointProvision>(&state_dir.join(FILE))?
            .map(|provision| Self::check(provision).map(Arc::new))
            .transpose()
    }

    fn check(provision: EndpointProvision) -> Result<Self> {
        provision.budgets.validate().map_err(refused)?;
        if provision.packages.is_empty() || provision.packages.len() > 64 {
            return Err(Error::malformed("extension catalog size"));
        }
        for pinned in &provision.packages {
            pinned
                .package
                .verify(&provision.signer, pinned.pin)
                .map_err(refused)?;
            let manifest = &pinned.package.manifest;
            if manifest.side != Side::Endpoint
                || manifest
                    .operations
                    .iter()
                    .any(|op| op.required_rights.is_empty())
            {
                return Err(Error::malformed("extension catalog package"));
            }
            // A sink whose keys do not outlast every retry and redrive is E3 (§10.2), and the
            // operation has to say so. An endpoint with longer horizons of its own checks again
            // before each effect.
            let horizons = OperationalDefaults::default();
            for op in &manifest.operations {
                if op.effective_class() == EffectClass::E2 {
                    rtk_types::defaults::check_dedup_retention(
                        op.external_retention.unwrap_or(DurationMs::ZERO),
                        horizons
                            .retry_horizon
                            .saturating_add(horizons.redrive_window),
                        horizons.signature_freshness,
                    )
                    .map_err(|outcome| {
                        Error::refused(outcome, "how long an extension's E2 system keeps its keys")
                    })?;
                }
            }
            // A swap keeps the endpoint's operation registry, which is fixed at start.
            if manifest
                .operations
                .iter()
                .any(|op| !rtk_sdk::is_arguments_schema(&op.arguments_schema))
            {
                return Err(Error::malformed("extension arguments schema"));
            }
            let first = provision.first(&manifest.namespace);
            if first.is_none_or(|first| first.package.manifest.operations != manifest.operations) {
                return Err(Error::malformed("extension catalog operations"));
            }
        }
        Ok(Self { provision })
    }

    pub(crate) fn provision(&self) -> &EndpointProvision {
        &self.provision
    }

    /// The package installed first in `namespace`.
    pub(crate) fn initial(&self, namespace: &str) -> Option<&PinnedPackage> {
        self.provision.first(namespace)
    }

    pub(crate) fn by_hash(&self, namespace: &str, hash: &[u8; 32]) -> Option<&PinnedPackage> {
        self.provision
            .packages
            .iter()
            .find(|p| p.package.manifest.namespace == namespace && &p.pin == hash)
    }

    /// Register every provisioned operation under its manifest's rights, effect class and
    /// approval requirement, so requests for it are authorized like any registry operation.
    pub(crate) fn register_operations(&self, registry: &mut OperationRegistry) -> Result<()> {
        let mut seen = BTreeSet::new();
        for pinned in &self.provision.packages {
            let manifest = &pinned.package.manifest;
            if !seen.insert(manifest.namespace.clone()) {
                continue;
            }
            for op in &manifest.operations {
                let rights = op
                    .required_rights
                    .iter()
                    .map(|right| Right::new(right.as_str()))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(refused)?;
                let mut descriptor = OperationDescriptor::new(
                    op.name.as_str(),
                    // An approval names the exact schema it was given for (§6.9).
                    format!(
                        "{}@{}",
                        op.name,
                        data_encoding::HEXLOWER
                            .encode(&rtk_crypto::sha256(op.arguments_schema.as_bytes()))
                    ),
                    rights,
                    op.op_class,
                    op.effective_class(),
                    op.effective_stance(),
                    op.approval_required,
                    op.human_ceremony,
                )
                .map_err(refused)?;
                // An empty schema declares nothing: the module decodes any bytes itself.
                descriptor.arguments_schema =
                    (!declares_nothing(&op.arguments_schema)).then(|| op.arguments_schema.clone());
                let adapter = super::effect::declaration(op);
                descriptor.keyed_lookup = adapter.durable_external_keys && adapter.external_lookup;
                descriptor.external_retention_window = op.external_retention;
                registry.register(descriptor).map_err(refused)?;
            }
            for kind in &manifest.kinds {
                registry.declare_kind(kind.clone());
            }
        }
        Ok(())
    }

    /// The network the endpoint performs extension effects through: public addresses only, plus
    /// the operator's exact internal destinations and private roots (PRD §16.2b, §17.3).
    pub(crate) fn network(&self, clock: Arc<dyn rtk_env::Clock>) -> Result<rtk_net::Network> {
        let origins: Vec<String> = self
            .provision
            .packages
            .iter()
            .flat_map(|p| p.package.manifest.capabilities.iter())
            .filter_map(|capability| match capability {
                Capability::Network { origin } => Some(origin.clone()),
                _ => None,
            })
            .collect();
        rtk_net::Network::https(
            &origins,
            &self.provision.network.ca,
            &self.provision.network.internal,
            clock,
        )
        .map_err(refused)
    }

    /// The operations this endpoint's executor accepts for dispatch because the operator
    /// provisioned them: each module operation, and the grant of each capability it declares.
    pub(crate) fn dispatchable_operations(&self) -> BTreeSet<String> {
        let mut operations = BTreeSet::new();
        for pinned in &self.provision.packages {
            let manifest = &pinned.package.manifest;
            operations.extend(manifest.operations.iter().map(|op| op.name.to_string()));
            operations.extend(
                manifest
                    .capabilities
                    .iter()
                    .filter_map(grant_name)
                    .map(|name| format!("ext:grant:{name}")),
            );
        }
        operations
    }

    /// The rights a space creator may confer for these modules, and no others.
    pub(crate) fn conferrable_rights(&self) -> BTreeSet<Right> {
        let mut rights: BTreeSet<Right> = Right::new("ext:install").into_iter().collect();
        for pinned in &self.provision.packages {
            let manifest = &pinned.package.manifest;
            for op in &manifest.operations {
                rights.extend(op.required_rights.iter().filter_map(|r| Right::new(r).ok()));
            }
            for capability in &manifest.capabilities {
                if let Some(name) = grant_name(capability) {
                    rights.extend(Right::new(format!("ext:grant:{name}")).ok());
                }
            }
        }
        rights
    }
}
/// Add one module to the operator's catalog in `state_dir`, and return the hash that pins it
/// (PRD §16.4). The operator is whoever may write this file; the key that signs the catalog is
/// made for this write and kept nowhere, so nothing signed with it can be added later. A running
/// daemon keeps the catalog it started with.
pub fn provision(state_dir: &Path, manifest: Manifest, wasm: Vec<u8>) -> Result<[u8; 32]> {
    rtk_ipc::ensure_secure_socket_dir(state_dir)
        .map_err(|_| Error::denied("extension state directory"))?;
    let path = state_dir.join(FILE);
    let writer = Writer::open(&path)?;
    let before = writer.read()?;
    let held = read_provision::<EndpointProvision>(&path)?
        .map(Catalog::check)
        .transpose()?
        .map(|catalog| catalog.provision);
    let signer = SigningKey::generate(&mut rand_core::OsRng, KeyClass::ReleaseSigner);
    let pin = rtk_crypto::sha256(&wasm);
    let mut modules = Vec::new();
    let (runtime, budgets, network) = match held {
        Some(held) => {
            modules.extend(
                held.packages
                    .into_iter()
                    .map(|pinned| (pinned.package.manifest, pinned.package.wasm)),
            );
            (held.runtime, held.budgets, held.network)
        }
        None => (
            Runtime::Wasmi,
            Budgets::default(),
            NetworkProvision::default(),
        ),
    };
    if !modules
        .iter()
        .any(|(held, code)| *held == manifest && *code == wasm)
    {
        modules.push((manifest, wasm));
    }
    let packages = modules
        .into_iter()
        .map(|(manifest, wasm)| {
            let pin = rtk_crypto::sha256(&wasm);
            ExtensionPackage::sign(manifest, wasm, &signer)
                .map(|package| PinnedPackage { package, pin })
                .map_err(refused)
        })
        .collect::<Result<Vec<_>>>()?;
    let catalog = Catalog::check(EndpointProvision {
        signer: signer.verifying_key(),
        runtime,
        budgets,
        packages,
        network,
    })?;
    let bytes = rtk_codec::to_vec(catalog.provision())
        .map_err(|_| Error::malformed("extension provision"))?;
    let before = before.as_ref().map(|before| before.as_slice());
    OperatorFile::Extensions.replace(&writer, before, &bytes)?;
    Ok(pin)
}

/// Whether the catalog in `state_dir` is one a daemon starts with, and whether its runtime can
/// load every module: a module it cannot is refused here, not when somebody installs it in a
/// space.
pub(crate) fn check(state_dir: &Path) -> Result<()> {
    let catalog =
        Catalog::load(state_dir)?.ok_or_else(|| Error::malformed("extension provision"))?;
    let provision = catalog.provision();
    let host = provision.runtime.host().map_err(refused)?;
    for held in &provision.packages {
        host.check(&held.package, &provision.signer, held.pin)
            .map_err(|error| {
                Error::refused(
                    error.outcome(),
                    "this build cannot load the extension module",
                )
            })?;
    }
    Ok(())
}

impl EndpointProvision {
    fn first(&self, namespace: &str) -> Option<&PinnedPackage> {
        self.packages
            .iter()
            .find(|p| p.package.manifest.namespace == namespace)
    }
}

/// The name in `ext:grant:<name>` of a capability that can be conferred; secret use cannot.
pub(crate) fn grant_name(capability: &Capability) -> Option<&'static str> {
    Some(match capability {
        Capability::Metadata => "metadata",
        Capability::Plaintext => "plaintext",
        Capability::Output => "output",
        Capability::Log => "log",
        Capability::State => "state",
        Capability::Resources => "resources",
        Capability::Timer => "timer",
        Capability::Network { .. } => "network",
        Capability::SecretUse { .. } => return None,
    })
}
