//! Operator-provisioned metadata policy of `rtkd broker` (PRD §16.1, §16.5).
use super::read_provision;
use crate::operator_files::Writer;
use crate::{Error, Result};
use rtk_broker::MetadataExtension;
use rtk_crypto::VerifyingKey;
use rtk_crypto::private_fs;
use rtk_env::log::{Step, note};
use rtk_proto::{Card, PublicHeader};
use rtk_types::{HasOutcome, Outcome, RegistrationId};
use rtk_wasm::{
    BrokerMetadataHost, BrokerPolicy, Budgets, ExtensionPackage, HostServices, Placement, Runtime,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(crate) const FILE: &str = "metadata-extension.rce";

/// What the broker's operator provisions in the broker state directory. The signer vouches for
/// the package and the pin names its exact bytes; neither is ever read from a message.
#[derive(Clone, Serialize, Deserialize)]
pub struct BrokerProvision {
    pub signer: VerifyingKey,
    pub package: ExtensionPackage,
    pub pin: [u8; 32],
    pub budgets: Budgets,
    pub runtime: Runtime,
    pub policy: BrokerPolicy,
}

/// §16.7 reserves the optional JIT for heavy endpoint workloads.
pub(crate) const BROKER_RUNTIME: Runtime = Runtime::Wasmi;

impl BrokerProvision {
    fn compile(&self) -> rtk_wasm::Result<rtk_wasm::CompiledExtension> {
        if self.runtime != BROKER_RUNTIME {
            return Err(rtk_wasm::Error::Refused(Outcome::CapabilityAbsent));
        }
        self.runtime
            .host()?
            .compile(&self.package, &self.signer, self.pin, Placement::Broker)
    }
}

/// Make `wasm` the header policy of the broker whose state is `state_dir`, replacing any other,
/// and return the hash that pins it. As for an endpoint's catalog, the signing key is made for
/// this write and kept nowhere.
pub fn provision_broker_policy(
    state_dir: &Path,
    manifest: rtk_wasm::Manifest,
    wasm: Vec<u8>,
    policy: BrokerPolicy,
) -> Result<[u8; 32]> {
    let (signer, package, pin) = signed(manifest, wasm)?;
    let provision = BrokerProvision {
        signer,
        package,
        pin,
        budgets: Budgets::default(),
        runtime: BROKER_RUNTIME,
        policy,
    };
    let bytes = encoded(&provision)?;
    std::fs::create_dir_all(state_dir)?;
    let writer = crate::operator_files::Writer::open(&state_dir.join(FILE))?;
    let before = writer.read()?;
    crate::operator_files::OperatorFile::MetadataExtension.replace(
        &writer,
        before.as_ref().map(|before| before.as_slice()),
        &bytes,
    )?;
    Ok(pin)
}

struct Policy(BrokerMetadataHost);
impl MetadataExtension for Policy {
    fn covers(&self, space: rtk_types::SpaceId) -> bool {
        self.0.covers(space)
    }

    fn decide(
        &self,
        header: &PublicHeader,
    ) -> std::result::Result<rtk_broker::metadata::Decision, Outcome> {
        let d = self.0.decide(header).map_err(|error| error.outcome())?;
        Ok(rtk_broker::metadata::Decision {
            wake_ceiling: d.wake_ceiling,
            per_minute: d.per_minute,
            cursor_unwoken: d.cursor_unwoken,
        })
    }

    fn generation(&self) -> std::result::Result<rtk_types::Generation, Outcome> {
        self.0.generation().map_err(|error| error.outcome())
    }

    fn ranks(&self, space: rtk_types::SpaceId) -> bool {
        self.0.ranks(space)
    }

    fn score(&self, card: &Card) -> std::result::Result<i32, Outcome> {
        self.0.score(card).map_err(|error| error.outcome())
    }
}

/// Load the operator's policy module from `state_dir`, if one is provisioned. A provision that
/// does not verify stops the broker from starting: serving without a policy the operator
/// installed would silently admit what the operator meant to refuse.
pub fn load_broker_policy(state_dir: &Path) -> Result<Option<Arc<dyn MetadataExtension>>> {
    Ok(LivePolicy::load(state_dir)?.map(|live| live.extension()))
}

fn signed(
    manifest: rtk_wasm::Manifest,
    wasm: Vec<u8>,
) -> Result<(VerifyingKey, ExtensionPackage, [u8; 32])> {
    let signer = rtk_crypto::SigningKey::generate(
        &mut rand_core::OsRng,
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    let pin = rtk_crypto::sha256(&wasm);
    let package = ExtensionPackage::sign(manifest, wasm, &signer)
        .map_err(|error| Error::refused(error.outcome(), "broker extension package"))?;
    Ok((signer.verifying_key(), package, pin))
}

const PENDING: &str = "metadata-extension.next.rce";
const REPORT: &str = "metadata-extension.report.json";

#[derive(Serialize, Deserialize)]
struct Replacement {
    expected: [u8; 32],
    signer: VerifyingKey,
    package: ExtensionPackage,
    pin: [u8; 32],
}

fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = rtk_codec::to_vec(value).map_err(|_| Error::malformed("broker extension"))?;
    if bytes.len() > super::MAX_PROVISION {
        return Err(Error::malformed("broker extension size"));
    }
    Ok(bytes)
}

/// Publish a private file only after all its bytes have been written.
fn prepared(directory: &Path, bytes: &[u8]) -> Result<tempfile::TempPath> {
    let mut file = tempfile::Builder::new().make_in(directory, |path| private_fs::create(path))?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file.into_temp_path())
}

/// The same operator who provisions the broker authorizes a new signer
/// and exact pin. No replacement can supply new grants or runtime settings.
pub fn stage_broker_swap(
    directory: &Path,
    manifest: rtk_wasm::Manifest,
    wasm: Vec<u8>,
) -> Result<String> {
    let writer = Writer::open(&directory.join(FILE))?;
    let current = writer
        .read()?
        .ok_or_else(|| Error::absent("broker policy"))?;
    let (signer, package, pin) = signed(manifest, wasm)?;
    let bytes = encoded(&Replacement {
        expected: rtk_crypto::sha256(&current),
        signer,
        package,
        pin,
    })?;
    let pending = directory.join(PENDING);
    if pending.try_exists()? {
        return Err(Error::refused(Outcome::Overloaded, "broker swap pending"));
    }
    prepared(directory, &bytes)?
        .persist_noclobber(pending)
        .map_err(|e| e.error)?;
    private_fs::sync_directory(directory)?;
    Ok(ticket(&bytes))
}

fn ticket(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(bytes))
}

/// Owned by the broker process. Only the message and ranking interface
/// is shared with broker workers.
pub struct LivePolicy {
    policy: Arc<Policy>,
    directory: PathBuf,
    active: [u8; 32],
}

impl LivePolicy {
    pub fn extension(&self) -> Arc<dyn MetadataExtension> {
        self.policy.clone()
    }

    pub fn load(state_dir: &Path) -> Result<Option<Self>> {
        let Some(provision) = read_provision::<BrokerProvision>(&state_dir.join(FILE))? else {
            return Ok(None);
        };
        let active = rtk_crypto::sha256(&encoded(&provision)?);
        let mut random = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
        let refused = |error: rtk_wasm::Error| {
            Error::refused(error.outcome(), "broker extension installation")
        };
        let module = provision.compile().map_err(refused)?;
        let host = BrokerMetadataHost::install(
            module,
            RegistrationId::from_bytes(random),
            provision.budgets,
            HostServices::default(),
            provision.policy,
        )
        .map_err(refused)?;
        Ok(Some(Self {
            policy: Arc::new(Policy(host)),
            directory: state_dir.into(),
            active,
        }))
    }

    fn apply(&mut self, writer: &Writer, request: Replacement) -> Result<rtk_wasm::SwapReport> {
        let mut candidate = read_provision::<BrokerProvision>(&self.directory.join(FILE))?
            .ok_or_else(|| Error::absent("broker policy"))?;
        let before = encoded(&candidate)?;
        if request.expected != self.active || rtk_crypto::sha256(&before) != self.active {
            return Err(Error::refused(
                Outcome::CasConflict,
                "broker policy changed",
            ));
        }
        candidate.signer = request.signer;
        candidate.package = request.package;
        candidate.pin = request.pin;
        let module = candidate
            .compile()
            .map_err(|e| Error::refused(e.outcome(), "broker swap validation"))?;
        let bytes = encoded(&candidate)?;
        let next = prepared(&self.directory, &bytes)?;
        let report = self
            .policy
            .0
            .hot_swap(module, rtk_types::DurationMs::from_secs(1), || {
                writer
                    .replace(Some(&before), next, "broker policy changed")
                    .map_err(|e| rtk_wasm::Error::Refused(e.outcome()))
            })
            .map_err(|e| Error::refused(e.outcome(), "broker swap"))?;
        if matches!(report.status, rtk_wasm::SwapStatus::Activated) {
            self.active = rtk_crypto::sha256(&bytes);
        }
        Ok(report)
    }

    fn poll(&mut self) -> Result<()> {
        let pending = self.directory.join(PENDING);
        if !pending.try_exists()? {
            return Ok(());
        }
        let writer = Writer::open(&self.directory.join(FILE))?;
        let Some(request) = read_provision::<Replacement>(&pending)? else {
            return Ok(());
        };
        let id = ticket(&encoded(&request)?);
        // Consume before acting. A crash cannot replay the request. Without
        // a matching report the operator inspects the active provision.
        std::fs::remove_file(pending)?;
        private_fs::sync_directory(&self.directory)?;
        let result = self.apply(&writer, request).map_err(|e| e.outcome());
        let bytes = serde_json::to_vec(&serde_json::json!({"request": id, "result": result}))
            .map_err(|_| Error::malformed("broker swap report"))?;
        prepared(&self.directory, &bytes)?
            .persist(self.directory.join(REPORT))
            .map_err(|e| e.error)?;
        private_fs::sync_directory(&self.directory)?;
        Ok(())
    }

    /// No detached watcher or unobserved swap on shutdown.
    pub async fn serve_until<T>(mut self, stop: impl std::future::Future<Output = T>) -> T {
        tokio::pin!(stop);
        loop {
            tokio::select! {
                result = &mut stop => return result,
                () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
            let job = tokio::task::spawn_blocking(move || {
                if let Err(e) = self.poll() {
                    note!(
                        Warn,
                        Step::Extension,
                        "broker policy update failed; tried again in a second",
                        outcome = e.outcome()
                    );
                }
                self
            });
            match job.await {
                Ok(live) => self = live,
                Err(_) => {
                    note!(
                        Error,
                        Step::Extension,
                        "broker policy watcher stopped: changes to the policy are not read until a restart"
                    );
                    return stop.await;
                }
            }
        }
    }
}
