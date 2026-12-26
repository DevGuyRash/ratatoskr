//! The header-only policy of `rtkd broker` (PRD §16.1; spec 12 §16.1).
use super::read_provision;
use crate::{Error, Result};
use rtk_broker::MetadataExtension;
use rtk_crypto::VerifyingKey;
use rtk_proto::{Card, PublicHeader};
use rtk_types::{HasOutcome, Outcome, RegistrationId};
use rtk_wasm::{
    BrokerMetadataHost, BrokerPolicy, Budgets, ExtensionPackage, HostServices, Placement, Runtime,
};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc};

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

/// Make `wasm` the header policy of the broker whose state is `state_dir`, replacing any other,
/// and return the hash that pins it. As for an endpoint's catalog, the signing key is made for
/// this write and kept nowhere.
pub fn provision_broker_policy(
    state_dir: &Path,
    manifest: rtk_wasm::Manifest,
    wasm: Vec<u8>,
    policy: BrokerPolicy,
) -> Result<[u8; 32]> {
    let signer = rtk_crypto::SigningKey::generate(
        &mut rand_core::OsRng,
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    let pin = rtk_crypto::sha256(&wasm);
    let provision = BrokerProvision {
        signer: signer.verifying_key(),
        package: ExtensionPackage::sign(manifest, wasm, &signer)
            .map_err(|error| Error::refused(error.outcome(), "broker extension package"))?,
        pin,
        budgets: Budgets::default(),
        runtime: Runtime::Wasmi,
        policy,
    };
    let bytes = rtk_codec::to_vec(&provision)
        .map_err(|_| Error::malformed("broker extension provision"))?;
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
    let Some(provision) = read_provision::<BrokerProvision>(&state_dir.join(FILE))? else {
        return Ok(None);
    };
    let mut random = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let refused =
        |error: rtk_wasm::Error| Error::refused(error.outcome(), "broker extension installation");
    let module = provision
        .runtime
        .host()
        .and_then(|host| {
            host.compile(
                &provision.package,
                &provision.signer,
                provision.pin,
                Placement::Broker,
            )
        })
        .map_err(refused)?;
    let host = BrokerMetadataHost::install(
        module,
        RegistrationId::from_bytes(random),
        provision.budgets,
        HostServices::default(),
        provision.policy,
    )
    .map_err(refused)?;
    Ok(Some(Arc::new(Policy(host))))
}
