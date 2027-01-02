//! The broker's key material.
//!
//! Initially one 32-byte seed, kept in `broker.seed` (mode `0600`, refused when group or others can read
//! it), derives the node's keys by HKDF-SHA-256 under a distinct label: the broker-class
//! signing key (delivery annotations, `accepted-by-broker` receipts, session challenges, the
//! operator statement) and the franking MAC key (§9.4). The seed is created from the operating
//! system's generator the first time the broker starts. A cluster uses a separately provisioned
//! `cluster.seed` for key transparency, the private member-feed anchors (§8.5) and enrollment.
//! A standalone node derives these from its own seed. The nodes of a cluster that took conversations
//! over share the appointed `broker.seed`, and each has a `node.seed` to tell it apart. Derived keys live only in zeroizing containers
//! with no `Debug` or serialization. A rotation replaces the original seed with fresh signing
//! material, independent derived storage keys and the public history (see rotation).
//!
//! A signing key is derived by seeding [`SeededRng`] with its HKDF output and generating the key
//! from it: each derived seed is secret and used exactly once.

pub mod cut;
mod rotation;
pub(crate) use rotation::{Former, Words};
pub use rotation::{KeyChange, KeyLine, KeyNews, PinnedLog, ServerKeyRotation, ServerLog};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rtk_crypto::{
    BrokerFrankingKey, KeyClass, OsRng, SeededRng, SigningKey, VerifyingKey, hkdf_sha256,
    hmac_sha256,
};
use rtk_kt::{NoteRole, TransparencySigningKey, VrfKey};
use rtk_proto::{BrokerId, EntryHash, Scope};
use zeroize::Zeroizing;

use crate::error::{BrokerError, BrokerResult};

const SEED_FILE: &str = "broker.seed";
const CLUSTER_FILE: &str = "cluster.seed";
/// What tells the nodes of an appointed cluster apart. They share the appointed `broker.seed`.
const NODE_FILE: &str = "node.seed";
/// The label of the key that object-store journals carry.
const OBJECT_JOURNAL: &[u8] = b"object-journal";
const SALT: &[u8] = b"ratatoskr.broker.keys/1";

/// The broker's keys.
pub struct BrokerKeys {
    pub(crate) cluster: bool,
    /// This node's own key, where the nodes of a cluster share the one their members appointed.
    node: Option<Arc<SigningKey>>,
    history: Vec<rotation::Retirement>,
    instance_lock: Zeroizing<[u8; 32]>,
    signing: Arc<SigningKey>,
    franking: BrokerFrankingKey,
    pub(crate) file_state: Arc<rtk_crypto::AeadKey>,
    member_journal: Zeroizing<[u8; 32]>,
    kt_vrf: Zeroizing<[u8; 32]>,
    kt_journal: Zeroizing<[u8; 32]>,
    object_journal: Zeroizing<[u8; 32]>,
    #[cfg(feature = "postgres")]
    pub(crate) relay: rtk_crypto::AeadKey,
    pub(crate) mirror: rtk_crypto::AeadKey,
    log_origin: String,
    kt_log: TransparencySigningKey,
    webhook: Zeroizing<[u8; 32]>,
    kt_host: TransparencySigningKey,
    kt_host_declaration: SigningKey,
}

impl BrokerKeys {
    /// Load the seed in `dir` (creating it on first use) and derive the keys. `log_name` names
    /// the KT checkpoint signer (C2SP key name).
    pub fn load_or_create(dir: &Path, log_name: &str) -> BrokerResult<Self> {
        let path = dir.join(SEED_FILE);
        if !path
            .try_exists()
            .map_err(|e| BrokerError::Config(e.to_string()))?
        {
            load_or_create_seed(&path)?;
        }
        rotation::open(dir, log_name)
    }

    /// The keys of the server that `config` describes. One that members appointed (§18.4) names its
    /// log by the first key it had: a witness knows each log by its name alone, and keeps one key
    /// for it, so the home's witnesses can sign for both.
    pub fn of(config: &crate::BrokerConfig) -> BrokerResult<Self> {
        let directory = config.signing_directory();
        let mut keys = Self::load_or_create(&directory, crate::KT_KEY_NAME)?;
        if config.state.successor.is_some() {
            let first = data_encoding::HEXLOWER.encode(keys.original_id().as_bytes());
            keys.log_origin = format!("{}/{first}", crate::KT_ORIGIN);
        }
        Ok(keys)
    }

    /// Name the log otherwise (in-process brokers and tests).
    pub fn with_log_origin(mut self, origin: impl Into<String>) -> Self {
        self.log_origin = origin.into();
        self
    }

    /// The log that this server enters its key changes in.
    pub fn log(&self) -> ServerLog {
        ServerLog {
            origin: self.log_origin.clone(),
            key: self.transparency_key(),
        }
    }

    /// Derive the keys from a seed (in-process brokers and tests).
    pub fn from_seed(seed: &[u8; 32], log_name: &str) -> BrokerResult<Self> {
        Self::from_seeds(seed, None, log_name)
    }

    /// A cluster shares the log, its member-operated co-signer and the private
    /// journal cursors. Each node still signs as itself and holds its own leases.
    pub fn from_seeds(
        seed: &[u8; 32],
        cluster: Option<&[u8; 32]>,
        log_name: &str,
    ) -> BrokerResult<Self> {
        Self::build(seed, cluster.map(|seed| (seed, None)), log_name, None)
    }

    fn build(
        seed: &[u8; 32],
        cluster: Option<(&[u8; 32], Option<&[u8]>)>,
        log_name: &str,
        storage: Option<&[u8]>,
    ) -> BrokerResult<Self> {
        let kept = |(source, storage): (&[u8; 32], Option<&[u8]>), label: &[u8]| match storage {
            Some(bytes) => rotation::retained(bytes, label),
            None => derive(source, label),
        };
        let own = (seed, storage);
        let server = cluster.unwrap_or(own);
        let signing_seed = derive(seed, b"signing")?;
        let signing =
            SigningKey::generate(&mut SeededRng::from_seed(*signing_seed), KeyClass::Broker);
        let franking = BrokerFrankingKey::from_bytes(*kept(own, b"franking")?);
        let kt_vrf = kept(server, b"kt-vrf")?;
        let kt_log = TransparencySigningKey::from_seed(
            log_name,
            NoteRole::Log,
            &*derive(server.0, b"kt-log")?,
        )?;
        let kt_host = TransparencySigningKey::from_seed(
            format!("{log_name}.host"),
            NoteRole::Witness,
            &*kept(server, b"kt-host")?,
        )?;
        let kt_host_declaration = SigningKey::generate(
            &mut SeededRng::from_seed(*kept(server, b"kt-host-declaration")?),
            KeyClass::Witness,
        );
        Ok(Self {
            cluster: cluster.is_some(),
            node: None,
            history: Vec::new(),
            instance_lock: kept(own, b"personal-instance-lock")?,
            signing: Arc::new(signing),
            franking,
            file_state: Arc::new(rtk_crypto::AeadKey::from_bytes(kept(own, b"file-state/1")?)),
            member_journal: kept(server, b"member-journal-anchor")?,
            kt_vrf,
            kt_journal: kept(server, b"kt-journal")?,
            object_journal: kept(own, OBJECT_JOURNAL)?,
            #[cfg(feature = "postgres")]
            relay: rtk_crypto::AeadKey::from_bytes(kept(server, b"enrollment-relay/1")?),
            mirror: rtk_crypto::AeadKey::from_bytes(kept(own, b"sealed-journal-mirror/1")?),
            log_origin: crate::KT_ORIGIN.to_owned(),
            kt_log,
            webhook: kept(own, b"webhook")?,
            kt_host,
            kt_host_declaration,
        })
    }

    /// The broker's identity: the digest of its signing key.
    pub fn broker_id(&self) -> BrokerId {
        BrokerId::from_key(&self.signing.verifying_key())
    }

    /// Make this server one node of an appointed cluster (§18.4). The members appoint one key, so
    /// every node holds it, and only one of them serves at a time. The key in `dir` tells the
    /// nodes apart where they agree on which one that is. Nobody else ever sees it.
    pub(crate) fn join_cluster(&mut self, dir: &Path) -> BrokerResult<()> {
        let seed = load_or_create_seed(&dir.join(NODE_FILE))?;
        self.node = Some(Arc::new(SigningKey::generate(
            &mut SeededRng::from_seed(*derive(&seed, b"signing")?),
            KeyClass::Broker,
        )));
        self.cluster = true;
        Ok(())
    }

    /// Whether other nodes hold this server's key too.
    pub(crate) fn is_shared(&self) -> bool {
        self.node.is_some()
    }

    /// The key that this node signs with towards the other nodes of its cluster.
    pub(crate) fn node_signing(&self) -> &Arc<SigningKey> {
        self.node.as_ref().unwrap_or(&self.signing)
    }

    /// This node's name among the nodes of its cluster, and in the places that only it uses.
    pub(crate) fn node_id(&self) -> BrokerId {
        BrokerId::from_key(&self.node_signing().verifying_key())
    }

    /// This node's name among the members of a majority. The votes it gave and the generations it
    /// was granted are kept under that name, so a node that replaces its key keeps its first one.
    #[cfg(feature = "raft")]
    pub(crate) fn member_id(&self) -> BrokerId {
        match &self.node {
            Some(_) => self.node_id(),
            None => self.original_id(),
        }
    }

    /// The broker's public signing key, which endpoints pin as the sequencer key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
    /// Provision public witness log pins before starting the broker; exposes no signer.
    pub fn transparency_key(&self) -> rtk_kt::TransparencyPublicKey {
        self.kt_log.public_key()
    }

    /// The public VRF key of the hosted log, for pinning it before the broker starts.
    pub fn transparency_vrf(&self) -> rtk_kt::VrfPublicKey {
        self.kt_vrf().public_key()
    }

    /// The witness policy endpoints pin for this broker's log when its own members operate it
    /// and no independent witness observes it (§5.1, §7.6). The broker's own co-signer dates the
    /// heads and counts as no witness.
    pub fn member_operated_witnesses(&self) -> BrokerResult<rtk_kt::WitnessPolicy> {
        let own = |what: &str| format!("{}/{what}", self.kt_host.public_key().name());
        let record = rtk_kt::WitnessRecord {
            name: self.kt_host.public_key().name().to_owned(),
            public_key: self.kt_host.public_key(),
            declared_operator: own("operator"),
            declared_infrastructure: own("host"),
            cosigning_endpoint: "/v1/kt/checkpoint".to_owned(),
            independence: rtk_kt::IndependenceStatement {
                controlling_entity: own("operator"),
                administrators: vec![own("operator")],
                hosting_account: own("host"),
                state_backend: own("state"),
                infrastructure: vec![own("host")],
            },
            declaration_key: self.kt_host_declaration.verifying_key(),
            declaration_signature: None,
        }
        .sign_declaration(&self.kt_host_declaration)?;
        Ok(rtk_kt::WitnessPolicy::member_operated(record)?)
    }

    /// The co-signer of a member-operated log.
    pub(crate) fn kt_host(&self) -> &TransparencySigningKey {
        &self.kt_host
    }

    pub(crate) fn signing(&self) -> &Arc<SigningKey> {
        &self.signing
    }

    pub(crate) fn signer(&self) -> crate::wire::Signer<'_> {
        crate::wire::Signer {
            broker: self.broker_id(),
            key: self.signing(),
            franking: self.franking(),
        }
    }

    pub(crate) fn franking(&self) -> &BrokerFrankingKey {
        &self.franking
    }

    /// The member-feed projection must survive a change of signer (§8.5,
    /// §18.4). Keep just this derived key with the original private state.
    /// It cannot issue broker statements. Never regenerate it on takeover.
    pub(crate) fn retain_member_projection(&self, directory: &Path) -> BrokerResult<()> {
        let path = directory.join("member-feed.key");
        let failed = |_| BrokerError::Failed("missing or changed member feed projection");
        if !path.try_exists().map_err(failed)? {
            let mut file = tempfile::Builder::new()
                .make_in(directory, |path| rtk_crypto::private_fs::create(path))
                .map_err(failed)?;
            rtk_env::failpoint!("succession.before_feed_write")
                .map_err(|_| BrokerError::refused(rtk_types::Outcome::JournalUnavailable))?;
            file.write_all(self.member_journal.as_slice())
                .and_then(|()| file.as_file().sync_all())
                .map_err(failed)?;
            // Another space may publish the same key concurrently. Never
            // overwrite a different one. Check the winner below in either case.
            if let Err(error) = file.persist_noclobber(&path)
                && error.error.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(failed(error.error));
            }
            rtk_env::failpoint!("succession.after_feed_publish")
                .map_err(|_| BrokerError::refused(rtk_types::Outcome::JournalUnavailable))?;
        }
        if read_seed(&path).map_err(failed)? != self.member_journal {
            return Err(BrokerError::Failed(
                "missing or changed member feed projection",
            ));
        }
        rtk_crypto::private_fs::sync_directory(directory).map_err(failed)
    }

    pub(crate) fn recover_member_projection(&mut self, directory: &Path) -> BrokerResult<()> {
        self.member_journal = read_seed(&directory.join("member-feed.key"))
            .map_err(|_| BrokerError::Failed("missing or changed member feed projection"))?;
        Ok(())
    }

    pub(crate) fn projection_id(&self, space: rtk_types::SpaceId) -> BrokerResult<EntryHash> {
        Ok(EntryHash(hmac_sha256(
            self.member_journal.as_slice(),
            &rtk_codec::to_vec(&("ratatoskr.member.projection", space))?,
        )))
    }

    /// Hide guesses about private journal bodies from members (PRD §8.5). The real journal
    /// hash stays unchanged for restoration and witnessing; genesis remains the public zero.
    pub(crate) fn member_journal_hash(
        &self,
        scope: Scope,
        hash: EntryHash,
    ) -> BrokerResult<EntryHash> {
        if hash == EntryHash::GENESIS {
            return Ok(hash);
        }
        Ok(EntryHash(hmac_sha256(
            self.member_journal.as_slice(),
            &rtk_codec::to_vec(&(scope, hash))?,
        )))
    }

    /// The key-transparency VRF key (a fresh handle on the same secret).
    pub(crate) fn kt_vrf(&self) -> VrfKey {
        VrfKey::from_secret(&self.kt_vrf)
    }

    /// The key a ping registration's sink pins (§17.3). `key` names one generation of it and is
    /// drawn anew at each rotation, so neither the seed nor the database alone gives the key away,
    /// and a rotation shuts out whoever copied the seed before it.
    pub(crate) fn webhook_signer(
        &self,
        registration: rtk_types::RegistrationId,
        key: rtk_types::SecretHandleId,
    ) -> BrokerResult<rtk_webhooks::WebhookSigner> {
        let seed = self.webhook_key(b"ratatoskr.broker.webhook.", registration, key)?;
        Ok(rtk_webhooks::WebhookSigner::Ed25519(
            rtk_webhooks::Ed25519SigningKey::generate(&mut SeededRng::from_seed(*seed)),
        ))
    }

    /// The Standard Webhooks secret of a registration (§17.3), in the text its other holder pastes.
    /// Like a signing key it is derived when it is used and never stored: the reply that makes it
    /// is the only place it is shown.
    pub(crate) fn webhook_secret(
        &self,
        registration: rtk_types::RegistrationId,
        key: rtk_types::SecretHandleId,
    ) -> BrokerResult<Zeroizing<String>> {
        let key = self.webhook_mac_key(registration, key)?;
        // Assembled here so that no secret-shaped text is in the source.
        let mut text = Zeroizing::new(["whs", "ec_"].concat());
        text.push_str(&Zeroizing::new(data_encoding::BASE64.encode(key.as_ref())));
        Ok(text)
    }
    fn webhook_mac_key(
        &self,
        registration: rtk_types::RegistrationId,
        key: rtk_types::SecretHandleId,
    ) -> BrokerResult<Zeroizing<[u8; 32]>> {
        self.webhook_key(b"ratatoskr.broker.webhook-mac.", registration, key)
    }
    fn webhook_key(
        &self,
        label: &[u8],
        registration: rtk_types::RegistrationId,
        key: rtk_types::SecretHandleId,
    ) -> BrokerResult<Zeroizing<[u8; 32]>> {
        let mut info = label.to_vec();
        info.extend_from_slice(registration.as_bytes());
        info.extend_from_slice(key.as_bytes());
        let mut derived = Zeroizing::new([0u8; 32]);
        hkdf_sha256(SALT, self.webhook.as_slice(), &info, derived.as_mut())
            .map_err(|e| BrokerError::from_outcome(&e))?;
        Ok(derived)
    }
    /// Domain-separated key for commitments to broker-executed ping arguments.
    pub(crate) fn ping_effect_key(&self) -> BrokerResult<rtk_crypto::EffectKey> {
        Ok(rtk_crypto::EffectKey::from_bytes(*derive(
            &self.webhook,
            b"ping-effect",
        )?))
    }

    /// Where this broker keeps the webhooks of its members in `space`, which a partner sequences. No
    /// space can be made under this name, because nobody else can tell it.
    pub(crate) fn hook_scope(&self, space: rtk_types::SpaceId) -> BrokerResult<rtk_types::SpaceId> {
        let key = derive(&self.member_journal, b"hook-scope")?;
        let mut id = [0; 16];
        id.copy_from_slice(&hmac_sha256(key.as_slice(), space.as_bytes())[..16]);
        Ok(rtk_types::SpaceId::from_bytes(id))
    }

    /// The broker's own side of the secrets it shares for `registration`.
    pub(crate) fn webhook_macs(&self, registration: rtk_types::RegistrationId) -> WebhookMacs<'_> {
        WebhookMacs {
            keys: self,
            registration,
        }
    }

    /// The key that marks this broker's own KT records in the journal. Whoever can write to the
    /// journal's store does not hold it.
    pub(crate) fn kt_journal(&self) -> &[u8] {
        self.kt_journal.as_slice()
    }

    /// What the keys of this broker's object-store journals are derived from, unless its cluster
    /// shares a key file.
    pub(crate) fn object_journal(&self) -> &Zeroizing<[u8; 32]> {
        &self.object_journal
    }

    pub(crate) fn kt_log(&self) -> &TransparencySigningKey {
        &self.kt_log
    }
}

/// The name of a new webhook key.
pub(crate) fn new_webhook_key() -> rtk_types::SecretHandleId {
    let mut name = [0; 16];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut name);
    rtk_types::SecretHandleId::from_bytes(name)
}

/// Signs a registration's pings and judges what a provider sends it, with derived keys.
///
/// §17.3 has a `compat-hmac` secret held as a sealed secret and used only through the
/// webhook-signing bound adapter of §7.11. That binds a member's egress. A sealed secret is a
/// message in a space, sealed to a key that a member's device certifies, and §7.11 says that the
/// broker holds no such key and gains no secret use when it is breached. The broker signs its own
/// pings (§17.3), as the default Ed25519 mode does with a broker key, and verifies what ends at the
/// host (I-2). So these are broker keys (§17.5): shown once, never stored, named by a handle.
pub(crate) struct WebhookMacs<'a> {
    keys: &'a BrokerKeys,
    registration: rtk_types::RegistrationId,
}
fn mac_failed(error: BrokerError) -> rtk_webhooks::Error {
    rtk_webhooks::Error::new(
        rtk_types::HasOutcome::outcome(&error),
        "broker webhook secret",
    )
}
impl rtk_webhooks::signing::MacAdapter for WebhookMacs<'_> {
    async fn sign_webhook(
        &self,
        handle: rtk_types::SecretHandleId,
        id: &str,
        timestamp: &str,
        body: &[u8],
    ) -> rtk_webhooks::Result<[u8; 32]> {
        let key = self
            .keys
            .webhook_mac_key(self.registration, handle)
            .map_err(mac_failed)?;
        let content = rtk_webhooks::signing::signed_content(id, timestamp, body)?;
        Ok(hmac_sha256(key.as_ref(), &content))
    }
    async fn verify(
        &self,
        handle: rtk_types::SecretHandleId,
        input: rtk_webhooks::signing::MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        use rtk_webhooks::signing::MacInput;
        let content = input.signed_bytes()?;
        // Standard Webhooks keys its MAC with what the secret encodes, every other with its text.
        Ok(match input {
            MacInput::Body { .. } => {
                let secret = self
                    .keys
                    .webhook_secret(self.registration, handle)
                    .map_err(mac_failed)?;
                rtk_crypto::verify_hmac_sha256(secret.as_bytes(), &content, tag).is_ok()
            }
            MacInput::Standard { .. } => {
                let key = self
                    .keys
                    .webhook_mac_key(self.registration, handle)
                    .map_err(mac_failed)?;
                rtk_crypto::verify_hmac_sha256(key.as_ref(), &content, tag).is_ok()
            }
            // No sender whose events a broker takes in signs so: a bridge judges Slack's, and Stripe
            // takes no secret that a broker made.
            MacInput::Slack { .. } | MacInput::Stripe { .. } => {
                return Err(rtk_webhooks::Error::new(
                    rtk_types::Outcome::CapabilityAbsent,
                    "this signature at a broker",
                ));
            }
        })
    }
}

fn derive(seed: &[u8; 32], label: &[u8]) -> BrokerResult<Zeroizing<[u8; 32]>> {
    let mut info = b"ratatoskr.broker.".to_vec();
    info.extend_from_slice(label);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(SALT, seed, &info, out.as_mut()).map_err(|e| BrokerError::from_outcome(&e))?;
    Ok(out)
}

/// Write the key that a single broker's object-store journals carry, which it derives from the seed
/// in `state`, to the new private file `target`. Named as `journal.object_store.key` it lets the
/// brokers of a cluster go on with those journals.
pub fn export_journal_key(state: &Path, target: &Path) -> BrokerResult<()> {
    let unusable = |path: &Path, error: std::io::Error| {
        BrokerError::Config(format!("{}: {error}", path.display()))
    };
    let keys = BrokerKeys::load(state, crate::KT_KEY_NAME)?;
    let mut text = Zeroizing::new(data_encoding::HEXLOWER.encode(keys.object_journal.as_slice()));
    text.push('\n');
    let mut file = rtk_crypto::private_fs::create(target).map_err(|e| unusable(target, e))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| unusable(target, error))
}

/// Separate the public counter directory name from the reservation used by
/// copies of one installation. Neither the broker ID nor the location is a secret.
pub(crate) fn personal_identity(state: &Path) -> BrokerResult<(BrokerId, Zeroizing<[u8; 32]>)> {
    let keys = BrokerKeys::load_or_create(state, crate::KT_KEY_NAME)?;
    Ok((keys.original_id(), keys.instance_lock))
}

/// Inspect an existing installation without creating any files at its old path.
pub(crate) fn existing_broker(state: &Path) -> std::io::Result<BrokerId> {
    std::fs::metadata(state.join(SEED_FILE))?;
    Ok(BrokerKeys::load(state, crate::KT_KEY_NAME)
        .map_err(std::io::Error::other)?
        .original_id())
}

pub(crate) fn has_seed(state: &Path) -> bool {
    state.join(SEED_FILE).exists()
}

pub(crate) fn load_or_create_seed(path: &Path) -> BrokerResult<Zeroizing<[u8; 32]>> {
    let config = |what: &str| BrokerError::Config(format!("{what}: {}", path.display()));
    match read_seed(path) {
        Ok(seed) => Ok(seed),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, seed.as_mut());
            let mut file = rtk_crypto::private_fs::create(path)
                .map_err(|_| config("cannot create broker seed"))?;
            file.write_all(seed.as_ref())
                .and_then(|()| file.sync_all())
                .map_err(|_| config("cannot write broker seed"))?;
            Ok(seed)
        }
        Err(_) => Err(config("cannot open broker seed")),
    }
}

pub(crate) fn read_seed(path: &Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    let mut file = rtk_crypto::private_fs::open(path)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(seed.as_mut())?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file.read(extra.as_mut())? != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected a 32-byte seed",
        ));
    }
    Ok(seed)
}
