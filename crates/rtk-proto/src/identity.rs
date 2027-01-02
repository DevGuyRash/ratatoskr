//! Identity statements (§4.1–§4.3): device certificates, custodian-key certificates, principal
//! credentials with controller sets, and join-consent. Validation (admission checks (a)–(f),
//! chains, thresholds, KT inclusion) is `rtk-identity`'s; this module fixes the signed shapes and
//! which key class signs each.

use rtk_crypto::{StatementClass, VerifyingKey, X25519Public};
use rtk_types::{
    ClientClass, CustodianClass, DeviceId, DurationMs, KeyCustody, OrgId, PrincipalId, SpaceId,
    Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::ids::ControllerKeyId;
use crate::sign::{Statement, classes, tagged_digest};

/// Who admitted a device (§4.1); selects the key class that signs the certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Admitter {
    /// An existing device, including a first agent device's approving human (§4.2).
    Device(DeviceId),
    /// The principal's recovery signer.
    RecoverySigner(PrincipalId),
    /// The org's enrollment service, for org-managed agents (disclosed on the card).
    OrgEnrollment(OrgId),
}

/// A device certificate (§4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    /// The device.
    pub device: DeviceId,
    /// The principal it belongs to.
    pub principal: PrincipalId,
    /// The device's Ed25519 key; also its MLS leaf signature key.
    pub device_key: VerifyingKey,
    /// `native` or `host-trusting`; a browser session is never certified `native`.
    pub client_class: ClientClass,
    /// `principal-held` or `operated-by ⟨party⟩`.
    pub key_custody: KeyCustody,
    /// Who admitted it.
    pub admitted_by: Admitter,
    /// When it was issued.
    pub issued_at: Timestamp,
}

impl Statement for DeviceCertificate {
    fn statement_class(&self) -> StatementClass {
        match self.admitted_by {
            Admitter::Device(_) => classes::DEVICE_CERTIFICATE,
            Admitter::RecoverySigner(_) => classes::DEVICE_CERTIFICATE_RECOVERY,
            Admitter::OrgEnrollment(_) => classes::DEVICE_CERTIFICATE_ORG,
        }
    }
}

/// Authority confirmation of the approving key for an agent's first certificate (§4.2).
/// The digest covers the approving device's signed certificate, including both device IDs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsoredAdmission {
    pub org: OrgId,
    pub kind: PrincipalKind,
    pub signer: VerifyingKey,
    pub confirmed_at: Timestamp,
    pub certificate_digest: [u8; 32],
}

impl SponsoredAdmission {
    /// Bind the exact signature as well as the admitted device and key.
    pub fn new(
        org: OrgId,
        kind: PrincipalKind,
        signer: VerifyingKey,
        confirmed_at: Timestamp,
        certificate: &crate::Signed<DeviceCertificate>,
    ) -> Result<Self, ProtoError> {
        certificate.verify(&signer)?;
        Ok(Self {
            org,
            kind,
            signer,
            confirmed_at,
            certificate_digest: tagged_digest(
                "ratatoskr.authority.device-certificate",
                certificate,
            )?,
        })
    }
}

impl Statement for SponsoredAdmission {
    fn statement_class(&self) -> StatementClass {
        classes::SPONSORED_ADMISSION
    }
}

/// A custodian key certified by its device (§4.1, §7.11), published in KT with its class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodianKeyCertificate {
    /// The certifying device.
    pub device: DeviceId,
    /// The custodian's HPKE (X25519) public key; secret envelopes are sealed to it.
    pub custodian_key: X25519Public,
    /// The custodian's separation class.
    pub custodian_class: CustodianClass,
    /// When it was certified.
    pub issued_at: Timestamp,
}

impl Statement for CustodianKeyCertificate {
    fn statement_class(&self) -> StatementClass {
        classes::CUSTODIAN_KEY
    }
}

/// A principal's kind (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrincipalKind {
    /// A human.
    Human,
    /// An agent.
    Agent,
    /// A service.
    Service,
    /// An extension host.
    ExtensionHost,
}

/// Key material an external-key role binding can name (§4.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyMaterial {
    /// A native Ed25519 key.
    Ed25519(VerifyingKey),
    /// An external Ed25519 signer (for example an HSM), whose role requires a live KT binding.
    ExternalEd25519(VerifyingKey),
    /// External Ed25519 signer whose signed declaration identifies its cloud operator.
    CloudKms {
        /// The public signing key.
        key: VerifyingKey,
        /// Operator name supplied by the principal, not hardware evidence.
        operator: String,
    },
    /// An SSH public key in OpenSSH format; signs with `sshsig`, namespace
    /// `ratatoskr-controller`.
    Ssh(String),
    /// An OpenPGP signing key or subkey by fingerprint, with its primary key's fingerprint.
    OpenPgp {
        /// The signing key's fingerprint.
        #[serde(with = "serde_bytes")]
        fingerprint: Vec<u8>,
        /// The primary key's fingerprint.
        #[serde(with = "serde_bytes")]
        primary: Vec<u8>,
    },
    /// A passkey: the statement digest is the WebAuthn challenge.
    Passkey {
        /// The credential ID.
        #[serde(with = "serde_bytes")]
        credential_id: Vec<u8>,
        /// The COSE public key.
        #[serde(with = "serde_bytes")]
        cose_key: Vec<u8>,
    },
    /// An S/MIME signing key, by its DER `SubjectPublicKeyInfo`: the key and not the certificate
    /// around it, which its issuer renews. It can sign inbound mail (§17.6) and nothing else.
    X509 {
        /// The `SubjectPublicKeyInfo`.
        #[serde(with = "serde_bytes")]
        spki: Vec<u8>,
    },
}

impl KeyMaterial {
    /// What a card can say about access to the key (§4.11).
    pub fn signer_disclosure(&self, passkey: Option<PasskeyKind>) -> Option<String> {
        match self {
            Self::CloudKms {operator, ..} => Some(format!("Declared cloud KMS operator {operator}: the KMS operator can sign whenever its policy allows. Policy changes are invisible to Ratatoskr.")),
            Self::ExternalEd25519(_) => Some("External signer custody is unspecified. If cloud-hosted, the KMS operator can sign whenever its policy allows.".into()),
            Self::Passkey { .. } => Some(passkey.map_or("passkey (backup state unknown)", PasskeyKind::disclosure).into()),
            _ => None,
        }
    }

    /// The key's identifier within a controller set.
    pub fn id(&self) -> Result<ControllerKeyId, ProtoError> {
        // The same physical key cannot count twice under different custody declarations.
        if let Self::CloudKms { operator, .. } = self
            && (operator.trim().is_empty()
                || operator.len() > 128
                || operator.chars().any(char::is_control))
        {
            return Err(ProtoError::Invalid("KMS operator"));
        }
        let native;
        let material = if let Self::ExternalEd25519(key) | Self::CloudKms { key, .. } = self {
            native = Self::Ed25519(*key);
            &native
        } else {
            self
        };
        Ok(ControllerKeyId(tagged_digest(
            "ratatoskr.controller-key",
            material,
        )?))
    }
}

/// A principal's controller set (§12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawControllerSet")]
pub struct ControllerSet {
    version: u64,
    keys: Vec<KeyMaterial>,
    use_threshold: u8,
    change_threshold: u8,
}

impl ControllerSet {
    /// A controller set. Refused when a threshold is zero or exceeds the key count.
    pub fn new(
        version: u64,
        keys: Vec<KeyMaterial>,
        use_threshold: u8,
        change_threshold: u8,
    ) -> Result<Self, ProtoError> {
        let n = keys.len();
        let fits = |threshold: u8| threshold >= 1 && usize::from(threshold) <= n;
        if !fits(use_threshold) || !fits(change_threshold) {
            return Err(ProtoError::Invalid("controller set: threshold"));
        }
        Ok(ControllerSet {
            version,
            keys,
            use_threshold,
            change_threshold,
        })
    }

    /// The set's version; `controller:change` names the base version it changes.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The keys.
    pub fn keys(&self) -> &[KeyMaterial] {
        &self.keys
    }

    /// Signatures needed to use the controller (default 1).
    pub fn use_threshold(&self) -> u8 {
        self.use_threshold
    }

    /// Signatures needed to change the set without an objection window.
    pub fn change_threshold(&self) -> u8 {
        self.change_threshold
    }

    /// A one-key set, which the principal's card labels seizable (§12.9).
    pub fn is_single_key(&self) -> bool {
        self.keys.len() == 1
    }
}

#[derive(Deserialize)]
struct RawControllerSet {
    version: u64,
    keys: Vec<KeyMaterial>,
    use_threshold: u8,
    change_threshold: u8,
}

impl TryFrom<RawControllerSet> for ControllerSet {
    type Error = ProtoError;

    fn try_from(raw: RawControllerSet) -> Result<Self, Self::Error> {
        ControllerSet::new(
            raw.version,
            raw.keys,
            raw.use_threshold,
            raw.change_threshold,
        )
    }
}

/// Backup eligibility and state in signed authenticator data (WebAuthn §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PasskeyKind {
    /// Single-device credential.
    DeviceBound,
    /// Multi-device credential with no backup reported yet.
    BackupEligible,
    /// Multi-device credential reporting a backup.
    BackedUp,
}

impl PasskeyKind {
    /// Read only after the assertion has been verified. Never infer hardware provenance.
    pub fn from_assertion(assertion: &crate::ControllerSignature) -> Option<Self> {
        let crate::ControllerSignature::WebAuthn {
            authenticator_data, ..
        } = assertion
        else {
            return None;
        };
        match authenticator_data.get(32)? & 0x18 {
            0 => Some(Self::DeviceBound),
            0x08 => Some(Self::BackupEligible),
            0x18 => Some(Self::BackedUp),
            _ => None,
        }
    }

    /// What was known when the key signed.
    pub fn disclosure(self) -> &'static str {
        match self {
            Self::DeviceBound => "device-bound passkey",
            Self::BackupEligible => {
                "sync-capable passkey (no backup reported). Sync provider account recovery can affect its security"
            }
            Self::BackedUp => {
                "synced passkey (backup reported). Its security depends on the sync provider’s account recovery"
            }
        }
    }
}

/// Public role snapshot when the credential was signed (§4.1, §4.11).
/// Never substitutes for the live journal, status monitor and KT checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRole {
    /// Commitment to the exact external key including its provider, if any.
    pub key: ControllerKeyId,
    /// Only this purpose was granted.
    pub role: crate::BindingRole,
    /// Inclusive start of the two-way binding.
    pub valid_from: Timestamp,
    /// Exclusive end, independently of credential renewal.
    pub expires: Timestamp,
}

/// The objection windows an org chose for its principals (§3.9, §12.9), oldest first: each stands for
/// what is sequenced from its time on, and the shipped one before the first. Whoever judges a journal
/// again therefore judges every entry by the window it was made under.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectionWindows(Vec<(Timestamp, DurationMs)>);

impl ObjectionWindows {
    /// The window for what was sequenced at `at`.
    pub fn at(&self, at: Timestamp) -> DurationMs {
        let chosen = self.0.iter().rev().find(|(from, _)| *from <= at);
        chosen.map_or(
            rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
            |(_, window)| *window,
        )
    }

    /// Those of a principal whose credential is issued at `now` where `window` is in force.
    pub fn issued(window: DurationMs, now: Timestamp) -> Self {
        Self::default().changed_to(window, now).unwrap_or_default()
    }

    /// These with `window` in force from `now` on; nothing where it is in force already.
    pub fn changed_to(&self, window: DurationMs, now: Timestamp) -> Option<Self> {
        let last = self
            .0
            .last()
            .map_or(Timestamp::UNIX_EPOCH, |(from, _)| *from);
        if self.at(last.max(now)) == window {
            return None;
        }
        let mut next = self.clone();
        next.0.retain(|(from, _)| *from < now);
        next.0.push((now, window));
        Some(next)
    }

    /// Whether these say all that `held` says, and at most something for later.
    pub fn extends(&self, held: &Self) -> bool {
        self.0.starts_with(&held.0)
    }

    /// Whether each window is within its bound and they are in order.
    pub fn is_valid(&self) -> bool {
        let bound = rtk_types::defaults::Param::ControllerObjectionWindow;
        self.0.is_sorted_by(|a, b| a.0 < b.0)
            && self.0.iter().all(|(_, window)| {
                bound
                    .check(rtk_types::defaults::Value::Duration(*window))
                    .is_ok()
            })
    }

    fn is_shipped(&self) -> bool {
        self.0.is_empty()
    }
}

/// One window for everything.
impl From<DurationMs> for ObjectionWindows {
    fn from(window: DurationMs) -> Self {
        Self(vec![(Timestamp::UNIX_EPOCH, window)])
    }
}

impl From<&Self> for ObjectionWindows {
    fn from(windows: &Self) -> Self {
        windows.clone()
    }
}

/// A principal credential (§4.1), issued by the identity authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalCredential {
    /// Re-identified after total loss (§4.6). Signed for every device, without naming the old identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reissued: bool,
    /// Random public opening of the principal's binding to its home (§4.1, §18.1).
    /// Older credentials without it can be used within their own org only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_nonce: Option<[u8; 16]>,
    /// The member whose agent this is, because it added it (§4.2). Whoever sees the agent's name sees
    /// this. Nobody's for whom the organization itself let in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_of: Option<PrincipalId>,
    /// An agent that may add agents of its own: whoever added it allowed that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub may_add_agents: bool,
    /// Kind only, never the credential ID of the first-device authenticator (§4.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_passkey: Option<PasskeyKind>,
    /// Digests of completed recovery mandates (§4.6). A receipt survives renewal and
    /// certifies only that action, never a continuing role.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_receipts: Vec<[u8; 32]>,
    /// Public attributes as issued. Status sources and private proofs stay with the monitor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_roles: Vec<CredentialRole>,
    /// The principal.
    pub principal_id: PrincipalId,
    /// Its kind.
    pub kind: PrincipalKind,
    /// Its org.
    pub org: OrgId,
    /// Its handle, `name@org.example`, if it has one (§13.9).
    pub handle: Option<String>,
    /// The controller set: for agents and services; for a human, the controller keys of its
    /// user-verified devices plus the recovery signer.
    pub controller_set: Option<ControllerSet>,
    /// How long the principal and its devices may object to a change of its controllers (§12.9).
    #[serde(default, skip_serializing_if = "ObjectionWindows::is_shipped")]
    pub objection_windows: ObjectionWindows,
    /// When it was issued.
    pub issued_at: Timestamp,
    /// When it expires.
    pub expiry: Timestamp,
}

impl PrincipalCredential {
    /// Mint a random 128-bit principal ID from a fresh, uniformly random nonce. The two
    /// fixed-width inputs bind the ID to the org across device, handle and root changes.
    pub fn id_for_home(org: OrgId, nonce: [u8; 16]) -> PrincipalId {
        let input = [
            b"ratatoskr.principal-home/1".as_slice(),
            org.as_bytes(),
            &nonce,
        ]
        .concat();
        let mut id = [0; 16];
        id.copy_from_slice(&rtk_crypto::sha256(&input)[..16]);
        PrincipalId::from_bytes(id)
    }

    /// Check the ID independently of who signed the credential. An absent opening
    /// requires fresh evidence. A different opening cannot transfer the principal.
    pub fn require_home(&self) -> Result<(), rtk_types::Outcome> {
        Self::check_home(self.principal_id, self.org, self.home_nonce)
    }

    /// The same check for a home-signed admission carrying the public opening.
    pub fn check_home(
        principal: PrincipalId,
        org: OrgId,
        nonce: Option<[u8; 16]>,
    ) -> Result<(), rtk_types::Outcome> {
        let nonce = nonce.ok_or(rtk_types::Outcome::PolicyInputStale)?;
        if principal != Self::id_for_home(org, nonce) {
            return Err(rtk_types::Outcome::SignatureInvalid);
        }
        Ok(())
    }
}

impl Statement for PrincipalCredential {
    fn statement_class(&self) -> StatementClass {
        classes::PRINCIPAL_CREDENTIAL
    }
}

/// A KeyPackage reference: the KeyPackage's hash reference (32 bytes for the adopted suites).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyPackageRef(pub [u8; 32]);

/// Join-consent (§4.3): signed by the invitee's endpoint before any commit or Welcome exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JoinConsent {
    /// The space.
    pub space: SpaceId,
    /// The invitee's KeyPackage.
    pub key_package_ref: KeyPackageRef,
    /// The inviting principal.
    pub inviter_principal: PrincipalId,
    /// When the consent lapses.
    pub expiry: Timestamp,
    /// What the invitee answers, when it came by a join link: the digest of the link's
    /// declaration and its own redemption (§13.8). It consents to that link's guest role, so an
    /// Add that shows no redemption, or another one, is not what it consented to. A consent to an
    /// ordinary invitation keeps the encoding consents had before links existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redemption: Option<[u8; 32]>,
}

impl<'de> Deserialize<'de> for JoinConsent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            space: SpaceId,
            key_package_ref: KeyPackageRef,
            inviter_principal: PrincipalId,
            expiry: Timestamp,
            #[serde(default)]
            redemption: crate::compat::Newer<Option<[u8; 32]>>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        Ok(JoinConsent {
            space: fields.space,
            key_package_ref: fields.key_package_ref,
            inviter_principal: fields.inviter_principal,
            expiry: fields.expiry,
            redemption: fields.redemption.0,
        })
    }
}

impl Statement for JoinConsent {
    fn statement_class(&self) -> StatementClass {
        classes::JOIN_CONSENT
    }
}

/// A device's signed, public GroupInfo, kept separately from all MLS secrets (§4.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejoinPoint {
    pub space: SpaceId,
    pub certificate: DeviceCertificate,
    pub epoch: u64,
    pub members: Vec<DeviceCertificate>,
    #[serde(with = "serde_bytes")]
    pub info: Vec<u8>,
}
impl Statement for RejoinPoint {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.mls.rejoin-point", rtk_crypto::KeyClass::Device)
    }
}
