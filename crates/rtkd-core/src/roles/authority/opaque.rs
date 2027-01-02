//! OPAQUE exchanges and purpose-scoped web sessions (PRD §4.11, §4.8; spec 02 §3.9).
//!
//! OPAQUE serves two uses only: backup retrieval and a bridge or gateway web session. A password
//! never authenticates to the broker and never reads an L3 link, with or without this feature.
//! Exchange state belongs to the live role process: it expires in five minutes, is consumed by
//! its finish call even when that fails, and does not survive a restart.
use super::protocol::{AuthorityResponse, Secret};
use rtk_authority::{Authority, OpaquePurpose, OpaqueRegistration, OpaqueRegistrationUpload};
use rtk_crypto::KeyStore;
use rtk_proto::Signed;
use rtk_store::{JournalApplier, JournalStore};
#[cfg(feature = "opaque")]
use rtk_types::Timestamp;
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};

/// Names a login exchange the role is holding.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OpaqueLoginId([u8; 16]);

#[cfg(feature = "opaque")]
impl OpaqueLoginId {
    fn part_context(self, offset: u32) -> Vec<u8> {
        [
            b"ratatoskr.authority.backup-part/1".as_slice(),
            &self.0,
            &offset.to_be_bytes(),
        ]
        .concat()
    }

    /// Each continuation proves possession of this login's OPAQUE session key.
    pub fn part_proof(self, session: &rtk_crypto::OpaqueSecret, offset: u32) -> Secret {
        zeroize::Zeroizing::new(
            rtk_crypto::hmac_sha256(session.as_ref(), &self.part_context(offset)).to_vec(),
        )
    }
}

/// Public protocol messages. Uploads, finalizations and session credentials travel as the
/// frame's secret.
#[derive(Serialize, Deserialize)]
pub enum OpaqueOperation {
    Backup(Signed<rtk_authority::BackupControl>),
    Register(Signed<OpaqueRegistration>),
    /// The frame's secret is the OPAQUE record upload.
    Upload {
        authorization: Signed<OpaqueRegistrationUpload>,
        #[serde(with = "serde_bytes")]
        encrypted_backup: Option<Vec<u8>>,
    },
    Login {
        principal: PrincipalId,
        purpose: OpaquePurpose,
        #[serde(with = "serde_bytes")]
        request: Vec<u8>,
    },
    /// The frame's secret is the client's finalization.
    Finish(OpaqueLoginId),
    /// Only finish a bridge login, before any other purpose's private reply is created.
    FinishBridge(OpaqueLoginId),
    /// The frame's secret is the credential issued by a bridge or gateway `Finish`.
    WebSession(OpaquePurpose),
    EndBridgeSession,
    FinishBackup(OpaqueLoginId),
    StageBackup {
        authorization: Signed<OpaqueRegistrationUpload>,
        offset: u32,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    ReadBackup {
        login: OpaqueLoginId,
        offset: u32,
    },
    /// The same file for a device whose person has the code that opens it and no passphrase.
    FetchBackup {
        request: Signed<rtk_authority::BackupControl>,
        offset: u32,
    },
}

impl rtk_proto::FrameBody for OpaqueOperation {
    const CAP: &'static str = "identity.backup/1";
    const OP: &'static str = "opaque";
}

impl OpaqueOperation {
    /// Only backup exchanges may cross the public organization transport.
    pub(super) fn is_backup(&self) -> bool {
        let purpose = match self {
            Self::Register(s) => s.statement.purpose,
            Self::StageBackup { authorization, .. } | Self::Upload { authorization, .. } => {
                authorization.statement.purpose
            }
            Self::Login { purpose, .. } => *purpose,
            Self::ReadBackup { .. }
            | Self::FetchBackup { .. }
            | Self::Backup(_)
            | Self::FinishBackup(_) => return true,
            _ => return false,
        };
        purpose == OpaquePurpose::BackupRetrieval
    }
}

/// The purpose gate, ahead of everything else. A password never authenticates to the broker and
/// never reads a link, so those purposes are `policy-denied` in every build; only a purpose that
/// is allowed can be merely `capability-absent`.
fn check_purpose(operation: &OpaqueOperation) -> rtk_authority::Result<()> {
    let purpose = match operation {
        OpaqueOperation::Register(request) => request.statement.purpose,
        OpaqueOperation::StageBackup { authorization, .. }
        | OpaqueOperation::Upload { authorization, .. } => authorization.statement.purpose,
        OpaqueOperation::Login { purpose, .. } | OpaqueOperation::WebSession(purpose) => *purpose,
        OpaqueOperation::ReadBackup { .. }
        | OpaqueOperation::FetchBackup { .. }
        | OpaqueOperation::Backup(_)
        | OpaqueOperation::FinishBackup(_) => OpaquePurpose::BackupRetrieval,
        OpaqueOperation::Finish(_) => return Ok(()),
        OpaqueOperation::FinishBridge(_) | OpaqueOperation::EndBridgeSession => {
            OpaquePurpose::BridgeSession
        }
    };
    rtk_authority::require_opaque(purpose)?;
    // Other workspace members can enable OPAQUE in the dependency alone.
    if !cfg!(feature = "opaque") {
        return Err(rtk_authority::Error::Refused(Outcome::CapabilityAbsent));
    }
    Ok(())
}

#[cfg_attr(not(feature = "opaque"), allow(dead_code))]
#[derive(Default)]
pub(super) struct Sessions {
    #[cfg(feature = "opaque")]
    uploads: std::collections::BTreeMap<PrincipalId, (Signed<OpaqueRegistrationUpload>, Vec<u8>)>,
    #[cfg(feature = "opaque")]
    downloads: std::collections::BTreeMap<OpaqueLoginId, Download>,
    #[cfg(feature = "opaque")]
    logins: std::collections::VecDeque<(OpaqueLoginId, Pending)>,
    #[cfg(feature = "opaque")]
    web: std::collections::BTreeMap<[u8; 32], WebSession>,
}

#[cfg(feature = "opaque")]
const MAX_LOGINS: usize = 32;
#[cfg(feature = "opaque")]
const MAX_WEB_SESSIONS: usize = 128;

#[cfg(feature = "opaque")]
fn eviction(
    held: impl ExactSizeIterator<Item = rtk_authority::RequesterKey>,
    requester: rtk_authority::RequesterKey,
) -> Option<usize> {
    // Only unfinished exchanges are evictable. The authority charges the
    // account and requester independently before a login reaches this queue.
    const PER_REQUESTER: usize = 4;
    let full = held.len() >= MAX_LOGINS;
    let mut own = held
        .enumerate()
        .filter_map(|(i, k)| (k == requester).then_some(i));
    let first = own.next();
    if first.is_some() && own.count() + 1 >= PER_REQUESTER {
        first
    } else {
        full.then_some(0)
    }
}
#[cfg(feature = "opaque")]
struct Pending {
    requester: rtk_authority::RequesterKey,
    login: rtk_authority::OpaqueLogin,
    purpose: OpaquePurpose,
    expiry: Timestamp,
}
#[cfg(feature = "opaque")]
struct WebSession {
    label: &'static str,
    principal: PrincipalId,
    purpose: OpaquePurpose,
    expiry: Timestamp,
}

#[cfg(feature = "opaque")]
fn require_live_human(
    kind: rtk_proto::PrincipalKind,
    revoked: bool,
    expiry: Timestamp,
    now: Timestamp,
) -> rtk_authority::Result<()> {
    if kind != rtk_proto::PrincipalKind::Human || revoked || now >= expiry {
        return Err(rtk_authority::Error::Refused(Outcome::NotAdmitted));
    }
    Ok(())
}

#[cfg(feature = "opaque")]
const MAX_TRANSFERS: usize = 4;

#[cfg(feature = "opaque")]
struct Download {
    principal: PrincipalId,
    session: rtk_crypto::OpaqueSecret,
    expiry: Timestamp,
    bytes: Vec<u8>,
    digest: [u8; 32],
    next: usize,
}

#[cfg(feature = "opaque")]
impl Download {
    fn take(&mut self) -> AuthorityResponse {
        let part = backup_part(self.principal, &self.bytes, self.digest, self.next);
        self.next = (self.next + rtk_authority::BACKUP_PART).min(self.bytes.len());
        part
    }
}

#[cfg(feature = "opaque")]
fn backup_part(
    principal: PrincipalId,
    backup: &[u8],
    digest: [u8; 32],
    offset: usize,
) -> AuthorityResponse {
    let end = (offset + rtk_authority::BACKUP_PART).min(backup.len());
    AuthorityResponse::BackupPart {
        principal,
        total: backup.len() as u32,
        digest,
        bytes: backup[offset..end].to_vec(),
    }
}

impl Sessions {
    #[cfg(feature = "opaque")]
    fn prune(&mut self, now: Timestamp) {
        self.uploads
            .retain(|_, (auth, _)| now < auth.statement.expiry);
        self.downloads.retain(|_, transfer| now < transfer.expiry);
        self.logins.retain(|(_, login)| now < login.expiry);
        self.web.retain(|_, session| now < session.expiry);
    }

    pub(super) async fn call<P: JournalApplier, J: JournalStore, K: KeyStore + 'static>(
        &mut self,
        authority: &Authority<P, J, K>,
        operation: OpaqueOperation,
        secret: Option<Secret>,
        requester: rtk_authority::RequesterKey,
    ) -> rtk_authority::Result<(AuthorityResponse, Option<Secret>)> {
        use rtk_authority::Error;
        // A forbidden purpose is refused before any feature check or allocation.
        check_purpose(&operation)?;
        #[cfg(not(feature = "opaque"))]
        {
            let _ = (authority, secret, requester);
            Err(Error::Refused(Outcome::CapabilityAbsent))
        }
        #[cfg(feature = "opaque")]
        {
            use rand_core::RngCore;
            use rtk_crypto::OsRng;
            use rtk_env::Clock;
            use rtk_types::DurationMs;
            use zeroize::Zeroizing;
            let now = rtk_env::SystemClock.now();
            self.prune(now);
            let expiry = now.saturating_add(DurationMs::from_mins(5));
            let mut outgoing = None;
            let response = match operation {
                OpaqueOperation::Backup(request) if secret.is_none() => {
                    let principal = request.statement.principal;
                    let removing = request.statement.remove.is_some();
                    let status = authority.control_backup(request).await?;
                    if removing {
                        self.downloads.retain(|_, held| held.principal != principal);
                        self.uploads.remove(&principal);
                    }
                    AuthorityResponse::BackupStatus(status)
                }
                OpaqueOperation::Backup(_) => return Err(Error::Refused(Outcome::Malformed)),
                OpaqueOperation::FetchBackup { request, offset } => {
                    if secret.is_some() {
                        return Err(Error::Refused(Outcome::Malformed));
                    }
                    let principal = request.statement.principal;
                    let bytes = authority.sealed_backup(request).await?;
                    if offset as usize >= bytes.len() {
                        return Err(Error::Refused(Outcome::CasConflict));
                    }
                    backup_part(
                        principal,
                        &bytes,
                        rtk_crypto::sha256(&bytes),
                        offset as usize,
                    )
                }
                OpaqueOperation::Register(request) => {
                    if secret.is_some() {
                        return Err(Error::Refused(Outcome::Malformed));
                    }
                    AuthorityResponse::OpaqueMessage {
                        login: None,
                        response: authority.opaque_registration(request, &mut OsRng).await?,
                        label: rtk_authority::OPAQUE_HOST_PATH.into(),
                    }
                }
                OpaqueOperation::StageBackup {
                    authorization,
                    offset,
                    bytes,
                } => {
                    use rtk_authority::{BACKUP_PART, MAX_ENCRYPTED_BACKUP};
                    let principal = authorization.statement.principal;
                    if secret.is_some()
                        || bytes.is_empty()
                        || bytes.len() > BACKUP_PART
                        || (offset as usize).saturating_add(bytes.len()) > MAX_ENCRYPTED_BACKUP
                    {
                        return Err(Error::Refused(Outcome::PolicyDenied));
                    }
                    authority.check_backup_part(&authorization).await?;
                    if offset == 0 {
                        if self.uploads.len() >= MAX_TRANSFERS
                            && !self.uploads.contains_key(&principal)
                        {
                            return Err(Error::Refused(Outcome::Overloaded));
                        }
                        self.uploads.insert(principal, (authorization, bytes));
                    } else {
                        let (_, staged) = self
                            .uploads
                            .get_mut(&principal)
                            .filter(|(held, staged)| {
                                *held == authorization && staged.len() == offset as usize
                            })
                            .ok_or(Error::Refused(Outcome::CasConflict))?;
                        staged.extend_from_slice(&bytes);
                    }
                    AuthorityResponse::Done
                }
                OpaqueOperation::ReadBackup { login, offset } => {
                    let proof = secret.ok_or(Error::Refused(Outcome::NotAdmitted))?;
                    let held = self
                        .downloads
                        .get_mut(&login)
                        .ok_or(Error::Refused(Outcome::NotAdmitted))?;
                    rtk_crypto::verify_hmac_sha256(
                        held.session.as_ref(),
                        &login.part_context(offset),
                        &proof,
                    )
                    .map_err(|_| Error::Refused(Outcome::NotAdmitted))?;
                    if held.next != offset as usize {
                        return Err(Error::Refused(Outcome::CasConflict));
                    }
                    let part = held.take();
                    if held.next == held.bytes.len() {
                        self.downloads.remove(&login);
                    }
                    part
                }
                OpaqueOperation::Upload {
                    authorization,
                    encrypted_backup,
                } => {
                    let upload = secret.ok_or(Error::Refused(Outcome::Malformed))?;
                    let (principal, purpose) = (
                        authorization.statement.principal,
                        authorization.statement.purpose,
                    );
                    let encrypted_backup = if purpose == OpaquePurpose::BackupRetrieval
                        && encrypted_backup.is_none()
                    {
                        if self
                            .uploads
                            .get(&principal)
                            .is_none_or(|(held, _)| held != &authorization)
                        {
                            return Err(Error::Refused(Outcome::CasConflict));
                        }
                        self.uploads.remove(&principal).map(|(_, bytes)| bytes)
                    } else {
                        encrypted_backup
                    };
                    authority
                        .store_opaque_record(authorization, upload, encrypted_backup)
                        .await?;
                    if purpose == OpaquePurpose::BackupRetrieval {
                        self.downloads.retain(|_, held| held.principal != principal);
                        self.uploads.remove(&principal);
                        use rtk_env::log::{Step, note};
                        note!(
                            Info,
                            Step::Enrollment,
                            "verified the complete signed backup and committed its replacement",
                            principal
                        );
                    }
                    // A replaced record ends the sessions the old passphrase opened.
                    self.web.retain(|_, session| {
                        session.principal != principal || session.purpose != purpose
                    });
                    AuthorityResponse::Done
                }
                OpaqueOperation::Login {
                    principal,
                    purpose,
                    request,
                } => {
                    if secret.is_some() {
                        return Err(Error::Refused(Outcome::Malformed));
                    }
                    let mut id = [0; 16];
                    OsRng.fill_bytes(&mut id);
                    let id = OpaqueLoginId(id);
                    let (login, response) = authority
                        .opaque_login(requester, principal, purpose, request, &mut OsRng)
                        .await?;
                    if let Some(index) = eviction(
                        self.logins.iter().map(|(_, held)| held.requester),
                        requester,
                    ) {
                        self.logins.remove(index);
                    }
                    self.logins.push_back((
                        id,
                        Pending {
                            requester,
                            login,
                            purpose,
                            expiry,
                        },
                    ));
                    AuthorityResponse::OpaqueMessage {
                        login: Some(id),
                        response,
                        label: rtk_authority::OPAQUE_HOST_PATH.into(),
                    }
                }
                OpaqueOperation::Finish(id)
                | OpaqueOperation::FinishBridge(id)
                | OpaqueOperation::FinishBackup(id) => {
                    let (index, (_, pending)) = self
                        .logins
                        .iter()
                        .enumerate()
                        .find(|(_, (held, _))| *held == id)
                        .ok_or(Error::Refused(Outcome::NotAdmitted))?;
                    if matches!(operation, OpaqueOperation::FinishBackup(_))
                        && pending.purpose != OpaquePurpose::BackupRetrieval
                    {
                        return Err(Error::Refused(Outcome::NotAdmitted));
                    }
                    if matches!(operation, OpaqueOperation::FinishBridge(_))
                        && pending.purpose != OpaquePurpose::BridgeSession
                    {
                        return Err(Error::Refused(Outcome::NotAdmitted));
                    }
                    if pending.purpose != OpaquePurpose::BackupRetrieval
                        && self.web.len() >= MAX_WEB_SESSIONS
                    {
                        return Err(Error::Overloaded {
                            retry_after: DurationMs::from_mins(1),
                        });
                    }
                    // Only a finalization attempt consumes the exchange.
                    let (_, pending) = self
                        .logins
                        .remove(index)
                        .ok_or(Error::Refused(Outcome::NotAdmitted))?;
                    let finalization = secret.ok_or(Error::Refused(Outcome::Malformed))?;
                    let access = authority
                        .finish_opaque_login(pending.login, finalization)
                        .await?;
                    if access.purpose == OpaquePurpose::BackupRetrieval
                        && access
                            .encrypted_backup
                            .as_ref()
                            .is_some_and(|b| b.len() > rtk_authority::BACKUP_PART)
                    {
                        if self.downloads.len() >= MAX_TRANSFERS {
                            return Err(Error::Refused(Outcome::Overloaded));
                        }
                        let bytes = access
                            .encrypted_backup
                            .ok_or(Error::Refused(Outcome::NotAdmitted))?;
                        let mut transfer = Download {
                            principal: access.principal,
                            session: access.session_key,
                            expiry,
                            digest: rtk_crypto::sha256(&bytes),
                            bytes,
                            next: 0,
                        };
                        let part = transfer.take();
                        self.downloads.insert(id, transfer);
                        return Ok((part, None));
                    }
                    if access.purpose != OpaquePurpose::BackupRetrieval {
                        let record = authority.principal(access.principal).await?;
                        let credential = &record.enrollment.credential.statement;
                        require_live_human(
                            credential.kind,
                            record.revoked,
                            credential.expiry,
                            now,
                        )?;
                        // The credential is bound to this exchange through its session key.
                        let mut credential = Zeroizing::new(vec![0; 32]);
                        rtk_crypto::hkdf_sha256(
                            b"ratatoskr.authority.opaque-web-session/1",
                            access.session_key.as_ref(),
                            &id.0,
                            &mut credential,
                        )?;
                        self.web.insert(
                            rtk_crypto::sha256(&credential),
                            WebSession {
                                label: access.label,
                                principal: access.principal,
                                purpose: access.purpose,
                                expiry,
                            },
                        );
                        outgoing = Some(credential);
                    }
                    AuthorityResponse::OpaqueAccess {
                        principal: access.principal,
                        purpose: access.purpose,
                        encrypted_backup: access.encrypted_backup,
                        expiry,
                        label: access.label.into(),
                    }
                }
                OpaqueOperation::EndBridgeSession | OpaqueOperation::WebSession(_) => {
                    let credential = secret.ok_or(Error::Refused(Outcome::NotAdmitted))?;
                    let digest = rtk_crypto::sha256(&credential);
                    let purpose = if let OpaqueOperation::WebSession(purpose) = operation {
                        purpose
                    } else {
                        OpaquePurpose::BridgeSession
                    };
                    let session = self
                        .web
                        .get(&digest)
                        .filter(|session| session.purpose == purpose)
                        .ok_or(Error::Refused(Outcome::NotAdmitted))?;
                    // A session ends with its principal.
                    let record = authority.principal(session.principal).await?;
                    let credential = &record.enrollment.credential.statement;
                    require_live_human(credential.kind, record.revoked, credential.expiry, now)?;
                    if matches!(operation, OpaqueOperation::EndBridgeSession) {
                        self.web.remove(&digest);
                        return Ok((AuthorityResponse::Done, None));
                    }
                    AuthorityResponse::OpaqueAccess {
                        principal: session.principal,
                        purpose,
                        encrypted_backup: None,
                        expiry: session.expiry,
                        label: session.label.into(),
                    }
                }
            };
            Ok((response, outgoing))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_crypto::{KeyClass, SigningKey};
    use rtk_types::{DeviceId, DurationMs, HasOutcome};

    #[cfg(feature = "opaque")]
    #[test]
    fn pending_logins_evict_in_arrival_order_and_isolate_requesters() {
        let key = |n| rtk_authority::RequesterKey::from_bytes([n; 32]);
        let mut held = vec![key(0), key(1), key(2), key(1), key(1), key(1)];
        assert_eq!(eviction(held.iter().copied(), key(1)), Some(1));
        assert_eq!(eviction(held.iter().copied(), key(2)), None);
        held.extend((6..32).map(key));
        assert_eq!(eviction(held.iter().copied(), key(32)), Some(0));
        assert_eq!(eviction(held.iter().copied(), key(1)), Some(1));
    }

    #[cfg(feature = "opaque")]
    #[test]
    fn web_access_requires_an_unexpired_active_human() {
        use rtk_proto::PrincipalKind::*;
        let now = Timestamp::from_millis(42);
        let future = Timestamp::from_millis(43);
        assert!(require_live_human(Human, false, future, now).is_ok());
        for (kind, revoked, expiry) in [
            (Agent, false, future),
            (ExtensionHost, false, future),
            (Service, false, future),
            (Human, true, future),
            (Human, false, now),
            (Human, false, Timestamp::UNIX_EPOCH),
        ] {
            assert_eq!(
                require_live_human(kind, revoked, expiry, now)
                    .unwrap_err()
                    .outcome(),
                Outcome::NotAdmitted
            );
        }
    }

    fn every_operation(purpose: OpaquePurpose) -> Vec<OpaqueOperation> {
        let key = SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(1), KeyClass::Device);
        let principal = PrincipalId::from_bytes([1; 16]);
        let device = DeviceId::from_bytes([1; 16]);
        let expiry = rtk_types::Timestamp::from_millis(1).saturating_add(DurationMs::from_mins(1));
        vec![
            OpaqueOperation::Register(
                Signed::sign(
                    OpaqueRegistration {
                        purpose,
                        principal,
                        device,
                        request: vec![],
                        expiry,
                    },
                    &key,
                )
                .unwrap(),
            ),
            OpaqueOperation::Upload {
                authorization: Signed::sign(
                    OpaqueRegistrationUpload {
                        previous: 0,
                        purpose,
                        principal,
                        device,
                        record_digest: [0; 32],
                        backup_digest: None,
                        nonce: [0; 16],
                        expiry,
                    },
                    &key,
                )
                .unwrap(),
                encrypted_backup: None,
            },
            OpaqueOperation::Login {
                principal,
                purpose,
                request: vec![],
            },
            OpaqueOperation::WebSession(purpose),
        ]
    }

    #[test]
    fn only_backup_steps_cross_the_public_authority_channel() {
        for purpose in [
            OpaquePurpose::BackupRetrieval,
            OpaquePurpose::BridgeSession,
            OpaquePurpose::GatewaySession,
            OpaquePurpose::BrokerAuthentication,
            OpaquePurpose::LinkRead,
        ] {
            for operation in every_operation(purpose) {
                assert_eq!(
                    operation.is_backup(),
                    purpose == OpaquePurpose::BackupRetrieval
                        && !matches!(operation, OpaqueOperation::WebSession(_))
                );
            }
        }
        let id = super::OpaqueLoginId([0; 16]);
        assert!(!OpaqueOperation::Finish(id).is_backup());
        assert!(!OpaqueOperation::FinishBridge(id).is_backup());
        assert!(OpaqueOperation::FinishBackup(id).is_backup());
    }

    #[test]
    fn broker_and_link_purposes_are_denied_on_every_operation_in_every_build() {
        for purpose in [OpaquePurpose::BrokerAuthentication, OpaquePurpose::LinkRead] {
            for operation in every_operation(purpose) {
                assert_eq!(
                    check_purpose(&operation).unwrap_err().outcome(),
                    Outcome::PolicyDenied
                );
            }
        }
        for purpose in [
            OpaquePurpose::BackupRetrieval,
            OpaquePurpose::BridgeSession,
            OpaquePurpose::GatewaySession,
        ] {
            for operation in every_operation(purpose) {
                let expected = cfg!(feature = "opaque")
                    .then_some(())
                    .ok_or(Outcome::CapabilityAbsent);
                assert_eq!(check_purpose(&operation).map_err(|e| e.outcome()), expected);
            }
        }
    }
}
