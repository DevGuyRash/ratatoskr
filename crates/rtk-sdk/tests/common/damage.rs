#![allow(dead_code)]
//! Damage to the endpoint's own storage (PRD P8, §10.1), for the tests that show a fault of the endpoint is not a
//! verdict. Included by the tests that use it; the shared fixtures are also built into test
//! crates that have no database driver.

use crate::common::Member;
use rtk_types::MessageRef;
use std::time::Duration;

/// Change only the signature, keeping a decodable record and the honest statement intact.
pub fn alter_signature<T: rtk_proto::Statement + serde::de::DeserializeOwned>(bytes: &mut Vec<u8>) {
    let mut signed: rtk_proto::Signed<T> = rtk_codec::from_slice(bytes).unwrap();
    let mut signature = signed.signature.to_bytes();
    signature[0] ^= 1;
    signed.signature = rtk_crypto::Signature::from_bytes(&signature);
    *bytes = rtk_codec::to_vec(&signed).unwrap();
    let _: rtk_proto::Signed<T> = rtk_codec::from_slice(bytes).unwrap();
}

/// The plaintext a member keeps, altered in his database until the handle puts it back: the sealed
/// body of a message in the history or in the outbox, as a medium that returns it wrong.
pub struct DamagedBody {
    database: rusqlite::Connection,
    kind: &'static str,
    key: Vec<u8>,
    kept: Vec<u8>,
    /// For a whole record taken out: its value and body, which `lift` puts back.
    record: Option<(Vec<u8>, Option<Vec<u8>>)>,
}
impl DamagedBody {
    /// The body of a message in the history.
    pub fn new(member: &Member, message: MessageRef, alter: impl FnOnce(&mut Vec<u8>)) -> Self {
        Self::of(member, "message", Self::message_key(message), |kept| {
            let mut damaged = kept.to_vec();
            alter(&mut damaged);
            Some(damaged)
        })
    }
    /// The body of a message in the history, as bytes that do not decode.
    pub fn undecodable(member: &Member, message: MessageRef) -> Self {
        Self::new(member, message, |bytes| *bytes = vec![0xff, 0xff])
    }
    /// The body of a message in the history, which the database no longer holds.
    pub fn missing(member: &Member, message: MessageRef) -> Self {
        Self::of(member, "message", Self::message_key(message), |_| None)
    }
    pub fn message_key(message: MessageRef) -> Vec<u8> {
        let mut key = message.space.as_bytes().to_vec();
        key.extend_from_slice(&message.seq.0.to_be_bytes());
        key
    }
    /// The body of the one message still waiting in the outbox.
    pub fn pending(member: &Member, alter: impl FnOnce(&mut Vec<u8>)) -> Self {
        let key = Self::pending_key(member);
        Self::of(member, "outbox", key, |kept| {
            let mut damaged = kept.to_vec();
            alter(&mut damaged);
            Some(damaged)
        })
    }
    /// The body of the one message still waiting in the outbox, which the database no longer
    /// holds.
    pub fn pending_missing(member: &Member) -> Self {
        let key = Self::pending_key(member);
        Self::of(member, "outbox", key, |_| None)
    }
    fn pending_key(member: &Member) -> Vec<u8> {
        let database = rusqlite::Connection::open(&member.db).unwrap();
        database
            .query_row(
                "SELECT key FROM sdk_records WHERE kind='outbox' AND secret IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }
    /// The key of the external effect of a request, which the database no longer holds.
    pub fn effect_key_missing(
        member: &Member,
        space: rtk_types::SpaceId,
        request: rtk_types::RequestId,
    ) -> Self {
        Self::of(
            member,
            "effect-key",
            Self::request_key(space, request),
            |_| None,
        )
    }
    /// The key of the external effect of a request, with a bit of it changed.
    pub fn effect_key_changed(
        member: &Member,
        space: rtk_types::SpaceId,
        request: rtk_types::RequestId,
    ) -> Self {
        Self::of(
            member,
            "effect-key",
            Self::request_key(space, request),
            Self::flipped,
        )
    }
    /// The arguments a member keeps of a request, with a bit of them changed.
    pub fn request_args_changed(
        member: &Member,
        space: rtk_types::SpaceId,
        request: rtk_types::RequestId,
    ) -> Self {
        Self::of(
            member,
            "request",
            Self::request_key(space, request),
            Self::flipped,
        )
    }
    fn request_key(space: rtk_types::SpaceId, request: rtk_types::RequestId) -> Vec<u8> {
        let mut key = space.as_bytes().to_vec();
        key.extend_from_slice(request.as_bytes());
        key
    }
    fn flipped(kept: &[u8]) -> Option<Vec<u8>> {
        let mut damaged = kept.to_vec();
        damaged[0] ^= 1;
        Some(damaged)
    }
    /// Keeps the body, and puts `damage(kept)` in its place; none leaves the column empty.
    pub fn of(
        member: &Member,
        kind: &'static str,
        key: Vec<u8>,
        damage: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Self {
        let mut database = rusqlite::Connection::open(&member.db).unwrap();
        database.busy_timeout(Duration::from_secs(5)).unwrap();
        let tx = database
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let kept: Vec<u8> = tx
            .query_row(
                "SELECT secret FROM sdk_records WHERE kind=?1 AND key=?2",
                rusqlite::params![kind, key],
                |row| row.get(0),
            )
            .unwrap();
        let damaged = damage(&kept);
        assert_ne!(
            damaged.as_deref(),
            Some(kept.as_slice()),
            "a body to damage"
        );
        let changed = tx
            .execute(
                "UPDATE sdk_records SET secret=?3 WHERE kind=?1 AND key=?2",
                rusqlite::params![kind, key, damaged],
            )
            .unwrap();
        assert_eq!(changed, 1, "a record to change");
        tx.commit().unwrap();
        Self {
            database,
            kind,
            key,
            kept,
            record: None,
        }
    }
    /// The whole record of a message in the history, body and all, which the database no longer
    /// holds.
    pub fn record_missing(member: &Member, message: MessageRef) -> Self {
        Self::taken_out(member, "message", Self::message_key(message))
    }
    /// The record of a space, which the database no longer holds.
    pub fn space_record_missing(member: &Member, space: rtk_types::SpaceId) -> Self {
        Self::taken_out(member, "space", space.as_bytes().to_vec())
    }
    /// A stored record whose value still decodes but no longer has its original integrity.
    pub fn record_changed(
        member: &Member,
        kind: &'static str,
        key: Vec<u8>,
        alter: impl FnOnce(&mut Vec<u8>),
    ) -> Self {
        let damage = Self::taken_out(member, kind, key);
        let (value, secret) = damage.record.as_ref().unwrap();
        let mut changed = value.clone();
        alter(&mut changed);
        assert_ne!(&changed, value);
        damage
            .database
            .execute(
                "INSERT INTO sdk_records(kind, key, value, secret) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![kind, damage.key, changed, secret],
            )
            .unwrap();
        damage
    }
    pub fn taken_out(member: &Member, kind: &'static str, key: Vec<u8>) -> Self {
        let mut database = rusqlite::Connection::open(&member.db).unwrap();
        database.busy_timeout(Duration::from_secs(5)).unwrap();
        let tx = database
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let row: (Vec<u8>, Option<Vec<u8>>) = tx
            .query_row(
                "SELECT value, secret FROM sdk_records WHERE kind=?1 AND key=?2",
                rusqlite::params![kind, key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let removed = tx
            .execute(
                "DELETE FROM sdk_records WHERE kind=?1 AND key=?2",
                rusqlite::params![kind, key],
            )
            .unwrap();
        assert_eq!(removed, 1, "a record to take out");
        tx.commit().unwrap();
        Self {
            database,
            kind,
            key,
            kept: Vec::new(),
            record: Some(row),
        }
    }
    pub fn lift(self) {
        match self.record {
            Some((value, secret)) => self.database.execute(
                "INSERT INTO sdk_records(kind, key, value, secret) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(kind, key) DO UPDATE SET value=excluded.value, secret=excluded.secret",
                rusqlite::params![self.kind, self.key, value, secret],
            ),
            None => self.database.execute(
                "UPDATE sdk_records SET secret=?3 WHERE kind=?1 AND key=?2",
                rusqlite::params![self.kind, self.key, self.kept],
            ),
        }
        .unwrap();
    }
}

/// The damage a call meets, done again for each call.
pub type Damage<'a> = Box<dyn Fn() -> DamagedBody + Send + Sync + 'a>;

/// An external system whose every call meets damage to the endpoint's own storage: the damage is
/// done as the call starts and lifted as it returns, as a medium that fails for a moment. The
/// checks that run before the call, and the recording after it, see a healthy medium.
pub struct DamagedCall<'a, S> {
    pub inner: &'a S,
    pub damage: Damage<'a>,
}
impl<S: rtk_sdk::ExternalSystem> rtk_sdk::ExternalSystem for DamagedCall<'_, S> {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        self.inner.declaration()
    }
    fn target(&self) -> &str {
        self.inner.target()
    }
    fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
        self.inner.disclosure()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        // The endpoint may hold the SQLite writer while it waits for a runtime
        // worker. Leave that worker available during synchronous lock waits.
        let damage = tokio::task::block_in_place(&self.damage);
        let result = self.inner.call(permit, op, args).await;
        tokio::task::block_in_place(|| damage.lift());
        result
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.inner.lookup(permit).await
    }
}
