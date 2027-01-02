//! Partner servers that replaced their keys (PRD §18.1, §7.6).
//!
//! The configuration pins a partner by the key it had when the operator wrote the entry. A partner
//! that changes its keys shows the signed changes when it connects ([`KeyNews`]), and serves them
//! beside its public log. This server follows them by the one rule that endpoints and custodians
//! follow too ([`KeyNews::follow`]): both keys signed the change, it goes on from the log that the
//! entry pins, and where the entry names independent witnesses, the change stands in the log that
//! they signed. A second change away from the same key moves nobody.
//!
//! Inside this server a partner keeps one name, whatever key it uses: the ID of the oldest key it
//! was known by ([`Known::name`]). Links, routes, stored revocations and the mirrored journals are
//! filed under it, so a change of keys renames nothing. Only what goes over the wire or into a
//! signature names the key in use ([`Known::newest`]).

use std::path::{Path, PathBuf};

use rtk_crypto::VerifyingKey;
use rtk_env::log::{Step, note};
use rtk_kt::TransparencyPublicKey;
use rtk_proto::BrokerId;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

use crate::keys::{KeyNews, PinnedLog, ServerKeyRotation};
use crate::peer_trust::PeerKt;
use crate::{BrokerError, BrokerResult};

/// Beside the mirrored journals: whoever reads those with the server stopped needs it too.
const FILE: &str = "partner-keys.rce";

/// The changes this server followed, each checked when it was taken in.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Known {
    /// By the server key that each one retired.
    servers: Vec<ServerKeyRotation>,
    /// By the log key that each one retired. Apart from the others, because an organization's log
    /// can be pinned without its server: a partner may relay for it.
    logs: Vec<ServerKeyRotation>,
}

/// A partner's entry, for [`PartnerKeys::follow`].
pub(crate) struct Entry<'a> {
    pub key: VerifyingKey,
    /// The logs it pins.
    pub logs: Vec<&'a PeerKt>,
    /// Those of the lost server it stands in for (§18.4). Whoever pins witnesses for the one
    /// follows the other on no weaker word.
    pub lost: Vec<&'a PeerKt>,
}

/// The log of the organization whose people an appointed server serves (§18.4).
pub(crate) struct HomeLog {
    pub origin: String,
    /// The key that the home's log had, where the home left its witnessed heads.
    pub key: Option<TransparencyPublicKey>,
    pub witnesses: Option<rtk_kt::WitnessPolicy>,
}

impl Known {
    pub(crate) fn read(directory: &Path) -> BrokerResult<Self> {
        let path = directory.join(FILE);
        match std::fs::read(&path) {
            Ok(bytes) => crate::wire::decode(&bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(BrokerError::Config(format!(
                "cannot read {}: {error}",
                path.display()
            ))),
        }
    }

    fn write(&self, directory: &Path) -> BrokerResult<()> {
        crate::witnessing::persist(&directory.join(FILE), &crate::wire::encode(self)?)
    }

    /// The key in use now by the server that once signed with `key`.
    pub(crate) fn newest(&self, key: VerifyingKey) -> VerifyingKey {
        let mut key = key;
        while let Some(step) = self.server_from(&key) {
            key = step.verified().broker;
        }
        key
    }

    fn server_from(&self, key: &VerifyingKey) -> Option<&ServerKeyRotation> {
        self.servers
            .iter()
            .find(|step| step.verified().previous == *key)
    }

    /// The change that retired `key`.
    pub(crate) fn change_from(&self, key: &VerifyingKey) -> Option<crate::keys::KeyChange> {
        self.server_from(key).map(|step| step.verified().clone())
    }

    /// Every key that the server of `key` was known by, the oldest first.
    pub(crate) fn line(&self, key: VerifyingKey) -> Vec<VerifyingKey> {
        let mut keys = vec![self.newest(key)];
        while let Some(step) = self
            .servers
            .iter()
            .find(|step| keys.last() == Some(&step.verified().broker))
        {
            keys.push(step.verified().previous);
        }
        keys.reverse();
        keys
    }

    /// What this server files a partner under, whichever of its keys the configuration names.
    pub(crate) fn name(&self, key: &VerifyingKey) -> BrokerId {
        BrokerId::from_key(self.line(*key).first().unwrap_or(key))
    }

    /// The key in use now for the log that once signed with `key`.
    pub(crate) fn newest_log(&self, key: &TransparencyPublicKey) -> TransparencyPublicKey {
        let mut key = key;
        while let Some(step) = self.log_from(key) {
            key = &step.verified().log;
        }
        key.clone()
    }

    fn log_from(&self, key: &TransparencyPublicKey) -> Option<&ServerKeyRotation> {
        self.logs
            .iter()
            .find(|step| step.verified().previous_log == *key)
    }

    /// Whether `later` is `earlier` or a key that replaced it.
    pub(crate) fn log_leads(
        &self,
        earlier: &TransparencyPublicKey,
        later: &TransparencyPublicKey,
    ) -> bool {
        let mut key = earlier;
        loop {
            if key == later {
                return true;
            }
            match self.log_from(key) {
                Some(step) => key = &step.verified().log,
                None => return false,
            }
        }
    }

    /// Take a step that the operator put into a partner's entry ([`crate::config::PeerConfig`]).
    /// Whoever handed the file over vouches for it, so only its signatures are checked.
    fn vouch(&mut self, step: ServerKeyRotation) -> BrokerResult<bool> {
        let change = step.verify()?.clone();
        let fenced = || Err(BrokerError::refused(Outcome::Fenced));
        let mut any = false;
        match self.server_from(&change.previous) {
            Some(held) if held.verified() == &change => {}
            None if self.newest(change.broker) != change.previous => {
                self.servers.push(step.clone());
                any = true;
            }
            _ => return fenced(),
        }
        match self.log_from(&change.previous_log) {
            Some(held) if held.verified().log == change.log => {}
            None if self.newest_log(&change.log) != change.previous_log => {
                self.logs.push(step);
                any = true;
            }
            _ => return fenced(),
        }
        Ok(any)
    }

    /// Check `news` against the pinned `servers`, each with its log, and the pinned `logs`, all
    /// under their keys in use now, and take what is new. False where it leads nowhere from any of
    /// them. Of a server without a pinned log both signatures are all there is to check.
    fn take(
        &mut self,
        news: &KeyNews,
        servers: &[(VerifyingKey, Option<PinnedLog<'_>>)],
        logs: &[PinnedLog<'_>],
        now: rtk_types::Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<bool> {
        let mut any = false;
        for log in logs {
            let steps = news.follow_log(log, now, max_staleness)?;
            for step in steps {
                let change = step.verified();
                match self.log_from(&change.previous_log) {
                    Some(held) if held.verified() == change => {}
                    None if self.newest_log(&change.log) != change.previous_log => {
                        self.logs.push(step.clone());
                        any = true;
                    }
                    _ => return Err(BrokerError::refused(Outcome::Fenced)),
                }
            }
        }
        for (key, log) in servers {
            let steps = match log {
                Some(log) => news.follow(key, log, now, max_staleness)?,
                None => news.line.since(key)?,
            };
            for step in steps {
                let change = step.verified();
                match self.server_from(&change.previous) {
                    Some(held) if held.verified() == change => {}
                    Some(_) => return Err(BrokerError::refused(Outcome::Fenced)),
                    // A change back to a key that was left would make a circle of the line.
                    None if self.newest(change.broker) == change.previous => {
                        return Err(BrokerError::refused(Outcome::Fenced));
                    }
                    None => {
                        self.servers.push(step.clone());
                        any = true;
                    }
                }
            }
        }
        Ok(any)
    }
}

/// Keep the steps of `files`, in their order, for the partners of the server in `directory`.
pub(crate) fn install(
    directory: &Path,
    files: impl IntoIterator<Item = PathBuf>,
) -> BrokerResult<()> {
    let mut known = Known::read(directory)?;
    let mut any = false;
    for file in files {
        let step: ServerKeyRotation = crate::wire::decode(&crate::launch::read(&file)?)?;
        any |= known.vouch(step).map_err(|error| {
            BrokerError::Config(format!(
                "{} is not a change that goes on from what this server followed: {error}",
                file.display()
            ))
        })?;
    }
    if any {
        known.write(directory)?;
    }
    Ok(())
}

/// What a running server knows of its partners' keys.
pub(crate) struct PartnerKeys {
    directory: PathBuf,
    known: std::sync::RwLock<Known>,
}

impl PartnerKeys {
    pub(crate) fn open(directory: &Path) -> BrokerResult<Self> {
        Ok(Self {
            directory: directory.to_owned(),
            known: std::sync::RwLock::new(Known::read(directory)?),
        })
    }

    pub(crate) fn known(&self) -> Known {
        self.with(Known::clone)
    }

    pub(crate) fn with<T>(&self, read: impl FnOnce(&Known) -> T) -> T {
        read(&self.known.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Follow `news` from the keys that `peers` are known by now. Whether anything in it was new.
    pub(crate) fn follow(
        &self,
        news: &KeyNews,
        peers: &[Entry<'_>],
        now: rtk_types::Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<bool> {
        let mut known = self.known.write().unwrap_or_else(|e| e.into_inner());
        let pinned: Vec<Vec<(&PeerKt, TransparencyPublicKey)>> = peers
            .iter()
            .map(|peer| {
                let logs = peer.logs.iter().filter_map(|kt| {
                    let key = known.newest_log(&kt.log_key);
                    news.line.names_log(&key).then_some((*kt, key))
                });
                logs.collect()
            })
            .collect();
        let logs: Vec<PinnedLog<'_>> = pinned
            .iter()
            .flatten()
            .map(|(kt, key)| PinnedLog {
                origin: &kt.origin,
                key: Some(key),
                witnesses: &kt.witnesses,
            })
            .collect();
        let mut servers = Vec::new();
        for (peer, own) in peers.iter().zip(&pinned) {
            let key = known.newest(peer.key);
            if !news.line.names(&BrokerId::from_key(&key)) {
                continue;
            }
            let log = own.first().map(|(kt, key)| PinnedLog {
                origin: &kt.origin,
                key: Some(key),
                witnesses: &kt.witnesses,
            });
            let watched = || {
                let mut pinned = peer.logs.iter().chain(&peer.lost);
                pinned.any(|kt| !kt.witnesses.is_member_operated())
            };
            if log.is_none() && watched() {
                note!(
                    Warn,
                    Step::Broker,
                    "a partner server changed its key in a log that its entry does not pin, so no witness can confirm it. Get the signed change from its operator and name it in key_changes of the entry"
                );
                return Err(BrokerError::refused(Outcome::SignatureInvalid));
            }
            servers.push((key, log));
        }
        if servers.is_empty() && logs.is_empty() {
            // Told apart for the operator: a stranger, or somebody with a key that was replaced.
            let replaced = peers.iter().any(|peer| {
                known
                    .line(peer.key)
                    .iter()
                    .any(|key| news.line.names(&BrokerId::from_key(key)))
            });
            if replaced {
                note!(
                    Warn,
                    Step::Broker,
                    "refused a second change of a partner server's key that was already replaced"
                );
                return Err(BrokerError::refused(Outcome::Fenced));
            }
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        self.keep(&mut known, |next| {
            next.take(news, &servers, &logs, now, max_staleness)
        })
    }

    /// Follow the home server of a conversation that this server was appointed to (§18.4), from
    /// `pinned`, the newest key known here. A device brings the changes with its home's receipt.
    /// The log's witnesses are those that saw the home's journals, or else those of this server.
    pub(crate) fn follow_home(
        &self,
        news: &KeyNews,
        pinned: &VerifyingKey,
        home: &HomeLog,
        now: rtk_types::Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<bool> {
        let mut known = self.known.write().unwrap_or_else(|e| e.into_inner());
        let log = home.witnesses.as_ref().map(|witnesses| PinnedLog {
            origin: &home.origin,
            key: home.key.as_ref(),
            witnesses,
        });
        self.keep(&mut known, |next| {
            next.take(news, &[(*pinned, log)], &[], now, max_staleness)
        })
    }

    /// Apply `take` to what is known. It reaches the disk before it counts.
    fn keep(
        &self,
        known: &mut Known,
        take: impl FnOnce(&mut Known) -> BrokerResult<bool>,
    ) -> BrokerResult<bool> {
        let mut next = known.clone();
        let any = take(&mut next).inspect_err(|error| {
            note!(
                Warn,
                Step::Broker,
                "another server uses a new key, and what it shows for the change does not prove it",
                outcome = rtk_types::HasOutcome::outcome(error)
            );
        })?;
        if any {
            next.write(&self.directory)?;
            *known = next;
            note!(
                Info,
                Step::Broker,
                "followed another server to its new key, by a change that both keys signed"
            );
        }
        Ok(any)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::BrokerKeys;
    use rtk_env::Clock;
    use rtk_types::{DurationMs, HasOutcome};

    const LOG: &str = crate::KT_ORIGIN;

    fn keys(directory: &Path) -> BrokerKeys {
        BrokerKeys::load_or_create(directory, crate::KT_KEY_NAME).unwrap()
    }
    /// Change the keys in `directory`, and what the server then shows of it.
    fn change(directory: &Path) -> KeyNews {
        let old = keys(directory);
        let cut = crate::cut::Cut::new(old.verifying_key(), Vec::new());
        let now = rtk_env::SystemClock.now();
        old.rotate(directory, None, None, &cut, now).unwrap();
        KeyNews::decode(&KeyNews::offline(&keys(directory), LOG).unwrap()).unwrap()
    }

    /// §18.4. An appointed server follows the home of its people to a new key, and to one only.
    #[test]
    fn an_appointed_server_follows_the_home_to_one_new_key() {
        let [own, copied, state] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        let home = keys(own.path());
        let first = home.verifying_key();
        // Somebody took a copy of the private file before the change.
        std::fs::copy(
            own.path().join("broker.seed"),
            copied.path().join("broker.seed"),
        )
        .unwrap();
        let (news, other) = (change(own.path()), change(copied.path()));
        let second = keys(own.path()).verifying_key();
        let followed = PartnerKeys::open(state.path()).unwrap();
        let witnesses = home.member_operated_witnesses().unwrap();
        let follow = |news: &KeyNews, log: &str| {
            followed.follow_home(
                news,
                &first,
                &HomeLog {
                    origin: log.to_owned(),
                    key: Some(home.transparency_key()),
                    witnesses: Some(witnesses.clone()),
                },
                rtk_env::SystemClock.now(),
                DurationMs::from_hours(1),
            )
        };

        let strange = follow(&news, "another.broker/kt/1").unwrap_err();
        assert_eq!(strange.outcome(), Outcome::SignatureInvalid);
        assert_eq!(followed.with(|known| known.newest(first)), first);
        assert!(follow(&news, LOG).unwrap());
        assert!(!follow(&news, LOG).unwrap(), "it is known already");
        assert_eq!(
            follow(&other, LOG).unwrap_err().outcome(),
            Outcome::Fenced,
            "a second change away from the same key"
        );
        let again = PartnerKeys::open(state.path()).unwrap();
        assert_eq!(again.with(|known| known.newest(first)), second);
    }
    /// §7.6. Independent witnesses have to confirm the change itself. What they signed of the
    /// genuine head says nothing of a log key that a thief of the old file puts beside it.
    #[test]
    fn a_thief_cannot_borrow_the_word_of_the_witnesses() {
        use rtk_kt::{Cosignature, IndependenceStatement, NoteRole, TransparencySigningKey};
        let [own, copied] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        let home = keys(own.path());
        std::fs::copy(
            own.path().join("broker.seed"),
            copied.path().join("broker.seed"),
        )
        .unwrap();
        let now = rtk_env::SystemClock.now();
        let cosigner = |seed: u8| {
            TransparencySigningKey::from_seed(format!("w{seed}"), NoteRole::Witness, &[seed; 32])
                .unwrap()
        };
        let record = |seed: u8| {
            let declares = rtk_crypto::SigningKey::generate(
                &mut rtk_crypto::SeededRng::from_seed([seed; 32]),
                rtk_crypto::KeyClass::Witness,
            );
            rtk_kt::WitnessRecord {
                name: format!("w{seed}"),
                public_key: cosigner(seed).public_key(),
                declared_operator: format!("op{seed}"),
                declared_infrastructure: format!("infra{seed}"),
                cosigning_endpoint: format!("https://w{seed}.example"),
                independence: IndependenceStatement {
                    controlling_entity: format!("op{seed}"),
                    administrators: vec![format!("admin{seed}")],
                    hosting_account: format!("host{seed}"),
                    state_backend: format!("state{seed}"),
                    infrastructure: vec![format!("infra{seed}")],
                },
                declaration_key: declares.verifying_key(),
                declaration_signature: None,
            }
            .sign_declaration(&declares)
            .unwrap()
        };
        let witnesses = rtk_kt::WitnessPolicy::new(
            2,
            vec![record(1), record(2), record(3)],
            record(90).independence,
        )
        .unwrap();
        // What the log shows to everybody: its head under the first key, signed by two witnesses.
        let head = rtk_kt::LogHead {
            origin: LOG.to_owned(),
            size: 3,
            root: [7; 32],
        };
        let mut genuine = rtk_kt::CheckpointNote::sign(head.clone(), home.kt_log()).unwrap();
        for seed in [1, 2] {
            let key = cosigner(seed);
            let signed = Cosignature::sign(&key, &genuine, now)
                .unwrap()
                .to_note_signature(&key.public_key());
            genuine = genuine.with_signature(signed).unwrap();
        }

        // The thief changes the copied keys, and only adds a signature of its own to that head.
        let line = change(copied.path()).line;
        let added = rtk_kt::CheckpointNote::sign(head, keys(copied.path()).kt_log()).unwrap();
        let news = KeyNews {
            line,
            head: genuine
                .with_signature(added.signatures()[0].clone())
                .unwrap(),
            logged: Vec::new(),
        };
        let pinned = home.verifying_key();
        let hour = DurationMs::from_hours(1);
        let log = PinnedLog {
            origin: LOG,
            key: Some(&home.transparency_key()),
            witnesses: &witnesses,
        };
        let followed = news.follow(&pinned, &log, now, hour);
        assert!(followed.is_err(), "no witness ever saw this change");
        // Nor does a server that the members appointed take it from the home's feed.
        let state = tempfile::tempdir().unwrap();
        let log = HomeLog {
            origin: LOG.to_owned(),
            key: Some(home.transparency_key()),
            witnesses: Some(witnesses.clone()),
        };
        let followed = PartnerKeys::open(state.path()).unwrap();
        let taken = followed.follow_home(&news, &pinned, &log, now, hour);
        assert_eq!(taken.unwrap_err().outcome(), Outcome::SignatureInvalid);
        assert_eq!(followed.with(|known| known.newest(pinned)), pinned);
    }
}
