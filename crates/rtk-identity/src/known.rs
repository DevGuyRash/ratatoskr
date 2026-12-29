//! Signature checks whose answer is known already.
//!
//! What a principal's devices are is derived again from every signed change whenever one is added
//! or somebody is checked, and each check of a signature takes about fifty times as long as asking
//! whether it was made before. Whoever has a long history would otherwise make everybody they talk
//! to check all of it each time.
//!
//! The answer depends on nothing but what was asked, so nothing here ever has to be taken back, and
//! a process that starts anew only asks again. A question is the SHA-256 of the key, the signature
//! and the signed bytes, so no other statement gets the answer of one that was checked.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};

use rtk_crypto::{Signature, StatementClass, VerifyingKey, sha256, signed_bytes};
use rtk_proto::{Signed, Statement};
use serde::Serialize;

use crate::error::IdentityError;

/// How many answers one half holds. With both halves full they take about 10 MB, and they hold every
/// signature of the longest histories that anybody keeps (`rtk-sdk` `facts.rs`, `LONGEST`).
const HALF: usize = 64 * 1024;

/// The answers of late. When `new` is full it takes the place of `old`, whose answers go.
#[derive(Default)]
struct Answers {
    new: HashMap<[u8; 32], bool>,
    old: HashMap<[u8; 32], bool>,
}

static ANSWERS: LazyLock<Mutex<Answers>> = LazyLock::new(Mutex::default);

/// The answer to `question`, worked out with `answer` where it is not known.
fn ask(question: [u8; 32], answer: impl FnOnce() -> bool) -> bool {
    // Whoever panicked with this held left whole answers behind.
    let answers = || ANSWERS.lock().unwrap_or_else(PoisonError::into_inner);
    let held = {
        let answers = answers();
        if let Some(held) = answers.new.get(&question) {
            return *held;
        }
        answers.old.get(&question).copied()
    };
    let answer = held.unwrap_or_else(answer);
    let mut answers = answers();
    if answers.new.len() >= HALF {
        answers.old = std::mem::take(&mut answers.new);
    }
    answers.new.insert(question, answer);
    answer
}

/// Whether `signature` is `key`'s over `value` as a statement of `class`.
pub(crate) fn signed<T: Serialize + ?Sized>(
    key: &VerifyingKey,
    class: StatementClass,
    value: &T,
    signature: &Signature,
) -> Result<(), IdentityError> {
    let message = signed_bytes(class, value).map_err(|_| IdentityError::SignatureInvalid)?;
    let question = [
        b"signature".as_slice(),
        &key.to_bytes(),
        &signature.to_bytes(),
        &message,
    ];
    ask(sha256(&question.concat()), || {
        key.verify(class, value, signature).is_ok()
    })
    .then_some(())
    .ok_or(IdentityError::SignatureInvalid)
}

/// Whether `key` signed `statement`.
pub(crate) fn verify<T: Statement>(
    statement: &Signed<T>,
    key: &VerifyingKey,
) -> Result<(), IdentityError> {
    signed(
        key,
        statement.statement.statement_class(),
        &statement.statement,
        &statement.signature,
    )
}

/// Whether one of `keys` signed `statement`, which does not say whose it is. Anybody can have such a
/// one journaled, and then every key is tried, so the answer is known for all of them together.
pub(crate) fn verify_any<T: Statement>(statement: &Signed<T>, keys: &[VerifyingKey]) -> bool {
    let class = statement.statement.statement_class();
    let Ok(message) = signed_bytes(class, &statement.statement) else {
        return false;
    };
    let mut question = b"any".to_vec();
    question.extend(sha256(&message));
    question.extend(statement.signature.to_bytes());
    for key in keys {
        question.extend(key.to_bytes());
    }
    ask(sha256(&question), || {
        keys.iter().any(|key| statement.verify(key).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey};
    use rtk_types::{DeviceId, PrincipalId, Timestamp};

    use super::*;
    use crate::DeviceSetRemoval;

    /// The same question gets the same answer, and nothing else gets it.
    #[test]
    fn a_known_answer_is_for_exactly_what_was_asked() {
        let key = |seed| SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Device);
        let (mine, other) = (key(1), key(2));
        let removal = DeviceSetRemoval {
            principal: PrincipalId::from_bytes([1; 16]),
            device: DeviceId::from_bytes([2; 16]),
            removed_at: Timestamp::from_millis(3),
        };
        let good = Signed::sign(removal.clone(), &mine).unwrap();
        let altered = Signed {
            statement: DeviceSetRemoval {
                removed_at: Timestamp::from_millis(4),
                ..removal
            },
            ..good.clone()
        };
        let keys = [other.verifying_key(), mine.verifying_key()];
        for _ in 0..2 {
            assert!(verify(&good, &mine.verifying_key()).is_ok());
            assert!(verify(&good, &other.verifying_key()).is_err());
            assert!(verify(&altered, &mine.verifying_key()).is_err());
            assert!(verify_any(&good, &keys));
            assert!(!verify_any(&good, &keys[..1]));
            assert!(!verify_any(&altered, &keys));
            assert!(!verify_any(&good, &[]));
        }
    }
}
