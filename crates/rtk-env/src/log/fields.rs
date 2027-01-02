//! Closed values for local diagnostics (§§7.5, 7.11, 9.3, 16.2d).
use super::{Event, Level, Record, Step, emit, micros};
use rtk_types::*;
use serde::Serialize;
use std::time::Duration;

// Neither this trait nor the stored representation is exported from this module.
// Keep the values typed until the writer serializes them.
pub trait Field {
    fn value(&self) -> Value;
}
impl<T: Field> Field for &T {
    fn value(&self) -> Value {
        T::value(self)
    }
}

macro_rules! fields {
    ($($ty:ident),*; $($number:ident($primitive:ty)),* $(,)?) => {
        #[derive(Serialize)]
        #[serde(untagged)]
        pub enum Value {
            $($ty($ty),)*
            Outcome(&'static str),
            Duration { us: u64 },
            DurationMs { ms: u64 },
            Timestamp { unix_ms: u64 },
            Seq { seq: u64 },
            Generation { generation: u64 },
            Broker {
                #[serde(serialize_with = "hex")]
                broker: BrokerId,
            },
            Absent,
            $($number($primitive),)*
        }
        $(impl Field for $primitive {
            fn value(&self) -> Value { Value::$number(*self) }
        })*
        $(impl Field for $ty {
            fn value(&self) -> Value { Value::$ty(*self) }
        })*
    }
}

fields!(
    SpaceId, DeviceId, PrincipalId, OrgId, ThreadId, RequestId, AttemptId, EffectId,
    ProposalId, HeaderDigest, MessageRef, SecretHandleId, RegistrationId,
    Param, Step, OpClass, EffectClass, E3Stance, WakeLevel, Discoverability, Confidentiality,
    EnforcementClass, CustodianClass, ControllerSeparation, DelegateClass, WakeTier,
    ReachClass, LinkLevel, MraClass, ClientClass, SecretKind, ConfidentialityLabel,
    EvidenceStatus, MeterAxis, UnknownReason, WakeReason, SecretUseDeniedReason,
    Contradiction, X2Withheld, SandboxLayer;
    Bool(bool), I8(i8), I16(i16), I32(i32), I64(i64), I128(i128), Size(isize),
    U8(u8), U16(u16), U32(u32), U64(u64), U128(u128), Usize(usize), F32(f32), F64(f64),
);

/// The form in which operators see and configure a broker's identifier.
fn hex<S: serde::Serializer>(broker: &BrokerId, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&data_encoding::HEXLOWER.encode_display(broker.as_bytes()))
}

impl Field for BrokerId {
    fn value(&self) -> Value {
        Value::Broker { broker: *self }
    }
}
/// An entry names only what is there.
impl<T: Field> Field for Option<T> {
    fn value(&self) -> Value {
        self.as_ref().map_or(Value::Absent, Field::value)
    }
}
impl Field for Outcome {
    fn value(&self) -> Value {
        Value::Outcome(self.diagnostic_name())
    }
}
impl Field for Duration {
    fn value(&self) -> Value {
        Value::Duration { us: micros(*self) }
    }
}
impl Field for DurationMs {
    fn value(&self) -> Value {
        Value::DurationMs {
            ms: self.as_millis(),
        }
    }
}
impl Field for Timestamp {
    fn value(&self) -> Value {
        Value::Timestamp {
            unix_ms: self.as_millis(),
        }
    }
}
impl Field for Seq {
    fn value(&self) -> Value {
        Value::Seq { seq: self.0 }
    }
}
impl Field for Generation {
    fn value(&self) -> Value {
        Value::Generation { generation: self.0 }
    }
}

#[doc(hidden)]
pub struct Entry<'a>(&'a mut Record);
impl Entry<'_> {
    pub fn field(&mut self, name: &'static str, field: &impl Field) {
        match field.value() {
            Value::Outcome(value) if name == "outcome" => self.0.outcome = Some(value),
            Value::Absent => {}
            value => {
                self.0.fields.insert(name, value);
            }
        }
    }

    pub fn development_detail(&mut self, text: impl FnOnce() -> String) {
        self.0.detail_omitted = true;
        #[cfg(not(feature = "dev-logs"))]
        let _ = text;
        #[cfg(feature = "dev-logs")]
        if self.0.program != super::Program::Custodian {
            self.0.detail = Some(super::without_fragments(&text()));
            self.0.detail_omitted = false;
        }
    }
}

#[doc(hidden)]
pub enum Form {
    Note(Level),
    Change,
    Refused,
    Wait(Duration, Duration),
}

#[doc(hidden)]
#[track_caller]
pub fn __write_note(
    step: Step,
    form: Form,
    sentence: &'static str,
    fill: impl FnOnce(&mut Entry<'_>),
) {
    let (event, level) = match form {
        Form::Note(level) => (Event::Note, level),
        Form::Change => (Event::Change, Level::Info),
        Form::Refused => (Event::Refused, Level::Warn),
        Form::Wait(..) => (Event::Wait, Level::Info),
    };
    emit(step, event, level, |record| {
        record.sentence = Some(sentence);
        if let Form::Wait(limit, elapsed) = form {
            record.limit_us = Some(micros(limit));
            record.elapsed_us = Some(micros(elapsed));
        }
        fill(&mut Entry(record));
    });
}

/// Record a literal sentence and named, allowlisted values. See architecture rule 7.
/// Only the development_detail expression may produce text. The logger evaluates it
/// inside the development build, after the sealed-scope and program checks.
#[macro_export]
macro_rules! note {
    (Change, $step:expr, $what:literal, from = $from:expr, to = $to:expr $(, $key:ident $(= $value:expr)?)* $(,)?) => {
        $crate::note!(@write $crate::log::Form::Change, $step, $what, from = $from, to = $to $(, $key $(= $value)?)*)
    };
    (Wait, $step:expr, $what:literal, limit = $limit:expr, elapsed = $elapsed:expr $(, $key:ident $(= $value:expr)?)* $(,)?) => {
        $crate::note!(@write $crate::log::Form::Wait($limit, $elapsed), $step, $what $(, $key $(= $value)?)*)
    };
    (Refused, $step:expr, $rule:literal, $($fields:tt)+) => {
        $crate::note!(@write $crate::log::Form::Refused, $step, $rule, $($fields)+)
    };
    ($level:ident, $step:expr, $sentence:literal $($tail:tt)*) => {
        $crate::note!(@write $crate::log::Form::Note($crate::log::Level::$level), $step, $sentence $($tail)*)
    };
    (@write $form:expr, $step:expr, $sentence:literal $(, $key:ident $(= $value:expr)?)* $(,)?) => {
        $crate::log::__write_note($step, $form, $sentence, |_entry| {
            $($crate::note!(@set _entry, $key $(= $value)?);)*
        })
    };
    (@set $entry:ident, development_detail = $text:expr) => { $entry.development_detail(|| $text) };
    (@set $entry:ident, $key:ident = $value:expr) => { $entry.field(stringify!($key), &$value) };
    (@set $entry:ident, $key:ident) => { $entry.field(stringify!($key), &$key) };
}
