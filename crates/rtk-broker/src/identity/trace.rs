//! What this server reads out of a principal's journal, as a trace of its decisions holds it (§15.4).
//! The record holds the signed originals, so the whole decision is made again from them.
use super::{Recoveries, recorded};
use rtk_identity::{IdentityError, JournaledIdentity, OrgRoot, RecordedIdentity};
use rtk_proto::{DeviceCertificate, PrincipalCredential, Signed};
use rtk_types::{HasOutcome, Timestamp};
use serde::{Deserialize, Serialize};

pub const MACHINE: &str = "runtime.recoveries";

#[derive(Serialize, Deserialize)]
struct Input {
    first: Signed<DeviceCertificate>,
    credential: PrincipalCredential,
    root: OrgRoot,
    entries: Vec<RecordedIdentity>,
}

/// [`recorded`], observed where somebody asked for it.
pub(super) fn traced(
    sink: Option<&dyn rtk_env::TraceSink>,
    first: &Signed<DeviceCertificate>,
    credential: &PrincipalCredential,
    root: &OrgRoot,
    entries: &[JournaledIdentity],
    now: Timestamp,
) -> Result<Recoveries, IdentityError> {
    let result = recorded(first, credential, root, entries, now);
    if let Some(sink) = sink {
        let input = Input {
            first: first.clone(),
            credential: credential.clone(),
            root: root.clone(),
            entries: entries
                .iter()
                .map(JournaledIdentity::recorded)
                .collect::<Result<_, _>>()?,
        };
        sink.record(rtk_env::TraceRecord::new(
            MACHINE,
            rtk_codec::to_vec(&input).unwrap_or_default(),
            encode(&result).unwrap_or_default(),
            now,
        ));
    }
    result
}

/// Decide a recorded input again.
pub fn replay(
    bytes: &[u8],
    limits: rtk_codec::Limits,
    at: Timestamp,
) -> Result<Vec<u8>, rtk_codec::Error> {
    let input: Input = rtk_codec::from_slice_with_limits(bytes, limits)?;
    let entries = input
        .entries
        .iter()
        .map(JournaledIdentity::of_recorded)
        .collect::<Result<Vec<_>, IdentityError>>();
    encode(
        &entries.and_then(|entries| {
            recorded(&input.first, &input.credential, &input.root, &entries, at)
        }),
    )
}

fn encode(result: &Result<Recoveries, IdentityError>) -> Result<Vec<u8>, rtk_codec::Error> {
    let decided = result.as_ref().map_err(HasOutcome::outcome).map(|found| {
        let devices = found.checked.iter().flat_map(|set| set.active_devices());
        (
            devices.collect::<Vec<_>>(),
            (found.unusable, found.codes.current()),
            (&found.admitters, &found.keys, &found.rotations),
            &found.admitted,
            (&found.contested, &found.settled),
            found
                .announced
                .iter()
                .map(|a| (a.position, a.device, a.code, &a.event))
                .collect::<Vec<_>>(),
        )
    });
    rtk_codec::to_vec(&decided)
}
