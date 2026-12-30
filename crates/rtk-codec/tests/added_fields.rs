//! A field added to a stored or signed type: what the build before wrote is read, keeps its exact
//! bytes, and what the newer build writes is refused by the older one and never misread.

use std::collections::BTreeSet;

use proptest::prelude::*;
use rtk_codec::{Error, from_slice, to_vec};
use serde::{Deserialize, Serialize};

/// The type as the release has it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Released {
    name: String,
    note: Option<String>,
    state: ReleasedState,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
enum ReleasedState {
    Open { since: u64 },
    Closed,
}

/// The same type in the update.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Updated {
    name: String,
    note: Option<String>,
    state: UpdatedState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    labels: BTreeSet<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
enum UpdatedState {
    Open {
        since: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        urgent: bool,
    },
    Closed,
    Archived,
}

fn updated(state: UpdatedState) -> Updated {
    Updated {
        name: "a".into(),
        note: None,
        state,
        owner: None,
        labels: BTreeSet::new(),
    }
}

proptest! {
    #[test]
    fn what_the_release_wrote_is_read_and_keeps_its_bytes(
        name in ".{0,40}",
        note in proptest::option::of(".{0,40}"),
        since in proptest::option::of(any::<u64>()),
    ) {
        let state = since.map_or(ReleasedState::Closed, |since| ReleasedState::Open { since });
        let written = to_vec(&Released { name: name.clone(), note: note.clone(), state }).unwrap();
        let read: Updated = from_slice(&written).unwrap();
        prop_assert_eq!(&read.name, &name);
        prop_assert_eq!(&read.note, &note);
        prop_assert_eq!(read.owner, None);
        prop_assert!(read.labels.is_empty());
        // What it was signed or hashed in.
        prop_assert_eq!(to_vec(&read).unwrap(), written);
    }
}

#[test]
fn an_older_build_refuses_what_it_does_not_know() {
    let mut with_owner = updated(UpdatedState::Closed);
    with_owner.owner = Some(7);
    let urgent = updated(UpdatedState::Open {
        since: 1,
        urgent: true,
    });
    for newer in [with_owner, urgent, updated(UpdatedState::Archived)] {
        let error = from_slice::<Released>(&to_vec(&newer).unwrap()).unwrap_err();
        assert!(error.is_from_newer(), "{error}");
        assert_eq!(from_slice::<Updated>(&to_vec(&newer).unwrap()), Ok(newer));
    }
    // It goes on reading what holds nothing new.
    let plain = updated(UpdatedState::Closed);
    assert!(from_slice::<Released>(&to_vec(&plain).unwrap()).is_ok());
    // Damage is not taken for a newer build.
    let cut = &to_vec(&plain).unwrap()[..5];
    assert!(!from_slice::<Released>(cut).unwrap_err().is_from_newer());
}

/// One value has one encoding: a field written with its default would be a second one.
#[test]
fn a_newer_field_written_with_its_default_is_refused() {
    #[derive(Serialize)]
    struct Explicit {
        name: String,
        note: Option<String>,
        state: ReleasedState,
        owner: Option<u64>,
    }
    let bytes = to_vec(&Explicit {
        name: "a".into(),
        note: None,
        state: ReleasedState::Closed,
        owner: None,
    })
    .unwrap();
    assert_eq!(from_slice::<Updated>(&bytes), Err(Error::NonCanonical));
}

#[test]
fn making_a_field_optional_preserves_the_original_untagged_value() {
    #[derive(Serialize, Deserialize)]
    struct Before {
        principal: [u8; 32],
    }
    #[derive(Serialize, Deserialize)]
    struct After {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "rtk_codec::present"
        )]
        principal: Option<[u8; 32]>,
    }

    let old = Before { principal: [9; 32] };
    let bytes = to_vec(&old).unwrap();
    let assigned: After = from_slice(&bytes).unwrap();
    assert_eq!(assigned.principal, Some(old.principal));
    assert_eq!(to_vec(&assigned).unwrap(), bytes);

    let reserved = to_vec(&After { principal: None }).unwrap();
    assert!(from_slice::<Before>(&reserved).is_err());
    assert_eq!(from_slice::<After>(&reserved).unwrap().principal, None);
}
