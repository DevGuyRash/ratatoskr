//! `xtask layouts` accepts exactly the changes after which a build reads what the release wrote.

use xtask::layouts::{self, Change, Layouts};
use xtask::workspace;

fn changes(released: &str, now: &str) -> Vec<Change> {
    let read = |text: &str| {
        let mut layouts = Layouts::default();
        layouts.add("rtk-example", "lib.rs", text).unwrap();
        layouts
    };
    read(now).changes(&read(released))
}

const RELEASED: &str = "
    #[derive(Clone, Serialize, Deserialize)]
    pub struct Record { pub name: String, pub at: rtk_types::Timestamp }
    #[derive(Serialize, Deserialize)]
    enum State { Open { since: u64 }, Moved(u64, String), Closed }
";

fn with(record: &str, state: &str) -> String {
    format!(
        "#[derive(Clone, Serialize, Deserialize)] pub struct Record {{ {record} }}
         #[derive(Serialize, Deserialize)] enum State {{ {state} }}"
    )
}
const RECORD: &str = "pub name: String, pub at: Timestamp,";
const STATE: &str = "Open { since: u64 }, Moved(u64, String), Closed,";

#[test]
fn a_previously_omitted_field_must_still_read_as_absent() {
    let now = r#"#[derive(Default, Serialize, Deserialize)]
    struct Record {
        #[serde(skip_serializing_if = "Vec::is_empty")] labels: Vec<String>
    }"#;
    // The release could leave out empty labels. Only the source of the read default differs.
    let field = now.replace("skip_serializing_if", "default, skip_serializing_if");
    let container = now.replace("struct Record", "#[serde(default)] struct Record");
    for (released, at) in [
        (field, "rtk-example::Record.labels"),
        (container, "rtk-example::Record"),
    ] {
        assert!(changes(&released, &released).is_empty());
        let found = changes(&released, now);
        assert_eq!(found.len(), 1, "{released}");
        assert_eq!(found[0].at, at);
    }
}

#[test]
fn what_leaves_old_records_readable_is_accepted() {
    for (record, state) in [
        // Declared in another order, imported otherwise, boxed.
        ("at: Box<Timestamp>, name: String", STATE),
        (
            "name: String, at: Timestamp,
             #[serde(default, skip_serializing_if = \"Vec::is_empty\")] labels: Vec<String>",
            STATE,
        ),
        // Serde reads an absent `Option` as `None` of itself.
        (
            "name: String, at: Timestamp,
             #[serde(skip_serializing_if = \"Option::is_none\")] owner: Option<u64>",
            STATE,
        ),
        // Never written.
        (
            "name: String, at: Timestamp, #[serde(skip)] cache: u64",
            STATE,
        ),
        (
            RECORD,
            "Archived, Open { since: u64 }, Moved(u64, String), Closed",
        ),
    ] {
        assert_eq!(
            changes(RELEASED, &with(record, state)),
            [],
            "{record} {state}"
        );
    }
    let new_type = format!("{RELEASED} #[derive(Serialize)] struct New {{ any: u8 }}");
    assert_eq!(changes(RELEASED, &new_type), []);
}

#[test]
fn what_makes_old_records_unreadable_is_named() {
    for (record, state, at) in [
        (
            "name: String, at: Timestamp, more: u64",
            STATE,
            "Record.more",
        ),
        (
            "name: String, at: Timestamp, more: Option<u64>",
            STATE,
            "Record.more",
        ),
        (
            "name: String, at: Timestamp, #[serde(default)] more: Option<u64>",
            STATE,
            "Record.more",
        ),
        (
            "name: String, at: Timestamp,
             #[serde(skip_serializing_if = \"Vec::is_empty\")] more: Vec<u8>",
            STATE,
            "Record.more",
        ),
        (
            "name: String, at: Timestamp,
             #[serde(with = \"hex\", skip_serializing_if = \"Option::is_none\")] more: Option<u8>",
            STATE,
            "Record.more",
        ),
        ("name: String", STATE, "Record.at"),
        ("name: Vec<u8>, at: Timestamp", STATE, "Record.name"),
        (
            "#[serde(rename = \"title\")] name: String, at: Timestamp",
            STATE,
            "Record.name",
        ),
        (
            "#[serde(default, skip_serializing_if = \"String::is_empty\")] name: String,
             at: Timestamp",
            STATE,
            "Record.name",
        ),
        (
            RECORD,
            "Open { since: u64 }, Moved(u64, String)",
            "State::Closed",
        ),
        (
            RECORD,
            "Open { since: u64 }, Moved(u64), Closed",
            "State::Moved",
        ),
        (
            RECORD,
            "Open { since: u64, urgent: bool }, Moved(u64, String), Closed",
            "State::Open.urgent",
        ),
    ] {
        let found = changes(RELEASED, &with(record, state));
        let found: Vec<&str> = found.iter().map(|change| change.at.as_str()).collect();
        assert_eq!(found, [format!("rtk-example::{at}")], "{record} {state}");
    }
    assert_eq!(changes(RELEASED, "")[0].at, "rtk-example::Record");
    let renamed = format!("#[serde(rename_all = \"kebab-case\")] {}", RELEASED.trim());
    assert_eq!(changes(RELEASED, &renamed)[0].at, "rtk-example::Record");
}

/// The usual pair: a type that derives only its writing, and the fields its reading declares.
#[test]
fn a_type_read_by_hand_is_checked_through_its_fields() {
    let source = |written: &str, read: &str| {
        format!(
            "#[derive(Serialize)] struct Meta {{ id: u64, {written} }}
             impl<'de> Deserialize<'de> for Meta {{
                 fn deserialize<D>(d: D) -> Result<Self, D::Error> {{
                     #[derive(Deserialize)] struct Fields {{ id: u64, {read} }}
                     todo!()
                 }}
             }}
             #[cfg(test)] mod tests {{ #[derive(Serialize)] struct Meta {{ {written} }} }}"
        )
    };
    let released = source("", "");
    let omitted = "#[serde(skip_serializing_if = \"Option::is_none\")] head: Option<u64>";
    let defaulted = "#[serde(default)] head: Newer<Option<u64>>";
    assert_eq!(changes(&released, &source(omitted, defaulted)), []);
    let at = |now: String| changes(&released, &now).remove(0).at;
    assert_eq!(at(source("head: u64", defaulted)), "rtk-example::Meta.head");
    assert_eq!(
        at(source(omitted, "head: u64")),
        "rtk-example::Meta::deserialize::Fields.head"
    );
}

#[test]
fn the_predicate_must_omit_the_default_and_both_must_stay_the_same() {
    let record = |attributes: &str| {
        with(
            &format!("{RECORD} #[serde({attributes})] owner: Option<u64>"),
            STATE,
        )
    };
    let good = record(r#"default, skip_serializing_if = "Option::is_none""#);
    for bad in [
        r#"default, skip_serializing_if = "Option::is_some""#,
        r#"default = "owner", skip_serializing_if = "Option::is_none""#,
        r#"default, skip_serializing_if = "unknown""#,
    ] {
        for old in [RELEASED, &good] {
            let found = changes(old, &record(bad));
            assert_eq!(found.len(), 1, "{bad} against {old}");
            assert_eq!(found[0].at, "rtk-example::Record.owner");
        }
    }
}

#[test]
fn manual_codecs_aliases_callbacks_and_macro_inputs_are_pinned() {
    for (source, before, after) in [
        (
            "type Tag = u8; #[derive(Serialize)] struct File(Tag);",
            "u8",
            "u16",
        ),
        (
            "impl Serialize for Token { fn serialize(&self) { put(1) } }",
            "put(1)",
            "put(2)",
        ),
        (
            "impl<'de> Deserialize<'de> for Token { fn deserialize() { read(1) } }",
            "read(1)",
            "read(2)",
        ),
        (
            "#[derive(Serialize, Deserialize)] struct Item(u8);",
            ", Deserialize",
            "",
        ),
        (
            r#"#[derive(Serialize)] struct Item { #[serde(skip_serializing_if="blank")] n: u8 } fn blank(n: &u8) -> bool { *n == 0 }"#,
            "== 0",
            "== 1",
        ),
        (
            "macro_rules! row { ($n:ident) => { #[derive(Serialize)] struct $n(u8); } } row!(First);",
            "First",
            "Other",
        ),
        (
            "macro_rules! row { ($n:ident) => { #[derive(Serialize)] struct $n(u8); } } row!(First);",
            "u8",
            "u32",
        ),
    ] {
        assert!(changes(source, source).is_empty(), "{source}");
        assert!(
            !changes(source, &source.replace(before, after)).is_empty(),
            "{source}"
        );
    }
}

#[test]
fn published_steps_are_append_only_and_a_new_representation_can_coexist() {
    let source = r#"const PRIMARY_STEPS: &[&str] = &["first","second"];"#;
    for bad in [
        r#"&["first"]"#,
        r#"&["second","first"]"#,
        r#"&["first","different"]"#,
    ] {
        let now = format!("const PRIMARY_STEPS: &[&str] = {bad};");
        assert!(!changes(source, &now).is_empty());
    }
    assert!(
        changes(
            source,
            r#"const PRIMARY_STEPS: &[&str] = &["first","second","third"];"#
        )
        .is_empty()
    );
    let v1 = "#[derive(Serialize,Deserialize)] enum Value { Days(u64) }";
    let v2 = "#[derive(Serialize,Deserialize)] enum Value { Days(u64), Millis(u64) }";
    assert!(changes(v1, v2).is_empty());
    assert!(!changes(v1, &v2.replace("Days(u64), ", "")).is_empty());
}

/// The gate itself: this tree reads what the last release wrote.
#[test]
fn this_tree_reads_what_the_release_wrote() {
    let problems = layouts::check(&workspace::root()).unwrap();
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

#[test]
fn optional_bytes_need_the_right_default_and_omission_even_with_a_codec() {
    for (ty, skip) in [
        ("Vec<u8>", "Vec::is_empty"),
        ("Option<Vec<u8>>", "Option::is_none"),
    ] {
        let now = with(
            &format!(
                r#"{RECORD} #[serde(default, with = "serde_bytes", skip_serializing_if = "{skip}")] extra: {ty}"#
            ),
            STATE,
        );
        assert_eq!(changes(RELEASED, &now), []);
        for bad in [
            now.replace("default, ", ""),
            now.replace(skip, "always"),
            now.replace("default, ", "default, skip_deserializing, "),
            now.replace("default, ", r#"default, rename = "name", "#),
            now.replace("serde_bytes", "custom"),
            now.replace("name: String", "name: u32"),
        ] {
            assert_eq!(changes(RELEASED, &bad).len(), 1, "{bad}");
        }
        assert_eq!(
            changes(&now, &now.replace("serde_bytes", "custom")).len(),
            1
        );
    }
}

#[test]
fn compat_readers_may_project_new_fields_but_cannot_reinterpret_old_ones() {
    let source = |written: &str, read: &str, result: &str| {
        format!(
            "#[derive(Serialize)] struct Record {{ id: u64, {written} }}
             impl<'de> Deserialize<'de> for Record {{
                 fn deserialize<D>(deserializer: D) -> Result<Self, D::Error> {{
                     #[derive(Deserialize)] #[serde(deny_unknown_fields)]
                     struct Fields {{ id: u64, {read} }}
                     let fields: Fields = crate::compat::fields(deserializer)?;
                     {result}
                 }}
             }}"
        )
    };
    let released = source("", "", "Ok(Self { id: fields.id })");
    for (written, read, value) in [
        (
            r#"#[serde(default, skip_serializing_if = "BTreeMap::is_empty")] extra: BTreeMap<u64, u64>"#,
            "#[serde(default)] extra: BTreeMap<u64, u64>",
            "fields.extra",
        ),
        (
            r#"#[serde(skip_serializing_if = "Option::is_none")] extra: Option<u64>"#,
            "#[serde(default)] extra: compat::Newer<Option<u64>>",
            "fields.extra.0",
        ),
        (
            r#"#[serde(skip_serializing_if = "Option::is_none", with = "serde_bytes")] extra: Option<Vec<u8>>"#,
            "#[serde(default)] extra: compat::Newer<Option<serde_bytes::ByteBuf>>",
            "fields.extra.0.map(serde_bytes::ByteBuf::into_vec)",
        ),
        (
            r#"#[serde(skip_serializing_if = "Vec::is_empty", with = "serde_bytes")] extra: Vec<u8>"#,
            "#[serde(default)] extra: compat::Newer<serde_bytes::ByteBuf>",
            "fields.extra.0.into_vec()",
        ),
    ] {
        let now = source(
            written,
            read,
            &format!("Ok(Self {{ id: fields.id, extra: {value}, }})"),
        );
        assert_eq!(changes(&released, &now), [], "{now}");
        for bad in [
            now.replace("id: fields.id", "id: fields.id + 1"),
            now.replace(value, "Default::default()"),
            now.replace("#[serde(default)]", ""),
            now.replace("deny_unknown_fields", "default"),
            now.replace("compat::fields", "loose::fields"),
        ] {
            assert!(!changes(&released, &bad).is_empty(), "{bad}");
        }
    }

    let released = source(
        "",
        "",
        "Record::new(fields.id).map_err(serde::de::Error::custom)",
    );
    let now = source(
        r#"#[serde(skip_serializing_if = "Option::is_none")] until: Option<u64>"#,
        "#[serde(default)] until: compat::Newer<Option<u64>>",
        "Record::new(fields.id).and_then(|record| match fields.until.0 {
            Some(time) => record.with_until(time),
            None => Ok(record),
        }).map_err(serde::de::Error::custom)",
    );
    assert_eq!(changes(&released, &now), []);
    for bad in [
        now.replace("Ok(record)", "Err(invalid())"),
        now.replace("fields.id", "0"),
        now.replace("with_until", "with_id"),
    ] {
        assert!(!changes(&released, &bad).is_empty(), "{bad}");
        assert!(!changes(&now, &bad).is_empty(), "{bad}");
    }
}
