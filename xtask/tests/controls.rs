//! PRD §23.4. Pin the control vocabulary to the identifier negotiated by SDK spaces.
//! Read declarations before cfg expansion so a feature build cannot escape the check.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::Path,
};
use syn::{Expr, Item, Lit};

fn inventory(dir: &Path, names: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            inventory(&path, names);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let file = syn::parse_file(&fs::read_to_string(path).unwrap()).unwrap();
            for item in file.items {
                match item {
                    Item::Enum(e) if e.ident == "ControlPayload" || e.ident == "AndonControl" => {
                        for variant in e.variants {
                            names.insert(format!("{}::{}", e.ident, variant.ident));
                        }
                    }
                    Item::Const(c) if c.ident.to_string().ends_with("CONTROL") => {
                        let Expr::Lit(value) = *c.expr else {
                            panic!("declare {} as a literal", c.ident)
                        };
                        let Lit::Str(value) = value.lit else {
                            panic!("declare {} as a string", c.ident)
                        };
                        assert!(
                            names.insert(value.value()),
                            "duplicate control {}",
                            value.value()
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}

#[test]
fn new_controls_need_new_negotiated_semantics() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("crates");
    let mut names = BTreeSet::new();
    for owner in ["rtk-sdk", "rtk-delivery", "rtk-proto"] {
        inventory(&root.join(owner).join("src"), &mut names);
    }
    let fixture = include_str!("controls.txt");
    let mut golden = fixture.lines();
    let id = rtk_types::capabilities::SPACE_CONTROLS;
    assert_eq!(golden.next(), Some(id));
    let mut pins = BTreeMap::new();
    for line in include_str!("controls.sha256").lines() {
        let (key, digest) = line.split_once(' ').unwrap();
        assert!(
            rtk_types::capabilities::lookup(key).is_some(),
            "keep the definition of {key} even after withdrawal"
        );
        assert!(
            pins.insert(key, digest).is_none(),
            "duplicate binding for {key}"
        );
    }
    let digest = rtk_crypto::sha256(fixture.as_bytes());
    let mut hex = String::new();
    for byte in digest {
        write!(hex, "{byte:02x}").unwrap();
    }
    assert_eq!(
        pins.get(id).copied(),
        Some(hex.as_str()),
        "pin a fresh identifier for a new inventory"
    );
    assert_eq!(
        names,
        golden.map(str::to_owned).collect(),
        "register a new space.controls identifier for a changed vocabulary"
    );
}
