//! PRD §23.4. Pin the control vocabulary to the identifier negotiated by SDK spaces.
//! Read declarations before cfg expansion so a feature build cannot escape the check.
use std::{collections::BTreeSet, fs, path::Path};
use syn::{Expr, Item, Lit};

fn inventory(dir: &Path, names: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            inventory(&path, names);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let file = syn::parse_file(&fs::read_to_string(&path).unwrap()).unwrap();
            for item in file.items {
                match item {
                    Item::Enum(e) if e.ident == "ControlPayload" || e.ident == "AndonControl" => {
                        for variant in e.variants {
                            names.insert(format!("{}::{}", e.ident, variant.ident));
                        }
                    }
                    Item::Const(c) => {
                        let name = c.ident.to_string();
                        if name.ends_with("CONTROL")
                            || matches!(
                                name.as_str(),
                                "LINK_CREATED"
                                    | "REATTEST"
                                    | "INGEST_DECLARED"
                                    | "EXTENSION_TARGET"
                                    | "ATTACHMENT"
                                    | "DETACHED"
                            )
                            || (path.ends_with("secret_consent.rs")
                                && matches!(name.as_str(), "OFFER" | "ANSWER"))
                        {
                            let Expr::Lit(value) = *c.expr else {
                                panic!("declare {name} as a literal")
                            };
                            if let Lit::Str(value) = value.lit {
                                names.insert(value.value());
                            }
                        }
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
    let mut golden = include_str!("controls.txt").lines();
    assert_eq!(golden.next(), Some(rtk_types::capabilities::SPACE_CONTROLS));
    assert_eq!(
        names,
        golden.map(str::to_owned).collect(),
        "register a new space.controls identifier for a changed vocabulary"
    );
}
