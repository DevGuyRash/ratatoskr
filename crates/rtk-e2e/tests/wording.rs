//! APX-WORDING-LINT: appendix F's prohibited assurance claims, in shipped string tables.
#![forbid(unsafe_code)]
use std::path::Path;
use syn::visit::Visit;

fn violations(text: &str) -> Vec<&'static str> {
    let text = text.to_lowercase().replace(['\n', '-'], " ");
    let mut found = Vec::new();
    for sentence in text.split(['.', ';']) {
        // Statements of limits and descriptions of prohibited combinations are not guarantees.
        if [
            "never",
            "not ",
            "no ",
            "without ",
            "described as",
            "labeled or described",
        ]
        .iter()
        .any(|word| sentence.contains(word))
        {
            continue;
        }
        if sentence.contains("provable")
            && (sentence.contains("delet") || sentence.contains("burn"))
        {
            found.push("provable deletion");
        }
        if sentence.contains("content free")
            && (sentence.contains("notify") || sentence.contains("notification"))
        {
            found.push("content-free notify");
        }
        if sentence.contains("direct") && sentence.contains("bridged") {
            found.push("direct bridged conversation");
        }
        if sentence.contains("end to end")
            && !["from ", "between ", "bridge"]
                .iter()
                .any(|word| sentence.contains(word))
        {
            found.push("end to end without named endpoints");
        }
        if sentence.contains("pass through") && sentence.contains("s1") {
            found.push("S1 pass-through");
        }
        if sentence.contains("format verification") {
            found.push("format verification");
        }
    }
    found
}
struct Strings {
    values: Vec<String>,
}
impl<'ast> Visit<'ast> for Strings {
    fn visit_lit_str(&mut self, value: &'ast syn::LitStr) {
        self.values.push(value.value());
    }
    fn visit_attribute(&mut self, value: &'ast syn::Attribute) {
        if !value.path().is_ident("doc") {
            syn::visit::visit_attribute(self, value);
        }
    }
    fn visit_macro(&mut self, value: &'ast syn::Macro) {
        self.tokens(value.tokens.clone());
    }
}
impl Strings {
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        for token in stream {
            match token {
                proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                proc_macro2::TokenTree::Literal(literal) => {
                    if let Ok(value) = syn::parse_str::<syn::LitStr>(&literal.to_string()) {
                        self.values.push(value.value());
                    }
                }
                _ => {}
            }
        }
    }
}
fn scan(path: &Path, errors: &mut Vec<String>, count: &mut usize) {
    for entry in std::fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            scan(&path, errors, count);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let file = syn::parse_file(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let mut strings = Strings { values: Vec::new() };
            strings.visit_file(&file);
            *count += strings.values.len();
            for value in strings.values {
                let problems = violations(&value);
                if !problems.is_empty() {
                    errors.push(format!("{}: {problems:?}: {value}", path.display()));
                }
            }
        }
    }
}
#[test]
fn cli_and_label_string_tables_obey_appendix_wording() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut errors = Vec::new();
    let mut count = 0;
    for package in ["rtk-cli", "rtk-labels"] {
        scan(
            &root.join("crates").join(package).join("src"),
            &mut errors,
            &mut count,
        );
    }
    assert!(
        count > 100,
        "inspect real string tables, including formatting macros"
    );
    assert!(
        errors.is_empty(),
        "forbidden assurance wording:\n{}",
        errors.join("\n")
    );
}
#[test]
fn wording_lint_rejects_the_six_appendix_counterexamples() {
    for text in [
        "Burn provides provable deletion",
        "Content-free notify",
        "A direct bridged conversation",
        "Encrypted end to end",
        "S1 pass-through",
        "Format verification",
    ] {
        assert!(!violations(text).is_empty(), "lint must detect {text}");
    }
    for text in [
        "Burn never proves deletion",
        "Encrypted from the bridge to your key",
        "A direct space never admits a bridge",
        "Notify sends fixed-schema metadata",
    ] {
        assert!(violations(text).is_empty(), "truthful limit: {text}");
    }
}

#[test]
fn rendered_label_json_names_encryption_endpoints() {
    for label in [
        rtk_types::ConfidentialityLabel::Sealed,
        rtk_types::ConfidentialityLabel::OpenSealed,
        rtk_types::ConfidentialityLabel::HostConfidential,
        rtk_types::ConfidentialityLabel::Transparent,
    ] {
        let decision = rtk_labels::labels::LabelDecision {
            label,
            open_paths: Vec::new(),
            unavailable_bounds: Default::default(),
            operator_statements: Vec::new(),
            member_embedded_without_witnesses: false,
        };
        let rendered = decision.render();
        let json = serde_json::json!({"label":label,"description":rendered});
        assert!(
            violations(&json.to_string()).is_empty(),
            "label wording must name the encryption endpoints: {json}"
        );
    }
}
