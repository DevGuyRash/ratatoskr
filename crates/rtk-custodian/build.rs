//! Generates the typed bound-use adapter code from `adapters/*.toml` (§22.8: an adapter's
//! parameters and projected responses are generated types from its schema). A malformed schema
//! fails the build. See `adapters/README.md` for the schema.
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::fmt::Write as _;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema {
    id: String,
    domain: String,
    kind: String,
    feature: String,
    review: String,
    queue: u8,
    placement: Placement,
    #[serde(default)]
    max_response_bytes: Option<u64>,
    reflection: String,
    leaks: String,
    operations: Vec<Operation>,
    #[serde(default)]
    authority: Option<Authority>,
}

/// The issuer-side authority types the adapter declares enumerable, and how to list them
/// (§7.11 AF5): a `GET` of `path` at the pinned origin with the credential, answering a JSON
/// object whose `list` array holds objects identified by `id`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    types: Vec<String>,
    path: String,
    list: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Placement {
    kind: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    name: String,
    effect: String,
    class: String,
    safe_idempotent: bool,
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    content: Option<Content>,
    #[serde(default)]
    output: Option<String>,
    #[serde(default)]
    predicate: Option<Predicate>,
    params: Vec<Param>,
    #[serde(default)]
    projection: Vec<Field>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    max: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    field: String,
    delay_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Param {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    max: Option<i64>,
    #[serde(default)]
    min: Option<i64>,
    #[serde(default)]
    charset: Option<String>,
    #[serde(default)]
    values: Vec<String>,
    #[serde(default)]
    fixed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    max: Option<i64>,
    #[serde(default)]
    min: Option<i64>,
    #[serde(default)]
    values: Vec<String>,
    /// How many texts of `max` bytes a list holds at most.
    #[serde(default)]
    items: Option<u32>,
    rule: String,
    #[serde(default)]
    near_uniform_bits: Option<u32>,
    #[serde(default)]
    capacity_bits: Option<u32>,
    #[serde(default)]
    scheme: Option<String>,
    /// The parameter a `recomputed` identifier has to repeat.
    #[serde(default)]
    from: Option<String>,
}

fn main() {
    let dir = Path::new("adapters");
    println!("cargo:rerun-if-changed=adapters");
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("adapters directory")
        .map(|e| e.expect("adapter schema entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    entries.sort();
    // A recorded review identifies the actual implementation, schemas, dependency
    // versions and enabled features. Keeping an adapter ID across an upgrade is
    // never evidence that the new code passed the old review.
    use sha2::{Digest, Sha256};
    fn files(dir: &Path, paths: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("review source directory") {
            let path = entry.expect("review source").path();
            if path.is_dir() {
                files(&path, paths);
            } else {
                paths.push(path);
            }
        }
    }
    let mut sources = vec![
        Path::new("build.rs").to_owned(),
        Path::new("Cargo.toml").to_owned(),
        Path::new("../../Cargo.lock").to_owned(),
    ];
    for dir in [
        "src",
        "adapters",
        "../rtk-secrets/src",
        "../rtk-net/src",
        "../rtk-ipc/src",
        "../rtk-webhooks/src",
    ] {
        files(Path::new(dir), &mut sources);
    }
    sources.sort();
    let mut hash = Sha256::new();
    for path in sources {
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = std::fs::read(&path).expect("review source bytes");
        hash.update(path.to_string_lossy().as_bytes());
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    let mut features: Vec<_> = std::env::vars()
        .filter(|(key, _)| key.starts_with("CARGO_FEATURE_"))
        .collect();
    features.sort();
    for (key, value) in features {
        hash.update(key);
        hash.update(value);
    }
    let digest: [u8; 32] = hash.finalize().into();
    let mut out = String::new();
    let _ = writeln!(out, "pub const REVIEW_BUILD_DIGEST: [u8; 32] = {digest:?};");
    out.push_str("// @generated by build.rs from adapters/*.toml. Do not edit.\n");
    let mut http_registry = Vec::new();
    for path in &entries {
        println!("cargo:rerun-if-changed={}", path.display());
        let text = std::fs::read_to_string(path).expect("read adapter schema");
        let schema: Schema = toml::from_str(&text)
            .unwrap_or_else(|e| panic!("{}: invalid adapter schema: {e}", path.display()));
        validate(&schema, path);
        out.push_str(&generate(&schema));
        http_registry.push((
            schema.feature.clone(),
            module_name(&schema.id),
            schema.kind.clone(),
        ));
    }
    out.push_str("\n/// Every generated HTTP adapter compiled into this build.\n");
    out.push_str("#[allow(clippy::vec_init_then_push)]\n");
    out.push_str("pub(crate) fn generated_http_adapters() -> Vec<std::sync::Arc<dyn crate::adapter::BoundAdapter>> {\n");
    out.push_str("    #[allow(unused_mut)]\n    let mut all: Vec<std::sync::Arc<dyn crate::adapter::BoundAdapter>> = Vec::new();\n");
    for (feature, module, kind) in &http_registry {
        if kind == "http" {
            let _ = writeln!(
                out,
                "    #[cfg(feature = \"{feature}\")]\n    all.push(std::sync::Arc::new({module}::Adapter));"
            );
        }
    }
    out.push_str("    all\n}\n");
    let target = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("adapters.rs");
    std::fs::write(target, out).expect("write generated adapters");
}

fn fail(path: &Path, message: &str) -> ! {
    panic!("{}: {message}", path.display())
}

fn validate(s: &Schema, path: &Path) {
    let ident_ok = |v: &str| {
        !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    };
    if !ident_ok(&s.id) || !ident_ok(&s.domain) {
        fail(path, "id and domain must be lowercase identifiers");
    }
    if !matches!(s.kind.as_str(), "http" | "crypto" | "decrypt" | "protocol") {
        fail(path, "kind must be http, crypto, decrypt or protocol");
    }
    if !matches!(s.review.as_str(), "unreviewed" | "reviewed") {
        fail(path, "review must be unreviewed or reviewed");
    }
    if !matches!(
        s.placement.kind.as_str(),
        "header" | "basic" | "signer" | "tls-client-key" | "sasl" | "decryption"
    ) {
        fail(path, "unknown placement kind");
    }
    if s.placement.kind == "header" && s.placement.name.is_none() {
        fail(path, "a header placement names its header");
    }
    if s.placement.kind == "signer" && s.placement.scheme.is_none() {
        fail(path, "a signer placement names its scheme");
    }
    if s.operations.is_empty() {
        fail(path, "an adapter declares at least one operation");
    }
    if let Some(a) = &s.authority {
        if !matches!(s.kind.as_str(), "http" | "protocol")
            || !matches!(s.placement.kind.as_str(), "header" | "basic")
        {
            fail(
                path,
                "only an HTTP credential placed in a header lists issuer authority",
            );
        }
        if a.types.is_empty() || a.types.iter().any(|t| !ident_ok(t)) {
            fail(path, "an authority listing names its enumerable types");
        }
        if !a.path.starts_with('/') || a.path.contains(['{', '?', '#', '\\']) {
            fail(path, "an authority listing fixes an absolute path");
        }
        if a.list.is_empty() || a.id.is_empty() {
            fail(
                path,
                "an authority listing names its array and identifier fields",
            );
        }
    }
    let mut names = std::collections::BTreeSet::new();
    for op in &s.operations {
        if !ident_ok(&op.name) || op.name.contains('-') || !names.insert(op.name.clone()) {
            fail(path, "operation names are unique snake_case identifiers");
        }
        if !matches!(op.effect.as_str(), "E1" | "E2" | "E3") {
            fail(path, "effect must be E1, E2 or E3");
        }
        if !matches!(op.class.as_str(), "MRA-1" | "MRA-2" | "MRA-3" | "MRA-4") {
            fail(path, "class must be MRA-1 to MRA-4");
        }
        if s.kind == "http" {
            let method = op.method.as_deref().unwrap_or("");
            if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                fail(path, "an HTTP operation fixes its method");
            }
            let template = op.path.as_deref().unwrap_or("");
            if !template.starts_with('/') {
                fail(path, "an HTTP operation fixes an absolute URL template");
            }
            for name in path_params(template) {
                if !op
                    .params
                    .iter()
                    .any(|p| p.name == name && p.ty != "boolean")
                {
                    fail(
                        path,
                        "a URL template segment must be a typed text, integer or enum parameter",
                    );
                }
            }
            if op.body.as_deref().is_some_and(|b| b != "json") {
                fail(path, "the only body form is json from typed parameters");
            }
            if op.projection.is_empty() {
                fail(path, "an HTTP operation declares its projection");
            }
        } else if op.method.is_some() || op.path.is_some() || op.body.is_some() {
            fail(path, "only HTTP operations fix a method and URL template");
        }
        if let Some(p) = &op.predicate
            && (!op
                .projection
                .iter()
                .any(|f| f.name == p.field && f.ty == "boolean")
                || p.delay_ms == 0)
        {
            fail(
                path,
                "a predicate names a boolean projected field and a delay",
            );
        }
        let mut params = std::collections::BTreeSet::new();
        for p in &op.params {
            if !ident_ok(&p.name) || p.name.contains('-') || !params.insert(p.name.clone()) {
                fail(path, "parameter names are unique snake_case identifiers");
            }
            if p.name == "content_sha256" {
                fail(path, "content_sha256 is generated from `content`");
            }
            match p.ty.as_str() {
                "text" => {
                    if p.max.is_none_or(|m| m <= 0 || m > 65536) {
                        fail(path, "a text parameter bounds its length");
                    }
                    if !matches!(
                        p.charset.as_deref(),
                        Some("id" | "hex" | "printable" | "hexlist" | "email" | "name")
                    ) {
                        fail(path, "a text parameter names its charset");
                    }
                }
                "integer" => {
                    if p.min.is_none() || p.max.is_none() || p.min > p.max {
                        fail(path, "an integer parameter bounds its range");
                    }
                }
                "boolean" => {}
                "enum" => {
                    if p.values.is_empty() {
                        fail(path, "an enum parameter lists its values");
                    }
                }
                _ => fail(path, "unknown parameter type"),
            }
        }
        for f in &op.projection {
            if !ident_ok(&f.name) || f.name.contains('-') {
                fail(path, "projected field names are snake_case identifiers");
            }
            if !matches!(
                f.rule.as_str(),
                "compared" | "volatile" | "twin-variant" | "secret-derived" | "identifier"
            ) {
                fail(path, "unknown projection rule");
            }
            if f.rule == "identifier" {
                if f.capacity_bits.is_none() {
                    fail(path, "an identifier field names its capacity");
                }
                // §7.11 "Issuer-identifier release": a fixed value space that a machine can check.
                let checked = match f.scheme.as_deref() {
                    Some("uuid-v4") => f.ty == "text",
                    Some("monotonic-integer" | "timestamp") => {
                        f.ty == "integer" && f.min.is_some_and(|min| min >= 0)
                    }
                    Some("enumeration") => f.ty == "enum",
                    Some("recomputed") => f
                        .from
                        .as_ref()
                        .is_some_and(|from| op.params.iter().any(|p| p.name == *from)),
                    _ => false,
                };
                if !checked {
                    fail(
                        path,
                        "an identifier field declares a scheme its type can hold",
                    );
                }
            }
            match f.ty.as_str() {
                "text" if f.max.is_none_or(|m| m <= 0 || m > 2_000_000) => {
                    fail(path, "a projected text field bounds its length")
                }
                "integer" if f.min.is_none() || f.max.is_none() => {
                    fail(path, "a projected integer bounds its range")
                }
                "enum" if f.values.is_empty() => fail(path, "a projected enum lists its values"),
                "list"
                    if f.max.is_none_or(|m| m <= 0 || m > 4096)
                        || f.items.is_none_or(|n| n == 0 || n > 1000) =>
                {
                    fail(path, "a projected list bounds its items and their length")
                }
                "text" | "integer" | "enum" | "boolean" | "list" => {}
                _ => fail(path, "unknown projected type"),
            }
        }
        if op.output.as_deref().is_some_and(|o| {
            !matches!(
                o,
                "public-signature"
                    | "attached-signature"
                    | "mac"
                    | "decryption"
                    | "public-decryption"
            )
        }) {
            fail(path, "unknown crypto output disposition");
        }
    }
}

fn path_params(template: &str) -> Vec<String> {
    template
        .split('/')
        .filter_map(|seg| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .map(str::to_owned)
        .collect()
}

/// A field or parameter name as a Rust identifier, raw where it is a keyword.
fn ident(name: &str) -> String {
    const KEYWORDS: &[&str] = &[
        "as", "async", "await", "box", "break", "const", "continue", "crate", "do", "dyn", "else",
        "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl", "in", "let", "loop",
        "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref", "return",
        "static", "struct", "super", "trait", "true", "try", "type", "typeof", "unsafe", "unsized",
        "use", "virtual", "where", "while", "yield",
    ];
    if KEYWORDS.contains(&name) {
        format!("r#{name}")
    } else {
        name.to_owned()
    }
}

fn module_name(id: &str) -> String {
    id.replace('-', "_")
}

fn camel(name: &str) -> String {
    name.split(['_', '-'])
        .filter(|s| !s.is_empty())
        .map(|s| {
            let mut c = s.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

/// A valid enum variant name for a declared value: its CamelCase form when that is an
/// identifier, otherwise `V<index>`.
fn variant(value: &str, index: usize) -> String {
    let c = camel(value);
    if c.chars().next().is_some_and(|f| f.is_ascii_alphabetic())
        && c.chars().all(|ch| ch.is_ascii_alphanumeric())
    {
        c
    } else {
        format!("V{index}")
    }
}

fn lit(s: &str) -> String {
    format!("{s:?}")
}

fn effect(e: &str) -> &'static str {
    match e {
        "E1" => "EffectClass::E1",
        "E2" => "EffectClass::E2",
        _ => "EffectClass::E3",
    }
}

fn class(c: &str) -> &'static str {
    match c {
        "MRA-1" => "MraClass::Mra1",
        "MRA-2" => "MraClass::Mra2",
        "MRA-3" => "MraClass::Mra3",
        _ => "MraClass::Mra4",
    }
}

fn charset(c: Option<&str>) -> &'static str {
    match c {
        Some("id") => "Charset::Id",
        Some("hex") => "Charset::Hex",
        Some("hexlist") => "Charset::HexList",
        Some("email") => "Charset::Email",
        Some("name") => "Charset::Name",
        _ => "Charset::Printable",
    }
}

fn param_type(p: &Param) -> String {
    match p.ty.as_str() {
        "text" => format!(
            "ParamType::Text {{ max: {}, charset: {} }}",
            p.max.unwrap_or(0),
            charset(p.charset.as_deref())
        ),
        "integer" => format!(
            "ParamType::Integer {{ min: {}, max: {} }}",
            p.min.unwrap_or(0),
            p.max.unwrap_or(0)
        ),
        "boolean" => "ParamType::Boolean".to_owned(),
        _ => format!(
            "ParamType::Enum(&[{}])",
            p.values
                .iter()
                .map(|v| lit(v))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn field_type(f: &Field) -> String {
    match f.ty.as_str() {
        "text" => format!("FieldType::Text {{ max: {} }}", f.max.unwrap_or(0)),
        "integer" => format!(
            "FieldType::Integer {{ min: {}, max: {} }}",
            f.min.unwrap_or(0),
            f.max.unwrap_or(0)
        ),
        "boolean" => "FieldType::Boolean".to_owned(),
        "list" => format!(
            "FieldType::List {{ items: {}, max: {} }}",
            f.items.unwrap_or(0),
            f.max.unwrap_or(0)
        ),
        _ => format!(
            "FieldType::Enum(&[{}])",
            f.values
                .iter()
                .map(|v| lit(v))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn field_rule(f: &Field) -> String {
    match f.rule.as_str() {
        "compared" => format!(
            "FieldRuleSpec::Compared {{ near_uniform_bits: {} }}",
            f.near_uniform_bits.unwrap_or(0)
        ),
        "volatile" => "FieldRuleSpec::Volatile".to_owned(),
        "twin-variant" => "FieldRuleSpec::TwinVariant".to_owned(),
        "secret-derived" => "FieldRuleSpec::SecretDerived".to_owned(),
        _ => format!(
            "FieldRuleSpec::Identifier {{ scheme: IdentifierSpec::{}, capacity_bits: {} }}",
            match f.scheme.as_deref() {
                Some("uuid-v4") => "UuidV4".to_owned(),
                Some("monotonic-integer") => "MonotonicInteger".to_owned(),
                Some("timestamp") => "Timestamp".to_owned(),
                Some("enumeration") => "Enumeration".to_owned(),
                _ => format!(
                    "Recomputed {{ from: {} }}",
                    lit(f.from.as_deref().unwrap_or(""))
                ),
            },
            f.capacity_bits.unwrap_or(0)
        ),
    }
}

fn rust_param_ty(p: &Param, op: &str) -> String {
    match p.ty.as_str() {
        "text" => "String".to_owned(),
        "integer" => "i64".to_owned(),
        "boolean" => "bool".to_owned(),
        _ => format!("{}{}", camel(op), camel(&p.name)),
    }
}

fn generate(s: &Schema) -> String {
    let module = module_name(&s.id);
    let mut o = String::new();
    let _ = writeln!(o, "\n#[cfg(feature = {})]", lit(&s.feature));
    let _ = writeln!(
        o,
        "#[allow(dead_code, clippy::all)]\npub(crate) mod {module} {{\n    use super::*;\n"
    );
    // Manifest.
    let placement = match s.placement.kind.as_str() {
        "header" => format!(
            "CredentialPlacement::Header {{ name: {}, prefix: {} }}",
            lit(s.placement.name.as_deref().unwrap_or("")),
            lit(s.placement.prefix.as_deref().unwrap_or(""))
        ),
        "basic" => "CredentialPlacement::BasicAuth".to_owned(),
        "signer" => format!(
            "CredentialPlacement::SignerInput {{ scheme: {} }}",
            lit(s.placement.scheme.as_deref().unwrap_or(""))
        ),
        "tls-client-key" => "CredentialPlacement::TlsClientKey".to_owned(),
        "sasl" => "CredentialPlacement::SaslStep".to_owned(),
        _ => "CredentialPlacement::Decryption".to_owned(),
    };
    let _ = writeln!(
        o,
        "    pub(crate) static MANIFEST: AdapterManifest = AdapterManifest {{"
    );
    let _ = writeln!(o, "        id: {},", lit(&s.id));
    let _ = writeln!(o, "        domain: {},", lit(&s.domain));
    let _ = writeln!(
        o,
        "        kind: AdapterKind::{},",
        match s.kind.as_str() {
            "http" => "Http",
            "crypto" => "Crypto",
            "protocol" => "Protocol",
            _ => "Decrypt",
        }
    );
    let _ = writeln!(
        o,
        "        review: ReviewState::{},",
        if s.review == "reviewed" {
            "Reviewed"
        } else {
            "Unreviewed"
        }
    );
    let _ = writeln!(o, "        queue: {},", s.queue);
    let _ = writeln!(o, "        placement: {placement},");
    let _ = writeln!(
        o,
        "        max_response_bytes: {},",
        s.max_response_bytes.unwrap_or(65536)
    );
    let _ = writeln!(o, "        reflection: {},", lit(&s.reflection));
    let _ = writeln!(o, "        leaks: {},", lit(&s.leaks));
    match &s.authority {
        Some(a) => {
            let types: Vec<String> = a.types.iter().map(|t| lit(t)).collect();
            let _ = writeln!(
                o,
                "        authority: Some(AuthorityListing {{ types: &[{}], path: {}, list: {}, id: {} }}),",
                types.join(", "),
                lit(&a.path),
                lit(&a.list),
                lit(&a.id)
            );
        }
        None => {
            let _ = writeln!(o, "        authority: None,");
        }
    }
    let _ = writeln!(o, "        operations: &[");
    for op in &s.operations {
        let _ = writeln!(o, "            OperationManifest {{");
        let _ = writeln!(o, "                name: {},", lit(&op.name));
        let _ = writeln!(o, "                effect: {},", effect(&op.effect));
        let _ = writeln!(o, "                class: {},", class(&op.class));
        let _ = writeln!(
            o,
            "                safe_idempotent: {},",
            op.safe_idempotent
        );
        let _ = writeln!(o, "                verified: {},", op.verified);
        let _ = writeln!(o, "                params: &[");
        for p in &op.params {
            let _ = writeln!(
                o,
                "                    ParamSpec {{ name: {}, ty: {}, fixed: {} }},",
                lit(&p.name),
                param_type(p),
                p.fixed
            );
        }
        let _ = writeln!(o, "                ],");
        let _ = writeln!(
            o,
            "                content_max: {},",
            op.content
                .as_ref()
                .map_or("None".to_owned(), |c| format!("Some({})", c.max))
        );
        let _ = writeln!(
            o,
            "                output: {},",
            match op.output.as_deref() {
                Some("public-signature") => "Some(CryptoOutput::PublicSignature)",
                Some("attached-signature") => "Some(CryptoOutput::AttachedSignature)",
                Some("mac") => "Some(CryptoOutput::Mac)",
                Some("decryption") => "Some(CryptoOutput::Decryption)",
                Some("public-decryption") => "Some(CryptoOutput::PublicDecryption)",
                _ => "None",
            }
        );
        let _ = writeln!(
            o,
            "                http: {},",
            match (&op.method, &op.path) {
                (Some(m), Some(p)) => format!(
                    "Some(HttpOperation {{ method: {}, path: {}, json_body: {} }})",
                    lit(m),
                    lit(p),
                    op.body.is_some()
                ),
                _ => "None".to_owned(),
            }
        );
        let _ = writeln!(o, "                projection: &[");
        for f in &op.projection {
            let _ = writeln!(
                o,
                "                    FieldSpec {{ name: {}, ty: {}, rule: {} }},",
                lit(&f.name),
                field_type(f),
                field_rule(f)
            );
        }
        let _ = writeln!(o, "                ],");
        let _ = writeln!(
            o,
            "                predicate: {},",
            op.predicate.as_ref().map_or("None".to_owned(), |p| format!(
                "Some(PredicateSpec {{ field: {}, delay_ms: {} }})",
                lit(&p.field),
                p.delay_ms
            ))
        );
        let _ = writeln!(o, "            }},");
    }
    let _ = writeln!(o, "        ],\n    }};\n");

    // Typed parameter structs and enums.
    for op in &s.operations {
        let ty = camel(&op.name);
        for p in op.params.iter().filter(|p| p.ty == "enum") {
            let ename = format!("{ty}{}", camel(&p.name));
            let _ = writeln!(o, "    #[derive(Clone, Copy, Debug, PartialEq, Eq)]");
            let _ = writeln!(o, "    pub(crate) enum {ename} {{");
            for (i, v) in p.values.iter().enumerate() {
                let _ = writeln!(o, "        {},", variant(v, i));
            }
            let _ = writeln!(o, "    }}\n    impl {ename} {{");
            let _ = writeln!(
                o,
                "        pub(crate) fn as_str(self) -> &'static str {{\n            match self {{"
            );
            for (i, v) in p.values.iter().enumerate() {
                let _ = writeln!(o, "                Self::{} => {},", variant(v, i), lit(v));
            }
            let _ = writeln!(o, "            }}\n        }}");
            let _ = writeln!(
                o,
                "        fn parse(value: &str) -> Result<Self> {{\n            match value {{"
            );
            for (i, v) in p.values.iter().enumerate() {
                let _ = writeln!(
                    o,
                    "                {} => Ok(Self::{}),",
                    lit(v),
                    variant(v, i)
                );
            }
            let _ = writeln!(
                o,
                "                _ => Err(outside()),\n            }}\n        }}\n    }}\n"
            );
        }
        let _ = writeln!(o, "    /// Typed parameters of `{}`.", op.name);
        let _ = writeln!(o, "    #[derive(Clone, Debug, PartialEq, Eq)]");
        let _ = writeln!(o, "    pub(crate) struct {ty} {{");
        for p in &op.params {
            let _ = writeln!(
                o,
                "        pub(crate) {}: {},",
                ident(&p.name),
                rust_param_ty(p, &op.name)
            );
        }
        if op.content.is_some() {
            let _ = writeln!(o, "        pub(crate) content_sha256: [u8; 32],");
        }
        let _ = writeln!(o, "    }}\n    impl {ty} {{");
        let _ = writeln!(
            o,
            "        pub(crate) fn parse(params: &ParamMap) -> Result<Self> {{"
        );
        let expected = op.params.len() + usize::from(op.content.is_some());
        let _ = writeln!(
            o,
            "            if params.len() != {expected} {{ return Err(outside()); }}"
        );
        if let Some(template) = &op.path {
            for name in path_params(template) {
                let _ = writeln!(
                    o,
                    "            if matches!(params.get({}), Some(rtk_secrets::policy::Parameter::Text(s)) if s == \".\" || s == \"..\") {{ return Err(outside()); }}",
                    lit(&name)
                );
            }
        }
        let _ = writeln!(o, "            Ok(Self {{");
        for (i, p) in op.params.iter().enumerate() {
            let spec = format!(
                "&MANIFEST.operations[{}].params[{i}]",
                op_index(s, &op.name)
            );
            let expr = match p.ty.as_str() {
                "text" => format!("text(params, {spec})?"),
                "integer" => format!("integer(params, {spec})?"),
                "boolean" => format!("boolean(params, {spec})?"),
                _ => format!(
                    "{}{}::parse(&text(params, {spec})?)?",
                    camel(&op.name),
                    camel(&p.name)
                ),
            };
            let _ = writeln!(o, "                {}: {expr},", ident(&p.name));
        }
        if op.content.is_some() {
            let _ = writeln!(
                o,
                "                content_sha256: content_digest(params)?,"
            );
        }
        let _ = writeln!(o, "            }})\n        }}");
        if let Some(template) = &op.path {
            let _ = writeln!(o, "        pub(crate) fn path(&self) -> String {{");
            let _ = writeln!(o, "            let mut path = String::new();");
            for seg in template.split('/').skip(1) {
                let _ = writeln!(o, "            path.push('/');");
                if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    let p = op
                        .params
                        .iter()
                        .find(|p| p.name == name)
                        .expect("validated path parameter");
                    let field = ident(name);
                    let value = match p.ty.as_str() {
                        "text" => format!("&self.{field}"),
                        "integer" => format!("&self.{field}.to_string()"),
                        _ => format!("self.{field}.as_str()"),
                    };
                    let _ = writeln!(o, "            path.push_str(&encode_segment({value}));");
                } else {
                    let _ = writeln!(o, "            path.push_str({});", lit(seg));
                }
            }
            let _ = writeln!(o, "            path\n        }}");
            let in_path = path_params(template);
            let _ = writeln!(
                o,
                "        pub(crate) fn json_body(&self) -> Option<serde_json::Value> {{"
            );
            if op.body.is_some() {
                let _ = writeln!(o, "            let mut body = serde_json::Map::new();");
                for p in op.params.iter().filter(|p| !in_path.contains(&p.name)) {
                    let field = ident(&p.name);
                    let value = match p.ty.as_str() {
                        "text" => format!("serde_json::Value::from(self.{field}.clone())"),
                        "integer" | "boolean" => format!("serde_json::Value::from(self.{field})"),
                        _ => format!("serde_json::Value::from(self.{field}.as_str())"),
                    };
                    let _ = writeln!(
                        o,
                        "            body.insert({}.to_owned(), {value});",
                        lit(&p.name)
                    );
                }
                let _ = writeln!(o, "            Some(serde_json::Value::Object(body))");
            } else {
                let _ = writeln!(o, "            None");
            }
            let _ = writeln!(o, "        }}");
        }
        let _ = writeln!(o, "    }}\n");
        if !op.projection.is_empty() {
            let pname = format!("{ty}Projection");
            let _ = writeln!(o, "    /// The typed response projection of `{}`.", op.name);
            let _ = writeln!(o, "    #[derive(Clone, Debug, PartialEq, Eq)]");
            let _ = writeln!(o, "    pub(crate) struct {pname} {{");
            for f in &op.projection {
                let rty = match f.ty.as_str() {
                    "integer" => "i64",
                    "boolean" => "bool",
                    "list" => "Vec<String>",
                    _ => "String",
                };
                let _ = writeln!(o, "        pub(crate) {}: {rty},", ident(&f.name));
            }
            let _ = writeln!(o, "    }}\n    impl {pname} {{");
            let _ = writeln!(
                o,
                "        pub(crate) fn from_json(value: &serde_json::Value) -> Result<Self> {{"
            );
            let _ = writeln!(
                o,
                "            let object = value.as_object().ok_or_else(fixed_error)?;"
            );
            let _ = writeln!(o, "            Ok(Self {{");
            for (i, f) in op.projection.iter().enumerate() {
                let spec = format!(
                    "&MANIFEST.operations[{}].projection[{i}]",
                    op_index(s, &op.name)
                );
                let getter = match f.ty.as_str() {
                    "integer" => "project_integer",
                    "boolean" => "project_boolean",
                    "list" => "project_list",
                    _ => "project_text",
                };
                let _ = writeln!(
                    o,
                    "                {}: {getter}(object, {spec})?,",
                    ident(&f.name)
                );
            }
            let _ = writeln!(o, "            }})\n        }}");
            let _ = writeln!(
                o,
                "        pub(crate) fn into_projection(self) -> Projection {{"
            );
            let _ = writeln!(o, "            let mut fields = Vec::new();");
            for f in &op.projection {
                let field = ident(&f.name);
                let value = match f.ty.as_str() {
                    "integer" => format!("ProjectedValue::Integer(self.{field})"),
                    "boolean" => format!("ProjectedValue::Boolean(self.{field})"),
                    "list" => format!("ProjectedValue::List(self.{field})"),
                    _ => format!("ProjectedValue::Text(self.{field})"),
                };
                let _ = writeln!(o, "            fields.push(({}, {value}));", lit(&f.name));
            }
            let _ = writeln!(o, "            Projection::new({}, fields)", lit(&op.name));
            let _ = writeln!(o, "        }}\n    }}\n");
        }
    }

    // Operation enum.
    let _ = writeln!(o, "    /// The closed operation set of `{}`.", s.id);
    let _ = writeln!(o, "    #[derive(Clone, Debug, PartialEq, Eq)]");
    let _ = writeln!(o, "    pub(crate) enum Operation {{");
    for op in &s.operations {
        let ty = camel(&op.name);
        let _ = writeln!(o, "        {ty}({ty}),");
    }
    let _ = writeln!(o, "    }}\n    impl Operation {{");
    let _ = writeln!(
        o,
        "        /// Parse an operation and its typed parameters; anything else is outside the adapter."
    );
    let _ = writeln!(
        o,
        "        pub(crate) fn parse(name: &str, params: &ParamMap) -> Result<Self> {{\n            match name {{"
    );
    for op in &s.operations {
        let ty = camel(&op.name);
        let _ = writeln!(
            o,
            "                {} => Ok(Self::{ty}({ty}::parse(params)?)),",
            lit(&op.name)
        );
    }
    let _ = writeln!(
        o,
        "                _ => Err(outside()),\n            }}\n        }}"
    );
    if s.kind == "http" {
        let _ = writeln!(
            o,
            "        pub(crate) fn path(&self) -> String {{\n            match self {{"
        );
        for op in &s.operations {
            let _ = writeln!(
                o,
                "                Self::{}(p) => p.path(),",
                camel(&op.name)
            );
        }
        let _ = writeln!(o, "            }}\n        }}");
        let _ = writeln!(
            o,
            "        pub(crate) fn json_body(&self) -> Option<serde_json::Value> {{\n            match self {{"
        );
        for op in &s.operations {
            let _ = writeln!(
                o,
                "                Self::{}(p) => p.json_body(),",
                camel(&op.name)
            );
        }
        let _ = writeln!(o, "            }}\n        }}");
    }
    let _ = writeln!(o, "    }}\n");
    // Projection dispatch.
    let _ = writeln!(
        o,
        "    /// Project a parsed JSON response through the operation's generated type."
    );
    let _ = writeln!(
        o,
        "    pub(crate) fn project(operation: &str, value: &serde_json::Value) -> Result<Projection> {{\n        match operation {{"
    );
    for op in s.operations.iter().filter(|op| !op.projection.is_empty()) {
        let _ = writeln!(
            o,
            "            {} => Ok({}Projection::from_json(value)?.into_projection()),",
            lit(&op.name),
            camel(&op.name)
        );
    }
    let _ = writeln!(
        o,
        "            _ => Err(fixed_error()),\n        }}\n    }}"
    );
    if s.kind == "http" {
        let _ = writeln!(o, "\n    /// The generated HTTP adapter.");
        let _ = writeln!(o, "    pub(crate) struct Adapter;");
        let _ = writeln!(o, "    impl crate::adapter::BoundAdapter for Adapter {{");
        let _ = writeln!(
            o,
            "        fn manifest(&self) -> &'static AdapterManifest {{\n            &MANIFEST\n        }}"
        );
        let _ = writeln!(
            o,
            "        fn plan(&self, input: &crate::adapter::PlanInput<'_>) -> Result<crate::adapter::Plan> {{"
        );
        let _ = writeln!(
            o,
            "            let operation = Operation::parse(input.operation.name, input.params)?;"
        );
        let _ = writeln!(
            o,
            "            crate::adapter::http::plan(input, operation.path(), operation.json_body())\n        }}"
        );
        let _ = writeln!(
            o,
            "        fn finish(&self, input: &crate::adapter::PlanInput<'_>, result: crate::adapter::StepResult<'_>) -> Result<crate::adapter::Finish> {{"
        );
        let _ = writeln!(
            o,
            "            crate::adapter::http::finish(input, result, project)\n        }}\n    }}"
        );
    }
    let _ = writeln!(o, "}}");
    o
}

fn op_index(s: &Schema, name: &str) -> usize {
    s.operations
        .iter()
        .position(|op| op.name == name)
        .expect("operation exists")
}
