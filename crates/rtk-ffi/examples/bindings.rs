//! `cargo run -p rtk-ffi --example bindings -- DIRECTORY` writes the bindings of the C ABI for
//! Python, Swift and Kotlin (PRD §17.5, "Library"). Each file is its language's fixed part from
//! `bindings/`, followed by one method for every operation of the registry, so the library's
//! callers get the names, arguments and descriptions the other surfaces have.
use std::path::PathBuf;

use rtk_api::OperationSpec;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq)]
enum Language {
    Python,
    Swift,
    Kotlin,
}

struct Argument {
    name: String,
    kind: Kind,
    required: bool,
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Whole,
    Truth,
    Json,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut given = std::env::args_os().skip(1);
    let (Some(target), None) = (given.next().map(PathBuf::from), given.next()) else {
        return Err("give the directory the bindings are written to".into());
    };
    std::fs::create_dir_all(&target)?;
    for (name, language, fixed) in [
        (
            "ratatoskr.py",
            Language::Python,
            include_str!("../bindings/ratatoskr.py"),
        ),
        (
            "Ratatoskr.swift",
            Language::Swift,
            include_str!("../bindings/Ratatoskr.swift"),
        ),
        (
            "Ratatoskr.kt",
            Language::Kotlin,
            include_str!("../bindings/Ratatoskr.kt"),
        ),
    ] {
        std::fs::write(target.join(name), language.file(fixed))?;
    }
    std::fs::write(target.join("rtk.h"), include_str!("../include/rtk.h"))?;
    std::fs::write(
        target.join("module.modulemap"),
        include_str!("../bindings/module.modulemap"),
    )?;
    Ok(())
}

/// The arguments of an operation whose request is a plain object; `None` when it is a choice
/// between several forms, which callers pass whole.
fn arguments(spec: &OperationSpec) -> Option<Vec<Argument>> {
    let schema = spec.request_schema();
    if ["oneOf", "anyOf", "allOf", "$ref"]
        .iter()
        .any(|form| schema.get(form).is_some())
    {
        return None;
    }
    let required = |name: &str| {
        schema["required"]
            .as_array()
            .is_some_and(|names| names.iter().any(|required| required == name))
    };
    let mut arguments: Vec<Argument> = schema["properties"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, form)| Argument {
            name: name.clone(),
            kind: Kind::of(form),
            required: required(name),
        })
        .collect();
    arguments.sort_by_key(|argument| !argument.required);
    Some(arguments)
}

impl Kind {
    fn of(form: &Value) -> Self {
        match form["type"].as_str() {
            Some("string") => Self::Text,
            Some("integer") => Self::Whole,
            Some("boolean") => Self::Truth,
            _ => Self::Json,
        }
    }
}

/// `space.legal_hold.apply` as `spaceLegalHoldApply`.
fn camel(name: &str) -> String {
    let mut parts = name.split(['.', '-', '_']);
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |mut whole, part| {
        let mut letters = part.chars();
        whole.extend(letters.next().map(|letter| letter.to_ascii_uppercase()));
        whole.push_str(letters.as_str());
        whole
    })
}

impl Language {
    fn file(self, fixed: &str) -> String {
        let version = rtk_ffi::ABI_VERSION;
        let mut text = fixed.to_owned();
        text.push('\n');
        match self {
            // The methods continue the class that ends the fixed part.
            Self::Python => {}
            Self::Swift => text.push_str(&format!(
                "private let abiVersion: UInt32 = {version}\n\nextension Client {{\n"
            )),
            Self::Kotlin => {
                text.push_str(&format!(
                    "private const val ABI_VERSION: Int = {version}\n\n"
                ));
            }
        }
        for spec in rtk_api::operations() {
            text.push_str(&self.method(spec));
        }
        match self {
            Self::Python => text.push_str(&format!("\nABI_VERSION = {version}\n")),
            Self::Swift => text.push_str("}\n"),
            Self::Kotlin => {}
        }
        text
    }

    fn method(self, spec: &OperationSpec) -> String {
        let id = spec.id.as_str();
        let about = spec.description.replace('\\', "\\\\").replace("*/", "* /");
        let does = if spec.streaming { "watch" } else { "call" };
        let returns = if spec.streaming { "Answers" } else { "Answer" };
        let name = self.name(id);
        let listed = arguments(spec);
        let parameters = match &listed {
            None => vec![self.whole().to_owned()],
            Some(list) => list
                .iter()
                .map(|argument| self.parameter(argument))
                .collect(),
        }
        .join(", ");
        let entries = |list: &[Argument], open: &str| {
            list.iter()
                .map(|argument| {
                    let value = self.name(&argument.name);
                    match self {
                        Self::Kotlin => format!("\"{}\" to {value}", argument.name),
                        _ => format!("{open}\"{}\": {value}", argument.name),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            Self::Python => {
                let about = about.replace('"', "'");
                let star = if parameters.is_empty() { "" } else { ", *, " };
                let (star, given) = match &listed {
                    None => (", ", "arguments".to_owned()),
                    Some(list) => (star, format!("_given({{{}}})", entries(list, ""))),
                };
                format!(
                    "    def {name}(self{star}{parameters}):\n        \"\"\"{about}\"\"\"\n        return self.{does}(\"{id}\", {given})\n\n"
                )
            }
            Self::Swift => {
                let given = match &listed {
                    None => "arguments".to_owned(),
                    Some(list) if list.is_empty() => "[:]".to_owned(),
                    Some(list) => format!(
                        "([{}] as [String: Any?]).compactMapValues {{ $0 }}",
                        entries(list, "")
                    ),
                };
                format!(
                    "    /// {about}\n    public func {name}({parameters}) throws -> {returns} {{\n        try {does}(\"{id}\", {given})\n    }}\n"
                )
            }
            Self::Kotlin => {
                let given = match &listed {
                    None => "arguments".to_owned(),
                    Some(list) => format!(
                        "mapOf<String, Any?>({}).filterValues {{ it != null }}",
                        entries(list, "")
                    ),
                };
                format!(
                    "/** {about} */\nfun Client.{name}({parameters}): {returns} =\n    {does}(\"{id}\", {given})\n\n"
                )
            }
        }
    }

    /// A name as the language writes it, set apart from its reserved words.
    fn name(self, name: &str) -> String {
        const RESERVED: &[&str] = &[
            "and",
            "as",
            "assert",
            "async",
            "await",
            "break",
            "case",
            "class",
            "continue",
            "def",
            "default",
            "defer",
            "del",
            "do",
            "else",
            "enum",
            "except",
            "extension",
            "false",
            "finally",
            "for",
            "from",
            "fun",
            "func",
            "global",
            "guard",
            "if",
            "import",
            "in",
            "init",
            "interface",
            "internal",
            "is",
            "lambda",
            "let",
            "nonlocal",
            "not",
            "null",
            "object",
            "operator",
            "or",
            "package",
            "pass",
            "private",
            "protocol",
            "public",
            "raise",
            "repeat",
            "rethrows",
            "return",
            "self",
            "static",
            "struct",
            "subscript",
            "super",
            "switch",
            "this",
            "throw",
            "throws",
            "true",
            "try",
            "typealias",
            "typeof",
            "val",
            "var",
            "when",
            "where",
            "while",
            "with",
            "yield",
        ];
        let written = match self {
            Self::Python => name.replace(['.', '-'], "_"),
            _ => camel(name),
        };
        match (RESERVED.contains(&written.as_str()), self) {
            (false, _) => written,
            (true, Self::Python) => format!("{written}_"),
            (true, _) => format!("`{written}`"),
        }
    }

    fn whole(self) -> &'static str {
        match self {
            Self::Python => "arguments",
            Self::Swift => "_ arguments: [String: Any]",
            Self::Kotlin => "arguments: Map<String, Any?>",
        }
    }

    fn parameter(self, argument: &Argument) -> String {
        let name = self.name(&argument.name);
        let kind = match (self, argument.kind) {
            (Self::Python, _) => "",
            (_, Kind::Text) => ": String",
            (Self::Swift, Kind::Whole) => ": Int64",
            (Self::Kotlin, Kind::Whole) => ": Long",
            (Self::Swift, Kind::Truth) => ": Bool",
            (Self::Kotlin, Kind::Truth) => ": Boolean",
            (_, Kind::Json) => ": Any",
        };
        match (argument.required, self) {
            (true, _) => format!("{name}{kind}"),
            (false, Self::Python) => format!("{name}=None"),
            (false, Self::Swift) => format!("{name}{kind}? = nil"),
            (false, Self::Kotlin) => format!("{name}{kind}? = null"),
        }
    }
}
