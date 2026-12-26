//! What the last release stored or signed stays readable (docs/ARCHITECTURE.md §4.2): every type
//! with a serde encoding is compared with its declaration in that release, whose revision is in
//! `xtask/release-baseline`. A field that joined a type must be left out of the encoding while it
//! holds its default, and nothing else about an encoding may change.
//!
//! It cannot tell a stored type from one that is only sent, so it asks the same of both. A change
//! that no record of the release can meet is listed with its reason in `xtask/layout-changes.toml`.
//!
//! It reads declarations. It does not see encodings written by hand or by a macro, what a type
//! alias or a foreign type stands for, or SQL tables.

use crate::sans_io::test_only;
use std::collections::BTreeMap;
use std::path::Path;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Fields, GenericArgument, Lit, Meta, PathArguments, Token, Type};

/// Crates that store nothing in RCE: the JSON of the local API, and the development crates.
const EXEMPT: [&str; 4] = ["rtk-api", "rtk-e2e", "rtk-harness", "rtk-testkit"];

/// The types of a source tree with a derived encoding.
#[derive(Debug, Default)]
pub struct Layouts {
    types: Vec<Layout>,
}

#[derive(Debug)]
struct Layout {
    package: String,
    file: String,
    /// The type's name after those of the modules, functions and `impl`s it is declared in.
    name: String,
    writes: bool,
    reads: bool,
    /// Serde's attributes that shape the encoding.
    form: String,
    /// The fields under `""`, or those of each variant under its name.
    parts: BTreeMap<String, Part>,
    is_enum: bool,
}

#[derive(Debug)]
struct Part {
    /// `named`, or the types of a tuple.
    form: String,
    fields: BTreeMap<String, Field>,
}

#[derive(Debug)]
struct Field {
    form: String,
    /// It is read when it is absent.
    defaulted: bool,
    /// It is left out while a condition holds.
    omitted: bool,
}

/// One way in which an encoding is not the release's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The type, variant or field, as `xtask/layout-changes.toml` names it.
    pub at: String,
    pub what: String,
}

impl Layouts {
    /// The types under `crates/*/src` of the source tree `root`.
    pub fn read(root: &Path) -> Result<Self, String> {
        let mut layouts = Self::default();
        let crates = root.join("crates");
        for package in entries(&crates)? {
            let name = file_name(&package);
            let source = package.join("src");
            if !EXEMPT.contains(&name.as_str()) && source.is_dir() {
                layouts.scan(&name, &source, &source)?;
            }
        }
        if layouts.types.is_empty() {
            return Err(format!("no type found under {}", crates.display()));
        }
        Ok(layouts)
    }

    fn scan(&mut self, package: &str, source: &Path, path: &Path) -> Result<(), String> {
        for entry in entries(path)? {
            if entry.is_dir() {
                self.scan(package, source, &entry)?;
            } else if entry.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&entry)
                    .map_err(|e| format!("{}: {e}", entry.display()))?;
                let file = entry.strip_prefix(source).unwrap_or(&entry);
                self.add(package, &file.to_string_lossy(), &text)
                    .map_err(|e| format!("{}: {e}", entry.display()))?;
            }
        }
        Ok(())
    }

    /// Add the types that the text of one file declares.
    pub fn add(&mut self, package: &str, file: &str, text: &str) -> Result<(), String> {
        let parsed = syn::parse_file(text).map_err(|e| format!("cannot parse: {e}"))?;
        Reader {
            package,
            file,
            scope: Vec::new(),
            types: &mut self.types,
        }
        .visit_file(&parsed);
        Ok(())
    }

    /// How the encodings of `self` differ from those `released` wrote. New types are no change.
    pub fn changes(&self, released: &Self) -> Vec<Change> {
        let mut changes = Vec::new();
        for (index, old) in released.types.iter().enumerate() {
            let at = format!("{}::{}", old.package, old.name);
            // Several of one name in one file, each for another platform, compare in their order.
            let nth = released.types[..index]
                .iter()
                .filter(|other| other.is_at(old))
                .count();
            let moved = || {
                let mut found = self
                    .types
                    .iter()
                    .filter(|new| new.package == old.package && new.name == old.name);
                found.next().filter(|_| found.next().is_none())
            };
            match self
                .types
                .iter()
                .filter(|new| new.is_at(old))
                .nth(nth)
                .or_else(moved)
            {
                Some(new) => old.compare(new, &at, &mut changes),
                None => changes.push(Change {
                    at,
                    what: "is gone or has another name; what it wrote may be stored".into(),
                }),
            }
        }
        changes
    }
}

impl Layout {
    fn is_at(&self, other: &Self) -> bool {
        self.package == other.package && self.file == other.file && self.name == other.name
    }

    fn compare(&self, new: &Self, at: &str, changes: &mut Vec<Change>) {
        let mut push = |at: String, what: String| changes.push(Change { at, what });
        if self.form != new.form || self.is_enum != new.is_enum {
            push(
                at.into(),
                format!("is encoded as `{}`, not `{}`", new.form, self.form),
            );
        }
        for (variant, old) in &self.parts {
            let at = if variant.is_empty() {
                at.to_owned()
            } else {
                format!("{at}::{variant}")
            };
            let Some(now) = new.parts.get(variant) else {
                push(at, "is gone".into());
                continue;
            };
            if old.form != now.form {
                push(
                    at.clone(),
                    format!("holds `{}`, not `{}`", now.form, old.form),
                );
                continue;
            }
            for (name, field) in &old.fields {
                match now.fields.get(name) {
                    None => push(format!("{at}.{name}"), "is gone".into()),
                    Some(now) if now.form != field.form => push(
                        format!("{at}.{name}"),
                        format!("is `{}`, not `{}`", now.form, field.form),
                    ),
                    Some(now) if now.omitted != field.omitted => push(
                        format!("{at}.{name}"),
                        "is left out of the encoding in other cases than before".into(),
                    ),
                    Some(_) => {}
                }
            }
            for (name, field) in &now.fields {
                if old.fields.contains_key(name) {
                    continue;
                }
                if (new.writes && !field.omitted) || (new.reads && !field.defaulted) {
                    push(
                        format!("{at}.{name}"),
                        "joined the type, so records from before it cannot be read; write \
                         #[serde(default, skip_serializing_if = \"…\")] on it, with a condition \
                         that holds for its default"
                            .into(),
                    );
                }
            }
        }
    }
}

struct Reader<'a> {
    package: &'a str,
    file: &'a str,
    scope: Vec<String>,
    types: &'a mut Vec<Layout>,
}

impl Reader<'_> {
    fn within(&mut self, name: String, visit: impl FnOnce(&mut Self)) {
        self.scope.push(name);
        visit(self);
        self.scope.pop();
    }

    fn declare<'f>(
        &mut self,
        name: &syn::Ident,
        attributes: &[Attribute],
        is_enum: bool,
        parts: impl Iterator<Item = (String, &'f [Attribute], &'f Fields)>,
    ) {
        let derives = |name: &str| {
            attributes
                .iter()
                .filter(|a| a.path().is_ident("derive"))
                .filter_map(|a| {
                    a.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
                        .ok()
                })
                .flatten()
                .any(|path| path.segments.last().is_some_and(|s| s.ident == name))
        };
        let (writes, reads) = (derives("Serialize"), derives("Deserialize"));
        if test_only(attributes) || !(writes || reads) {
            return;
        }
        let container = Serde::of(attributes);
        let parts = parts
            .filter_map(|(variant, attributes, fields)| {
                let own = Serde::of(attributes);
                (!own.skipped).then(|| {
                    let mut part = Part::of(fields, container.defaulted);
                    part.form = join(&part.form, &own.form);
                    (variant, part)
                })
            })
            .collect();
        self.scope.push(name.to_string());
        self.types.push(Layout {
            package: self.package.into(),
            file: self.file.into(),
            name: self.scope.join("::"),
            writes,
            reads,
            form: container.form,
            parts,
            is_enum,
        });
        self.scope.pop();
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        let fields = std::iter::once((String::new(), &[] as &[Attribute], &item.fields));
        self.declare(&item.ident, &item.attrs, false, fields);
    }
    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        let variants = item
            .variants
            .iter()
            .map(|v| (v.ident.to_string(), v.attrs.as_slice(), &v.fields));
        self.declare(&item.ident, &item.attrs, true, variants);
    }
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !test_only(&item.attrs) {
            self.within(item.ident.to_string(), |s| visit::visit_item_mod(s, item));
        }
    }
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if !test_only(&item.attrs) {
            self.within(item.sig.ident.to_string(), |s| {
                visit::visit_item_fn(s, item)
            });
        }
    }
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !test_only(&item.attrs) {
            self.within(item.sig.ident.to_string(), |s| {
                visit::visit_impl_item_fn(s, item)
            });
        }
    }
    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !test_only(&item.attrs) {
            self.within(render(&item.self_ty), |s| visit::visit_item_impl(s, item));
        }
    }
}

impl Part {
    fn of(fields: &Fields, defaulted: bool) -> Self {
        let mut part = Self {
            form: "named".into(),
            fields: BTreeMap::new(),
        };
        match fields {
            Fields::Named(fields) => {
                for field in &fields.named {
                    let serde = Serde::of(&field.attrs);
                    let Some(name) = field.ident.as_ref().filter(|_| !serde.skipped) else {
                        continue;
                    };
                    let form = render(&field.ty);
                    part.fields.insert(
                        name.to_string().trim_start_matches("r#").to_owned(),
                        Field {
                            // Serde reads an absent `Option` as `None`, unless a function reads it.
                            defaulted: defaulted
                                || serde.defaulted
                                || (form.starts_with("Option<") && !serde.by_function),
                            omitted: serde.omitted,
                            form: join(&form, &serde.form),
                        },
                    );
                }
            }
            Fields::Unnamed(fields) => {
                let types: Vec<String> = fields
                    .unnamed
                    .iter()
                    .map(|field| (Serde::of(&field.attrs), field))
                    .filter(|(serde, _)| !serde.skipped)
                    .map(|(serde, field)| join(&render(&field.ty), &serde.form))
                    .collect();
                part.form = format!("({})", types.join(", "));
            }
            Fields::Unit => part.form = "nothing".into(),
        }
        part
    }
}

/// What serde's attributes on one item say.
#[derive(Default)]
struct Serde {
    form: String,
    defaulted: bool,
    omitted: bool,
    skipped: bool,
    by_function: bool,
}

impl Serde {
    fn of(attributes: &[Attribute]) -> Self {
        let mut serde = Self::default();
        for meta in attributes
            .iter()
            .filter(|a| a.path().is_ident("serde"))
            .filter_map(|a| {
                a.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .ok()
            })
            .flatten()
        {
            let name = meta
                .path()
                .get_ident()
                .map(ToString::to_string)
                .unwrap_or_default();
            match name.as_str() {
                "default" => serde.defaulted = true,
                "skip_serializing_if" => serde.omitted = true,
                "skip" => serde.skipped = true,
                // What is accepted or how it is compiled, not how a value is written.
                "alias" | "borrow" | "bound" | "crate" | "deny_unknown_fields" | "expecting" => {}
                _ => {
                    serde.by_function |= matches!(name.as_str(), "with" | "deserialize_with");
                    let value = match &meta {
                        Meta::Path(_) => String::new(),
                        Meta::List(list) => format!("({})", list.tokens),
                        Meta::NameValue(pair) => format!("={}", constant(&pair.value)),
                    };
                    serde.form = join(&serde.form, &format!("{name}{value}"));
                }
            }
        }
        serde
    }
}

fn join(first: &str, second: &str) -> String {
    [first, second]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A type by its last names: how it is imported, and what it is boxed in, does not matter.
fn render(ty: &Type) -> String {
    match ty {
        Type::Path(path) => {
            let Some(last) = path.path.segments.last() else {
                return "?".into();
            };
            let arguments: Vec<String> = match &last.arguments {
                PathArguments::AngleBracketed(arguments) => arguments
                    .args
                    .iter()
                    .filter_map(|argument| match argument {
                        GenericArgument::Type(ty) => Some(render(ty)),
                        GenericArgument::Const(value) => Some(constant(value)),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let name = last.ident.to_string();
            match arguments.as_slice() {
                [] => name,
                [inner] if matches!(name.as_str(), "Arc" | "Box" | "Cow" | "Rc") => inner.clone(),
                _ => format!("{name}<{}>", arguments.join(", ")),
            }
        }
        Type::Tuple(tuple) => {
            let types: Vec<String> = tuple.elems.iter().map(render).collect();
            format!("({})", types.join(", "))
        }
        Type::Array(array) => format!("[{}; {}]", render(&array.elem), constant(&array.len)),
        Type::Slice(slice) => format!("[{}]", render(&slice.elem)),
        Type::Reference(reference) => render(&reference.elem),
        Type::Paren(inner) => render(&inner.elem),
        Type::Group(inner) => render(&inner.elem),
        _ => "?".into(),
    }
}

/// A literal or the last name of a constant.
fn constant(value: &Expr) -> String {
    match value {
        Expr::Lit(literal) => match &literal.lit {
            Lit::Str(text) => text.value(),
            Lit::Int(number) => number.base10_digits().into(),
            Lit::Bool(value) => value.value.to_string(),
            _ => "?".into(),
        },
        Expr::Path(path) => path
            .path
            .segments
            .last()
            .map_or_else(|| "?".into(), |last| last.ident.to_string()),
        _ => "?".into(),
    }
}

/// `changes` as problems, without those `accepted` gives a reason for. A reason for a change that
/// there is not is a problem too.
pub fn judge(changes: &[Change], accepted: &BTreeMap<String, String>) -> Vec<String> {
    let unknown = accepted
        .iter()
        .filter(|(at, reason)| reason.trim().is_empty() || !changes.iter().any(|c| c.at == **at))
        .map(|(at, _)| {
            format!("xtask/layout-changes.toml: {at} has no reason, or there is no such change")
        });
    changes
        .iter()
        .filter(|change| !accepted.contains_key(&change.at))
        .map(|change| format!("{} {}", change.at, change.what))
        .chain(unknown)
        .collect()
}

/// Compare the working tree `root` with the release it names.
pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let read = |name: &str| {
        let path = root.join("xtask").join(name);
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let accepted: BTreeMap<String, String> = toml::from_str(&read("layout-changes.toml")?)
        .map_err(|e| format!("xtask/layout-changes.toml: {e}"))?;
    let released = tempfile::tempdir().map_err(|e| e.to_string())?;
    crate::reproduce::export(root, read("release-baseline")?.trim(), released.path())?;
    let changes = Layouts::read(root)?.changes(&Layouts::read(released.path())?);
    Ok(judge(&changes, &accepted))
}

fn entries(directory: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", directory.display());
    let mut entries = std::fs::read_dir(directory)
        .map_err(failed)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    entries.sort();
    Ok(entries)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}
