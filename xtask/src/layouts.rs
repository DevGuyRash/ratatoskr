//! What the last release stored or signed stays readable (docs/ARCHITECTURE.md §4.2): every type
//! with a serde encoding is compared with its declaration in that release, whose revision is in
//! `xtask/release-baseline`. A field that joined a type must be left out of the encoding while it
//! holds its default, and nothing else about an encoding may change.
//!
//! Treat every shipped encoding as potentially durable, even a private or nested type.
//! A breaking change needs a distinct representation alongside the released one.
//! No explanation file can waive a reader. Source comparison cannot prove business
//! semantics or expand arbitrary procedural macros. See architecture §4.2.

use crate::sans_io::test_only;
use quote::{ToTokens, quote};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Fields, GenericArgument, Lit, Meta, PathArguments, Token, Type};

/// Development crates with no production data. API values can occur inside saved records.
const EXEMPT: [&str; 3] = ["rtk-e2e", "rtk-harness", "rtk-testkit"];

/// The types of a source tree with a derived encoding.
#[derive(Debug, Default)]
pub struct Layouts {
    types: Vec<Layout>,
    // File, qualified item, then each platform-specific declaration in source order.
    frozen: BTreeMap<(String, String), Vec<String>>,
    macros: BTreeSet<String>,
    calls: BTreeMap<(String, String), Vec<String>>,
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
    ty: String,
    form: String,
    /// It is read when it is absent.
    defaulted: bool,
    /// The declared predicate is known to omit this type's default.
    omits_default: bool,
}

/// One way in which an encoding is not the release's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The type, variant, field or implementation that broke compatibility.
    pub at: String,
    file: String,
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
        if layouts.types.is_empty() && layouts.frozen.is_empty() {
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
        let mut hooks = Hooks::default();
        hooks.visit_file(&parsed);
        Reader {
            package,
            file,
            scope: Vec::new(),
            hooks,
            layouts: self,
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
                    file: old.file.replace('\\', "/"),
                    what: format!(
                        "removed type {}",
                        old.parts
                            .iter()
                            .map(|(name, part)| join(name, &part.shape()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                }),
            }
        }
        for ((file, at), old) in &released.frozen {
            if !self
                .frozen
                .get(&(file.clone(), at.clone()))
                .is_some_and(|new| {
                    new == old || self.extends_reader(released, file, at, old, new).is_some()
                })
            {
                changes.push(Change {
                    at: at.clone(),
                    file: file.clone(),
                    what: "released encoding implementation changed or disappeared".into(),
                });
            }
        }
        for ((file, at), old) in &released.calls {
            if let Some(name) = at.rsplit("::").next()
                && released.macros.contains(name)
                && !self
                    .calls
                    .get(&(file.clone(), at.clone()))
                    .is_some_and(|new| new.starts_with(old))
            {
                changes.push(Change {
                    at: at.clone(),
                    file: file.clone(),
                    what: "released encoding macro input changed".into(),
                });
            }
        }
        changes
    }

    /// Compare the reader on the released inputs. Only the final expression
    /// may grow, and only by consuming the same new fields as the writer.
    fn extends_reader(
        &self,
        released: &Self,
        file: &str,
        at: &str,
        old: &[String],
        new: &[String],
    ) -> Option<()> {
        let owner = at.strip_suffix("::Deserialize::deserialize")?;
        let (before, prefix) = old.split_last()?;
        let (after, now) = new.split_last()?;
        let binding = prefix.last()?.split_whitespace().collect::<String>();
        if prefix != now
            || !binding.starts_with("letfields:Fields=")
            || !binding.ends_with("compat::fields(deserializer)?;")
        {
            return None;
        }
        let helper = format!("{owner}::deserialize::Fields");
        let written = self.named_fields(file, owner)?;
        let previous = released.named_fields(file, owner)?;
        let read = self.named_fields(file, &helper)?;
        let original = released.named_fields(file, &helper)?;
        let mut added = BTreeMap::new();
        for (name, field) in written {
            if previous.contains_key(name) {
                continue;
            }
            let input = read.get(name)?;
            if original.contains_key(name) || !field.omits_default || !input.defaulted {
                return None;
            }
            let ty = input.form.strip_suffix(" default")?;
            let projection = if field.form.contains("with=serde_bytes") {
                match (field.ty.as_str(), ty) {
                    ("Option<Vec<u8>>", "Newer<Option<ByteBuf>>") => Projection::Bytes,
                    ("Vec<u8>", "Newer<ByteBuf>") => Projection::Buffer,
                    _ => return None,
                }
            } else if ty == field.ty {
                Projection::Plain
            } else if ty == format!("Newer<{}>", field.ty) {
                Projection::Newer
            } else {
                return None;
            };
            added.insert(name.as_str(), projection);
        }
        if added.is_empty() || read.len() != original.len() + added.len() {
            return None;
        }
        let current = project(syn::parse_str(after).ok()?, &mut added);
        let prior = project(syn::parse_str(before).ok()?, &mut BTreeMap::new());
        (added.is_empty()
            && current.to_token_stream().to_string() == prior.to_token_stream().to_string())
        .then_some(())
    }

    fn named_fields(&self, file: &str, at: &str) -> Option<&BTreeMap<String, Field>> {
        let (package, name) = at.split_once("::")?;
        let mut found = self.types.iter().filter(|item| {
            item.package == package && item.file.replace('\\', "/") == file && item.name == name
        });
        let layout = found.next()?;
        if found.next().is_some() || layout.is_enum {
            return None;
        }
        Some(&layout.parts.get("")?.fields)
    }
}

#[derive(PartialEq)]
enum Projection {
    Plain,
    Newer,
    Bytes,
    Buffer,
}

/// Strip only direct copies (including the byte-buffer conversion) or
/// optional setters with an identity None arm. Keep the entire old chain.
fn project(expr: Expr, added: &mut BTreeMap<&str, Projection>) -> Expr {
    match expr {
        Expr::Call(mut ok)
            if ok.args.len() == 1 && ok.func.to_token_stream().to_string() == "Ok" =>
        {
            if let Some(Expr::Struct(record)) = ok.args.first_mut() {
                record.fields = std::mem::take(&mut record.fields)
                    .into_iter()
                    .filter(|entry| {
                        let syn::Member::Named(name) = &entry.member else {
                            return true;
                        };
                        let key = name.to_string();
                        let value = match added.get(key.as_str()) {
                            Some(Projection::Plain) => quote!(fields.#name),
                            Some(Projection::Newer) => quote!(fields.#name.0),
                            Some(Projection::Bytes) => {
                                quote!(fields.#name.0.map(serde_bytes::ByteBuf::into_vec))
                            }
                            Some(Projection::Buffer) => quote!(fields.#name.0.into_vec()),
                            None => return true,
                        };
                        if entry.to_token_stream().to_string() != quote!(#name: #value).to_string()
                        {
                            return true;
                        }
                        added.remove(key.as_str());
                        false
                    })
                    .collect();
            }
            Expr::Call(ok)
        }
        Expr::MethodCall(mut call) => {
            let remove = call.method == "and_then"
                && call.attrs.is_empty()
                && call.turbofish.is_none()
                && call.args.len() == 1
                && optional_setter(&call.args[0], added);
            let receiver = project(*call.receiver, added);
            if remove {
                return receiver;
            }
            call.receiver = Box::new(receiver);
            Expr::MethodCall(call)
        }
        other => other,
    }
}

fn optional_setter(expr: &Expr, added: &mut BTreeMap<&str, Projection>) -> bool {
    let Expr::Closure(closure) = expr else {
        return false;
    };
    let Expr::Match(branch) = closure.body.as_ref() else {
        return false;
    };
    let Some(syn::Pat::Ident(binding)) = closure.inputs.first() else {
        return false;
    };
    let Some(syn::Pat::TupleStruct(some)) = branch.arms.first().map(|arm| &arm.pat) else {
        return false;
    };
    let Some(syn::Pat::Ident(value)) = some.elems.first() else {
        return false;
    };
    let (object, value) = (&binding.ident, &value.ident);
    let key = added.iter().find_map(|(&key, projection)| {
        if *projection != Projection::Newer {
            return None;
        }
        let name = syn::parse_str::<syn::Ident>(key).ok()?;
        let setter = quote::format_ident!("with_{}", name);
        let expected = quote!(|#object| match fields.#name.0 {
            Some(#value) => #object.#setter(#value),
            None => Ok(#object),
        });
        (expr.to_token_stream().to_string() == expected.to_string()).then_some(key)
    });
    key.is_some_and(|name| added.remove(name).is_some())
}

impl Layout {
    fn is_at(&self, other: &Self) -> bool {
        self.package == other.package && self.file == other.file && self.name == other.name
    }

    fn compare(&self, new: &Self, at: &str, changes: &mut Vec<Change>) {
        let mut push = |at: String, what: String| {
            changes.push(Change {
                at,
                file: self.file.replace('\\', "/"),
                what,
            })
        };
        if self.reads != new.reads || self.writes != new.writes {
            push(
                at.into(),
                "changed Serialize or Deserialize implementation".into(),
            );
        }
        if self.form != new.form || self.is_enum != new.is_enum {
            push(
                at.into(),
                format!(
                    "enum={} {} -> enum={} {}",
                    self.is_enum, self.form, new.is_enum, new.form
                ),
            );
        }
        for (variant, old) in &self.parts {
            let at = if variant.is_empty() {
                at.to_owned()
            } else {
                format!("{at}::{variant}")
            };
            let Some(now) = new.parts.get(variant) else {
                push(at, format!("removed variant {}", old.shape()));
                continue;
            };
            if old.form != now.form {
                push(at.clone(), format!("{} -> {}", old.shape(), now.shape()));
                continue;
            }
            for (name, field) in &old.fields {
                match now.fields.get(name) {
                    None => push(format!("{at}.{name}"), format!("removed {}", field.form)),
                    Some(now) if now.form != field.form => push(
                        format!("{at}.{name}"),
                        format!("{} -> {}", field.form, now.form),
                    ),
                    Some(_) => {}
                }
            }
            for (name, field) in &now.fields {
                if old.fields.contains_key(name) {
                    continue;
                }
                if (new.writes && !field.omits_default) || (new.reads && !field.defaulted) {
                    push(
                        format!("{at}.{name}"),
                        format!(
                            "added {} without a known default and omission pair",
                            field.form
                        ),
                    );
                }
            }
        }
    }
}

/// Collect serde callbacks even when they are declared before their callers.
#[derive(Default)]
struct Hooks(BTreeSet<String>);

impl<'ast> Visit<'ast> for Hooks {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("serde")
            && let Ok(items) = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
        {
            for item in items {
                if let Meta::NameValue(pair) = item
                    && [
                        "default",
                        "skip_serializing_if",
                        "serialize_with",
                        "deserialize_with",
                    ]
                    .iter()
                    .any(|key| pair.path.is_ident(key))
                    && let Some(name) = constant(&pair.value).rsplit("::").next()
                {
                    self.0.insert(name.to_owned());
                }
            }
        }
    }
}

struct Reader<'a> {
    package: &'a str,
    file: &'a str,
    scope: Vec<String>,
    hooks: Hooks,
    layouts: &'a mut Layouts,
}

impl Reader<'_> {
    fn key(&self, name: &str) -> (String, String) {
        let at = std::iter::once(self.package)
            .chain(self.scope.iter().map(String::as_str))
            .chain(std::iter::once(name))
            .collect::<Vec<_>>()
            .join("::");
        (self.file.replace('\\', "/"), at)
    }

    fn freeze(&mut self, name: &str, value: &impl ToTokens) {
        let key = self.key(name);
        self.layouts
            .frozen
            .entry(key)
            .or_default()
            .push(value.to_token_stream().to_string());
    }

    fn callback(&self, name: &syn::Ident) -> bool {
        matches!(name.to_string().as_str(), "serialize" | "deserialize")
            || self.hooks.0.contains(&name.to_string())
    }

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
        if container.defaulted
            || container.form.contains("try_from=")
            || container.form.contains("from=")
            || container.form.contains("into=")
        {
            self.hooks.0.insert(name.to_string());
        }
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
        self.layouts.types.push(Layout {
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
    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if !test_only(&item.attrs) {
            self.freeze(&format!("type {}", item.ident), item);
        }
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if test_only(&item.attrs) {
            return;
        }
        let tokens = item.mac.tokens.to_string();
        if let Some(name) = &item.ident {
            if tokens.contains("erialize") || tokens.contains("serde") {
                self.layouts.macros.insert(name.to_string());
                self.freeze(&format!("macro {name}"), item);
            }
        } else if let Some(segment) = item.mac.path.segments.last() {
            let key = self.key(&segment.ident.to_string());
            if tokens.contains("erialize") || tokens.contains("serde") {
                self.layouts.macros.insert(segment.ident.to_string());
            }
            self.layouts.calls.entry(key).or_default().push(tokens);
        }
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        let name = item.ident.to_string();
        if matches!(
            name.as_str(),
            "PRIMARY_STEPS" | "JOURNAL_STEPS" | "ENDPOINT_STEPS"
        ) {
            if let Expr::Reference(slice) = item.expr.as_ref()
                && let Expr::Array(steps) = slice.expr.as_ref()
            {
                for (i, step) in steps.elems.iter().enumerate() {
                    self.freeze(&format!("{name} revision {}", i + 2), step);
                }
            } else {
                self.freeze(&name, item);
            }
        } else if matches!(
            name.as_str(),
            "FORMAT" | "RECORD_VERSION" | "SCHEMA" | "RECORD_VERSION_KEY"
        ) {
            self.freeze(&name, item);
        }
    }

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
            if self.callback(&item.sig.ident)
                || self.package == "rtk-codec"
                || matches!(
                    item.sig.ident.to_string().as_str(),
                    "encode_entries" | "decode_entries" | "backup_aad" | "unpack"
                )
            {
                self.freeze(&item.sig.ident.to_string(), item);
            }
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
            let name = render(&item.self_ty);
            if let Some((_, path, _)) = &item.trait_
                && let Some(segment) = path.segments.last()
            {
                let role = segment.ident.to_string();
                if matches!(
                    role.as_str(),
                    "Serialize" | "Deserialize" | "DeserializeSeed" | "Visitor"
                ) {
                    // Inline derived helper declarations have their own field checks.
                    // Compare executable statements independently of those declarations.
                    for method in &item.items {
                        if let syn::ImplItem::Fn(method) = method {
                            let key = format!("{name}::{role}::{}", method.sig.ident);
                            self.freeze(&key, &method.sig);
                            for stmt in &method.block.stmts {
                                if !matches!(
                                    stmt,
                                    syn::Stmt::Item(syn::Item::Struct(_) | syn::Item::Enum(_))
                                ) {
                                    self.freeze(&key, stmt);
                                }
                            }
                        }
                    }
                } else if self.package == "rtk-codec"
                    || (matches!(role.as_str(), "Default" | "From" | "TryFrom")
                        && self.hooks.0.contains(&name))
                {
                    self.freeze(&format!("{name}::{role}"), item);
                }
            }
            self.within(name, |s| visit::visit_item_impl(s, item));
        }
    }
}

impl Part {
    fn shape(&self) -> String {
        if self.fields.is_empty() {
            return self.form.clone();
        }
        let fields = self
            .fields
            .iter()
            .map(|(name, field)| format!("{name}: {}", field.form))
            .collect::<Vec<_>>();
        format!("{} {{ {} }}", self.form, fields.join(", "))
    }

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
                            omits_default: serde.omits_default(&form)
                                && (!defaulted || serde.defaulted),
                            form: join(&form, &serde.form),
                            ty: form,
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
    predicate: Option<String>,
    custom_default: bool,
    skipped: bool,
    by_function: bool,
    bytes: bool,
    changes_mapping: bool,
}

impl Serde {
    fn omits_default(&self, ty: &str) -> bool {
        // serde_bytes changes only the payload. Serde still tests the
        // original field before writing it, and needs an explicit read default.
        let bytes = self.bytes && matches!(ty, "Vec<u8>" | "Option<Vec<u8>>");
        if self.custom_default || (self.by_function && !bytes) || self.changes_mapping {
            return false;
        }
        match self.predicate.as_deref() {
            Some("Option::is_none") => ty.starts_with("Option<"),
            Some("Vec::is_empty") => ty.starts_with("Vec<"),
            Some("BTreeMap::is_empty") => ty.starts_with("BTreeMap<"),
            Some("BTreeSet::is_empty") => ty.starts_with("BTreeSet<"),
            Some("String::is_empty") => ty == "String",
            Some("std::ops::Not::not") => ty == "bool",
            _ => false,
        }
    }

    fn of(attributes: &[Attribute]) -> Self {
        let mut serde = Self::default();
        for attr in attributes
            .iter()
            .filter(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
        {
            serde.form = join(&serde.form, &attr.to_token_stream().to_string());
        }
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
                "skip" => serde.skipped = true,
                // What is accepted or how it is compiled, not how a value is written.
                "borrow" | "bound" | "crate" | "expecting" => {}
                _ => {
                    if name == "default" {
                        serde.defaulted = true;
                        serde.custom_default = !matches!(&meta, Meta::Path(_));
                    }
                    if let ("skip_serializing_if", Meta::NameValue(pair)) = (name.as_str(), &meta) {
                        serde.predicate = Some(constant(&pair.value));
                    }
                    if let ("with", Meta::NameValue(pair)) = (name.as_str(), &meta) {
                        serde.bytes = constant(&pair.value) == "serde_bytes";
                    }
                    serde.changes_mapping |= matches!(
                        name.as_str(),
                        "flatten" | "skip_deserializing" | "alias" | "rename"
                    );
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
        _ => ty.to_token_stream().to_string(),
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

/// Compare the working tree `root` with the release it names.
pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let read = |name: &str| {
        let path = root.join("xtask").join(name);
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let released = tempfile::tempdir().map_err(|e| e.to_string())?;
    crate::reproduce::export(root, read("release-baseline")?.trim(), released.path())?;
    let changes = Layouts::read(root)?.changes(&Layouts::read(released.path())?);
    let mut problems: Vec<_> = changes
        .into_iter()
        .map(|change| {
            format!(
                "{} {}: {}. Keep the released reader and introduce a distinct representation.",
                change.file, change.at, change.what
            )
        })
        .collect();
    // §23.4. The first baseline predates control negotiation. Once released,
    // every identifier-to-inventory binding must survive all later releases.
    let pins = "xtask/tests/controls.sha256";
    let previous = released.path().join(pins);
    if previous.try_exists().map_err(|e| e.to_string())? {
        let published = std::fs::read_to_string(previous).map_err(|e| e.to_string())?;
        let current = std::fs::read_to_string(root.join(pins)).map_err(|e| e.to_string())?;
        if !current.starts_with(&published) {
            problems.push(format!(
                "{pins}: published control identifiers are append-only"
            ));
        }
    }
    Ok(problems)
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
