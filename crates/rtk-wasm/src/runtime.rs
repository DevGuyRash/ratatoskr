use crate::host::HostContext;
use crate::{Capability, Error, ExtensionPackage, Invalid, MAX_MODULE_BYTES, Manifest, Result};
use rtk_crypto::{VerifyingKey, sha256};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use wasmparser::{Parser, Payload, TypeRef, ValType, WasmFeatures};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Runtime {
    Wasmi,
    Wasmtime,
}

/// Both adopted runtimes implement this same contract. Compiled objects cannot be
/// constructed without module validation, a trusted signature and content-hash pin.
pub trait ExtensionHost: Send + Sync {
    fn runtime(&self) -> Runtime;
    fn compile(
        &self,
        package: &ExtensionPackage,
        signer: &VerifyingKey,
        pin: [u8; 32],
        placement: crate::Placement,
    ) -> Result<CompiledExtension>;
    /// Whether this runtime loads the package, for an operator who adds it to a catalog. It gives
    /// back nothing that could run, so it does not say where the module may
    /// ([`crate::Placement`]).
    fn check(&self, package: &ExtensionPackage, signer: &VerifyingKey, pin: [u8; 32])
    -> Result<()>;
}
#[derive(Clone)]
pub struct CompiledExtension {
    pub(crate) manifest: Manifest,
    pub(crate) hash: [u8; 32],
    pub(crate) backend: Backend,
    pub(crate) imports: Vec<HostFunction>,
}
impl CompiledExtension {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn module_hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn runtime(&self) -> Runtime {
        match self.backend {
            Backend::Wasmi(..) => Runtime::Wasmi,
            #[cfg(feature = "wasmtime")]
            Backend::Wasmtime(..) => Runtime::Wasmtime,
        }
    }
    pub(crate) fn execute(&self, context: HostContext, export: &str) -> Result<(i32, HostContext)> {
        match &self.backend {
            Backend::Wasmi(engine, module) => {
                crate::wasmi_runtime::execute(engine, module, &self.imports, context, export)
            }
            #[cfg(feature = "wasmtime")]
            Backend::Wasmtime(engine, module) => {
                crate::wasmtime_runtime::execute(engine, module, &self.imports, context, export)
            }
        }
    }
}
#[derive(Clone)]
pub(crate) enum Backend {
    Wasmi(wasmi::Engine, Arc<wasmi::Module>),
    #[cfg(feature = "wasmtime")]
    Wasmtime(crate::wasmtime_runtime::EpochEngine, Arc<wasmtime::Module>),
}

#[derive(Clone)]
pub struct WasmiHost {
    engine: wasmi::Engine,
}
impl Default for WasmiHost {
    fn default() -> Self {
        Self::new()
    }
}
impl WasmiHost {
    pub fn new() -> Self {
        let mut config = wasmi::Config::default();
        config
            .consume_fuel(true)
            .compilation_mode(wasmi::CompilationMode::Eager)
            .enforced_limits(wasmi::EnforcedLimits::strict())
            .allow_start_fn(false)
            .wasm_multi_memory(false)
            .wasm_tail_call(false)
            .wasm_extended_const(false)
            .wasm_custom_page_sizes(false)
            .wasm_wide_arithmetic(false)
            .set_max_recursion_depth(256)
            .set_min_stack_height(4096)
            .set_max_stack_height(128 * 1024)
            .set_max_cached_stacks(0);
        Self {
            engine: wasmi::Engine::new(&config),
        }
    }
}
impl ExtensionHost for WasmiHost {
    fn runtime(&self) -> Runtime {
        Runtime::Wasmi
    }
    fn compile(
        &self,
        package: &ExtensionPackage,
        signer: &VerifyingKey,
        pin: [u8; 32],
        placement: crate::Placement,
    ) -> Result<CompiledExtension> {
        placement.check(&package.manifest)?;
        self.load(package, signer, pin)
    }
    fn check(
        &self,
        package: &ExtensionPackage,
        signer: &VerifyingKey,
        pin: [u8; 32],
    ) -> Result<()> {
        self.load(package, signer, pin).map(drop)
    }
}
impl WasmiHost {
    fn load(
        &self,
        package: &ExtensionPackage,
        signer: &VerifyingKey,
        pin: [u8; 32],
    ) -> Result<CompiledExtension> {
        package.verify(signer, pin)?;
        let imports = validate_inner(&package.wasm, &package.manifest)?;
        let module = wasmi::Module::new(&self.engine, &package.wasm)
            .map_err(|_| Error::Invalid(Invalid::Module))?;
        Ok(CompiledExtension {
            manifest: package.manifest.clone(),
            hash: sha256(&package.wasm),
            backend: Backend::Wasmi(self.engine.clone(), Arc::new(module)),
            imports,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostFunction {
    MetadataLen,
    MetadataRead,
    PlaintextLen,
    PlaintextRead,
    Emit,
    Log,
    StateLen,
    StateRead,
    StateWrite,
    BufferNew,
    BufferRead,
    BufferWrite,
    Close,
    TimerNew,
    TimerWait,
    Http,
    SecretUse,
    Reenter,
}
impl HostFunction {
    pub fn name(self) -> &'static str {
        match self {
            Self::MetadataLen => "metadata_len",
            Self::MetadataRead => "metadata_read",
            Self::PlaintextLen => "plaintext_len",
            Self::PlaintextRead => "plaintext_read",
            Self::Emit => "emit",
            Self::Log => "log",
            Self::StateLen => "state_len",
            Self::StateRead => "state_read",
            Self::StateWrite => "state_write",
            Self::BufferNew => "buffer_new",
            Self::BufferRead => "buffer_read",
            Self::BufferWrite => "buffer_write",
            Self::Close => "close",
            Self::TimerNew => "timer_new",
            Self::TimerWait => "timer_wait",
            Self::Http => "http",
            Self::SecretUse => "secret_use",
            Self::Reenter => "reenter",
        }
    }
    pub fn capability(self) -> Option<Capability> {
        Some(match self {
            Self::MetadataLen | Self::MetadataRead => Capability::Metadata,
            Self::PlaintextLen | Self::PlaintextRead => Capability::Plaintext,
            Self::Emit => Capability::Output,
            Self::Log => Capability::Log,
            Self::StateLen | Self::StateRead | Self::StateWrite => Capability::State,
            Self::BufferNew | Self::Reenter => Capability::Resources,
            Self::TimerNew => Capability::Timer,
            Self::BufferRead
            | Self::BufferWrite
            | Self::Close
            | Self::TimerWait
            | Self::Http
            | Self::SecretUse => return None,
        })
    }
    fn from_name(name: &str) -> Result<Self> {
        [
            Self::MetadataLen,
            Self::MetadataRead,
            Self::PlaintextLen,
            Self::PlaintextRead,
            Self::Emit,
            Self::Log,
            Self::StateLen,
            Self::StateRead,
            Self::StateWrite,
            Self::BufferNew,
            Self::BufferRead,
            Self::BufferWrite,
            Self::Close,
            Self::TimerNew,
            Self::TimerWait,
            Self::Http,
            Self::SecretUse,
            Self::Reenter,
        ]
        .into_iter()
        .find(|f| f.name() == name)
        .ok_or(Error::Refused(Outcome::CapabilityAbsent))
    }
}

fn validate_inner(bytes: &[u8], manifest: &Manifest) -> Result<Vec<HostFunction>> {
    manifest.validate()?;
    if bytes.len() > MAX_MODULE_BYTES {
        return Err(Error::Invalid(Invalid::Module));
    }
    let features = WasmFeatures::WASM2.difference(WasmFeatures::SIMD);
    wasmparser::Validator::new_with_features(features)
        .validate_all(bytes)
        .map_err(|_| Error::Invalid(Invalid::Module))?;
    let mut imports = Vec::new();
    let mut types = Vec::new();
    let mut functions = Vec::new();
    let mut exports = std::collections::BTreeMap::new();
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.map_err(|_| Error::Invalid(Invalid::Module))? {
            Payload::TypeSection(reader) => {
                if reader.count() > 1024 {
                    return Err(Error::Invalid(Invalid::Module));
                }
                for ty in reader.into_iter_err_on_gc_types() {
                    let t = ty.map_err(|_| Error::Invalid(Invalid::Module))?;
                    if t.params().len() > 32 || t.results().len() > 32 {
                        return Err(Error::Invalid(Invalid::Module));
                    }
                    types.push(t);
                }
            }
            Payload::ImportSection(reader) => {
                if reader.count() > 32 {
                    return Err(Error::Invalid(Invalid::Module));
                }
                for item in reader {
                    let i = item.map_err(|_| Error::Invalid(Invalid::Module))?;
                    if i.module != "rtk" {
                        return Err(Error::Refused(Outcome::CapabilityAbsent));
                    }
                    let TypeRef::Func(ty) = i.ty else {
                        return Err(Error::Invalid(Invalid::Abi));
                    };
                    let ty_ref = types.get(ty as usize).ok_or(Error::Invalid(Invalid::Abi))?;
                    if ty_ref.params() != [ValType::I64, ValType::I64, ValType::I64]
                        || ty_ref.results() != [ValType::I64]
                    {
                        return Err(Error::Invalid(Invalid::Abi));
                    }
                    let f = HostFunction::from_name(i.name)?;
                    if imports.contains(&f) {
                        return Err(Error::Invalid(Invalid::Abi));
                    }
                    if let Some(c) = f.capability()
                        && !manifest.capabilities.contains(&c)
                    {
                        return Err(Error::Refused(Outcome::CapabilityAbsent));
                    }
                    if f == HostFunction::Http
                        && !manifest
                            .capabilities
                            .iter()
                            .any(|c| matches!(c, Capability::Network { .. }))
                    {
                        return Err(Error::Refused(Outcome::CapabilityAbsent));
                    }
                    if f == HostFunction::SecretUse
                        && !manifest
                            .capabilities
                            .iter()
                            .any(|c| matches!(c, Capability::SecretUse { .. }))
                    {
                        return Err(Error::Refused(Outcome::CapabilityAbsent));
                    }
                    functions.push(ty);
                    imports.push(f);
                }
            }
            Payload::FunctionSection(reader) => {
                if reader.count() > 10000 {
                    return Err(Error::Invalid(Invalid::Module));
                }
                for index in reader {
                    functions.push(index.map_err(|_| Error::Invalid(Invalid::Module))?);
                }
            }
            Payload::MemorySection(reader) => {
                if reader.count() > 1 {
                    return Err(Error::Invalid(Invalid::Module));
                }
                for m in reader {
                    let m = m.map_err(|_| Error::Invalid(Invalid::Module))?;
                    if m.memory64
                        || m.shared
                        || m.initial > 4096
                        || m.maximum.is_some_and(|n| n > 4096)
                    {
                        return Err(Error::Invalid(Invalid::Module));
                    }
                }
            }
            Payload::TableSection(reader) => {
                if reader.count() > 1 {
                    return Err(Error::Invalid(Invalid::Module));
                }
                for t in reader {
                    let t = t.map_err(|_| Error::Invalid(Invalid::Module))?;
                    if t.ty.initial > 4096 || t.ty.maximum.is_some_and(|n| n > 4096) {
                        return Err(Error::Invalid(Invalid::Module));
                    }
                }
            }
            Payload::GlobalSection(reader) if reader.count() > 1000 => {
                return Err(Error::Invalid(Invalid::Module));
            }
            Payload::DataSection(reader) if reader.count() > 1000 => {
                return Err(Error::Invalid(Invalid::Module));
            }
            Payload::ElementSection(reader) if reader.count() > 1000 => {
                return Err(Error::Invalid(Invalid::Module));
            }
            Payload::ExportSection(reader) => {
                if reader.count() > 128 {
                    return Err(Error::Invalid(Invalid::Module));
                }
                for e in reader {
                    let e = e.map_err(|_| Error::Invalid(Invalid::Module))?;
                    if e.kind == wasmparser::ExternalKind::Func {
                        exports.insert(e.name, e.index);
                    }
                }
            }
            Payload::StartSection { .. } => return Err(Error::Invalid(Invalid::Module)),
            _ => {}
        }
    }
    let mut required: Vec<&str> = manifest
        .operations
        .iter()
        .map(|o| o.export.as_str())
        .collect();
    required.push("health_check");
    if manifest.state.is_some() {
        required.extend(["export_state", "migrate"]);
    }
    if imports.contains(&HostFunction::Reenter) {
        required.push("callback");
    }
    for name in required {
        let index = *exports.get(name).ok_or(Error::Invalid(Invalid::Abi))? as usize;
        let ty = functions
            .get(index)
            .and_then(|i| types.get(*i as usize))
            .ok_or(Error::Invalid(Invalid::Abi))?;
        if !ty.params().is_empty() || ty.results() != [ValType::I32] {
            return Err(Error::Invalid(Invalid::Abi));
        }
    }
    Ok(imports)
}

#[cfg(feature = "wasmtime")]
#[derive(Clone)]
pub struct WasmtimeHost {
    engine: crate::wasmtime_runtime::EpochEngine,
}
#[cfg(feature = "wasmtime")]
impl WasmtimeHost {
    pub fn new() -> Result<Self> {
        let mut c = wasmtime::Config::new();
        c.consume_fuel(true)
            .epoch_interruption(true)
            .cranelift_nan_canonicalization(true)
            .max_wasm_stack(128 * 1024);
        let engine = wasmtime::Engine::new(&c).map_err(|_| Error::Host)?;
        Ok(Self {
            engine: crate::wasmtime_runtime::EpochEngine::new(engine)?,
        })
    }
}
#[cfg(feature = "wasmtime")]
impl ExtensionHost for WasmtimeHost {
    fn runtime(&self) -> Runtime {
        Runtime::Wasmtime
    }
    fn compile(
        &self,
        package: &ExtensionPackage,
        signer: &VerifyingKey,
        pin: [u8; 32],
        placement: crate::Placement,
    ) -> Result<CompiledExtension> {
        placement.check(&package.manifest)?;
        self.load(package, signer, pin)
    }
    fn check(
        &self,
        package: &ExtensionPackage,
        signer: &VerifyingKey,
        pin: [u8; 32],
    ) -> Result<()> {
        self.load(package, signer, pin).map(drop)
    }
}
#[cfg(feature = "wasmtime")]
impl WasmtimeHost {
    fn load(
        &self,
        package: &ExtensionPackage,
        signer: &VerifyingKey,
        pin: [u8; 32],
    ) -> Result<CompiledExtension> {
        package.verify(signer, pin)?;
        let imports = validate_inner(&package.wasm, &package.manifest)?;
        let module = wasmtime::Module::new(&self.engine.engine, &package.wasm)
            .map_err(|_| Error::Invalid(Invalid::Module))?;
        Ok(CompiledExtension {
            manifest: package.manifest.clone(),
            hash: sha256(&package.wasm),
            backend: Backend::Wasmtime(self.engine.clone(), Arc::new(module)),
            imports,
        })
    }
}

impl Runtime {
    /// Stable spelling used by the selector and signed runtime evidence.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Wasmi => "wasmi",
            Self::Wasmtime => "wasmtime",
        }
    }

    /// The host for this runtime; an unbuilt Wasmtime is `capability-absent`.
    pub fn host(self) -> Result<Box<dyn ExtensionHost>> {
        select_runtime(self.name())
    }
}

/// Build-supported runtime selection. No first-party interpreter is installed;
/// unknown names (including a homemade interpreter) and a disabled Wasmtime
/// feature return `capability-absent`, never a weaker substitute.
pub fn select_runtime(name: &str) -> Result<Box<dyn ExtensionHost>> {
    match name {
        "wasmi" => Ok(Box::new(WasmiHost::new())),
        "homemade" | "first-party" => Err(Error::InterpreterGate),
        #[cfg(feature = "wasmtime")]
        "wasmtime" => Ok(Box::new(WasmtimeHost::new()?)),
        _ => Err(Error::Refused(Outcome::CapabilityAbsent)),
    }
}
