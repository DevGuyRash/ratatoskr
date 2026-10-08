use crate::{Error, Invalid, MeterAxis, Result};
use crate::{host::HostContext, runtime::HostFunction};
use wasmi::ResourceLimiter;
use wasmi::TrapCode;
use wasmi::{Caller, Linker, Store, TypedResumableCall};
use wasmi_core::LimiterError;
const SLICE: u64 = 50_000;

impl ResourceLimiter for HostContext {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> std::result::Result<bool, LimiterError> {
        match self.grow_memory(current, desired, maximum) {
            Ok(()) => Ok(true),
            Err(e) => {
                self.limiter_error = Some(e);
                Err(LimiterError::ResourceLimiterDeniedAllocation)
            }
        }
    }
    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> std::result::Result<bool, LimiterError> {
        match self.grow_table(current, desired, maximum) {
            Ok(()) => Ok(true),
            Err(e) => {
                self.limiter_error = Some(e);
                Err(LimiterError::ResourceLimiterDeniedAllocation)
            }
        }
    }
    fn instances(&self) -> usize {
        1
    }
    fn tables(&self) -> usize {
        1
    }
    fn memories(&self) -> usize {
        1
    }
}
fn classify(e: &wasmi::Error) -> Error {
    if let Some(e) = e.downcast_ref::<Error>() {
        return e.clone();
    }
    match e.as_trap_code() {
        Some(TrapCode::OutOfFuel) => Error::budget(MeterAxis::Fuel),
        Some(TrapCode::GrowthOperationLimited) => Error::budget(MeterAxis::LinearMemory),
        _ => Error::Trap,
    }
}
fn host_call(
    mut caller: Caller<'_, HostContext>,
    f: HostFunction,
    a: i64,
    b: i64,
    c: i64,
) -> std::result::Result<i64, wasmi::Error> {
    let remaining = caller.get_fuel()?;
    caller.data_mut().meter.refund(MeterAxis::Fuel, remaining);
    caller.set_fuel(0)?;
    if f == HostFunction::Reenter {
        caller
            .data_mut()
            .reentry_begin()
            .map_err(wasmi::Error::host)?;
        let fuel = caller
            .data_mut()
            .meter
            .fuel_grant(50_000, 0)
            .map_err(wasmi::Error::host)?;
        caller.set_fuel(fuel)?;
        let result = (|| {
            let func = caller
                .get_export("callback")
                .and_then(wasmi::Extern::into_func)
                .ok_or_else(|| wasmi::Error::host(Error::Invalid(Invalid::Abi)))?;
            let func = func.typed::<(), i32>(&caller)?;
            let mut call = func.call_resumable(&mut caller, ())?;
            loop {
                match call {
                    TypedResumableCall::Finished(value) => return Ok(i64::from(value)),
                    TypedResumableCall::HostTrap(trap) => {
                        return Err(wasmi::Error::host(classify(trap.host_error())));
                    }
                    TypedResumableCall::OutOfFuel(pause) => {
                        caller.data_mut().check().map_err(wasmi::Error::host)?;
                        let remaining = caller.get_fuel()?;
                        caller.data_mut().meter.refund(MeterAxis::Fuel, remaining);
                        caller.set_fuel(0)?;
                        let grant = caller
                            .data_mut()
                            .meter
                            .fuel_grant(SLICE, pause.required_fuel())
                            .map_err(wasmi::Error::host)?;
                        caller.set_fuel(grant)?;
                        call = pause.resume(&mut caller)?;
                    }
                }
            }
        })();
        caller.data_mut().reentry_end();
        return result;
    }
    let memory = caller
        .get_export("memory")
        .and_then(wasmi::Extern::into_memory);
    let result = match memory {
        Some(memory) => {
            let (memory, host) = memory.data_and_store_mut(&mut caller);
            host.call(f, a, b, c, memory).map_err(wasmi::Error::host)
        }
        None => caller
            .data_mut()
            .call(f, a, b, c, &mut [])
            .map_err(wasmi::Error::host),
    };
    let value = result?;
    let fuel = caller
        .data_mut()
        .meter
        .fuel_grant(50_000, 0)
        .map_err(wasmi::Error::host)?;
    caller.set_fuel(fuel)?;
    Ok(value)
}
pub(crate) fn execute(
    engine: &wasmi::Engine,
    module: &wasmi::Module,
    imports: &[HostFunction],
    host: HostContext,
    export: &str,
) -> Result<(i32, HostContext)> {
    let mut store = Store::new(engine, host);
    store.limiter(|host| host);
    store.call_hook(|host, _| host.check().map_err(wasmi::Error::host));
    let mut linker = Linker::new(engine);
    for &f in imports {
        linker
            .func_wrap(
                "rtk",
                f.name(),
                move |caller: Caller<'_, HostContext>, a: i64, b: i64, c: i64| {
                    host_call(caller, f, a, b, c)
                },
            )
            .map_err(|_| Error::Invalid(Invalid::Abi))?;
    }
    let inst = linker
        .instantiate_and_start(&mut store, module)
        .map_err(|e| {
            store
                .data()
                .limiter_error
                .clone()
                .unwrap_or_else(|| classify(&e))
        })?;
    let func = inst
        .get_typed_func::<(), i32>(&store, export)
        .map_err(|_| Error::Invalid(Invalid::Abi))?;
    let fuel = store.data_mut().meter.fuel_grant(SLICE, 0)?;
    store.set_fuel(fuel).map_err(|_| Error::Host)?;
    let result = (|| {
        let mut call = func
            .call_resumable(&mut store, ())
            .map_err(|e| classify(&e))?;
        loop {
            match call {
                TypedResumableCall::Finished(value) => return Ok(value),
                TypedResumableCall::HostTrap(t) => return Err(classify(t.host_error())),
                TypedResumableCall::OutOfFuel(p) => {
                    store.data_mut().check()?;
                    let remaining = store.get_fuel().map_err(|_| Error::Host)?;
                    store.data_mut().meter.refund(MeterAxis::Fuel, remaining);
                    store.set_fuel(0).map_err(|_| Error::Host)?;
                    let fuel = store
                        .data_mut()
                        .meter
                        .fuel_grant(SLICE, p.required_fuel())?;
                    store.set_fuel(fuel).map_err(|_| Error::Host)?;
                    call = p.resume(&mut store).map_err(|e| classify(&e))?;
                }
            }
        }
    })();
    // Erase guest copies on both success and trap before the Store releases memory.
    if let Some(memory) = inst.get_memory(&store, "memory") {
        use zeroize::Zeroize;
        memory.data_mut(&mut store).zeroize();
    }
    let remaining = store.get_fuel().map_err(|_| Error::Host)?;
    store.data_mut().meter.refund(MeterAxis::Fuel, remaining);
    let value = result.map_err(|e| store.data().limiter_error.clone().unwrap_or(e))?;
    store.data_mut().check()?;
    Ok((value, store.into_data()))
}
