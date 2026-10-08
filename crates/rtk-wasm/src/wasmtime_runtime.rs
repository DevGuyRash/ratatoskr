use crate::{Error, Invalid, MeterAxis, Result};
use crate::{host::HostContext, runtime::HostFunction};
use std::{
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};
use wasmtime::{Caller, Linker, Store};
/// Engine-global epochs have one ticker, kept alive by compiled modules. Drop
/// wakes and joins it, so neither hosts nor invocations detach background work.
#[derive(Clone)]
pub(crate) struct EpochEngine {
    pub engine: wasmtime::Engine,
    _ticker: Arc<EpochTicker>,
}
struct EpochTicker {
    stop: mpsc::SyncSender<()>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}
impl EpochEngine {
    pub fn new(engine: wasmtime::Engine) -> Result<Self> {
        let (stop, receiver) = mpsc::sync_channel(1);
        let ticking = engine.clone();
        let worker = std::thread::Builder::new()
            .name("rtk-wasm-epoch".into())
            .spawn(move || {
                while receiver.recv_timeout(Duration::from_millis(2))
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    ticking.increment_epoch();
                }
            })
            .map_err(|_| Error::Host)?;
        Ok(Self {
            engine,
            _ticker: Arc::new(EpochTicker {
                stop,
                worker: Mutex::new(Some(worker)),
            }),
        })
    }
}
impl Drop for EpochTicker {
    fn drop(&mut self) {
        let _ = self.stop.try_send(());
        if let Some(worker) = self
            .worker
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = worker.join();
        }
    }
}
impl wasmtime::ResourceLimiter for HostContext {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.grow_memory(current, desired, maximum)
            .map(|()| true)
            .map_err(wasmtime::Error::new)
    }
    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.grow_table(current, desired, maximum)
            .map(|()| true)
            .map_err(wasmtime::Error::new)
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
fn classify(e: &wasmtime::Error) -> Error {
    if let Some(e) = e.downcast_ref::<Error>() {
        return e.clone();
    }
    match e.downcast_ref::<wasmtime::Trap>() {
        Some(wasmtime::Trap::OutOfFuel) => Error::budget(MeterAxis::Fuel),
        Some(wasmtime::Trap::Interrupt) => Error::budget(MeterAxis::WallClock),
        _ => Error::Trap,
    }
}
fn host_call(
    mut caller: Caller<'_, HostContext>,
    f: HostFunction,
    a: i64,
    b: i64,
    c: i64,
) -> wasmtime::Result<i64> {
    let remaining = caller.get_fuel()?;
    caller.data_mut().meter.refund(MeterAxis::Fuel, remaining);
    caller.set_fuel(0)?;
    if f == HostFunction::Reenter {
        caller
            .data_mut()
            .reentry_begin()
            .map_err(wasmtime::Error::new)?;
        let fuel = caller
            .data_mut()
            .meter
            .fuel_grant(u64::MAX, 0)
            .map_err(wasmtime::Error::new)?;
        caller.set_fuel(fuel)?;
        let result = (|| {
            let func = caller
                .get_export("callback")
                .and_then(wasmtime::Extern::into_func)
                .ok_or_else(|| wasmtime::Error::new(Error::Invalid(Invalid::Abi)))?;
            func.typed::<(), i32>(&caller)?
                .call(&mut caller, ())
                .map(i64::from)
        })();
        caller.data_mut().reentry_end();
        return result;
    }
    let memory = caller
        .get_export("memory")
        .and_then(wasmtime::Extern::into_memory);
    let result = match memory {
        Some(memory) => {
            let (memory, host) = memory.data_and_store_mut(&mut caller);
            host.call(f, a, b, c, memory).map_err(wasmtime::Error::new)
        }
        None => caller
            .data_mut()
            .call(f, a, b, c, &mut [])
            .map_err(wasmtime::Error::new),
    };
    let value = result?;
    let fuel = caller
        .data_mut()
        .meter
        .fuel_grant(u64::MAX, 0)
        .map_err(wasmtime::Error::new)?;
    caller.set_fuel(fuel)?;
    Ok(value)
}
pub(crate) fn execute(
    engine: &EpochEngine,
    module: &wasmtime::Module,
    imports: &[HostFunction],
    host: HostContext,
    export: &str,
) -> Result<(i32, HostContext)> {
    let engine = &engine.engine;
    let mut store = Store::new(engine, host);
    store.limiter(|host| host);
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(|mut store| {
        store.data_mut().check().map_err(wasmtime::Error::new)?;
        Ok(wasmtime::UpdateDeadline::Continue(1))
    });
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
    let instance = linker
        .instantiate(&mut store, module)
        .map_err(|e| classify(&e))?;
    let func = instance
        .get_typed_func::<(), i32>(&mut store, export)
        .map_err(|_| Error::Invalid(Invalid::Abi))?;
    // Reserve all guest fuel atomically across instances; unused fuel is refunded.
    let grant = store.data_mut().meter.fuel_grant(u64::MAX, 0)?;
    store.set_fuel(grant).map_err(|_| Error::Host)?;
    let result = func.call(&mut store, ()).map_err(|e| classify(&e));
    // Erase guest copies on both success and trap before the Store releases memory.
    if let Some(memory) = instance.get_memory(&mut store, "memory") {
        use zeroize::Zeroize;
        memory.data_mut(&mut store).zeroize();
    }
    let remaining = store.get_fuel().map_err(|_| Error::Host)?;
    store.data_mut().meter.refund(MeterAxis::Fuel, remaining);
    let value = result?;
    store.data_mut().check()?;
    Ok((value, store.into_data()))
}
