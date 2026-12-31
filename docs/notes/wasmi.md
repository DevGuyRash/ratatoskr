# wasmi 2 for the extension host (`rtk-wasm`, spec 12 §16)

Verified on 2026-10-06 against wasmi 2.0.0 (latest on crates.io) and wasmtime 49.0.2 (latest stable; 50.0.0-rc.1 exists), toolchain 1.98.1. Every claim below marked "probe" is an assert or a printed measurement in `probes/wasmi/` (paths at the end). Numbers are from this machine, release build.

## 1. Dependency lines

This was the advice after the probe. The workspace has since followed it, adds the feature `deterministic` and uses Wasmtime 51. `Cargo.toml` and [DEPENDENCIES](../DEPENDENCIES.md) say what is in use.

Root `[workspace.dependencies]` currently says `wasmi = "2"`, which pulls default features (`wat`, `memory64`, …). Per ARCHITECTURE §3.1 rule 9, replace it with:

```toml
wasmi = { version = "2", default-features = false, features = ["std", "validate", "auto-dispatch"] }
wasmtime = { version = "49", default-features = false, features = ["runtime", "cranelift", "std"] }  # optional in rtk-wasm
```

In `crates/rtk-wasm/Cargo.toml`, make wasmtime optional (`wasmtime = { workspace = true, optional = true }`, `[features] wasmtime = ["dep:wasmtime"]`) and add `wat = "1"` as a dev-dependency only, so tests can write WAT and convert it with `wat::parse_str`.

- **`auto-dispatch` is mandatory once defaults are off** (probe). If neither `auto-dispatch` nor `portable-dispatch` is enabled, wasmi uses tail-call dispatch, which only works when LLVM optimises sibling calls (opt-level 2, 3, s or z). The workspace dev profile builds dependencies at opt-level 1. In that profile the looping guest aborted the whole process with `thread 'main' has overflowed its stack`.
- Leave `wat` off. With it on, `Module::new` also parses WAT text from untrusted bytes. With it off, text input is rejected (probe).
- `memory64` and `simd` are off, which turns those proposals off in the validator. Nothing in the PRD needs them.
- `validate` is required: without it, `Module::new` does not exist and only the `unsafe` `new_unchecked` remains, which the workspace's `forbid(unsafe_code)` would block anyway.
- Optional: `extra-checks` adds executor checks against wasmi translation bugs. The crate docs say it costs up to ~20%. Not probed.
- `deterministic` canonicalises NaNs. It only matters for wasmi-vs-wasmtime differential tests (AT-EXT-21), together with wasmtime's `Config::cranelift_nan_canonicalization(true)`.

Licenses:
- wasmi, wasmi_core, wasmi_ir, wasmi_collections: `MIT/Apache-2.0`.
- Runtime deps: spin (MIT), libm (MIT), bitflags (MIT OR Apache-2.0), wasmparser 0.228 (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`).
- wasmtime: `Apache-2.0 WITH LLVM-exception`.

Both probe trees pass `cargo deny check licenses` under the repo's `deny.toml`. MSRV: wasmi 1.86, wasmtime 49 1.96. Both are fine on 1.98.

wasmi pins wasmparser 0.228, while the `wat` dev-dependency pulls wasmparser 0.261. The duplicate shows up in test builds only, and `multiple-versions` is set to `warn`.

## 2. Minimal wasmi usage (all verified)

Create one `Engine` per process and one `Module` per (extension, generation). Create a `Store` per invocation, or per instance generation (see §4).

```rust
let mut config = wasmi::Config::default();
config
    .consume_fuel(true)
    .compilation_mode(CompilationMode::Eager)      // deterministic fuel, see pitfalls
    .enforced_limits(EnforcedLimits::strict())
    .allow_start_fn(false);                        // start fns run un-resumable inside instantiate
let engine = Engine::new(&config);

if bytes.len() > MAX_MODULE_BYTES { /* refuse: wasmi has no size limit */ }
let module = Module::new(&engine, &bytes)?;        // parse + validate (+ eager translate)

struct Host { limits: StoreLimits, deadline: Instant, output_left: usize, /* handles, counters */ }
let limits = StoreLimitsBuilder::new()
    .memory_size(MEM_CAP).memories(1).tables(1).table_elements(TBL_CAP).instances(1)
    .build();
let mut store = Store::new(&engine, Host { limits, /* … */ });
store.limiter(|h| &mut h.limits);
// Deadline check at every host-call entry and return (wasmi-native, no feature needed).
store.call_hook(|h, hook| match hook {
    CallHook::CallingHost | CallHook::ReturningFromHost if Instant::now() >= h.deadline =>
        Err(Error::host(ExtError::Deadline)),
    _ => Ok(()),
});

let mut linker = Linker::<Host>::new(&engine);
linker.func_wrap("rtk", "emit", |mut caller: Caller<'_, Host>, ptr: u32, len: u32| -> Result<(), Error> {
    let len = len as usize;
    if len > caller.data().output_left { return Err(Error::host(ExtError::Budget("output"))); } // before allocating
    let fuel = caller.get_fuel()?;                                // charge host work to the guest
    let cost = 100 + len as u64;
    if fuel < cost { return Err(TrapCode::OutOfFuel.into()); }
    caller.set_fuel(fuel - cost)?;
    let mem = caller.get_export("memory").and_then(|e| e.into_memory()).ok_or_else(|| Error::new("no memory"))?;
    let mut buf = vec![0u8; len];
    mem.read(&caller, ptr as usize, &mut buf).map_err(|_| Error::from(TrapCode::MemoryOutOfBounds))?;
    caller.data_mut().output_left -= len;
    Ok(())
})?;
let instance = linker.instantiate_and_start(&mut store, &module)?;
let f = instance.get_typed_func::<(), i32>(&store, "run")?;
```

The typed error is a plain struct or enum that implements `Display`, `Debug` and `wasmi::errors::HostError`. It comes back out of the error by downcast: `err.downcast_ref::<ExtError>()`. Traps are read with `err.as_trap_code()`, which yields `Some(TrapCode::OutOfFuel)`, `Some(GrowthOperationLimited)`, `Some(StackOverflow)`, and so on (probe).

### Wall clock: wasmi has no epoch interruption (confirmed)

The wasmi 2.0.0 source contains no `epoch` or `interrupt` API. Nothing can stop a running `call` from another thread, because the `Store` is borrowed `&mut`.

Rule 91 forbids relying on fuel alone, so enforce the deadline at three points:

1. **Guest compute.** Run under `call_resumable`, putting fuel into the store in slices. Each time the call pauses for fuel, check the clock.
2. **Host-call boundaries.** Use the `call_hook` shown above. It stops a host body from running once the deadline has passed, and turns an over-long host call into `Deadline` when it returns (probe 5d).
3. **Inside every blocking host function.** Wait only until the deadline: `recv_timeout(deadline - now)`, or for async I/O `handle.block_on(tokio::time::timeout_at(deadline, fut))` with the invocation on a `spawn_blocking` thread. Both are probed and returned at about 50 ms for a 50 ms deadline.

```rust
fn run_metered<R: WasmResults>(store: &mut Store<Host>, f: &TypedFunc<(), R>, mut budget: u64, slice: u64)
    -> Result<R, Stop> {
    let grant = |s: &mut Store<Host>, need: u64, budget: &mut u64| -> Result<(), Stop> {
        let have = s.get_fuel().unwrap();
        let add = slice.max(need.saturating_sub(have)).min(*budget);
        if have + add < need.max(1) { return Err(Stop::Fuel); }   // total budget exhausted
        *budget -= add; s.set_fuel(have + add).unwrap(); Ok(())
    };
    store.set_fuel(0).unwrap();
    grant(store, 0, &mut budget)?;
    let mut call = f.call_resumable(&mut *store, ()).map_err(classify)?;
    loop {
        match call {
            TypedResumableCall::Finished(r) => return Ok(r),
            TypedResumableCall::HostTrap(t) => return Err(classify_ref(t.host_error())), // never resume
            TypedResumableCall::OutOfFuel(p) => {
                if Instant::now() >= store.data().deadline { return Err(Stop::Deadline); }
                grant(store, p.required_fuel(), &mut budget)?;
                call = p.resume(&mut *store).map_err(classify)?;
            }
        }
    }
}
```

Probe results:
- An infinite loop with an unlimited budget and a 50 ms deadline returned `Deadline` after 50.7 ms.
- The same loop with a 3.5 M budget returned `Fuel`.
- A tight loop runs at about 1.5 G fuel/s, so a 1 M slice checks the clock about every 0.7 ms (about 4 ms in the dev profile).
- Slicing overhead was not measurable: 200 M fuel took 136 ms sliced and 136 ms unsliced.

## 3. The eight §16.3 axes: what the runtime does vs what `rtk-wasm` must do

| Axis | wasmi enforces | `rtk-wasm` adds |
|---|---|---|
| Fuel | `consume_fuel` and `set_fuel`; `TrapCode::OutOfFuel` | Total budget across slices; charge host work with `caller.set_fuel` |
| Wall clock | nothing | §2 deadline checks (slices, `call_hook`, deadline-bounded host waits) |
| Linear memory | `StoreLimits.memory_size` (per memory) plus `memories(1)`; tables via `table_elements` and `tables(1)` | — |
| Host allocation | nothing | A counter in `Host`, checked **before** allocating; a module byte cap before `Module::new` |
| Handles | nothing | A generation-tagged handle table in `Host`; dropping the `Store` releases everything |
| Output, logs | nothing | Counters in `Host`, checked before copying out of guest memory; sanitise and truncate strings |
| Concurrency | none (a `Store` is single-threaded and `Send`) | A per-extension semaphore; a re-entry guard flag |
| External requests | nothing | `rtk-net` policy plus per-destination counters in `Host` |

## 4. Pitfalls (each verified by the probe)

- **Lazy compilation makes fuel non-deterministic.** The default `CompilationMode::LazyTranslation` charges translation to the guest's fuel on the first call: the same `add` call cost 53 fuel the first time and 4 after that. `Eager` gave 4 and 4. Use `Eager`; compile time is 3.9 ms instead of 1.1 ms for a 70 KB, 1000-function module.
- **A new `Store` starts with 0 fuel, and the start function runs inside `instantiate_and_start`.** That call is not resumable, so it cannot be deadline-sliced. A looping start function traps `OutOfFuel` at 0 fuel. `allow_start_fn(false)` rejects such modules at `Module::new`.
- **With `call_resumable`, host errors come back as `Ok(HostTrap)`, not as `Err`.** Treat `HostTrap` as failure and drop it; dropping it recycles the stack.
- **A trap does not poison the instance.** After `OutOfFuel`, a global the guest had half-updated (166666) persisted and the instance was still callable. Rule 97 says a trap aborts the invocation, so after any trap drop that `Store` and its handles. If the extension keeps state, re-instantiate from the last committed state blob.
- **Host functions can re-enter the guest.** A host function can call a guest export through `Caller::get_export(..).into_func()` (the probe returned 42). wasmi has no guard. For non-reentrant extensions (rule 99), set an `in_host_call` flag in `Host` and refuse re-entry.
- **Denied memory growth is quiet by default.** `memory.grow` past the cap returns `-1`, which is spec behaviour. `trap_on_grow_failure(true)` turns it into the trap `GrowthOperationLimited`. A module whose initial memory is above the cap fails at instantiation. `instances(1)` refuses a second instance in the same `Store`.
- **`EnforcedLimits` has no per-field setters**: there is only `strict()` or no limits. `strict()` caps globals at 1000, functions at 10k, tables at 100, element and data segments at 1000, memories at 1, and params and results at 32. It also rejects modules whose function bodies average under 40 bytes once the bodies total at least 1000 bytes. That catches hand-written test WAT with many tiny functions; the probe hit it. There is no module byte-size limit, so cap `bytes.len()` yourself.
- **Guest recursion does not touch the native stack.** It is bounded by wasmi's own stack (default depth 1000; value stack up to 1 MB) and traps `StackOverflow`. Those stacks are host memory that `StoreLimits` does not count; tune them with `Config::set_max_stack_height` and `set_max_recursion_depth` if needed.
- **Fuel units differ between runtimes.** wasmi's numbers do not carry over to wasmtime; calibrate budgets per runtime.

**Per-call cost (release):**
- Fresh `Store`, limiter, `instantiate_and_start` and a trivial call: **3.7 µs** (wasmi) vs **65 µs** (wasmtime, default allocator).
- A call on a reused instance: 0.11 µs.

A fresh `Store` per invocation is therefore cheap enough to be the simple default for pure, low-risk extensions. It gives fresh state, trap isolation and release of everything on drop.

## 5. What the PRD needs that wasmi cannot do, and the honest fallback

- **Asynchronous pre-emption (epoch or interrupt handle).** Not available. The fallback is the three-point deadline check in §2. Its granularity is one fuel slice for guest code, plus whatever bound each host function puts on its own waits.
- **Cancelling a host function that ignores the deadline.** Nothing in the runtime can do it; a host function that blocks without a timeout blocks the thread. Rule: every blocking host call takes the deadline (and the quiesce signal) as a parameter. For high-risk extensions, which already run in `rtkd ext-host` (§16.6), the supervisor killing the process after deadline plus grace is the hard backstop.
- **Host-allocation, handle, output, concurrency and external-request metering.** Entirely host-side (§3 table).
- **Async host functions.** wasmi is synchronous. Run the invocation on a blocking thread and use `Handle::block_on` with `timeout_at` inside host functions (probe `src/bin/async_host.rs`).

## 6. wasmtime behind the `wasmtime` feature (verified, 49.0.2)

```rust
let mut config = wasmtime::Config::new();
config.consume_fuel(true).epoch_interruption(true);
let engine = wasmtime::Engine::new(&config)?;                 // returns Result
// One ticker per engine; deadlines are expressed in ticks.
std::thread::spawn({ let e = engine.clone(); move || loop { std::thread::sleep(TICK); e.increment_epoch(); } });
let mut store = wasmtime::Store::new(&engine, host);
store.limiter(|h| &mut h.limits);                             // wasmtime::StoreLimitsBuilder, same builder methods
store.set_fuel(budget)?;
store.set_epoch_deadline(deadline.as_nanos().div_ceil(TICK.as_nanos()) as u64);
store.epoch_deadline_trap();
let inst = linker.instantiate(&mut store, &module)?;          // func_wrap closures return wasmtime::Result<T>
// e.downcast_ref::<wasmtime::Trap>() == Some(&Trap::OutOfFuel) / Some(&Trap::Interrupt)
```

Probe results:
- Fuel exhaustion gave `Trap::OutOfFuel`.
- A 50 ms deadline with 10 ms ticks fired `Trap::Interrupt` at 48.6 ms. Precision is ±1 tick, because the epoch is engine-global.
- Memory growth past the cap returned `-1`, or trapped with `trap_on_grow_failure`.
- WAT text was rejected without the `wat` feature.
- A tiny module took about 3 ms to compile with Cranelift.

Differences from wasmi:
- Epoch interruption does not interrupt host code, so host functions need the same deadline-bounded waits as with wasmi.
- `Store::call_hook` needs the extra `call-hook` feature; it is not required, because epochs already cover guest code.
- `wasmtime::Error` is wasmtime's own type in 49 (`anyhow` is now an optional feature). Its `Display` shows the wasm-backtrace context rather than the host message, so classify errors by `downcast_ref` and never log `Display` raw (rule 89).
- Per AT-EXT-21 and rules 112 and 117, enabling this feature means rerunning the extension evidence set and recording Cranelift in the attack-surface assessment.

Keep it simple. None of these is needed for the PRD:
- the pooling allocator (only if the 65 µs instantiation cost ever matters)
- async wasmtime (`call_async`)
- a custom `ResourceLimiter` instead of `StoreLimits`
- a separate wasmtime crate

## 7. Probes (rerun to re-verify)

Paths are under `/tmp/claude-1000/-home-rashino-repos-ratatoskr/3b99c5cb-af17-4e4e-a29d-229e4c1103dd/scratchpad/probes/wasmi/`:

- `wasmi-probe/`:
  - `cargo run --release --bin wasmi-probe` runs every check above and prints `ALL OK`.
  - `cargo run --no-default-features --bin wasmi-probe` reproduces the stack-overflow abort without a dispatch feature.
  - `cargo run --bin async_host` runs the tokio host call bounded by the deadline.
- `wasmtime-probe/`: `cargo run --release` prints `WASMTIME OK`.
- Each probe has a copy of the repo `deny.toml`, so `cargo deny check licenses` runs there.
