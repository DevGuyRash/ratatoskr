use crate::*;
use crate::{
    instance::{EFFECT_REPORT_BYTES, EffectReservation, Inner, InvocationLease},
    meter::Meter,
    runtime::HostFunction,
};
use rtk_proto::OutcomeStatus;
use rtk_types::{Generation, HasOutcome, MeterAxis, Outcome};
use std::{future::Future, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub(crate) struct HostContext {
    pub inner: Arc<Inner>,
    pub generation: Generation,
    pub scope: InvocationScope,
    pub operation: OperationDescriptor,
    pub manifest: Manifest,
    pub meter: Meter,
    pub cancel: CancellationToken,
    pub state: Zeroizing<Vec<u8>>,
    pub state_version: u64,
    pub state_changed: bool,
    metadata: Zeroizing<Vec<u8>>,
    plaintext: Zeroizing<Vec<u8>>,
    pub output: Vec<ExtensionOutput>,
    pub logs: Vec<String>,
    handles: HandleTable,
    pub limiter_error: Option<Error>,
    pub depth: u32,
    maintenance: bool,
    invocation_grants: Vec<Grant>,
    // Last: resources and meter are released before quiescence is signalled.
    _lease: Option<InvocationLease>,
}
impl HostContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inner: Arc<Inner>,
        generation: Generation,
        scope: InvocationScope,
        operation: OperationDescriptor,
        mut meter: Meter,
        cancel: CancellationToken,
        lease: Option<InvocationLease>,
        state: Zeroizing<Vec<u8>>,
        state_version: u64,
        input: InvocationInput,
        maintenance: bool,
        invocation_grants: Vec<Grant>,
    ) -> Result<Self> {
        let manifest = inner
            .control
            .lock()
            .map_err(|_| Error::Host)?
            .module
            .manifest()
            .clone();
        let (header, plaintext) = match input {
            InvocationInput::Empty => (None, Zeroizing::new(Vec::new())),
            InvocationInput::Broker(h) => (Some(h), Zeroizing::new(Vec::new())),
            InvocationInput::Endpoint { header, plaintext } => (header, plaintext),
        };
        meter.charge(MeterAxis::HostAllocation, plaintext.len() as u64)?;
        let metadata = if let Some(h) = header {
            h.validate().map_err(|_| Error::Invalid(Invalid::Wire))?;
            meter.charge(MeterAxis::HostAllocation, 64 * 1024)?;
            let data = rtk_codec::to_vec(&h).map_err(|_| Error::Invalid(Invalid::Wire))?;
            if data.len() > 64 * 1024 {
                return Err(Error::budget(MeterAxis::HostAllocation));
            }
            meter.refund(MeterAxis::HostAllocation, 64 * 1024 - data.len() as u64);
            Zeroizing::new(data)
        } else {
            Zeroizing::new(Vec::new())
        };
        let handles = HandleTable::new(inner.id, generation, meter.budgets.invocation.handles);
        Ok(Self {
            inner,
            generation,
            scope,
            operation,
            manifest,
            meter,
            cancel,
            state,
            state_version,
            state_changed: false,
            metadata,
            plaintext,
            output: Vec::new(),
            logs: Vec::new(),
            handles,
            limiter_error: None,
            depth: 0,
            maintenance,
            invocation_grants,
            _lease: lease,
        })
    }
    pub fn check(&mut self) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.meter.check_time()?;
        if self
            .inner
            .control
            .lock()
            .map_err(|_| Error::Host)?
            .generation
            != self.generation
        {
            return Err(Error::StaleHandle);
        }
        Ok(())
    }
    pub fn capability(&mut self, cap: &Capability) -> Result<()> {
        self.check()?;
        if self.maintenance {
            return if *cap == Capability::State {
                Ok(())
            } else {
                Err(Error::Refused(Outcome::CapabilityAbsent))
            };
        }
        let now = self.inner.services.clock.now();
        let c = self.inner.control.lock().map_err(|_| Error::Host)?;
        let key = (
            self.scope.space,
            self.scope.principal,
            self.scope.operation.clone(),
            cap.clone(),
            None,
        );
        if !c
            .grants
            .get(&key)
            .into_iter()
            .chain(&self.invocation_grants)
            .any(|g| {
                g.instance == self.inner.id
                    && g.generation == self.generation
                    && g.space == self.scope.space
                    && g.principal == self.scope.principal
                    && g.operation == self.scope.operation
                    && &g.capability == cap
                    && g.invocation.is_none_or(|r| r == self.scope.request)
                    && now < g.expires_at
            })
        {
            return Err(Error::Refused(Outcome::CapabilityAbsent));
        }
        Ok(())
    }
    fn copy_in(&mut self, memory: &[u8], ptr: i64, len: i64) -> Result<Zeroizing<Vec<u8>>> {
        let range = range(ptr, len, memory.len())?;
        self.meter
            .charge(MeterAxis::HostAllocation, range.len() as u64)?;
        self.meter.charge(MeterAxis::Fuel, range.len() as u64)?;
        Ok(Zeroizing::new(memory[range].to_vec()))
    }
    fn handle(&self, serial: i64) -> Result<Handle> {
        let serial = u64::try_from(serial).map_err(|_| Error::StaleHandle)?;
        Ok(Handle {
            instance: self.inner.id,
            generation: Generation(serial >> 32),
            serial: serial & u64::from(u32::MAX),
        })
    }
    fn resource(&mut self, cap: Capability, resource: Resource) -> Result<i64> {
        self.meter.charge(MeterAxis::Handles, 1)?;
        self.meter.charge(MeterAxis::HostAllocation, 128)?;
        let serial = self.inner.serial()?;
        if serial > u64::from(u32::MAX) || self.generation.0 > i32::MAX as u64 {
            return Err(Error::Host);
        }
        self.handles.insert_serial(serial, cap, resource)?;
        Ok(((self.generation.0 << 32) | serial) as i64)
    }
    pub fn call(
        &mut self,
        f: HostFunction,
        a: i64,
        b: i64,
        c: i64,
        memory: &mut [u8],
    ) -> Result<i64> {
        self.check()?;
        self.meter.charge(MeterAxis::Fuel, 100)?;
        if let Some(cap) = f.capability() {
            self.capability(&cap)?;
        }
        let value = match f {
            HostFunction::MetadataLen => self.metadata.len() as i64,
            HostFunction::PlaintextLen => self.plaintext.len() as i64,
            HostFunction::MetadataRead | HostFunction::PlaintextRead | HostFunction::StateRead => {
                let source = match f {
                    HostFunction::MetadataRead => &self.metadata,
                    HostFunction::PlaintextRead => &self.plaintext,
                    _ => &self.state,
                };
                let src = range(b, c, source.len())?;
                let dst = range(a, c, memory.len())?;
                self.meter.charge(MeterAxis::Fuel, src.len() as u64)?;
                memory[dst].copy_from_slice(&source[src]);
                c
            }
            HostFunction::StateLen => self.state.len() as i64,
            HostFunction::StateWrite => {
                let schema = self
                    .manifest
                    .state
                    .as_ref()
                    .ok_or(Error::Invalid(Invalid::StateSchema))?;
                if b < 0 || b as u64 > u64::from(schema.max_bytes) {
                    return Err(Error::Invalid(Invalid::StateSchema));
                }
                let state = self.copy_in(memory, a, b)?;
                self.meter
                    .refund(MeterAxis::HostAllocation, self.state.len() as u64);
                self.state = state;
                self.state_changed = true;
                b
            }
            HostFunction::Emit => {
                if b < 0 {
                    return Err(Error::Invalid(Invalid::Abi));
                }
                self.meter.charge(MeterAxis::Output, (b as u64).max(1))?;
                let metadata = 2 * std::mem::size_of::<ExtensionOutput>() as u64
                    + self.manifest.namespace.len() as u64
                    + 128;
                self.meter.charge(MeterAxis::HostAllocation, metadata)?;
                let kind = if c == 0 {
                    None
                } else {
                    Some(
                        self.manifest
                            .kinds
                            .iter()
                            .nth(
                                c.checked_sub(1)
                                    .and_then(|n| usize::try_from(n).ok())
                                    .ok_or(Error::Invalid(Invalid::Abi))?,
                            )
                            .ok_or(Error::Refused(Outcome::CapabilityAbsent))?
                            .clone(),
                    )
                };
                let bytes = self.copy_in(memory, a, b)?;
                let hash = self
                    .inner
                    .control
                    .lock()
                    .map_err(|_| Error::Host)?
                    .module
                    .hash;
                self.output.push(ExtensionOutput {
                    provenance: Provenance {
                        instance: self.inner.id,
                        generation: self.generation,
                        namespace: self.manifest.namespace.clone(),
                        module_hash: hash,
                    },
                    trust_floor: TrustFloor::External,
                    kind,
                    bytes,
                });
                b
            }
            HostFunction::Log => {
                // Check the requested range but copy at most one bounded log line.
                let r = range(a, b, memory.len())?;
                let len = r.len().min(1024);
                self.meter.charge(MeterAxis::Output, len.max(1) as u64)?;
                self.meter
                    .charge(MeterAxis::HostAllocation, len as u64 + 64)?;
                let mut clean = String::with_capacity(len);
                for &byte in &memory[r.start..r.start + len] {
                    clean.push(if byte.is_ascii_graphic() || byte == b' ' {
                        char::from(byte)
                    } else {
                        '?'
                    });
                }
                self.logs.push(clean);
                len as i64
            }
            HostFunction::BufferNew => {
                let len = usize::try_from(a).map_err(|_| Error::Invalid(Invalid::Abi))?;
                self.meter.charge(MeterAxis::HostAllocation, len as u64)?;
                self.resource(
                    Capability::Resources,
                    Resource::Buffer(Zeroizing::new(vec![0; len])),
                )?
            }
            HostFunction::BufferRead
            | HostFunction::BufferWrite
            | HostFunction::Close
            | HostFunction::TimerWait => {
                let h = self.handle(a)?;
                let cap = self.handles.capability(h)?.clone();
                self.capability(&cap)?;
                if f == HostFunction::Close {
                    let r = self.handles.remove(h)?;
                    let bytes = match r {
                        Resource::Buffer(buf) => buf.len() as u64,
                        _ => 0,
                    };
                    self.meter.refund(MeterAxis::Handles, 1);
                    self.meter.refund(MeterAxis::HostAllocation, bytes + 128);
                    0
                } else if f == HostFunction::TimerWait {
                    let Resource::Timer(duration) = self.handles.get(h)? else {
                        return Err(Error::Invalid(Invalid::Abi));
                    };
                    let duration = Duration::from_millis(duration.as_millis()).min(
                        self.meter
                            .deadline
                            .saturating_duration_since(std::time::Instant::now()),
                    );
                    self.wait(async {
                        tokio::time::sleep(duration).await;
                        Ok(())
                    })?;
                    0
                } else if f == HostFunction::BufferRead {
                    let Resource::Buffer(buf) = self.handles.get(h)? else {
                        return Err(Error::Invalid(Invalid::Abi));
                    };
                    if c < 0 {
                        return Err(Error::Invalid(Invalid::Abi));
                    }
                    let len = (c as usize).min(buf.len());
                    let dst = range(b, len as i64, memory.len())?;
                    self.meter.charge(MeterAxis::Fuel, len as u64)?;
                    memory[dst].copy_from_slice(&buf[..len]);
                    len as i64
                } else {
                    let bytes = self.copy_in(memory, b, c)?;
                    let old = self.handles.remove(h)?;
                    let Resource::Buffer(old) = old else {
                        return Err(Error::Invalid(Invalid::Abi));
                    };
                    self.meter
                        .refund(MeterAxis::HostAllocation, old.len() as u64);
                    self.handles
                        .insert_serial(h.serial, cap, Resource::Buffer(bytes))?;
                    c
                }
            }
            HostFunction::TimerNew => {
                let ms = u64::try_from(a).map_err(|_| Error::Invalid(Invalid::Abi))?;
                self.resource(
                    Capability::Timer,
                    Resource::Timer(rtk_types::DurationMs::from_millis(ms)),
                )?
            }
            HostFunction::Http | HostFunction::SecretUse => {
                let bytes = self.copy_in(memory, a, b)?;
                // Decoder structural overhead and temporary copies are bounded/charged.
                self.meter
                    .charge(MeterAxis::HostAllocation, bytes.len() as u64 * 4 + 4096)?;
                let limits = rtk_codec::Limits {
                    max_size: 128 * 1024,
                    max_depth: 16,
                    max_seq_len: 4096,
                };
                if f == HostFunction::Http {
                    let request: NetworkRequest = rtk_codec::from_slice_with_limits(&bytes, limits)
                        .map_err(|_| Error::Invalid(Invalid::Wire))?;
                    self.network(&request)?
                } else {
                    let request: SecretRequest = rtk_codec::from_slice_with_limits(&bytes, limits)
                        .map_err(|_| Error::Invalid(Invalid::Wire))?;
                    self.secret(&request)?
                }
            }
            HostFunction::Reenter => return Err(Error::Invalid(Invalid::Abi)), // adapters perform bounded runtime re-entry
        };
        self.check()?;
        Ok(value)
    }
    pub fn reentry_begin(&mut self) -> Result<()> {
        self.capability(&Capability::Resources)?;
        if !self.manifest.reentrant {
            return Err(Error::Reentrancy);
        }
        if self.depth >= 8 {
            return Err(Error::budget(MeterAxis::Concurrency));
        }
        self.meter.charge(MeterAxis::Concurrency, 1)?;
        self.depth += 1;
        Ok(())
    }
    pub fn reentry_end(&mut self) {
        self.depth -= 1;
        self.meter.refund(MeterAxis::Concurrency, 1);
    }
    fn wait<T>(&mut self, future: impl Future<Output = Result<T>>) -> Result<T> {
        self.check()?;
        let runtime = self
            .inner
            .services
            .async_runtime
            .clone()
            .ok_or(Error::Refused(Outcome::CapabilityAbsent))?;
        if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread
            || tokio::runtime::Handle::try_current()
                .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread)
        {
            return Err(Error::Refused(Outcome::CapabilityAbsent));
        }
        self.meter.charge(MeterAxis::Concurrency, 1)?;
        let token = self.cancel.clone();
        let deadline = tokio::time::Instant::from_std(self.meter.deadline);
        let result = tokio::task::block_in_place(|| {
            runtime.block_on(async {
                tokio::select! {biased;
                    _=token.cancelled()=>Err(Error::Cancelled),
                    _=tokio::time::sleep_until(deadline)=>Err(Error::budget(MeterAxis::WallClock)),
                    r=future=>r,
                }
            })
        });
        self.meter.refund(MeterAxis::Concurrency, 1);
        // The host-call epilogue checks time again. Return completed journal
        // receipts first, so the caller can retain them before a deadline denial.
        result
    }
    fn effect_context(&self) -> EffectContext {
        EffectContext {
            instance: self.inner.id,
            generation: self.generation,
            scope: self.scope.clone(),
            class: self.operation.effective_class(),
            stance: self.operation.effective_stance(),
        }
    }
    fn network(&mut self, request: &NetworkRequest) -> Result<i64> {
        let destination = rtk_net::Destination::parse(&request.destination)
            .map_err(|e| Error::Refused(e.outcome()))?;
        let cap = Capability::Network {
            origin: destination.origin().as_str().to_owned(),
        };
        self.capability(&cap)?;
        if destination.protocol() != rtk_net::Protocol::Https {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let gateway = self
            .inner
            .services
            .gateway
            .clone()
            .ok_or(Error::Refused(Outcome::JournalUnavailable))?;
        let response_limit =
            u64::from(request.response_limit).min(rtk_types::defaults::RESPONSE_BODY_READ_MAX);
        if response_limit == 0 {
            return Err(Error::Invalid(Invalid::Limits));
        }
        let reserved_at = self.inner.services.clock.now();
        self.meter.external(
            destination.origin().as_str(),
            1,
            request.destination.len() as u64 + request.body.len() as u64 + response_limit,
            self.inner.services.clock.now(),
        )?;
        self.meter.charge(
            MeterAxis::HostAllocation,
            response_limit + request.body.len() as u64 + 16 * 1024,
        )?;
        let context = self.effect_context();
        if context.class == rtk_types::EffectClass::E1 {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if let Some(execute) = gateway.execute(&context, EffectRequest::Network(request)) {
            return self.routed_effect(&context, cap, response_limit, execute);
        }
        let network = self
            .inner
            .services
            .network
            .clone()
            .ok_or(Error::Refused(Outcome::CapabilityAbsent))?;
        let attempt = self.begin_effect(&gateway, &context, EffectRequest::Network(request))?;
        self.capability(&cap)?;
        let charged_origin = destination.origin().as_str().to_owned();
        let progress = rtk_net::SendProgress::default();
        let mut outgoing = rtk_net::HttpRequest::new(
            http::Method::POST,
            destination,
            Zeroizing::new(request.body.clone()),
        );
        if context.class == rtk_types::EffectClass::E2 {
            let key = attempt
                .ext_key
                .0
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            outgoing.headers.insert(
                "idempotency-key",
                http::HeaderValue::from_str(&key).map_err(|_| Error::Host)?,
            );
        }
        let left = self
            .meter
            .deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .max(1) as u64;
        let limits = rtk_net::Limits {
            absolute: rtk_types::DurationMs::from_millis(
                left.min(rtk_types::defaults::WEBHOOK_ATTEMPT_DEADLINE.as_millis()),
            ),
            connect_tls: rtk_types::DurationMs::from_millis(
                left.min(rtk_types::defaults::WEBHOOK_CONNECT_DEADLINE.as_millis()),
            ),
            request_bytes: request.body.len().max(1),
            response_bytes: response_limit as usize,
            ..rtk_net::Limits::default()
        };
        let result = self.wait(async {
            network
                .send(outgoing, limits, progress.clone())
                .await
                .map_err(|e| Error::Refused(e.outcome()))
        });
        if let Ok(response) = &result {
            self.meter.refund_external_bytes(
                &charged_origin,
                response_limit.saturating_sub(response.body.len() as u64),
                reserved_at,
            )?;
        }
        let (status, outcome) = match &result {
            Ok(response) => {
                let status = gateway.http_outcome(&context, request, response);
                let outcome = match status {
                    OutcomeStatus::Done => None,
                    OutcomeStatus::FailedDefinite => Some(Outcome::Failed),
                    OutcomeStatus::Unknown => Some(Outcome::OutcomeUnknown { reason: None }),
                };
                (status, outcome)
            }
            Err(e) if !progress.first_byte_written() => {
                (OutcomeStatus::FailedDefinite, Some(e.outcome()))
            }
            Err(_) => (
                OutcomeStatus::Unknown,
                Some(Outcome::OutcomeUnknown { reason: None }),
            ),
        };
        let recorded = self.finish_effect(&gateway, &attempt, status, outcome.clone());
        if let Err(e) = result {
            return Err(e);
        }
        recorded?;
        let response = result.map_err(|_| Error::Host)?;
        if status != OutcomeStatus::Done {
            return Err(Error::Refused(outcome.unwrap_or(Outcome::Failed)));
        }
        self.capability(&cap)?;
        self.resource(cap, Resource::Buffer(response.body))
    }
    fn secret(&mut self, request: &SecretRequest) -> Result<i64> {
        let cap = Capability::SecretUse {
            handle: request.handle,
            use_name: request.use_name.clone(),
        };
        self.capability(&cap)?;
        let gateway = self
            .inner
            .services
            .gateway
            .clone()
            .ok_or(Error::Refused(Outcome::CapabilityAbsent))?;
        self.meter.external(
            &format!("gate:{}", request.use_name),
            1,
            request.parameters.len() as u64 + u64::from(request.response_limit),
            self.inner.services.clock.now(),
        )?;
        self.meter
            .charge(MeterAxis::HostAllocation, u64::from(request.response_limit))?;
        let context = self.effect_context();
        if context.class == rtk_types::EffectClass::E1 {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let attempt = self.begin_effect(&gateway, &context, EffectRequest::Secret(request))?;
        self.capability(&cap)?;
        let result = self.wait(gateway.use_secret(&context, request, &attempt));
        let status = if result.is_ok() {
            OutcomeStatus::Done
        } else {
            OutcomeStatus::Unknown
        };
        let recorded = self.finish_effect(
            &gateway,
            &attempt,
            status,
            result
                .as_ref()
                .err()
                .map(|_| Outcome::OutcomeUnknown { reason: None }),
        );
        let output = result?;
        recorded?;
        if output.len() > request.response_limit as usize {
            return Err(Error::budget(MeterAxis::Output));
        }
        self.capability(&cap)?;
        self.resource(cap, Resource::Buffer(output))
    }
    /// The effect ran in the gateway's process. Keep its attempt for the swap report while its
    /// outcome is unknown, and hand the guest only the bounded response of a completed effect.
    fn routed_effect(
        &mut self,
        context: &EffectContext,
        capability: Capability,
        response_limit: u64,
        execute: HostFuture<'_, GatewayExecution>,
    ) -> Result<i64> {
        let reservation = EffectReservation::new(self.inner.clone())?;
        self.meter
            .charge(MeterAxis::HostAllocation, EFFECT_REPORT_BYTES)?;
        let execution = self.wait(execute)?;
        if execution.attempt.request_id != context.scope.request
            || execution.attempt.effect_class != context.class
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if execution.status == OutcomeStatus::Unknown {
            reservation.retain(EffectReport {
                generation: context.generation,
                attempt: execution.attempt,
                status: execution.status,
                outcome: execution
                    .outcome
                    .clone()
                    .or(Some(Outcome::OutcomeUnknown { reason: None })),
            })?;
            self.meter.retain_allocation(EFFECT_REPORT_BYTES)?;
        } else {
            self.meter
                .refund(MeterAxis::HostAllocation, EFFECT_REPORT_BYTES);
        }
        if execution.status != OutcomeStatus::Done {
            return Err(Error::Refused(execution.outcome.unwrap_or_else(|| {
                if execution.status == OutcomeStatus::Unknown {
                    Outcome::OutcomeUnknown { reason: None }
                } else {
                    Outcome::Failed
                }
            })));
        }
        if execution.output.len() as u64 > response_limit {
            return Err(Error::budget(MeterAxis::Output));
        }
        self.capability(&capability)?;
        self.resource(capability, Resource::Buffer(execution.output))
    }
    fn finish_effect(
        &mut self,
        gateway: &Arc<dyn HostGateway>,
        attempt: &JournaledAttempt,
        status: OutcomeStatus,
        outcome: Option<Outcome>,
    ) -> Result<()> {
        // A cancelled or failed append leaves the original unknown report intact.
        self.wait(gateway.finish(attempt, status))?;
        let mut control = self.inner.control.lock().map_err(|_| Error::Host)?;
        if status == OutcomeStatus::Unknown {
            if let Some(report) = control.effects.get_mut(&attempt.record.attempt_id) {
                report.status = status;
                report.outcome = outcome;
            }
        } else if control.effects.remove(&attempt.record.attempt_id).is_some() {
            self.meter.release_retained(EFFECT_REPORT_BYTES)?;
        }
        Ok(())
    }
    fn begin_effect(
        &mut self,
        gateway: &Arc<dyn HostGateway>,
        context: &EffectContext,
        request: EffectRequest<'_>,
    ) -> Result<JournaledAttempt> {
        let reservation = EffectReservation::new(self.inner.clone())?;
        self.meter
            .charge(MeterAxis::HostAllocation, EFFECT_REPORT_BYTES)?;
        let attempt = self.wait(gateway.begin(context, request))?;
        if attempt.record.request_id != self.scope.request
            || attempt.record.effect_class != context.class
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        reservation.retain(EffectReport {
            generation: self.generation,
            attempt: attempt.record.clone(),
            status: OutcomeStatus::Unknown,
            outcome: Some(Outcome::OutcomeUnknown { reason: None }),
        })?;
        self.meter.retain_allocation(EFFECT_REPORT_BYTES)?;
        Ok(attempt)
    }
    pub fn grow_memory(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<()> {
        self.check()?;
        if maximum.is_some_and(|m| desired > m) {
            return Err(Error::budget(MeterAxis::LinearMemory));
        }
        self.meter.charge(
            MeterAxis::LinearMemory,
            desired.saturating_sub(current) as u64,
        )
    }
    pub fn grow_table(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<()> {
        if desired > 4096 || maximum.is_some_and(|m| desired > m) {
            return Err(Error::budget(MeterAxis::HostAllocation));
        }
        self.meter.charge(
            MeterAxis::HostAllocation,
            desired.saturating_sub(current) as u64 * 32,
        )
    }
}
fn range(ptr: i64, len: i64, total: usize) -> Result<std::ops::Range<usize>> {
    let start = usize::try_from(ptr).map_err(|_| Error::Invalid(Invalid::Abi))?;
    let len = usize::try_from(len).map_err(|_| Error::Invalid(Invalid::Abi))?;
    let end = start
        .checked_add(len)
        .filter(|end| *end <= total)
        .ok_or(Error::Invalid(Invalid::Abi))?;
    Ok(start..end)
}
