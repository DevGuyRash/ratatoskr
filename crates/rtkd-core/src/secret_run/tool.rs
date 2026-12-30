//! The confined tool of one run, on each system: started, given its session, and ended.
//!
//! On Linux this process holds the sandbox and hands the custodian its listener and its output.
//! Elsewhere the custodian holds the machine, since no descriptor of one can be handed over: the
//! tool's output reaches this process only scrubbed in both.
use super::*;
use crate::{
    Error,
    custody::CustodianPeer,
    platform::{AgentPlacement, ClassContext, PlatformReport, classify},
    sandbox::{SandboxEvidence, SandboxRequest, ToolBootstrap},
    secret_proxy::{ProxyConnection, ProxyRequest},
};

/// Where a tool's programs are looked for.
pub(super) const PROGRAMS: &str = if cfg!(target_os = "linux") {
    "/usr/bin:/bin"
} else {
    "/usr/local/bin:/usr/bin:/bin"
};

#[cfg(target_os = "linux")]
pub(super) use linux::Tool;
#[cfg(not(target_os = "linux"))]
pub(super) use machine::Tool;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::sandbox::{SandboxChild, SandboxLauncher};
    use rtk_types::HasOutcome;
    use std::{
        net::TcpListener,
        os::unix::net::UnixStream,
        path::{Path, PathBuf},
        time::Duration,
    };
    const WAIT: Duration = Duration::from_secs(30);

    pub struct Tool {
        child: SandboxChild,
        /// This process's end of the tool's input and output, until it starts.
        gate: Option<UnixStream>,
        listener: Option<TcpListener>,
    }
    impl Tool {
        /// The program `name` stands for, which the sandbox shows the tool at the same place.
        pub fn executable(name: &str) -> Result<PathBuf> {
            if Path::new(name).is_absolute() {
                return Ok(name.into());
            }
            PROGRAMS
                .split(':')
                .map(|path| Path::new(path).join(name))
                .find(|path| path.is_file())
                .ok_or_else(|| Error::refused(Outcome::NotFound, "tool executable"))
        }
        pub async fn launch(
            peer: &CustodianPeer,
            request: SandboxRequest,
        ) -> Result<(Self, PlatformReport)> {
            // E cells never run on the custodian's L-cell cores (§7.11 T-CELL).
            let launcher = SandboxLauncher::new(crate::process::program()?)
                .excluding_cores(peer.describe().await?.cell_cores);
            let (gate, child_gate) = UnixStream::pair()?;
            gate.set_read_timeout(Some(WAIT))?;
            gate.set_write_timeout(Some(WAIT))?;
            let (host, mut tool) = tokio::task::spawn_blocking(move || {
                let host = crate::platform::probe_host(&launcher)?;
                let child = launcher.launch_proxy(request, child_gate)?;
                let listener = crate::descriptor::receive(&gate)
                    .map_err(|error| Error::refused(error.outcome(), "sandbox proxy listener"))?;
                Ok::<_, Error>((
                    host,
                    Self {
                        child,
                        gate: Some(gate),
                        listener: Some(listener),
                    },
                ))
            })
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "sandbox launch task"))??;
            let report = classify(
                &host,
                ClassContext {
                    agent: AgentPlacement::Confined(tool.child.evidence()?),
                    ..Default::default()
                },
            );
            Ok((tool, report))
        }
        pub fn evidence(&mut self) -> Result<&SandboxEvidence> {
            self.child.evidence()
        }
        /// Open the tool's session with the custodian, which takes the listener and the output.
        pub async fn open(
            &mut self,
            peer: &CustodianPeer,
            request: ProxyRequest,
        ) -> Result<ProxyConnection> {
            let (Some(listener), Some(gate)) = (self.listener.take(), &self.gate) else {
                return Err(Error::malformed("tool session opened twice"));
            };
            peer.proxy(request, listener, gate.try_clone()?).await
        }
        /// Let the tool start.
        pub async fn release(
            &mut self,
            _: &ProxyConnection,
            bootstrap: &ToolBootstrap,
        ) -> Result<()> {
            let mut gate = self
                .gate
                .take()
                .ok_or_else(|| Error::malformed("tool started twice"))?;
            bootstrap.send(&mut gate)
        }
        /// How the tool ended, once its output has.
        pub fn exit(&mut self, _: Option<i32>) -> Result<Option<i32>> {
            Ok(self.child.wait()?.code())
        }
        pub fn end(mut self) -> Result<()> {
            self.child.terminate()
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod machine {
    use super::*;
    use crate::{
        platform::{Custody, HostProbe, InstallType, Platform},
        secret_proxy::MachineSession,
    };
    use std::path::PathBuf;

    pub struct Tool {
        session: Option<MachineSession>,
        evidence: SandboxEvidence,
    }
    impl Tool {
        /// The machine's own file system decides what the name stands for.
        pub fn executable(name: &str) -> Result<PathBuf> {
            Ok(name.into())
        }
        pub async fn launch(
            peer: &CustodianPeer,
            request: SandboxRequest,
        ) -> Result<(Self, PlatformReport)> {
            // Without an installed custodian the keys are this account's, and no class of
            // confinement makes up for that.
            let separation = match peer {
                CustodianPeer::Service(service) => Some(service.separation().await?),
                _ => None,
            };
            let started = match &separation {
                Some(_) => Some(peer.machine(request).await?),
                None => None,
            };
            let report = classify(
                &HostProbe::unsupported(Platform::current()),
                ClassContext {
                    install: match &separation {
                        Some(_) => InstallType::System,
                        None => InstallType::User,
                    },
                    custody: match &separation {
                        Some(separation) => Custody::VerifiedService(separation),
                        None => Custody::Local,
                    },
                    agent: match &started {
                        Some((_, evidence)) => AgentPlacement::Confined(evidence),
                        None => AgentPlacement::Mediated,
                    },
                    ..Default::default()
                },
            );
            report.require_s2()?;
            let (session, evidence) = started.ok_or_else(|| Error::absent("confined tool"))?;
            let session = Some(session);
            Ok((Self { session, evidence }, report))
        }
        #[expect(clippy::unnecessary_wraps, reason = "as on Linux")]
        pub fn evidence(&mut self) -> Result<&SandboxEvidence> {
            Ok(&self.evidence)
        }
        /// Open the tool's session with the custodian, which holds its machine.
        pub async fn open(
            &mut self,
            _: &CustodianPeer,
            request: ProxyRequest,
        ) -> Result<ProxyConnection> {
            self.session
                .take()
                .ok_or_else(|| Error::malformed("tool session opened twice"))?
                .open(&request)
                .await
        }
        /// Let the tool start.
        pub async fn release(
            &mut self,
            proxy: &ProxyConnection,
            bootstrap: &ToolBootstrap,
        ) -> Result<()> {
            proxy.release(bootstrap).await
        }
        /// How the tool ended, as the custodian saw it.
        #[expect(clippy::unnecessary_wraps, reason = "as on Linux")]
        pub fn exit(&mut self, reported: Option<i32>) -> Result<Option<i32>> {
            Ok(reported)
        }
        /// The custodian ends the machine when its connection closes.
        #[expect(clippy::unnecessary_wraps, reason = "as on Linux")]
        pub fn end(self) -> Result<()> {
            Ok(())
        }
    }
}
