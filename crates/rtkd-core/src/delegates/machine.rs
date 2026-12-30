//! D1 where agents run in a machine without a network (PRD §12.5, §17.5): on macOS and Windows a
//! virtual machine, on FreeBSD a jail. The delegate's connections arrive as streams of that
//! machine, and the daemon serves the local API on them for this delegate alone. The daemon's
//! files, sockets and memory are not in there.
use super::*;
use crate::{
    platform::{AgentPlacement, ClassContext, HostProbe, InstallType, Platform, classify},
    sandbox::{
        SandboxRequest,
        machine::{Machine, Runtime, WORKSPACE},
    },
};
use rtk_api::dto::DelegateProgram;
use rtk_types::DelegateClass;
use tokio::io::AsyncWriteExt;

const PROGRAMS: &str = if cfg!(target_os = "freebsd") {
    "/opt/ratatoskr:/usr/local/bin:/usr/bin:/bin"
} else {
    "/usr/local/bin:/usr/bin:/bin"
};

/// A machine in which the program waits until it is given its credential.
pub(super) struct Cell {
    machine: Machine,
    class: DelegateClass,
    workspace: bool,
}
impl Cell {
    pub fn class(&self) -> DelegateClass {
        self.class
    }
    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.machine.address())
    }
}

pub(super) async fn confine(
    program: DelegateProgram,
    parent: &DispatchContext,
) -> std::result::Result<Cell, Unavailable> {
    let (name, args) = program
        .command
        .split_first()
        .ok_or_else(|| Error::malformed("delegate program"))?;
    let mut request = SandboxRequest::new(name);
    request.args = args.to_vec();
    if let Some(workspace) = program.workspace {
        let workspace = Path::new(&workspace);
        if !workspace.is_absolute() {
            return Err(Error::malformed("delegate workspace").into());
        }
        let workspace = workspace.canonicalize().map_err(Error::from)?;
        parent.delegates.check_workspace(&workspace)?;
        request.workspace = Some(workspace);
    }
    let workspace = request.workspace.is_some();
    let absent = |error: Error| match error.outcome() {
        Outcome::CapabilityAbsent => {
            Unavailable::Isolation(error.reason().unwrap_or("no machine for it").to_owned())
        }
        _ => Unavailable::Refused(error),
    };
    let runtime = Runtime::of_daemon().map_err(absent)?;
    let mut machine = runtime.launch(request).await.map_err(absent)?;
    let report = classify(
        &HostProbe::unsupported(Platform::current()),
        ClassContext {
            install: if runtime.is_service() {
                InstallType::System
            } else {
                InstallType::User
            },
            agent: AgentPlacement::Confined(machine.evidence()),
            ..Default::default()
        },
    );
    if report.delegate.class != DelegateClass::D1 {
        machine.terminate().await;
        return Err(Unavailable::Isolation(
            report
                .d1_unavailable
                .map_or_else(String::new, |unavailable| unavailable.reason),
        ));
    }
    Ok(Cell {
        machine,
        class: report.delegate.class,
        workspace,
    })
}

impl Running for Machine {
    fn ended(&mut self) -> Result<Option<Option<i32>>> {
        Ok(self.try_wait()?.map(|ended| ended.code))
    }
    async fn stop(mut self) -> Result<()> {
        self.terminate().await;
        Ok(())
    }
}

impl Delegates {
    /// Let the program run: serve its connections, give it its credential, and stay with it until
    /// it has ended.
    pub(super) async fn start(
        &self,
        live: Arc<Live>,
        cell: Cell,
        credential: DelegateCredential,
    ) -> Result<()> {
        let mut machine = cell.machine;
        let connections = machine
            .connections()
            .ok_or_else(|| Error::malformed("machine started twice"))?;
        self.admit(&live, DoorConnections::Machine(connections))?;
        let home = cell.workspace.then_some(WORKSPACE);
        let mut gate = machine
            .release(&bootstrap(PROGRAMS, home, &credential)?)
            .await?;
        // The program's input ends here. What it prints still comes back.
        gate.shutdown().await?;
        self.attend(live, gate, machine);
        Ok(())
    }
}
