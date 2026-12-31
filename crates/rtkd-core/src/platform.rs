//! §17.5 host probes and verified inputs to the shared class table. Kernel support is diagnostic; a live launch receipt is required
//! to report X2/D1. Configuration cannot assert an attestation or an unbuilt OS construction.
use crate::{
    Error, Result,
    sandbox::{SandboxEvidence, SandboxLauncher, SandboxSupport},
};
use rtk_types::{ControllerSeparation, CustodianClass, DelegateClass, EnforcementClass, Outcome};
use serde::Serialize;
#[cfg(any(unix, windows))]
use std::path::Path;

use rtk_labels::platform;
pub use rtk_labels::platform::{
    Basis, ClassReport, ControllerLocation, CustodianConstruction, InstallType, PLATFORM_TABLE,
    Platform, PlatformRow,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unavailable {
    pub outcome: Outcome,
    pub reason: String,
}
impl Unavailable {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::CapabilityAbsent,
            reason: reason.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct HostProbe {
    pub platform: Platform,
    pub sandbox: SandboxSupport,
    pub container_detected: bool,
    pub cgroup_delegated: bool,
}
impl HostProbe {
    /// Describes an unsupported OS for UI/cross-platform matrix tests; it cannot mint a receipt.
    pub fn unsupported(platform: Platform) -> Self {
        Self {
            platform,
            sandbox: SandboxSupport {
                refusal: Some(Outcome::CapabilityAbsent),
                ..Default::default()
            },
            container_detected: false,
            cgroup_delegated: false,
        }
    }
}
pub fn probe_host(launcher: &SandboxLauncher) -> Result<HostProbe> {
    let host = HostProbe::unsupported(Platform::current());
    #[cfg(target_os = "linux")]
    let mut host = host;
    #[cfg(target_os = "linux")]
    {
        host.sandbox = launcher.probe()?;
        host.container_detected = container_detected();
        host.cgroup_delegated = probe_cgroup();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = launcher;
    Ok(host)
}
/// Whether this host shows signs of being a container, where the §17.5 container row applies
/// instead of the local-install ones.
#[cfg(target_os = "linux")]
pub(crate) fn container_detected() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::fs::read_to_string("/run/systemd/container").is_ok_and(|s| !s.trim().is_empty())
        || container_evidence(
            &std::fs::read_to_string("/proc/1/cgroup").unwrap_or_default(),
            &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
            &std::fs::read_to_string("/proc/1/comm").unwrap_or_default(),
        )
}
#[cfg(target_os = "linux")]
fn container_evidence(cgroup: &str, mountinfo: &str, pid_one: &str) -> bool {
    ["docker", "kubepods", "containerd", "cri-o", "crio", "lxc"]
        .iter()
        .any(|needle| cgroup.contains(needle))
        // cgroup v2 may expose only "0::/". Inspect the root mount, not an unrelated overlay
        // mounted by a host-side container runtime. These are conservative deployment hints.
        || mountinfo.lines().any(|line| {
            line.split_once(" - ").is_some_and(|(mount, filesystem)| {
                mount.split_whitespace().nth(4) == Some("/")
                    && matches!(filesystem.split_whitespace().next(), Some("overlay" | "virtiofs"))
            })
        })
        || !matches!(pid_one.trim(), "" | "init" | "systemd")
}
/// A jail that something else made is a container here.
#[cfg(target_os = "freebsd")]
pub(crate) fn container_detected() -> bool {
    std::process::Command::new("/sbin/sysctl")
        .args(["-n", "security.jail.jailed"])
        .env_clear()
        .output()
        .is_ok_and(|output| output.stdout.trim_ascii() != b"0")
}
/// macOS runs no containers of its own: what is one there runs Linux in a virtual machine.
#[cfg(target_os = "macos")]
pub(crate) fn container_detected() -> bool {
    false
}
/// Windows names the kind of container in the registry of every container it runs.
#[cfg(windows)]
pub(crate) fn container_detected() -> bool {
    windows_registry::LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Control")
        .and_then(|control| control.get_u32("ContainerType"))
        .is_ok()
}

#[cfg(all(test, target_os = "linux"))]
mod container_tests {
    use super::container_evidence;

    #[test]
    fn cgroup_v2_containers_do_not_need_a_marker_file() {
        let disk = "20 1 8:1 / / rw - ext4 /dev/root rw";
        assert!(!container_evidence("0::/", disk, "systemd\n"));
        assert!(!container_evidence(
            "0::/",
            &format!("{disk}\n21 20 0:1 / /var/lib/images rw - overlay overlay rw"),
            "init"
        ));
        for filesystem in ["overlay", "virtiofs"] {
            assert!(container_evidence(
                "0::/",
                &format!("20 1 0:1 / / rw - {filesystem} root rw"),
                "systemd"
            ));
        }
        for init in ["tini", "dumb-init", "rtkd", "bash"] {
            assert!(container_evidence("0::/", disk, init));
        }
        assert!(container_evidence("0::/kubepods/crio-pod", disk, "systemd"));
        assert!(!container_evidence("", "truncated -", ""));
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]
        #[test]
        fn malformed_proc_text_is_bounded_and_never_panics(text in ".{0,4096}") {
            let _ = container_evidence(&text, &text, &text);
        }
    }
}
#[cfg(target_os = "linux")]
fn probe_cgroup() -> bool {
    let Some(group) = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        })
    else {
        return false;
    };
    let group = Path::new(group.trim_start_matches('/'));
    if group
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let path = Path::new("/sys/fs/cgroup").join(group);
    // Opening the delegation files for write checks actual access (not just mode bits), without
    // writing a controller or moving any process. No cgroup state is changed by observation.
    ["cgroup.procs", "cgroup.subtree_control"]
        .iter()
        .all(|file| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(path.join(file))
                .is_ok()
        })
}

#[derive(Clone, Copy, Debug)]
pub enum AgentPlacement<'a> {
    Unmediated,
    Mediated,
    Confined(&'a SandboxEvidence),
}
#[derive(Clone, Copy, Debug)]
pub enum DelegatePlacement {
    Local,
    Member,
    RemoteGateway,
    GatewayWithParentStateAccess,
}
/// Remote declarations are supplied by the verified deployment assembler. They are explicitly
/// declared evidence; Part A cannot authenticate a remote custodian or a ceremony client.
#[derive(Debug)]
pub enum Custody<'a> {
    Local,
    VerifiedService(&'a ServiceSeparation),
    RemoteUseApi,
}
pub struct ClassContext<'a> {
    pub install: InstallType,
    pub agent: AgentPlacement<'a>,
    pub custody: Custody<'a>,
    pub controller: ControllerLocation,
    pub delegate: DelegatePlacement,
}
impl Default for ClassContext<'_> {
    fn default() -> Self {
        Self {
            install: InstallType::User,
            agent: AgentPlacement::Mediated,
            custody: Custody::Local,
            controller: ControllerLocation::Reachable,
            delegate: DelegatePlacement::Local,
        }
    }
}
#[derive(Debug)]
pub struct ServiceSeparation {
    _private: (),
}
impl ServiceSeparation {
    /// The service's authenticated peer UID and private key-store directory must belong to a
    /// dedicated rtk-custodian account, distinct from the endpoint and root (§17.5, the system
    /// rows of Linux and macOS). No key values are opened, read, or serialized.
    #[cfg(unix)]
    pub fn observe(peer: &rtk_ipc::AuthenticatedStream, key_store: &Path) -> Result<Self> {
        Self::observe_account(peer, key_store, "rtk-custodian")
    }
    #[cfg(unix)]
    pub(crate) fn observe_account(
        peer: &rtk_ipc::AuthenticatedStream,
        key_store: &Path,
        account: &str,
    ) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let uid = peer.peer_credentials().uid;
        let own = nix::unistd::geteuid().as_raw();
        let custodian = nix::unistd::User::from_name(account)
            .map_err(|_| Error::absent("dedicated custodian account lookup"))?;
        let md = std::fs::symlink_metadata(key_store)?;
        if !key_store.is_absolute()
            || !md.is_dir()
            || md.file_type().is_symlink()
            || md.uid() != uid
            || md.mode() & 0o077 != 0
            || own == 0
            || uid == 0
            || uid == own
            || custodian.is_none_or(|user| user.uid.as_raw() != uid)
        {
            return Err(Error::absent(
                "separate service identity and private key store",
            ));
        }
        Ok(Self { _private: () })
    }
    /// The service's authenticated peer must be `custodian`, an account that is neither this one's nor
    /// root's, in a process namespace this one cannot see into (§17.5, the container row). That no
    /// volume is shared is part of what its statement has to be accepted for.
    #[cfg(target_os = "linux")]
    pub(crate) fn observe_container(
        peer: &rtk_ipc::AuthenticatedStream,
        custodian: u32,
    ) -> Result<Self> {
        let own = nix::unistd::geteuid().as_raw();
        let uid = peer.peer_credentials().uid;
        if own == 0 || uid == 0 || uid == own || uid != custodian {
            return Err(Error::absent("the custodian does not run as its own user"));
        }
        if !crate::service::container::hidden(&peer.peer_credentials()) {
            return Err(Error::absent(
                "the custodian's container shares its processes with this one",
            ));
        }
        Ok(Self { _private: () })
    }
    /// The service's authenticated peer must be another account than this one and than the
    /// administrators, and the only one its key-store directory lets in (§17.5, the system row of
    /// Windows). No key values are opened, read, or serialized.
    #[cfg(windows)]
    pub fn observe(peer: &rtk_ipc::AuthenticatedStream, key_store: &Path) -> Result<Self> {
        let account = peer.peer_credentials().uid;
        if [rtk_ipc::current_user_id(), rtk_ipc::ADMINISTRATORS].contains(&account) {
            return Err(Error::absent(
                "separate service identity and private key store",
            ));
        }
        crate::service::windows_acl::check_private(key_store, &rtk_ipc::account_sid(account)?)?;
        Ok(Self { _private: () })
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct PlatformReport {
    pub platform: Platform,
    pub install: InstallType,
    pub tier_one: bool,
    /// The live custody or confinement construction, or `none` when neither exists.
    pub construction_id: &'static str,
    pub sc: ClassReport<CustodianClass>,
    pub x: ClassReport<EnforcementClass>,
    /// Explicit outside-the-gate paths for unconfined declarations (§12.6).
    pub unmediated_paths: &'static [&'static str],
    pub cc: ClassReport<ControllerSeparation>,
    pub delegate: ClassReport<DelegateClass>,
    pub sc2_unavailable: Option<Unavailable>,
    pub x2_unavailable: Option<Unavailable>,
    pub cc2_unavailable: Option<Unavailable>,
    pub d1_unavailable: Option<Unavailable>,
    pub s2_guidance: Option<&'static str>,
}
impl PlatformReport {
    pub fn require_x2(&self) -> Result<()> {
        if self.x.class == EnforcementClass::X2 {
            Ok(())
        } else {
            Err(Error::absent("X2 launch construction"))
        }
    }
    pub fn require_s2(&self) -> Result<()> {
        if self.sc.class == CustodianClass::Sc3 || self.x.class == EnforcementClass::X0 {
            Err(Error::refused(
                Outcome::UnsupportedForRecipient,
                "S2 requires SC-1/SC-2 and mediated or confined execution",
            ))
        } else {
            Ok(())
        }
    }
}
/// What a delegate of this class is separated from, and what it is not (§12.5).
pub fn delegate_isolation(class: DelegateClass) -> &'static str {
    macro_rules! local {
        ($boundary:literal) => {
            concat!(
                $boundary,
                " Parent compromise exposes all parent content and every D1 and D2 delegate's scoped content. With SC-3 it also exposes every secret value. A handle grants policy-approved uses through the parent's gate and custodian. A contained use lets the delegate extract the value."
            )
        };
    }
    match class {
        DelegateClass::D1 => {
            local!("Scoped plaintext only. Signatures prove attribution, not confidentiality.")
        }
        DelegateClass::D2 => {
            local!("Unrestricted access to parent state. Signatures provide attribution only.")
        }
        DelegateClass::D3 => "own device and MLS leaf",
        DelegateClass::Gd => rtk_labels::catalog::GATEWAY_ISOLATION,
    }
}
/// What a daemon publishes of itself (§12.6): its agents reach Ratatoskr through its gate and
/// everything else around it. A tool `rtk run` confines earns X2 for its own use only, so the
/// device never claims it.
pub fn device_classes(device: rtk_types::DeviceId) -> rtk_identity::DeviceClasses {
    let report = classify(
        &HostProbe::unsupported(Platform::current()),
        ClassContext::default(),
    );
    rtk_identity::DeviceClasses {
        device,
        enforcement: report.x.class,
        unmediated_paths: report
            .unmediated_paths
            .iter()
            .map(|path| (*path).to_owned())
            .collect(),
        // As its card says: the endpoint is this process, which wakes itself.
        wake_tier: rtk_types::WakeTier::A,
    }
}
/// `report` as the local API states it, with what S2 it leaves unavailable, and veiled use when
/// the custodian has no T-CELL (§7.11).
#[cfg(any(unix, windows))]
pub fn class_report(
    report: &PlatformReport,
    veiled_unavailable: bool,
) -> Result<rtk_api::dto::ClassReport> {
    let s2: &[&str] = if report.require_s2().is_err() {
        &["secret.s2.bound", "secret.s2.contained"]
    } else {
        &[]
    };
    let veiled: &[&str] = if veiled_unavailable {
        &["secret.veiled"]
    } else {
        &[]
    };
    Ok(rtk_api::dto::ClassReport {
        construction_id: Some(report.construction_id.to_owned()),
        enforcement: report.x.class,
        custodian: report.sc.class,
        controller: report.cc.class,
        delegate: report.delegate.class,
        basis: rtk_api::dto::ClassBasis::Declared,
        s2_guidance: report.s2_guidance.map(str::to_owned),
        x2_unavailable: report.x2_unavailable.as_ref().map(|why| why.reason.clone()),
        unavailable: s2
            .iter()
            .chain(veiled)
            .map(|id| {
                id.parse()
                    .map_err(|_| Error::malformed("unavailable capability"))
            })
            .collect::<Result<_>>()?,
    })
}
fn reported<T>(class: T, label: &'static str, construction_id: &'static str) -> ClassReport<T> {
    ClassReport {
        class,
        basis: Basis::Declared,
        label,
        construction_id,
    }
}
pub fn classify(host: &HostProbe, context: ClassContext<'_>) -> PlatformReport {
    let install = if host.container_detected {
        InstallType::Container
    } else {
        context.install
    };
    let platform::Placement {
        sc,
        x,
        cc,
        local_isolation: isolated,
        row,
    } = platform::classify(
        host.platform,
        install,
        match context.custody {
            Custody::RemoteUseApi => CustodianClass::Sc1,
            Custody::VerifiedService(_) => CustodianClass::Sc2,
            Custody::Local => CustodianClass::Sc3,
        },
        match context.agent {
            AgentPlacement::Confined(_) => EnforcementClass::X2,
            AgentPlacement::Mediated => EnforcementClass::X1,
            AgentPlacement::Unmediated => EnforcementClass::X0,
        },
        match context.controller {
            ControllerLocation::SeparateDeviceOrService => ControllerSeparation::Cc1,
            ControllerLocation::Reachable => ControllerSeparation::Cc3,
        },
    );
    let confined = x.class == EnforcementClass::X2;
    let delegate = match context.delegate {
        DelegatePlacement::Member => (DelegateClass::D3, "member-endpoint"),
        DelegatePlacement::RemoteGateway => (DelegateClass::Gd, "remote-scoped-gateway"),
        DelegatePlacement::Local if confined => (DelegateClass::D1, x.construction_id),
        _ => (DelegateClass::D2, "none"),
    };
    let delegate = reported(delegate.0, delegate_isolation(delegate.0), delegate.1);
    let x2_reason: String = match (row.and_then(|row| row.sandbox), &host.sandbox.failed_layer) {
        (Some(platform::LINUX_CONFINEMENT), Some(layer)) => {
            format!("Linux sandbox construction failed at {layer}")
        }
        (Some(platform::LINUX_CONFINEMENT), None) => {
            "no completed Linux sandbox launch for this agent".into()
        }
        (Some(platform::FREEBSD_JAIL), Some(layer)) => format!("no jail for agents: {layer}"),
        (Some(platform::FREEBSD_JAIL), None) => {
            "no completed launch of this agent in a jail".into()
        }
        (Some(_), Some(layer)) => format!("no virtual machine for agents: {layer}"),
        (Some(_), None) => "no completed launch of this agent in a virtual machine".into(),
        (None, _) => match host.platform {
            Platform::Windows if install == InstallType::User => {
                "Windows user installs cannot confine agents"
            }
            Platform::FreeBsd => {
                "FreeBSD confines agents only in a system install, whose launcher makes the jails"
            }
            _ => "agent confinement is not built for this platform",
        }
        .into(),
    };
    let sc2_reason: String = match (host.platform, install) {
        (_, InstallType::Container) => {
            "no separate-container custodian was found: its container, its account and the volume of its keys must be its own".into()
        }
        (Platform::Linux, InstallType::User) => x2_reason.clone(),
        (Platform::Linux | Platform::MacOs | Platform::FreeBsd, InstallType::System) => {
            "dedicated rtk-custodian peer and private key store not established".into()
        }
        (Platform::MacOs, InstallType::User) => {
            "macOS user installs cannot separate custody from same-user agents".into()
        }
        (Platform::Windows, InstallType::User) => {
            "Windows user installs cannot separate custody from same-user agents".into()
        }
        (Platform::Windows, _) => {
            "the custodian's virtual service account and private key store not established".into()
        }
        (Platform::FreeBsd, _) => {
            "FreeBSD user installs cannot separate custody from same-user agents".into()
        }
        _ => "local custodian separation is not built for this platform".into(),
    };
    let s2_guidance = (install == InstallType::User
        && (matches!(host.platform, Platform::MacOs | Platform::Windows | Platform::FreeBsd)
            || host.platform == Platform::Linux && host.sandbox.failed_layer.is_none())
        && sc.class == CustodianClass::Sc3)
        .then_some(match host.platform {
            Platform::Linux => "Agents that Ratatoskr confines use S2 secrets here at SC-2. Every other program of your account can reach your keys, so S2 is refused to it, and to what the daemon does by itself. Start the agent confined, or use a system install, which an administrator makes with rtk install --system, or a remote custodian (SC-1), set up on another machine with `rtkd remote-custodian`.",
            Platform::MacOs => "The programs of your account can reach your keys. S2 needs a system install, which an administrator makes with rtk install --system, or a remote custodian (SC-1), set up on another machine with `rtkd remote-custodian`.",
            Platform::Windows => "The programs of your account can reach your keys. S2 needs a system install for an account that does not administer this computer, which an administrator makes with rtk install --system, or a remote custodian (SC-1), set up on another machine with `rtkd remote-custodian`.",
            _ => "The programs of your account can reach your keys. S2 needs a system install, which an administrator makes with rtk install --system, or a remote custodian (SC-1), set up on another machine with `rtkd remote-custodian`.",
        });
    PlatformReport {
        platform: host.platform,
        install,
        tier_one: row.is_some_and(|r| r.tier_one),
        construction_id: if confined {
            x.construction_id
        } else {
            sc.construction_id
        },
        sc,
        unmediated_paths: if x.class == EnforcementClass::X2 {
            &[]
        } else {
            &[
                "network outside the gate",
                "filesystem outside the gate",
                "process execution outside the gate",
                "credentials outside the gate",
            ]
        },
        x,
        cc,
        delegate,
        sc2_unavailable: (!isolated).then(|| Unavailable::new(sc2_reason)),
        x2_unavailable: (!confined).then(|| Unavailable::new(x2_reason.clone())),
        cc2_unavailable: Some(Unavailable::new(
            "same-host protected ceremony client not built",
        )),
        d1_unavailable: (!confined).then(|| Unavailable::new(x2_reason)),
        s2_guidance,
    }
}
