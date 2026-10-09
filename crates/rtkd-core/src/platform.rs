//! The sole §17.5 class table. Kernel support is diagnostic; a live launch receipt is required
//! to report X2/D1. Configuration cannot assert an attestation or an unbuilt OS construction.
use crate::{
    Error, Result,
    sandbox::{SandboxEvidence, SandboxLauncher, SandboxSupport},
};
use rtk_types::{ControllerSeparation, CustodianClass, DelegateClass, EnforcementClass, Outcome};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Linux,
    MacOs,
    Windows,
    FreeBsd,
    Other,
}
impl Platform {
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "freebsd") {
            Self::FreeBsd
        } else {
            Self::Other
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallType {
    #[default]
    User,
    System,
    Container,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Basis {
    Declared,
}

/// A kernel-observed class is still `declared`, not vendor-root-attested (F2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClassReport<T> {
    pub class: T,
    pub basis: Basis,
    pub label: &'static str,
    pub construction_id: &'static str,
}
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum CustodianConstruction {
    LinuxIdentity,
    LinuxConfinement,
    Absent,
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct PlatformRow {
    pub platform: Platform,
    pub install: InstallType,
    pub tier_one: bool,
    pub custodian: CustodianConstruction,
    pub sandbox_built: bool,
}
/// This table describes constructions actually shipped by this build, not hypothetical VMs,
/// jails or sibling containers. Remote use-API custody is orthogonal to these local rows.
pub const PLATFORM_TABLE: &[PlatformRow] = &[
    PlatformRow {
        platform: Platform::Linux,
        install: InstallType::User,
        tier_one: true,
        custodian: CustodianConstruction::LinuxConfinement,
        sandbox_built: true,
    },
    PlatformRow {
        platform: Platform::Linux,
        install: InstallType::System,
        tier_one: true,
        custodian: CustodianConstruction::LinuxIdentity,
        sandbox_built: true,
    },
    PlatformRow {
        platform: Platform::Linux,
        install: InstallType::Container,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox_built: true,
    },
    PlatformRow {
        platform: Platform::MacOs,
        install: InstallType::User,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::MacOs,
        install: InstallType::System,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::MacOs,
        install: InstallType::Container,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::Windows,
        install: InstallType::User,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::Windows,
        install: InstallType::System,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::Windows,
        install: InstallType::Container,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::FreeBsd,
        install: InstallType::User,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::FreeBsd,
        install: InstallType::System,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::FreeBsd,
        install: InstallType::Container,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::Other,
        install: InstallType::User,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::Other,
        install: InstallType::System,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
    PlatformRow {
        platform: Platform::Other,
        install: InstallType::Container,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox_built: false,
    },
];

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
        host.container_detected = Path::new("/.dockerenv").exists()
            || Path::new("/run/.containerenv").exists()
            || std::fs::read_to_string("/run/systemd/container")
                .is_ok_and(|s| !s.trim().is_empty())
            || container_evidence(
                &std::fs::read_to_string("/proc/1/cgroup").unwrap_or_default(),
                &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
                &std::fs::read_to_string("/proc/1/comm").unwrap_or_default(),
            );
        host.cgroup_delegated = probe_cgroup();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = launcher;
    Ok(host)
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
pub enum ControllerLocation {
    Reachable,
    SeparateDeviceOrService,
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
    /// dedicated rtk-custodian account, distinct from the endpoint and root (§17.5 Linux system
    /// row). No key values are opened, read, or serialized.
    #[cfg(unix)]
    pub fn observe(peer: &rtk_ipc::AuthenticatedUnixStream, key_store: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let uid = peer.peer_credentials().uid;
        let own = nix::unistd::geteuid().as_raw();
        let custodian = nix::unistd::User::from_name("rtk-custodian")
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
    let row = PLATFORM_TABLE
        .iter()
        .find(|r| r.platform == host.platform && r.install == install);
    let confined = row.is_some_and(|r| r.sandbox_built)
        && matches!(context.agent, AgentPlacement::Confined(_));
    let isolated = match row.map(|r| r.custodian) {
        Some(CustodianConstruction::LinuxConfinement) => confined,
        Some(CustodianConstruction::LinuxIdentity) => {
            matches!(context.custody, Custody::VerifiedService(_))
        }
        _ => false,
    };
    let sc = if matches!(context.custody, Custody::RemoteUseApi) {
        reported(
            CustodianClass::Sc1,
            "remote custodian; use API only",
            "remote-use-api",
        )
    } else if isolated {
        reported(
            CustodianClass::Sc2,
            "same-host custody; conditional on isolation",
            if install == InstallType::System {
                "linux-system-service-identity"
            } else {
                "linux-userns-landlock-seccomp"
            },
        )
    } else {
        reported(CustodianClass::Sc3, "secret custody: none", "none")
    };
    let x = if confined {
        reported(
            EnforcementClass::X2,
            "enforced-conditional on confinement",
            "linux-userns-landlock-seccomp",
        )
    } else if matches!(context.agent, AgentPlacement::Unmediated) {
        reported(EnforcementClass::X0, "advisory, no bound", "none")
    } else {
        reported(
            EnforcementClass::X1,
            "mediated paths only; other paths are unmediated",
            "local-api-gate",
        )
    };
    let cc = match context.controller {
        ControllerLocation::SeparateDeviceOrService => reported(
            ControllerSeparation::Cc1,
            "separate device or service; declared",
            "separate-controller-device-or-service",
        ),
        _ => reported(
            ControllerSeparation::Cc3,
            "controller separation: none",
            "none",
        ),
    };
    let delegate = match context.delegate {
        DelegatePlacement::Member => reported(
            DelegateClass::D3,
            "own device and MLS leaf",
            "member-endpoint",
        ),
        DelegatePlacement::RemoteGateway => reported(
            DelegateClass::Gd,
            "remote scoped gateway delegate; gateway compromise exposes all delegate content",
            "remote-scoped-gateway",
        ),
        DelegatePlacement::Local if confined => reported(
            DelegateClass::D1,
            "scoped-plaintext delegate; parent compromise exposes parent and delegate content",
            "linux-userns-landlock-seccomp",
        ),
        _ => reported(
            DelegateClass::D2,
            "parent-state delegate; attribution only, no confidentiality separation",
            "none",
        ),
    };
    let x2_reason = if row.is_some_and(|row| row.sandbox_built) {
        match &host.sandbox.failed_layer {
            Some(layer) => format!("Linux sandbox construction failed at {layer}"),
            None => "no completed Linux sandbox launch for this agent".into(),
        }
    } else {
        match host.platform {
            Platform::MacOs => "macOS Virtualization framework agent VM is not built",
            Platform::Windows => "Windows Hyper-V/WSL2 agent confinement is not built",
            Platform::FreeBsd => {
                "FreeBSD jail/VNET agent confinement is not built (next-tier platform)"
            }
            _ => "agent confinement is not built for this platform",
        }
        .into()
    };
    let sc2_reason: String = match (host.platform, install) {
        (_, InstallType::Container) => "separate-container custodian construction is not built".into(),
        (Platform::Linux, InstallType::User) => x2_reason.clone(),
        (Platform::Linux, InstallType::System) => "dedicated rtk-custodian peer and private key store not established; system installation is gated in this build".into(),
        (Platform::MacOs, InstallType::User) => "macOS user installs cannot separate custody from same-user agents".into(),
        (Platform::Windows, InstallType::User) => "Windows user installs cannot separate custody from same-user agents".into(),
        (Platform::MacOs, _) => "macOS dedicated launchd custodian construction is not built".into(),
        (Platform::Windows, _) => "Windows virtual service account custodian construction is not built".into(),
        (Platform::FreeBsd, _) => "FreeBSD dedicated-user/Capsicum custodian construction is not built (next-tier platform)".into(),
        _ => "local custodian separation is not built for this platform".into(),
    };
    let s2_guidance = (install == InstallType::User
        && matches!(host.platform, Platform::MacOs | Platform::Windows | Platform::FreeBsd)
        && sc.class == CustodianClass::Sc3)
        .then_some("rtk install --system (when supported) or a remote custodian (SC-1) provides S2. System installation is unavailable in this build; use a remote custodian through its use API.");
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
