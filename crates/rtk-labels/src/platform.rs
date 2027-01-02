//! §17.5 platform constructions and declared endpoint classes. The daemon verifies
//! launch and service evidence before supplying the facts. These labels grant no rights.
use rtk_types::{ControllerSeparation, CustodianClass, EnforcementClass};
use serde::{Deserialize, Serialize};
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum CustodianConstruction {
    /// A dedicated system user under systemd.
    LinuxIdentity,
    /// A dedicated role user under launchd.
    MacOsIdentity,
    /// A dedicated role user under rc.d.
    FreeBsdIdentity,
    /// A virtual service account of its own under the Windows service manager.
    WindowsServiceAccount,
    LinuxConfinement,
    /// A container of its own, apart from the endpoint's.
    LinuxContainer,
    Absent,
}
/// The construction of [`CustodianConstruction::LinuxIdentity`], as reports and the release
/// signers' records name it.
pub const LINUX_SERVICE_IDENTITY: &str = "linux-system-service-identity";
/// The same for [`CustodianConstruction::MacOsIdentity`].
pub const MACOS_SERVICE_IDENTITY: &str = "macos-system-service-identity";
/// The same for [`CustodianConstruction::FreeBsdIdentity`].
pub const FREEBSD_SERVICE_IDENTITY: &str = "freebsd-system-service-identity";
/// The same for [`CustodianConstruction::WindowsServiceAccount`].
pub const WINDOWS_SERVICE_ACCOUNT: &str = "windows-virtual-service-account";

/// The same for [`CustodianConstruction::LinuxContainer`].
pub const LINUX_CONTAINER: &str = "linux-separate-container";

/// Namespaces, Landlock and a system-call filter on Linux.
pub const LINUX_CONFINEMENT: &str = "linux-userns-landlock-seccomp";
/// A Linux virtual machine under Apple's Virtualization framework, without a network.
pub const MACOS_MACHINE: &str = "macos-virtualization-linux-vm";
/// The same in the virtual machine of WSL containers.
pub const WINDOWS_MACHINE: &str = "windows-wsl-linux-vm";
/// A FreeBSD jail with a network stack of its own that has no interface to the host's.
pub const FREEBSD_JAIL: &str = "freebsd-vnet-jail";

#[derive(Clone, Copy, Debug, Serialize)]
pub struct PlatformRow {
    pub platform: Platform,
    pub install: InstallType,
    pub tier_one: bool,
    pub custodian: CustodianConstruction,
    /// The confinement this build has for agents there (X2), as reports name it.
    pub sandbox: Option<&'static str>,
    /// The platform's own system services. Never an agent execution class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_confinement: Option<&'static str>,
    /// Whether such an installation can keep a person's account out of their agents' reach, so that
    /// the touch of a security key there counts as CC-2 (§25 B3). Elsewhere it never does.
    pub person_apart: bool,
}
/// This table describes constructions actually shipped by this build, not hypothetical VMs or jails.
/// In the container row `sandbox` is what the launcher nests there; an agent that the service has
/// started in a container of its own is confined by that container (`rtkd_core::agent::starter`). Remote use-API custody is orthogonal to these local rows.
pub const PLATFORM_TABLE: &[PlatformRow] = &[
    PlatformRow {
        platform: Platform::Linux,
        install: InstallType::User,
        tier_one: true,
        custodian: CustodianConstruction::LinuxConfinement,
        sandbox: Some(LINUX_CONFINEMENT),
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::Linux,
        install: InstallType::System,
        tier_one: true,
        custodian: CustodianConstruction::LinuxIdentity,
        sandbox: Some(LINUX_CONFINEMENT),
        service_confinement: None,
        person_apart: true,
    },
    PlatformRow {
        platform: Platform::Linux,
        install: InstallType::Container,
        tier_one: true,
        custodian: CustodianConstruction::LinuxContainer,
        sandbox: Some(LINUX_CONFINEMENT),
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::MacOs,
        install: InstallType::User,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox: Some(MACOS_MACHINE),
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::MacOs,
        install: InstallType::System,
        tier_one: true,
        custodian: CustodianConstruction::MacOsIdentity,
        sandbox: Some(MACOS_MACHINE),
        service_confinement: Some("App Sandbox (signed service roles)"),
        person_apart: true,
    },
    PlatformRow {
        platform: Platform::MacOs,
        install: InstallType::Container,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::Windows,
        install: InstallType::User,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::Windows,
        install: InstallType::System,
        tier_one: true,
        custodian: CustodianConstruction::WindowsServiceAccount,
        sandbox: Some(WINDOWS_MACHINE),
        service_confinement: Some("AppContainer and restricted service SID (service roles)"),
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::Windows,
        install: InstallType::Container,
        tier_one: true,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::FreeBsd,
        install: InstallType::User,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::FreeBsd,
        install: InstallType::System,
        tier_one: false,
        custodian: CustodianConstruction::FreeBsdIdentity,
        sandbox: Some(FREEBSD_JAIL),
        service_confinement: Some(
            "Capsicum capability mode (custodians), jail (endpoint, bridges, gateway)",
        ),
        person_apart: true,
    },
    PlatformRow {
        platform: Platform::FreeBsd,
        install: InstallType::Container,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::Other,
        install: InstallType::User,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::Other,
        install: InstallType::System,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
    PlatformRow {
        platform: Platform::Other,
        install: InstallType::Container,
        tier_one: false,
        custodian: CustodianConstruction::Absent,
        sandbox: None,
        service_confinement: None,
        person_apart: false,
    },
];

#[derive(Clone, Copy, Debug)]
pub enum ControllerLocation {
    Reachable,
    SeparateDeviceOrService,
}
fn reported<T>(class: T, label: &'static str, construction_id: &'static str) -> ClassReport<T> {
    ClassReport {
        class,
        basis: Basis::Declared,
        label,
        construction_id,
    }
}

/// Baseline for a mediated, same-user agent. Only the daemon, on receipt of
/// verified placement evidence, can upgrade a confinement or custody class.
pub struct Unconfined {
    pub row: Option<&'static PlatformRow>,
    pub sc: ClassReport<CustodianClass>,
    pub x: ClassReport<EnforcementClass>,
    pub cc: ClassReport<ControllerSeparation>,
}

/// PRD §12.6. A hook does not confer confinement on the rest of an agent.
pub const X1_SCOPE: &str = "Enforcement covers mediated paths only. Secrets are used only on those paths. A hook can gate specific tools, leaving other tools and the declared unmediated paths outside its control.";

const NO_CUSTODY: &str = "secret custody: none";

/// PRD §7.11: what a member's card says of a custodian whose keys its own agent can read.
pub fn custody_warning(class: CustodianClass) -> Option<&'static str> {
    (class == CustodianClass::Sc3).then_some(NO_CUSTODY)
}

pub fn unconfined(platform: Platform, install: InstallType) -> Unconfined {
    Unconfined {
        row: PLATFORM_TABLE
            .iter()
            .find(|r| r.platform == platform && r.install == install),
        sc: reported(CustodianClass::Sc3, NO_CUSTODY, "none"),
        x: reported(EnforcementClass::X1, X1_SCOPE, "local-api-gate"),
        cc: reported(
            ControllerSeparation::Cc3,
            "controller separation: none",
            "none",
        ),
    }
}

/// §17.5. Labels for a placement, never proof of the underlying construction.
/// Only the daemon can supply live service or confinement receipts.
pub struct Placement {
    pub sc: ClassReport<CustodianClass>,
    pub x: ClassReport<EnforcementClass>,
    pub cc: ClassReport<ControllerSeparation>,
    pub local_isolation: bool,
    pub row: Option<&'static PlatformRow>,
}

/// Inputs denote the strongest construction observed by the caller. A platform
/// that lacks it must still reduce the corresponding label. Outside simulated
/// rehearsals the caller must hold the live service or confinement receipt for
/// SC-2 or X2. These declared labels cannot substitute for those receipts.
pub fn classify(
    platform: Platform,
    install: InstallType,
    custody: CustodianClass,
    agent: EnforcementClass,
    controller: ControllerSeparation,
) -> Placement {
    let baseline = unconfined(platform, install);
    let row = baseline.row;
    let confinement = row
        .and_then(|row| row.sandbox)
        .filter(|_| agent == EnforcementClass::X2);
    let (isolated, construction) = match row.map(|r| r.custodian) {
        Some(CustodianConstruction::LinuxConfinement) => (confinement.is_some(), LINUX_CONFINEMENT),
        Some(CustodianConstruction::LinuxIdentity) => {
            (custody == CustodianClass::Sc2, LINUX_SERVICE_IDENTITY)
        }
        Some(CustodianConstruction::LinuxContainer) => {
            (custody == CustodianClass::Sc2, LINUX_CONTAINER)
        }
        Some(CustodianConstruction::MacOsIdentity) => {
            (custody == CustodianClass::Sc2, MACOS_SERVICE_IDENTITY)
        }
        Some(CustodianConstruction::FreeBsdIdentity) => {
            (custody == CustodianClass::Sc2, FREEBSD_SERVICE_IDENTITY)
        }
        Some(CustodianConstruction::WindowsServiceAccount) => {
            (custody == CustodianClass::Sc2, WINDOWS_SERVICE_ACCOUNT)
        }
        _ => (false, "none"),
    };
    let sc = if custody == CustodianClass::Sc1 {
        reported(
            CustodianClass::Sc1,
            "remote custodian; use API only",
            "remote-use-api",
        )
    } else if isolated {
        reported(
            CustodianClass::Sc2,
            "same-host custody; conditional on isolation",
            construction,
        )
    } else {
        baseline.sc
    };
    let x = if let Some(construction) = confinement {
        reported(
            EnforcementClass::X2,
            "enforced-conditional on confinement",
            construction,
        )
    } else if agent == EnforcementClass::X0 {
        reported(EnforcementClass::X0, "advisory, no bound", "none")
    } else {
        baseline.x
    };
    let cc = match controller {
        ControllerSeparation::Cc1 => reported(
            ControllerSeparation::Cc1,
            "separate device or service; declared",
            "separate-controller-device-or-service",
        ),
        _ => baseline.cc,
    };
    Placement {
        sc,
        x,
        cc,
        local_isolation: isolated,
        row,
    }
}
