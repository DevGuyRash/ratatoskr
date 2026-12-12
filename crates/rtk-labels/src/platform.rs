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

pub fn unconfined(platform: Platform, install: InstallType) -> Unconfined {
    Unconfined {
        row: PLATFORM_TABLE
            .iter()
            .find(|r| r.platform == platform && r.install == install),
        sc: reported(CustodianClass::Sc3, "secret custody: none", "none"),
        x: reported(
            EnforcementClass::X1,
            "mediated paths only; other paths are unmediated",
            "local-api-gate",
        ),
        cc: reported(
            ControllerSeparation::Cc3,
            "controller separation: none",
            "none",
        ),
    }
}
