//! Who may reach the files of a Windows system install (PRD §17.5), read from and written to the
//! open object, never by a second lookup of its name.
//!
//! Everything the installer makes belongs to the Administrators group and names every account that
//! may do anything with it. The person's own account must never be the owner, also when that
//! person installed it: an owner can change the list.
use crate::{Error, Result};
use rtk_crypto::private_fs::CONTAINERS;
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use windows_permissions::{
    LocalBox, SecurityDescriptor, Sid, Trustee,
    constants::{AceType, SeObjectType, SecurityInformation},
    wrappers::{ConvertSidToStringSid, GetSecurityInfo, SetSecurityInfo},
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// Every process, a service's included.
pub(super) const EVERYONE: &str = "S-1-1-0";

/// What an account may do with an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Right {
    /// Read it, and everything in it.
    Read,
    /// Read, make, change and delete everything in it.
    Change,
    /// Learn who may do what with the object itself, and nothing of what it holds.
    Inspect,
}
const READ: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
const INSPECT: u32 = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
impl Right {
    fn mask(self) -> u32 {
        match self {
            Self::Read => READ,
            Self::Change => READ | FILE_GENERIC_WRITE | DELETE,
            Self::Inspect => INSPECT,
        }
    }
}

fn denied() -> Error {
    Error::denied(
        "installed files must belong to the administrators, and only they may change them",
    )
}

fn text(sid: &Sid) -> Result<String> {
    ConvertSidToStringSid(sid)?
        .into_string()
        .map_err(|_| denied())
}

fn open(path: &Path, access: u32) -> Result<File> {
    let file = OpenOptions::new()
        .access_mode(access | READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(denied());
    }
    Ok(file)
}

fn policy(owner: Option<&str>, directory: bool, others: &[(&str, Right)]) -> String {
    let inherited = if directory { "OICI" } else { "" };
    let mut policy = owner.map(|owner| format!("O:{owner}")).unwrap_or_default();
    policy.push_str("D:P");
    for administrator in [SYSTEM, ADMINISTRATORS] {
        policy.push_str(&format!(
            "(A;{inherited};{FILE_ALL_ACCESS:#x};;;{administrator})"
        ));
    }
    for (account, right) in others {
        // What says only who may do what is said of the one object.
        let inherited = if *right == Right::Inspect {
            ""
        } else {
            inherited
        };
        policy.push_str(&format!("(A;{inherited};{:#x};;;{account})", right.mask()));
    }
    // Access requires both halves. The account entries above still decide which
    // service may write, and who may only inspect. Keep operator files out.
    let mut package = 0;
    for &(account, right) in others {
        if account == EVERYONE || account.starts_with("S-1-5-80-") {
            package |= match right {
                Right::Change => FILE_ALL_ACCESS,
                Right::Read => READ,
                Right::Inspect => 0,
            };
        }
    }
    if package != 0 {
        policy.push_str(&format!("(A;{inherited};{package:#x};;;{CONTAINERS})"));
    }
    policy
}

fn apply(file: &mut File, policy: &str) -> Result<()> {
    let policy: LocalBox<SecurityDescriptor> = policy.parse()?;
    let mut parts = SecurityInformation::Dacl | SecurityInformation::ProtectedDacl;
    if policy.owner().is_some() {
        parts |= SecurityInformation::Owner;
    }
    SetSecurityInfo(
        file,
        SeObjectType::SE_FILE_OBJECT,
        parts,
        policy.owner(),
        None,
        Some(policy.dacl().ok_or_else(denied)?),
        None,
    )?;
    Ok(())
}

/// Give the object at `path` to the administrators, with `others` allowed what is named and
/// nobody else anything.
pub(super) fn administer(path: &Path, others: &[(&str, Right)]) -> Result<()> {
    let mut file = open(path, WRITE_DAC | WRITE_OWNER)?;
    let directory = file.metadata()?.is_dir();
    apply(&mut file, &policy(Some(ADMINISTRATORS), directory, others))
}

/// Let `reader` read `file`, which this account just made, beside this account itself.
pub(super) fn hand_to(file: &mut File, reader: &str) -> Result<()> {
    let own = rtk_ipc::current_account()?;
    apply(
        file,
        &format!(
            "D:P(A;;{FILE_ALL_ACCESS:#x};;;{own})(A;;{FILE_GENERIC_READ:#x};;;{reader})(A;;FA;;;{CONTAINERS})"
        ),
    )
}

/// What everyone but the administrators may do with `file`, which has to be theirs.
fn others(file: &File) -> Result<Vec<(String, u32)>> {
    let security = GetSecurityInfo(
        file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner | SecurityInformation::Dacl,
    )?;
    let administrator = |sid: &str| [SYSTEM, ADMINISTRATORS].contains(&sid);
    if !administrator(&text(security.owner().ok_or_else(denied)?)?) {
        return Err(denied());
    }
    let list = security.dacl().ok_or_else(denied)?;
    let mut others = Vec::new();
    for place in 0..list.len() {
        let entry = list.get_ace(place).ok_or_else(denied)?;
        // The installer writes only permissions, so anything else is somebody's later change.
        if entry.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE {
            return Err(denied());
        }
        let account = text(entry.sid().ok_or_else(denied)?)?;
        if !administrator(&account) {
            others.push((account, entry.mask().bits()));
        }
    }
    Ok(others)
}

/// Refuse an object that anybody but the administrators, or `writer`, can change.
fn check(file: &File, writer: Option<&str>) -> Result<()> {
    if others(file)?.iter().any(|(account, mask)| {
        mask & !READ != 0
            && Some(account.as_str()) != writer
            && !(writer.is_some() && account == CONTAINERS)
    }) {
        return Err(denied());
    }
    Ok(())
}

/// Refuse the directory at `path` unless only the administrators, and `writer`, can change it.
pub(super) fn check_directory(path: &Path, writer: Option<&str>) -> Result<()> {
    let directory = open(path, 0)?;
    if !directory.metadata()?.is_dir() {
        return Err(denied());
    }
    check(&directory, writer)
}

/// Refuse the directory at `path` unless what it holds is closed to every account but `account`
/// and the administrators.
pub(crate) fn check_private(path: &Path, account: &str) -> Result<()> {
    let directory = open(path, 0)?;
    if !directory.metadata()?.is_dir()
        || others(&directory)?
            .iter()
            .any(|(other, mask)| other != account && other != CONTAINERS && mask & !INSPECT != 0)
    {
        return Err(Error::absent(
            "the custodian's keys are not private to its own account",
        ));
    }
    Ok(())
}

/// Open a file of the installation that only the administrators can change, in a directory that
/// only they can change.
pub(super) fn open_administered(path: &Path) -> Result<File> {
    check_directory(
        path.parent()
            .ok_or_else(|| Error::malformed("installed file path"))?,
        None,
    )?;
    let file = open(path, FILE_GENERIC_READ)?;
    if !file.metadata()?.is_file() {
        return Err(denied());
    }
    check(&file, None)?;
    Ok(file)
}

pub(super) fn read_administered(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = open_administered(path)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::malformed("installed file size"));
    }
    Ok(bytes)
}

/// Open the file at `path` that the account `owner` left for this one.
pub(super) fn open_handed(path: &Path, owner: &str) -> Result<File> {
    let file = open(path, FILE_GENERIC_READ)?;
    let security = GetSecurityInfo(
        &file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner,
    )?;
    if !file.metadata()?.is_file() || text(security.owner().ok_or_else(denied)?)? != owner {
        return Err(Error::denied(
            "a file is not from the account it should be from",
        ));
    }
    Ok(file)
}

/// Whether programs of `account` can become an administrator's without asking anybody else, so
/// that no service account is out of their reach. Membership counts, also where User Account
/// Control holds it back until it is used: Windows elevates some of its own programs for a member
/// without a question, and does not call that a boundary.
pub(super) fn administers(account: &str) -> Result<bool> {
    // Server operators change every service, backup operators read every file, and Hyper-V
    // administrators every disk.
    let powerful = [
        ADMINISTRATORS,
        "S-1-5-32-549",
        "S-1-5-32-551",
        "S-1-5-32-578",
    ];
    let listed: String = powerful
        .iter()
        .map(|group| format!("(A;;{FILE_GENERIC_READ:#x};;;{group})"))
        .collect();
    let policy: LocalBox<SecurityDescriptor> = format!("D:{listed}").parse()?;
    let account: LocalBox<Sid> = account.parse()?;
    let rights = policy
        .dacl()
        .ok_or_else(denied)?
        .effective_rights(&Trustee::from(&*account))?;
    Ok(!rights.is_empty())
}
