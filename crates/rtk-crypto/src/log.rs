//! Bind §17.5 private files to the shared §9.3 diagnostics. No credential material crosses here.
//! The development wrapper has no generic Display or Debug implementation for credentials.
//! ```compile_fail
//! fn reject(effect_key: rtk_crypto::EffectKey) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", development_detail = effect_key);
//! }
//! ```
//! ```compile_fail
//! fn reject(private_key: rtk_crypto::SigningKey) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", development_detail = private_key);
//! }
//! ```
//! ```compile_fail
//! fn reject(passphrase: rtk_crypto::Passphrase) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", development_detail = passphrase);
//! }
//! ```
//! ```compile_fail
//! fn reject(secret_key: rtk_crypto::AeadKey) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", development_detail = secret_key);
//! }
//! ```
//! ```compile_fail
//! fn reject(secret_value: zeroize::Zeroizing<Vec<u8>>) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", development_detail = secret_value);
//! }
//! ```
//! ```compile_fail
//! fn reject(token: zeroize::Zeroizing<String>) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", development_detail = token);
//! }
//! ```
//! The same credential types cannot be ordinary fields.
//! ```compile_fail
//! fn reject(effect_key: rtk_crypto::EffectKey) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", value = effect_key);
//! }
//! ```
//! ```compile_fail
//! fn reject(private_key: rtk_crypto::SigningKey) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", value = private_key);
//! }
//! ```
//! ```compile_fail
//! fn reject(passphrase: rtk_crypto::Passphrase) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", value = passphrase);
//! }
//! ```
//! ```compile_fail
//! fn reject(secret_key: rtk_crypto::AeadKey) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", value = secret_key);
//! }
//! ```
//! ```compile_fail
//! fn reject(secret_value: zeroize::Zeroizing<Vec<u8>>) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", value = secret_value);
//! }
//! ```
//! ```compile_fail
//! fn reject(token: zeroize::Zeroizing<String>) {
//!     rtk_crypto::log::note!(Warn, rtk_crypto::log::Step::Client, "refused", value = token);
//! }
//! ```
pub use rtk_env::log::*;
use std::path::PathBuf;
#[cfg(unix)]
use std::{io, path::Path};

#[cfg(unix)]
fn directory_private(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let m = path.symlink_metadata()?;
    if !m.is_dir() || m.mode() & 0o077 != 0 || m.uid() != nix::unistd::geteuid().as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub const PRIVATE: Files = Files {
    #[cfg(unix)]
    directory: directory_private,
    #[cfg(windows)]
    directory: |p| crate::private_fs::directory(p),
    #[cfg(not(any(unix, windows)))]
    directory: |_| Err(std::io::ErrorKind::Unsupported.into()),
    #[cfg(windows)]
    create: crate::private_fs::create_segment,
    #[cfg(not(windows))]
    create: |p| crate::private_fs::create(p),
    open: |p| crate::private_fs::open(p),
    next: segment,
};
/// As [`init`], with `next` in place of [`segment`].
#[track_caller]
pub fn init_in(
    program: Program,
    state: PathBuf,
    next: fn(&std::path::Path, &Files) -> std::io::Result<(u64, std::fs::File)>,
) {
    start(
        program,
        Some(state.join(DIRECTORY)),
        Files { next, ..PRIVATE },
    );
}

/// The directory of the log in a program's state.
const DIRECTORY: &str = ".ratatoskr-logs";

/// The next file of the log in `state`, for a process of this account that cannot open files.
pub fn next_segment(state: &std::path::Path) -> std::io::Result<(u64, std::fs::File)> {
    segment(&state.join(DIRECTORY), &PRIVATE)
}

#[track_caller]
pub fn init(program: Program, state: Option<PathBuf>) {
    start(program, state.map(|s| s.join(DIRECTORY)), PRIVATE);
}

/// Read-only service view. Only OS-granted access, no ACL edits or elevation. The caller
/// enumerates fixed service roots, never a path from an API call or an agent.
pub const SERVICE_READER: Files = Files {
    directory: |path| {
        let meta = path.symlink_metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !nix::unistd::geteuid().is_root() || meta.mode() & 0o077 != 0 {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
        }
        if !meta.is_dir() {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    },
    create: |_| Err(std::io::ErrorKind::PermissionDenied.into()),
    open: |path| {
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
            );
        }
        let file = options.read(true).open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    },
    next: |_, _| Err(std::io::ErrorKind::PermissionDenied.into()),
};
