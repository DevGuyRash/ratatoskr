//! Bind §17.5 private files to the shared §9.3 diagnostics. No credential material crosses here.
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
    create: |p| crate::private_fs::create(p),
    open: |p| crate::private_fs::open(p),
};

pub fn init(program: Program, state: Option<PathBuf>) {
    start(program, state.map(|s| s.join(".ratatoskr-logs")), PRIVATE);
}
