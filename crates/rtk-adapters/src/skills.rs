//! Tier E is an installed skill for explicit CLI polling. MCP schemas belong to rtk-api/rtk-mcp.
//! The skill has no wake or enforcement-class claim. Its live CLI path is unavailable until
//! those surfaces are implemented; installation alone is not evidence of working delivery.

use crate::AdapterError;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const TIER_E_SKILL: &str = include_str!("../skills/ratatoskr-inbox/SKILL.md");

/// Installs the bundled skill below a harness's skill directory. Existing identical content is
/// a no-op; conflicting user content is left untouched. Does not configure a polling loop.
pub fn install_tier_e_skill(skills_directory: impl AsRef<Path>) -> Result<PathBuf, AdapterError> {
    let directory = skills_directory.as_ref().join("ratatoskr-inbox");
    fs::create_dir_all(&directory)?;
    let path = directory.join("SKILL.md");
    let mut temporary = tempfile::Builder::new()
        .prefix(".rtk-skill-")
        .tempfile_in(&directory)?;
    temporary.write_all(TIER_E_SKILL.as_bytes())?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(&path) {
        Ok(_) => {
            #[cfg(unix)]
            fs::File::open(&directory)?.sync_all()?;
        }
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut options = fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits());
            }
            let file = options.open(&path)?;
            if !file.metadata()?.is_file() {
                return Err(AdapterError::InvalidConfiguration(
                    "skill path is not a file",
                ));
            }
            let mut bytes = Vec::new();
            file.take(TIER_E_SKILL.len() as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes != TIER_E_SKILL.as_bytes() {
                return Err(AdapterError::InvalidConfiguration(
                    "Ratatoskr skill already contains different instructions",
                ));
            }
        }
        Err(error) => return Err(AdapterError::Io(error.error)),
    }
    Ok(path)
}
