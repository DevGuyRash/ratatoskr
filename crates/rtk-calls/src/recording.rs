//! Endpoint-local declared PCM recording (PRD §6.14): only a member's media process opens a sink,
//! and only on the daemon's command after the recording is declared, ledgered and announced. The
//! forwarder process refuses that command, so no forwarder ever records.
use crate::{Error, audio::ReceivedAudio};
use rtk_types::DeviceId;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) struct Recording {
    directory: PathBuf,
    files: BTreeMap<DeviceId, File>,
    written: u64,
    held: bool,
}
impl Recording {
    pub(crate) fn start(directory: PathBuf) -> Result<Self, Error> {
        if !directory.is_absolute() {
            return Err(Error::Malformed);
        }
        create_private(&directory)?;
        Ok(Self {
            directory,
            files: BTreeMap::new(),
            written: 0,
            held: false,
        })
    }
    pub(crate) fn write(&mut self, audio: &ReceivedAudio) {
        if self.held {
            return;
        }
        let result = (|| -> Result<(), Error> {
            if !self.files.contains_key(&audio.sender) {
                if self.files.len() >= crate::machine::MAX_PARTICIPANTS {
                    return Err(Error::ParticipantCap);
                }
                let file =
                    rtk_crypto::private_fs::create(self.directory.join(file_name(audio.sender)))?;
                self.files.insert(audio.sender, file);
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(8 + audio.pcm.samples().len() * 2));
            bytes.extend_from_slice(&audio.timestamp.to_le_bytes());
            for sample in audio.pcm.samples() {
                bytes.extend_from_slice(&sample.to_le_bytes());
            }
            self.files
                .get_mut(&audio.sender)
                .ok_or(Error::Transport)?
                .write_all(&bytes)?;
            self.written = self.written.saturating_add(1);
            Ok(())
        })();
        if result.is_err() {
            self.held = true;
        }
    }
    pub(crate) fn status(&self) -> Result<u64, Error> {
        if self.held {
            Err(Error::Transport)
        } else {
            Ok(self.written)
        }
    }
}

/// Windows takes no colon in a file name, so a device's recording is `device-….pcm` everywhere.
fn file_name(sender: DeviceId) -> String {
    format!("{sender}.pcm").replace(':', "-")
}

/// Make a new directory that only this user reads, and the one it lies in if that is missing.
fn create_private(directory: &Path) -> Result<(), Error> {
    let parent = directory.parent().ok_or(Error::Malformed)?;
    #[cfg(windows)]
    {
        rtk_crypto::private_fs::directory(parent)?;
        std::fs::create_dir(directory)?;
        rtk_crypto::private_fs::restrict_empty_directory(directory)?;
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)?;
        std::fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    Ok(())
}
