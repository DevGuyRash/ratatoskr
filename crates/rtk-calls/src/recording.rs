//! Endpoint-local declared PCM recording (PRD §6.14): only a member's media process opens a sink,
//! and only on the daemon's command after the recording is declared, ledgered and announced. The
//! forwarder process refuses that command, so no forwarder ever records.
use crate::{Error, audio::ReceivedAudio};
use rtk_types::DeviceId;
use std::{
    collections::VecDeque,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub struct Recording {
    directory: PathBuf,
    files: VecDeque<(DeviceId, File)>,
    written: u64,
    held: bool,
}
impl Recording {
    pub fn start(directory: PathBuf) -> Result<Self, Error> {
        if !directory.is_absolute() {
            return Err(Error::Malformed);
        }
        create_private(&directory)?;
        Ok(Self {
            directory,
            files: VecDeque::new(),
            written: 0,
            held: false,
        })
    }
    pub fn write(&mut self, audio: &ReceivedAudio) {
        if self.held {
            return;
        }
        let result = (|| -> Result<(), Error> {
            // The cap limits simultaneous streams. Keep the most recently used handles
            // open and resume an older stream in the recording's private directory.
            let mut file =
                if let Some(index) = self.files.iter().position(|(id, _)| *id == audio.sender) {
                    self.files.remove(index).ok_or(Error::Transport)?.1
                } else {
                    if self.files.len() == crate::machine::MAX_PARTICIPANTS {
                        self.files.pop_front();
                    }
                    let path = self.directory.join(file_name(audio.sender));
                    match rtk_crypto::private_fs::create(&path) {
                        Ok(file) => file,
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            rtk_crypto::private_fs::append(&path)?
                        }
                        Err(e) => return Err(e.into()),
                    }
                };
            let mut bytes = Zeroizing::new(Vec::with_capacity(8 + audio.pcm.samples().len() * 2));
            bytes.extend_from_slice(&audio.timestamp.to_le_bytes());
            for sample in audio.pcm.samples() {
                bytes.extend_from_slice(&sample.to_le_bytes());
            }
            file.write_all(&bytes)?;
            self.files.push_back((audio.sender, file));
            self.written = self.written.saturating_add(1);
            Ok(())
        })();
        if result.is_err() {
            self.held = true;
        }
    }
    pub fn status(&self) -> Result<u64, Error> {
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
