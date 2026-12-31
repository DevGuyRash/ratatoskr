//! How a confined program begins, on every system: it waits for its bootstrap in the finished
//! construction, and then takes the place of the process that waited.
use super::{MAX_PLAN, SandboxRequest, ToolBootstrap, valid_file_name};
use crate::{Error, Result};
use nix::unistd;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::Path,
    process::Command,
};

/// Wait for the bootstrap on the gate, put its files into /tmp and return the environment, and the
/// program's standard input where that is not the gate.
pub(super) fn take_bootstrap(
    request: &SandboxRequest,
) -> Result<(BTreeMap<String, String>, Option<std::io::PipeReader>)> {
    // Read without a buffer: what follows the bootstrap is the program's own input, and
    // whatever a buffer took of it would be lost to the program.
    let mut input =
        fs::File::from(std::os::fd::AsFd::as_fd(&std::io::stdin()).try_clone_to_owned()?);
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > MAX_PLAN {
        return Err(Error::malformed("tool bootstrap bounds"));
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    let bootstrap: ToolBootstrap =
        serde_json::from_slice(&bytes).map_err(|_| Error::malformed("tool bootstrap"))?;
    let mut validated = request.clone();
    validated.environment = bootstrap.environment;
    validated.validate_content()?;
    for (name, content) in bootstrap.files {
        if !valid_file_name(&name) {
            return Err(Error::malformed("tool bootstrap file"));
        }
        // Only for the program itself: the file may hold its credential.
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        options
            .open(Path::new("/tmp").join(name))?
            .write_all(content.as_bytes())?;
    }
    let input = bootstrap
        .input
        .map(|content| {
            // Nobody reads yet, so all of it has to fit into an empty pipe.
            if content.len() > 4096 {
                return Err(Error::malformed("tool bootstrap input"));
            }
            let (reader, mut writer) = std::io::pipe()?;
            writer.write_all(content.as_bytes())?;
            Ok(reader)
        })
        .transpose()?;
    Ok((validated.environment, input))
}
/// Replace this process by the confined program. It returns only when that failed.
pub(super) fn become_program(
    program: &Path,
    args: &[String],
    environment: &BTreeMap<String, String>,
    directory: &str,
    input: Option<std::io::PipeReader>,
) -> Result<i32> {
    // stdout previously belonged only to the trusted setup channel. Untrusted code gets the
    // gate instead; it cannot forge a setup reply or inherit the parent's reporting stream.
    unistd::dup2_stdout(std::io::stdin()).map_err(|_| Error::absent("gate stdout"))?;
    unistd::dup2_stderr(std::io::stdin()).map_err(|_| Error::absent("gate stderr"))?;
    std::env::set_current_dir(directory)?;
    let mut command = Command::new(program);
    command.args(args).env_clear().envs(environment);
    let error = match input {
        Some(input) => command.stdin(input).env("RTK_GATE_FD", "1"),
        None => command.env("RTK_GATE_FD", "0"),
    }
    .exec();
    Err(Error::Io(error))
}
