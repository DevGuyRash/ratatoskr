//! §21.2 launched-process extraction fake: reads a value on stdin, reverses it on stdout.
//! No value is passed in argv or the environment, and failures never print input bytes.
#![forbid(unsafe_code)]
use std::io::{Read, Write};
use zeroize::Zeroizing;

fn main() -> std::process::ExitCode {
    let mut value = Zeroizing::new(Vec::new());
    let limit = 16 * 1024 * 1024;
    if std::io::stdin()
        .take(limit + 1)
        .read_to_end(&mut value)
        .is_err()
        || value.len() > limit as usize
    {
        return std::process::ExitCode::FAILURE;
    }
    value.reverse();
    if std::io::stdout()
        .write_all(&value)
        .and_then(|()| std::io::stdout().flush())
        .is_err()
    {
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
