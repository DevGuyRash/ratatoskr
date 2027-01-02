//! A person at a terminal whose daemon knows no code to seal a backup to (PRD §7.9): they name the
//! one they have, or get a backup code of their own, which is shown here once.
use rtk_types::PrincipalId;
use rtkd_core::recovery::NewBackupCode;
use std::io::{self, BufRead, IsTerminal, Read as _};
use zeroize::Zeroizing;

/// Whether somebody is there to answer.
pub(crate) fn attended() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// The `recovery_key` to repeat the call with. `None` if the person gave none.
pub(crate) fn ask(principal: PrincipalId) -> Option<String> {
    answered(principal, &mut io::stdin().lock(), |text| {
        eprintln!("{text}")
    })
}

fn answered(
    principal: PrincipalId,
    input: &mut impl BufRead,
    say: impl Fn(&str),
) -> Option<String> {
    say(
        "No code of yours would open this backup yet.\nPaste the `recovery_key` that `rtkd recovery backup-key` printed on a device of your own, or press Enter to get a backup code of its own.",
    );
    let given = line(input)?;
    if !given.trim().is_empty() {
        return Some(given.trim().to_owned());
    }
    let code = NewBackupCode::make(principal);
    let written = code.written();
    say(&format!(
        "\nBackup code: {}\nName: {}\n\n{}\n",
        written.as_str(),
        code.name().ok()?,
        code.note().ok()?
    ));
    say(
        "Write down the code and its name. Then type the last four characters of the code from your paper. It stays visible in this terminal: clear it and its scrollback afterwards.",
    );
    let last = written.rsplit('-').next()?;
    loop {
        let typed = line(input)?;
        if typed.trim().eq_ignore_ascii_case(last) {
            return code.recovery_key().ok();
        }
        say(
            "That does not match. Compare your paper with the code above and type its last four characters.",
        );
    }
}

/// One line, or `None` at the end of the input.
fn line(input: &mut impl BufRead) -> Option<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    let read = input.take(8 * 1024).read_line(&mut line).ok()?;
    (read > 0).then_some(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Types what a person reads on the screen.
    struct Person<'a> {
        said: &'a RefCell<String>,
        lines: u8,
        typed: io::Cursor<Vec<u8>>,
    }

    impl io::Read for Person<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let held = self.fill_buf()?;
            let size = held.len().min(buffer.len());
            buffer[..size].copy_from_slice(&held[..size]);
            self.consume(size);
            Ok(size)
        }
    }

    impl BufRead for Person<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.typed.fill_buf()?.is_empty() {
                let said = self.said.borrow();
                let code = said
                    .lines()
                    .find_map(|line| line.strip_prefix("Backup code: "));
                let next = match self.lines {
                    0 => "\n".to_owned(),
                    1 => "not it\n".to_owned(),
                    2 => format!("{}\n", code.unwrap().rsplit('-').next().unwrap()),
                    _ => String::new(),
                };
                self.lines += 1;
                self.typed = io::Cursor::new(next.into_bytes());
            }
            self.typed.fill_buf()
        }
        fn consume(&mut self, amount: usize) {
            self.typed.consume(amount);
        }
    }

    #[test]
    fn a_new_backup_code_counts_only_once_it_is_on_paper() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let said = RefCell::new(String::new());
        let say = |text: &str| said.borrow_mut().push_str(&format!("{text}\n"));
        let mut person = Person {
            said: &said,
            lines: 0,
            typed: io::Cursor::default(),
        };
        let key = answered(principal, &mut person, say).unwrap();
        assert!(said.borrow().contains("That does not match"));
        let binding: rtk_api::dto::Rce<rtk_proto::Signed<rtk_identity::BackupKeyBinding>> =
            serde_json::from_value(key.into()).unwrap();
        let binding = binding.decode().unwrap();
        assert_eq!(binding.statement.principal, principal);
        // Somebody who leaves before that has no code, and no backup is made.
        assert!(answered(principal, &mut io::Cursor::new(b"\nnot it\n"), |_| {}).is_none());
        assert_eq!(
            answered(principal, &mut io::Cursor::new(b" pasted \n"), |_| {}).as_deref(),
            Some("pasted")
        );
    }
}
