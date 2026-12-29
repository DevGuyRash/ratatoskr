//! Software FIDO2 authenticator for §4.11 and §7.9.
use std::{path::PathBuf, process::Command};
/// A FIDO2 key as libfido2's programs show it: what it derives depends on itself, the credential and
/// the salt. They check what they are asked, and answer in the lines of `fido2-cred(1)` and
/// `fido2-assert(1)`.
pub struct SecurityKey {
    programs: PathBuf,
}

impl SecurityKey {
    pub fn new(programs: PathBuf, secret: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        const LIST: &str = r#"[ "$*" = -L ] || exit 1
echo '/dev/hidraw7: vendor=0x1050, product=0x0407 (a key)'
"#;
        const CREDENTIAL: &str = r#"[ "$*" = "-M -h -v /dev/hidraw7" ] || exit 1
read -r hash; read -r party; read -r name; read -r user
printf '%s\n' "$hash" "$party" packed AAAA
printf %s "SECRET$user" | sha256sum | cut -c1-32 | tr -d '\n' | base64 -w0
printf '\nAAAA\n'
"#;
        const ASSERTION: &str = r#"[ "$*" = "-G -h -v /dev/hidraw7" ] || exit 1
read -r hash; read -r party; read -r credential; read -r salt
printf '%s\n' "$hash" "$party" AAAA AAAA
printf %s "SECRET$party$credential$salt" | sha256sum | cut -c1-32 | tr -d '\n' | base64 -w0
echo
"#;
        std::fs::create_dir(&programs).unwrap();
        for (name, script) in [
            ("fido2-token", LIST),
            ("fido2-cred", CREDENTIAL),
            ("fido2-assert", ASSERTION),
        ] {
            let path = programs.join(name);
            let script = script.replace("SECRET", secret);
            std::fs::write(&path, format!("#!/bin/sh\n{script}")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { programs }
    }

    /// `command` on a machine that this key is plugged into.
    pub fn plugged_in(&self, mut command: Command) -> Command {
        command.env("PATH", format!("{}:/usr/bin", self.programs.display()));
        command
    }
}
