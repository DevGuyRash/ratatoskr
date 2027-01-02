//! Software FIDO2 authenticator for §4.11, §7.9 and §12.9.
#![allow(dead_code)]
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

/// A FIDO2 key that signs, as libfido2's programs show it. Each call runs [`answers`] in this test's
/// own executable, so that the signatures are real. It keeps its credentials in its folder.
pub struct SigningKey {
    programs: PathBuf,
}

const DEVICE: &str = "/dev/hidraw8";

impl SigningKey {
    /// A key in a test that libtest runs.
    pub fn new(programs: PathBuf) -> Self {
        let test = std::env::current_exe().unwrap();
        let name = module_path!().split_once("::").unwrap().1;
        Self::played_by(
            programs,
            &format!(
                "'{}' --ignored --exact {name}::plays --nocapture",
                test.display()
            ),
        )
    }

    /// A key whose answers the shell command `player` gives, by calling [`answers`].
    pub fn played_by(programs: PathBuf, player: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir(&programs).unwrap();
        // Whoever runs the program plugs the key in, whichever account that is.
        std::fs::set_permissions(&programs, std::fs::Permissions::from_mode(0o1777)).unwrap();
        for program in ["fido2-token", "fido2-cred", "fido2-assert"] {
            let path = programs.join(program);
            let script = format!(
                "#!/bin/sh\nanswer=$(mktemp) || exit 1\nSECURITY_KEY='{}' SECURITY_KEY_ANSWER=\"$answer\" SECURITY_KEY_ASKED=\"{program} $*\" {player} >/dev/null 2>&1\nended=$?\ncat \"$answer\"\nrm -f \"$answer\"\nexit $ended\n",
                programs.display(),
            );
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Linux lets an account append to another's file in such a folder only where the folder's
        // own account made it.
        let touches = programs.join("touches");
        std::fs::write(&touches, "").unwrap();
        std::fs::set_permissions(&touches, std::fs::Permissions::from_mode(0o666)).unwrap();
        Self { programs }
    }

    /// Whether nobody touches it when it blinks.
    pub fn leave_alone(&self, alone: bool) {
        let path = self.programs.join("alone");
        if alone {
            std::fs::write(path, "").unwrap();
        } else {
            std::fs::remove_file(path).unwrap();
        }
    }

    /// Where its programs are.
    pub fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.programs.display())
    }

    /// How often somebody touched it.
    pub fn touches(&self) -> usize {
        std::fs::read(self.programs.join("touches")).map_or(0, |touches| touches.len())
    }
}

/// One call of a libfido2 program, for [`SigningKey`]: the authenticator's side of CTAP2 as those
/// programs print it.
pub fn answers() {
    use std::io::Write;
    let (Ok(asked), Some(key), Some(answer)) = (
        std::env::var("SECURITY_KEY_ASKED"),
        std::env::var_os("SECURITY_KEY").map(PathBuf::from),
        std::env::var_os("SECURITY_KEY_ANSWER"),
    ) else {
        return;
    };
    let base64 = &data_encoding::BASE64;
    let input: Vec<String> = match asked.as_str() {
        "fido2-token -L" => {
            let listed = format!("{DEVICE}: vendor=0x1050, product=0x0407 (a key)\n");
            return std::fs::write(answer, listed).unwrap();
        }
        _ => std::io::stdin().lines().map(Result::unwrap).collect(),
    };
    let hash = base64.decode(input[0].as_bytes()).unwrap();
    let party = rtk_crypto::sha256(input[1].as_bytes());
    let touched = || {
        if key.join("alone").exists() {
            std::process::exit(1);
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(key.join("touches"))
            .and_then(|mut touches| touches.write_all(b"."))
            .unwrap();
    };
    // A CBOR byte string, which is how these programs print authenticator data.
    let wrapped = |data: &[u8]| {
        let head = [0x58, u8::try_from(data.len()).unwrap()];
        base64.encode(&[&head[..], data].concat())
    };
    let said = match asked.strip_suffix(DEVICE).unwrap() {
        "fido2-cred -M -v " => {
            touched();
            let made = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let point = made.public_key_raw();
            let id = rtk_crypto::sha256(point);
            std::fs::write(
                key.join(data_encoding::HEXLOWER.encode(&id)),
                made.serialize_pem(),
            )
            .unwrap();
            let data = [
                &party[..],
                // Present, verified, and with a credential.
                &[0x45, 0, 0, 0, 0],
                &[0; 16],
                &[0, 32],
                &id,
                &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
                &point[1..33],
                &[0x22, 0x58, 0x20],
                &point[33..65],
            ]
            .concat();
            [
                input[0].clone(),
                input[1].clone(),
                "packed".to_owned(),
                wrapped(&data),
                base64.encode(&id),
                base64.encode(b"nobody asks"),
            ]
        }
        how @ ("fido2-assert -G -v " | "fido2-assert -G -t up=false ") => {
            let id = base64.decode(input[2].as_bytes()).unwrap();
            let pem = std::fs::read_to_string(key.join(data_encoding::HEXLOWER.encode(&id)))
                .expect("a credential of this key");
            let held = rcgen::KeyPair::from_pem(&pem).unwrap();
            let asks = how.contains(" -v ");
            if asks {
                touched();
            }
            let data = [&party[..], &[if asks { 5 } else { 0 }, 0, 0, 0, 1]].concat();
            let signature =
                rcgen::SigningKey::sign(&held, &[data.as_slice(), &hash].concat()).unwrap();
            [
                input[0].clone(),
                input[1].clone(),
                wrapped(&data),
                base64.encode(&signature),
                String::new(),
                String::new(),
            ]
        }
        other => panic!("{other}"),
    };
    std::fs::write(answer, said.join("\n") + "\n").unwrap();
}

#[test]
#[ignore = "the security key of another test runs it"]
fn plays() {
    answers();
}
