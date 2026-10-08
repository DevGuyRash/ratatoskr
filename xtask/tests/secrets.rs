//! `xtask secrets` finds credential-shaped literals and leaves ordinary text alone. Fixtures are
//! assembled at run time so this file itself holds no secret-shaped literal.

use xtask::{secrets, workspace};

fn token(prefix_parts: &[&str], body: &str) -> String {
    let mut s = prefix_parts.concat();
    s.push_str(body);
    s
}

#[test]
fn token_shaped_literals_are_found_with_their_line() {
    let github = token(&["gh", "p_"], &"a1B2".repeat(9));
    let webhook = token(&["wh", "sec_"], "C2FVsBQIhrscChlQIMV+b5sSYspob7oD");
    let aws = token(&["AK", "IA"], "IOSFODNN7EXAMPLE");
    let text = format!("fn f() {{}}\nlet t = \"{github}\";\n// {webhook}\nkey = {aws}\n");
    let found = secrets::scan(&text);
    assert_eq!(found.len(), 3, "{found:?}");
    assert_eq!(found[0].0, 2);
    assert_eq!(found[1].0, 3);
    assert_eq!(found[2].0, 4);
}

#[test]
fn split_prefixes_short_bodies_and_mid_word_matches_are_not_secrets() {
    let split = "`whsec_` + `C2FVsBQIhrscChlQIMV+b5sSYspob7oD`";
    let short = token(&["gh", "p_"], "abc");
    let mid_word = token(&["xgh", "p_"], &"a".repeat(40));
    let lower_aws = token(&["AK", "IA"], "iosfodnn7example");
    let text = format!("{split}\n{short}\n{mid_word}\n{lower_aws}\n");
    assert!(secrets::scan(&text).is_empty());
}

#[test]
fn a_private_key_header_counts_anywhere_on_a_line() {
    let rsa = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let pgp = ["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"].concat();
    let text = format!("{rsa}\nlet k = r\"{pgp}\";\n");
    assert_eq!(
        secrets::scan(&text),
        vec![(1, "PEM private key"), (2, "PEM private key")]
    );
    let certificate = ["-----BEGIN ", "CERTIFICATE-----"].concat();
    assert!(secrets::scan(&certificate).is_empty());
}

#[test]
fn a_webhook_public_key_format_is_found() {
    let text = token(
        &["wh", "pk_"],
        "1SiA4o9hyqTCpIqC5V9HUakiiaeACeqfZTInDBbOir4=",
    );
    assert_eq!(secrets::scan(&text).len(), 1);
}

#[test]
fn binary_files_and_non_utf8_names_are_scanned() {
    let dir = std::env::temp_dir().join(format!("xtask-secrets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    };
    git(&["init", "-q"]);
    let secret = token(&["gh", "p_"], &"Z9".repeat(20));
    let mut binary = vec![0u8, 1, 2, b'\n'];
    binary.extend_from_slice(secret.as_bytes());
    std::fs::write(dir.join("blob.bin"), &binary).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::OsStr::from_bytes(b"name-\xff.txt");
        std::fs::write(dir.join(name), &secret).unwrap();
    }
    git(&["add", "-A"]);
    let found = secrets::check(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        found.iter().any(|v| v.starts_with("blob.bin:2:")),
        "{found:?}"
    );
    #[cfg(unix)]
    assert_eq!(found.len(), 2, "{found:?}");
}

#[test]
fn the_repository_holds_no_secret_shaped_literal() {
    let violations = secrets::check(&workspace::root()).expect("git ls-files");
    assert!(violations.is_empty(), "{violations:#?}");
}
