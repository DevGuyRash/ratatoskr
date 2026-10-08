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
fn a_pem_private_key_counts_only_with_key_material() {
    let header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    let header_only = format!("assert!(pem.starts_with(\"{header}\"));\n");
    assert!(secrets::scan(&header_only).is_empty());
    let with_body = format!("{header}\n{}\n", "MC4CAQAwBQYDK2VwBCIEI".repeat(3));
    assert_eq!(secrets::scan(&with_body), vec![(1, "PEM private key")]);
}

#[test]
fn the_repository_holds_no_secret_shaped_literal() {
    let violations = secrets::check(&workspace::root()).expect("git ls-files");
    assert!(violations.is_empty(), "{violations:#?}");
}
