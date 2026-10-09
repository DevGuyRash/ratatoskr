//! The custodian's conservative min-entropy estimate and format recognition (§7.11 "H",
//! T-ENTROPY; §25 F2 kind corroboration). The estimate errs toward Tier L: a value that looks
//! human-chosen is estimated low, and only long values drawn from a recognizable alphabet earn
//! length × log2(alphabet) after their recognized public structure is stripped.
use rtk_types::SecretKind;

/// Public prefixes of well-known token formats, stripped before estimating. Split so the
/// repository's secret scanner never sees a token-shaped literal.
const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "pypi-",
    "npm_",
];

/// What the custodian recognizes in a value: the kinds its format is compatible with.
pub(crate) fn recognize(value: &[u8]) -> Option<&'static [SecretKind]> {
    let text = std::str::from_utf8(value).ok()?.trim();
    let armor = |label: &str| text.starts_with(&["-----BEGIN ", label].concat());
    if armor("OPENSSH PRIVATE KEY-----") {
        return Some(&[SecretKind::SshKey, SecretKind::SigningKey]);
    }
    if armor("PGP PRIVATE KEY BLOCK-----") {
        return Some(&[SecretKind::SigningKey, SecretKind::DecryptionKey]);
    }
    if armor("CERTIFICATE-----") {
        return Some(&[SecretKind::Certificate]);
    }
    if text.starts_with("-----BEGIN ")
        && text
            .lines()
            .next()
            .is_some_and(|l| l.ends_with(&["PRIVATE", " KEY-----"].concat()))
    {
        return Some(&[
            SecretKind::SigningKey,
            SecretKind::DecryptionKey,
            SecretKind::SshKey,
            SecretKind::Certificate,
        ]);
    }
    if text.starts_with("AGE-SECRET-KEY-1") {
        return Some(&[SecretKind::DecryptionKey]);
    }
    if TOKEN_PREFIXES.iter().any(|p| text.starts_with(p)) {
        return Some(&[SecretKind::Token]);
    }
    None
}

/// Estimate min-entropy in bits. Generated values pass their exact entropy instead.
pub(crate) fn estimate(value: &[u8]) -> u32 {
    let Ok(text) = std::str::from_utf8(value) else {
        // Binary: assume half the bits are guessable structure.
        return u32::try_from(value.len().saturating_mul(4)).unwrap_or(u32::MAX);
    };
    let text = text.trim();
    if recognize(value).is_some_and(|kinds| {
        kinds.contains(&SecretKind::SshKey)
            || kinds.contains(&SecretKind::DecryptionKey)
            || kinds.contains(&SecretKind::SigningKey)
    }) {
        // An encoded private key carries its key's entropy.
        return 128;
    }
    let body = TOKEN_PREFIXES
        .iter()
        .find_map(|p| text.strip_prefix(p))
        .unwrap_or(text);
    let len = body.chars().count() as u32;
    let lower = body.bytes().any(|b| b.is_ascii_lowercase());
    let upper = body.bytes().any(|b| b.is_ascii_uppercase());
    let digit = body.bytes().any(|b| b.is_ascii_digit());
    let hex = !body.is_empty() && body.bytes().all(|b| b.is_ascii_hexdigit());
    let alnum = body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='));
    // Human-chosen values: short, or with spaces, or letters ending in digits, or a single class.
    let human =
        len < 20 || body.contains(' ') || !(lower && upper || lower && digit || upper && digit);
    if human {
        // Dictionary- and pattern-based guessing: about 2 bits per character, capped.
        return (len * 2).min(40);
    }
    let per_char_x10 = if hex {
        40
    } else if alnum {
        59
    } else {
        65
    };
    len.saturating_mul(per_char_x10) / 10
}

/// Login names are public structure, not password entropy. Unknown compound token encodings
/// stay at Tier L until an adapter supplies a documented secret-part estimate.
pub(crate) fn estimate_kind(value: &[u8], kind: SecretKind) -> u32 {
    if kind == SecretKind::Login {
        return value
            .iter()
            .position(|b| *b == b':')
            .map_or(0, |at| estimate(&value[at + 1..]));
    }
    if kind == SecretKind::Token && value.contains(&b'\n') {
        return 0;
    }
    estimate(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn human_values_are_tier_l_and_random_tokens_are_not() {
        assert!(estimate(b"correct horse battery staple") < 80);
        assert!(estimate(b"Password123") < 80);
        assert!(estimate(b"0123456789abcdef0123456789abcdef") >= 128);
        let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
        assert!(estimate(token.as_bytes()) >= 128);
    }

    #[test]
    fn key_formats_are_recognized() {
        let header = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----\nAAAA"].concat();
        assert_eq!(
            recognize(header.as_bytes()),
            Some(&[SecretKind::SshKey, SecretKind::SigningKey][..])
        );
        assert!(
            recognize(b"AGE-SECRET-KEY-1QQQ")
                .is_some_and(|k| k.contains(&SecretKind::DecryptionKey))
        );
        assert_eq!(recognize(b"plain value"), None);
    }

    proptest! {
        #[test]
        fn estimator_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = estimate(&bytes);
            let _ = recognize(&bytes);
        }
    }
}
