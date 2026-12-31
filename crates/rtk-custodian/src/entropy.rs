//! The custodian's conservative min-entropy estimate and format recognition (§7.11 "H",
//! T-ENTROPY; §25 F2 kind corroboration). The estimate errs toward Tier L: a value that looks
//! human-chosen is estimated low, and only long values drawn from a recognizable alphabet earn
//! length × log2(alphabet) after their recognized public structure is stripped.
//! This is an advisory estimate, not an entropy proof: the small dictionary and
//! pattern rules cannot detect weak generator seeds or all human choices (T-ENTROPY).
//! Every estimate is a function of the value's exact length, so it is conditional on the
//! length and on anything coarser a use makes public, such as whether a Tier L value or
//! component exceeds the comparison bound (`scrub::WHOLE_VALUE_BOUND`).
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
    "ya29.",
];

/// What the custodian recognizes in a value: the kinds its format is compatible with.
fn recognize(value: &[u8]) -> Option<&'static [SecretKind]> {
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

/// A compatible format corroborates the declaration only if it identifies a single kind.
pub(crate) fn corroborates(value: &[u8], kind: SecretKind) -> crate::Result<bool> {
    match recognize(value) {
        Some(kinds) if !kinds.contains(&kind) => Err(crate::Error::policy(
            "declared kind contradicts a recognizable key format",
        )),
        Some([_]) => Ok(true),
        _ => Ok(false),
    }
}

/// Estimate min-entropy in bits. Generated values pass their exact entropy instead.
pub(crate) fn estimate(value: &[u8]) -> u32 {
    let Ok(text) = std::str::from_utf8(value) else {
        // Binary: assume half the bits are guessable structure.
        if patterned(value) {
            return 0;
        }
        return u32::try_from(value.len().saturating_mul(4)).unwrap_or(u32::MAX);
    };
    let text = text.trim();
    if recognize(value).is_some_and(|kinds| {
        kinds.contains(&SecretKind::SshKey)
            || kinds.contains(&SecretKind::DecryptionKey)
            || kinds.contains(&SecretKind::SigningKey)
    }) {
        // A key-shaped prefix does not rehabilitate an obvious repeated value.
        return if patterned(value) { 0 } else { 128 };
    }
    let body = TOKEN_PREFIXES
        .iter()
        .find_map(|p| text.strip_prefix(p))
        .unwrap_or(text);
    // JWT headers and claims are public structure. Only the signature contributes
    // to this estimate; three base64url segments are treated conservatively even
    // when the purported header is not understood.
    let parts: Vec<_> = body.split('.').collect();
    let body = if parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
        parts[2]
    } else {
        body
    };
    let body = body.trim_end_matches('=');
    if patterned(body.as_bytes()) {
        return 0;
    }
    let len = body.chars().count() as u32;
    let lower = body.bytes().any(|b| b.is_ascii_lowercase());
    let upper = body.bytes().any(|b| b.is_ascii_uppercase());
    let digit = body.bytes().any(|b| b.is_ascii_digit());
    let hex = !body.is_empty() && body.bytes().all(|b| b.is_ascii_hexdigit());
    let alnum = body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'.' | b'~'));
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
        return 0; // no recognized token alphabet supports an estimate
    };
    len.saturating_mul(per_char_x10) / 10
}

fn patterned(value: &[u8]) -> bool {
    if value.is_empty() {
        return true;
    }
    let lower = zeroize::Zeroizing::new(value.to_ascii_lowercase());
    // Detect periods up to 64 anywhere, including behind an unknown prefix.
    // At most 64 linear scans; a nearly repeated input cannot cause quadratic work.
    for period in 1..=(lower.len() / 2).min(64) {
        let mut matched = 0;
        let needed = period.max(16usize.saturating_sub(period));
        for (a, b) in lower.iter().zip(lower.iter().skip(period)) {
            matched = if a == b { matched + 1 } else { 0 };
            if matched >= needed {
                return true;
            }
        }
    }
    let dictionary: &[&[u8]] = &[
        b"password",
        b"passphrase",
        b"qwerty",
        b"letmein",
        b"welcome",
        b"changeme",
        b"correcthorse",
        b"administrator",
        b"1qaz2wsx",
        b"2wsx3edc",
        b"qazwsxedc",
        b"qwertyui",
        b"asdfgh",
        b"zxcvbn",
    ];
    if dictionary
        .iter()
        .any(|word| lower.windows(word.len()).any(|w| w == *word))
    {
        return true;
    }
    // Long alphabetical/numeric walks are human-visible patterns even when case or
    // punctuation changes. Short coincidences in random tokens are allowed.
    lower.windows(6).any(|w| {
        w.windows(2).all(|p| p[0].checked_add(1) == Some(p[1]))
            || w.windows(2).all(|p| p[1].checked_add(1) == Some(p[0]))
    })
}

/// An adapter's documented credential structure supplies the secret part: an AWS credential's
/// is its secret-access key, the access-key ID being public structure. Otherwise as
/// [`estimate_kind`].
pub(crate) fn estimate_for_policy(
    value: &[u8],
    kind: SecretKind,
    policy: &rtk_secrets::policy::UsePolicy,
) -> u32 {
    #[cfg(feature = "adapter-aws")]
    if policy.uses.iter().any(|clause| {
        matches!(&clause.form, rtk_secrets::policy::UseForm::Bound { adapter, .. } if adapter == "aws-sigv4")
    }) && let Some(key) = crate::adapter::aws::secret_access_key(value)
    {
        return estimate(key);
    }
    #[cfg(not(feature = "adapter-aws"))]
    let _ = policy;
    estimate_kind(value, kind)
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
        assert!(estimate(b"0123456789abcdef0123456789abcdef") < 80);
        assert!(estimate("Aa".repeat(16).as_bytes()) < 80);
        let token = ["gh", "p_", "J2f6rFq98WtL4xmY5vcEeDA7huSNbgR3ZkUp"].concat();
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
        let patterned_key = ["-----BEGIN ", "PRIVATE KEY-----\n", &"AB".repeat(64)].concat();
        assert_eq!(estimate(patterned_key.as_bytes()), 0);
    }

    proptest! {
        #[test]
        fn estimator_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = estimate(&bytes);
            let _ = recognize(&bytes);
        }
    }
}
