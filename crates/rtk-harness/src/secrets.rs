//! Canary scanning utility for future captures from real secret/custodian owners.
use crate::Error;
use rtk_crypto::Rng;
use rtk_types::Outcome;
use zeroize::Zeroizing;

/// A high-entropy rehearsal canary, never formatted or serialized.
pub struct Canary {
    value: Zeroizing<Vec<u8>>,
}
impl Canary {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut random = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(random.as_mut());
        Self {
            value: Zeroizing::new(data_encoding::HEXLOWER.encode(random.as_ref()).into_bytes()),
        }
    }
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        let value = Zeroizing::new(bytes);
        if !(16..=65_536).contains(&value.len()) {
            return Err(Error::Malformed);
        }
        Ok(Self { value })
    }
    /// Validate every captured sink, including diagnostics rendered after recovery.
    pub fn captures_clean(&self, captures: &[crate::Capture]) -> bool {
        captures
            .iter()
            .all(|capture| self.scan(&capture.bytes).is_ok())
    }

    /// Scan raw, base64, base64url, hex and percent-encoded occurrences without returning them.
    pub fn scan(&self, bytes: &[u8]) -> Result<(), Error> {
        let mut encodings = vec![
            Zeroizing::new(self.value.to_vec()),
            Zeroizing::new(data_encoding::BASE64.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::BASE64_NOPAD.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::BASE64URL.encode(&self.value).into_bytes()),
            Zeroizing::new(
                data_encoding::BASE64URL_NOPAD
                    .encode(&self.value)
                    .into_bytes(),
            ),
        ];
        // Match only base64 characters independent of bytes surrounding the canary.
        // Keep these vectors aligned with the canonical rtk-testkit capture scanner.
        for lead in 0..=2_usize {
            let mut shifted = Zeroizing::new(vec![0; lead]);
            shifted.extend_from_slice(&self.value);
            let first = (lead * 8).div_ceil(6);
            let last = shifted.len() * 8 / 6;
            for encoder in [data_encoding::BASE64_NOPAD, data_encoding::BASE64URL_NOPAD] {
                let encoded = Zeroizing::new(encoder.encode(&shifted).into_bytes());
                encodings.push(Zeroizing::new(encoded[first..last].to_vec()));
            }
        }
        let hex = Zeroizing::new(data_encoding::HEXLOWER.encode(&self.value).into_bytes());
        if encodings
            .iter()
            .any(|v| bytes.windows(v.len()).any(|w| w == v.as_slice()))
            || bytes
                .windows(hex.len())
                .any(|w| w.eq_ignore_ascii_case(&hex))
            || (0..bytes.len()).any(|at| {
                url_match(&self.value, &bytes[at..], false)
                    || url_match(&self.value, &bytes[at..], true)
            })
        {
            return Err(Error::Refused(Outcome::Failed));
        }
        Ok(())
    }
}

fn url_match(value: &[u8], input: &[u8], form: bool) -> bool {
    let mut input = input.iter();
    for &expected in value {
        let Some(&byte) = input.next() else {
            return false;
        };
        let actual = if byte == b'%' {
            let digits = input.next().zip(input.next()).and_then(|(&hi, &lo)| {
                char::from(hi).to_digit(16).zip(char::from(lo).to_digit(16))
            });
            let Some((hi, lo)) = digits else {
                return false;
            };
            (hi * 16 + lo) as u8
        } else if form && byte == b'+' {
            b' '
        } else {
            byte
        };
        if actual != expected {
            return false;
        }
    }
    true
}
