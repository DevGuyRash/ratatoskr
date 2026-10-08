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
    /// Scan raw, base64, base64url, hex and percent-encoded occurrences without returning them.
    pub fn scan(&self, bytes: &[u8]) -> Result<(), Error> {
        let percent = |upper: bool| -> Zeroizing<Vec<u8>> {
            let mut out = Zeroizing::new(Vec::with_capacity(self.value.len() * 3));
            let digits = if upper {
                b"0123456789ABCDEF"
            } else {
                b"0123456789abcdef"
            };
            for b in self.value.iter() {
                out.extend_from_slice(&[
                    b'%',
                    digits[(b >> 4) as usize],
                    digits[(b & 15) as usize],
                ]);
            }
            out
        };
        let encodings = [
            Zeroizing::new(self.value.to_vec()),
            Zeroizing::new(data_encoding::BASE64.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::BASE64_NOPAD.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::BASE64URL.encode(&self.value).into_bytes()),
            Zeroizing::new(
                data_encoding::BASE64URL_NOPAD
                    .encode(&self.value)
                    .into_bytes(),
            ),
            Zeroizing::new(data_encoding::HEXLOWER.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::HEXUPPER.encode(&self.value).into_bytes()),
            percent(true),
            percent(false),
        ];
        if encodings
            .iter()
            .any(|v| bytes.windows(v.len()).any(|w| w == v.as_slice()))
        {
            return Err(Error::Refused(Outcome::Failed));
        }
        Ok(())
    }
}
