use serde::{Deserialize, Serialize};

macro_rules! id {
    ($name:ident, $size:literal) => {
        #[doc = concat!("Opaque ", stringify!($name), ". Supplied by the driver; never generated here.")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub struct $name(pub [u8; $size]);
    };
}
id!(SliceId, 16);
id!(ReleaseId, 16);
id!(CellId, 16);
id!(VersionId, 16);
id!(IssuanceId, 16);
id!(AuthorityHandleId, 32);
id!(AuthorizationId, 16);
id!(ConfigId, 32);
id!(CounterId, 32);
/// The exact recipient custodian public key, not its device identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CustodianId(pub [u8; 32]);
impl From<rtk_crypto::X25519Public> for CustodianId {
    fn from(key: rtk_crypto::X25519Public) -> Self {
        Self(key.to_bytes())
    }
}
