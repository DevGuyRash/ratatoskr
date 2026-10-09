//! The optional OpenPGP verification surface (§22.8). Native identity stays usable without it.
#[cfg(feature = "openpgp")]
pub use rtk_crypto::OpenPgpCert;

/// No OpenPGP certificate can be constructed without the `openpgp` feature.
/// Optional evidence arguments remain usable as `None` in minimal builds.
#[cfg(not(feature = "openpgp"))]
pub enum OpenPgpCert {}
