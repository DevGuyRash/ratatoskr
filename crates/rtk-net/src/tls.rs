//! Recorded TLS profile (§5, §4.9): aws-lc-rs; TLS 1.3; AES-256-GCM/SHA384,
//! AES-128-GCM/SHA256, ChaCha20-Poly1305/SHA256; no 0-RTT, no key logging.

use crate::error::{Error, ErrorKind, Result};
use rtk_env::Clock;
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

pub const HSTS_VALUE: &str = "max-age=31536000; includeSubDomains";

/// Apply to all HTTPS responses, including errors, at the HTTP surface boundary.
pub fn insert_hsts(headers: &mut http::HeaderMap) {
    headers.insert(
        http::header::STRICT_TRANSPORT_SECURITY,
        http::HeaderValue::from_static(HSTS_VALUE),
    );
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{self, cipher_suite::*};
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        TLS13_AES_256_GCM_SHA384,
        TLS13_AES_128_GCM_SHA256,
        TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

/// Trust either the public Mozilla roots, or only the operator's private CA roots.
/// A private deployment never silently falls back to the public root set.
#[derive(Clone)]
pub enum TrustRoots {
    Public,
    Private(Vec<CertificateDer<'static>>),
    /// The public roots and these, for a client that reaches peers of both kinds.
    PublicAnd(Vec<CertificateDer<'static>>),
}
impl TrustRoots {
    fn store(&self) -> Result<RootCertStore> {
        let mut store = RootCertStore::empty();
        if matches!(self, Self::Public | Self::PublicAnd(_)) {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        if let Self::Private(roots) | Self::PublicAnd(roots) = self {
            if roots.is_empty() || roots.len() > 128 {
                return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
            }
            for root in roots {
                store
                    .add(root.clone())
                    .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
            }
        }
        Ok(store)
    }
}

/// When a certificate stops being valid.
pub fn certificate_expiry(der: &[u8]) -> Result<rtk_types::Timestamp> {
    let malformed = || Error::new(ErrorKind::InvalidTlsConfiguration);
    let (_, certificate) = X509Certificate::from_der(der).map_err(|_| malformed())?;
    let seconds =
        u64::try_from(certificate.validity().not_after.timestamp()).map_err(|_| malformed())?;
    Ok(rtk_types::Timestamp::from_millis(
        seconds.saturating_mul(1000),
    ))
}

/// SHA-256 over the DER SubjectPublicKeyInfo, not over the whole certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpkiPin(pub [u8; 32]);
impl SpkiPin {
    pub fn from_certificate(der: &[u8]) -> Result<Self> {
        if der.len() > 64 * 1024 {
            return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
        }
        let (rest, cert) = X509Certificate::from_der(der)
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
        if !rest.is_empty() {
            return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
        }
        Ok(Self(Sha256::digest(cert.public_key().raw).into()))
    }
}

/// Pin rotation always has at least two distinct SPKIs (active and backup).
#[derive(Clone, Debug)]
pub struct SpkiPins(Vec<SpkiPin>);
impl SpkiPins {
    pub fn new(active: SpkiPin, backups: Vec<SpkiPin>) -> Result<Self> {
        if backups.is_empty() || backups.len() > 15 || !backups.iter().any(|pin| *pin != active) {
            return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
        }
        let mut pins = vec![active];
        pins.extend(backups);
        Ok(Self(pins))
    }
}

/// TLS private key custody. The key is zeroized and has no Debug/Display/Serialize.
pub struct TlsIdentity {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<Vec<u8>>,
}
impl TlsIdentity {
    /// Read an operator-installed TLS identity. Check the opened file itself and
    /// refuse insecure permissions before reading key bytes.
    pub fn from_files(chain: &std::path::Path, key: &std::path::Path) -> std::io::Result<Self> {
        use std::io;
        let named = |path: &std::path::Path, private| {
            open_identity_file(path, private)
                .and_then(|file| read_identity_file(file, private))
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
        };
        Self::from_pem(&named(chain, false)?, &named(key, true)?).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} and {} are not a PEM certificate and its PKCS#8 key",
                    chain.display(),
                    key.display()
                ),
            )
        })
    }
    /// [`Self::from_files`] for files that another process opened with [`open_identity_file`].
    pub fn from_opened(chain: std::fs::File, key: std::fs::File) -> std::io::Result<Self> {
        Self::from_pem(
            &read_identity_file(chain, false)?,
            &read_identity_file(key, true)?,
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a PEM certificate and its PKCS#8 key",
            )
        })
    }

    /// Decode a PEM certificate chain and unencrypted PKCS#8 key with the same
    /// size and key matching checks used by DER callers.
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self> {
        use rustls::pki_types::pem::PemObject;
        let chain = CertificateDer::pem_slice_iter(chain)
            .take(17)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(key)
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
        Self::from_pkcs8(chain, Zeroizing::new(key.secret_pkcs8_der().to_vec()))
    }

    pub fn from_pkcs8(
        chain: Vec<CertificateDer<'static>>,
        key: Zeroizing<Vec<u8>>,
    ) -> Result<Self> {
        if chain.is_empty()
            || chain.len() > 16
            || chain.iter().any(|c| c.len() > 64 * 1024)
            || key.len() > 64 * 1024
        {
            return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
        }
        let identity = Self { chain, key };
        identity.certified()?;
        Ok(identity)
    }
    /// The certificate with its key loaded for signing, for a TLS client of another protocol.
    pub fn certified(&self) -> Result<rustls::sign::CertifiedKey> {
        rustls::sign::CertifiedKey::from_der(self.chain.clone(), self.key_der(), &provider())
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))
    }
    fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key.to_vec()).into()
    }
    #[cfg(feature = "acme")]
    pub(crate) fn key_bytes(&self) -> &[u8] {
        &self.key
    }
    pub fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }
}

/// Open a certificate, or with `private` its key, without following a link to the key or waiting
/// for a pipe.
pub fn open_identity_file(path: &std::path::Path, private: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let no_follow = if private { nix::libc::O_NOFOLLOW } else { 0 };
        options.custom_flags(no_follow | nix::libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    if private {
        return rtk_crypto::private_fs::open(path);
    }
    options.open(path)
}

/// Read such a file, once what was opened is a file and, for a key, its owner's alone.
fn read_identity_file(file: std::fs::File, private: bool) -> std::io::Result<Zeroizing<Vec<u8>>> {
    use std::io::{self, Read};
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("TLS input must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if private
            && (meta.permissions().mode() & 0o077 != 0
                || meta.uid() != nix::unistd::geteuid().as_raw())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS key must be owner-only",
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    if private {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private TLS file permissions unavailable",
        ));
    }
    let limit = if private { 128 * 1024 } else { 2 * 1024 * 1024 };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("TLS input exceeds size limit"));
    }
    Ok(bytes)
}

struct TlsClock(Arc<dyn Clock>);
impl std::fmt::Debug for TlsClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsClock")
    }
}
impl rustls::time_provider::TimeProvider for TlsClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_millis(
            self.0.now().as_millis(),
        )))
    }
}

/// Only this checked wrapper is accepted by outbound constructors.
#[derive(Clone)]
pub struct ClientTls {
    pub(crate) config: Arc<ClientConfig>,
}
impl ClientTls {
    pub fn new(
        roots: TrustRoots,
        pins: Option<SpkiPins>,
        identity: Option<&TlsIdentity>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let provider = provider();
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots.store()?), provider.clone())
                .build()
                .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
        let verifier: Arc<dyn ServerCertVerifier> = match pins {
            Some(pins) => Arc::new(PinnedVerifier {
                inner: verifier,
                pins,
            }),
            None => verifier,
        };
        let builder = ClientConfig::builder_with_details(provider, Arc::new(TlsClock(clock)))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut config = match identity {
            Some(identity) => builder
                .with_client_auth_cert(identity.chain.clone(), identity.key_der())
                .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?,
            None => builder.with_no_client_auth(),
        };
        config.enable_early_data = false;
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            config: Arc::new(config),
        })
    }
}

/// Construct a TLS 1.3 server, optionally requiring a client certificate rooted in
/// the supplied org CA. Callers own listeners and handshake/idle deadlines.
pub fn server_config(
    identity: &TlsIdentity,
    client_roots: Option<TrustRoots>,
    clock: Arc<dyn Clock>,
) -> Result<Arc<ServerConfig>> {
    let provider = provider();
    let builder = ServerConfig::builder_with_details(provider.clone(), Arc::new(TlsClock(clock)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
    let builder = match client_roots {
        Some(roots) => builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots.store()?),
                provider,
            )
            .build()
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?,
        ),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(identity.chain.clone(), identity.key_der())
        .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// A server takes one complete configuration at accept time (§4.9, §5).
/// Established connections retain their configuration when a renewal is installed.
#[derive(Clone)]
pub enum ServerTls {
    Fixed(Arc<ServerConfig>),
    #[cfg(feature = "acme")]
    Managed(crate::acme::CertificateLifecycle),
}
impl ServerTls {
    pub fn current(&self) -> Option<Arc<ServerConfig>> {
        match self {
            Self::Fixed(config) => Some(config.clone()),
            #[cfg(feature = "acme")]
            Self::Managed(lifecycle) => lifecycle.current(),
        }
    }
}
impl From<Arc<ServerConfig>> for ServerTls {
    fn from(config: Arc<ServerConfig>) -> Self {
        Self::Fixed(config)
    }
}

#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: SpkiPins,
}
impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_server_cert(cert, chain, name, ocsp, now)?;
        let pin = SpkiPin::from_certificate(cert.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !self.pins.0.contains(&pin) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
