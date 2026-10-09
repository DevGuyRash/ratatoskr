//! §17.5 code provenance: a signed local bundle on numeric loopback is path 3d; host-delivered
//! code is host-trusting even if reached through a loopback proxy.
use crate::{Error, Result};
use rtk_types::{ClientClass, ConfidentialityLabel};
use std::net::SocketAddr;
#[derive(Clone, Copy, Debug)]
pub enum FrontendSource {
    SignedLocalBundle(SocketAddr),
    HostOrigin,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontendClass {
    LocallyInstalledBundle,
    HostTrusting,
}
pub fn classify_frontend(source: FrontendSource) -> Result<FrontendClass> {
    match source {
        FrontendSource::SignedLocalBundle(addr) if addr.ip().is_loopback() => {
            Ok(FrontendClass::LocallyInstalledBundle)
        }
        FrontendSource::SignedLocalBundle(_) => {
            Err(Error::denied("local bundle must be served over loopback"))
        }
        FrontendSource::HostOrigin => Ok(FrontendClass::HostTrusting),
    }
}
impl FrontendClass {
    pub fn client_class(self) -> ClientClass {
        match self {
            Self::LocallyInstalledBundle => ClientClass::Native,
            Self::HostTrusting => ClientClass::HostTrusting,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::LocallyInstalledBundle => "locally installed bundle",
            Self::HostTrusting => "host-trusting",
        }
    }
    pub fn require_space(self, label: ConfidentialityLabel) -> Result<()> {
        let facts = rtk_labels::ConfigFacts {
            host_confidential: label == ConfidentialityLabel::HostConfidential,
            host_trusting_device: self == Self::HostTrusting,
            admission_host_independent: true,
            witnesses_independent: true,
            ..Default::default()
        };
        if let Some(v) = rtk_labels::combinations::validate(&facts)
            .prohibited
            .first()
        {
            Err(Error::refused(
                v.outcome.clone(),
                "host-trusting session in host-confidential space",
            ))
        } else {
            Ok(())
        }
    }
}
