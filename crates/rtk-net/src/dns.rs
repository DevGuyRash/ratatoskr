use crate::error::{Error, ErrorKind, Result};
use std::{future::Future, net::IpAddr, pin::Pin};

/// Resolver seam for system DNS and controllable DNS tests. Implementations must
/// return every A and AAAA answer; callers validate the complete answer set.
pub trait Dns: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;
}

pub struct SystemDns(hickory_resolver::TokioResolver);
impl SystemDns {
    pub fn new() -> Result<Self> {
        let mut builder =
            hickory_resolver::Resolver::builder_tokio().map_err(|_| Error::new(ErrorKind::Dns))?;
        let options = builder.options_mut();
        options.ip_strategy = hickory_resolver::config::LookupIpStrategy::Ipv4AndIpv6;
        options.cache_size = 0;
        // Fully qualified names below avoid search-domain and ndots substitutions.
        Ok(Self(
            builder.build().map_err(|_| Error::new(ErrorKind::Dns))?,
        ))
    }
}
impl Dns for SystemDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            use hickory_resolver::proto::rr::{RData, RecordType};
            let name = format!("{host}.");
            // lookup_ip's combined strategy suppresses an error in one family if the
            // other succeeds. A timeout/SERVFAIL must not hide denied AAAA answers.
            let (v4, v6) = tokio::join!(
                self.0.lookup(name.as_str(), RecordType::A),
                self.0.lookup(name.as_str(), RecordType::AAAA)
            );
            let mut addresses = Vec::new();
            for result in [v4, v6] {
                match result {
                    Ok(records) => {
                        for record in records.answers() {
                            match &record.data {
                                RData::A(ip) => addresses.push(IpAddr::V4(ip.0)),
                                RData::AAAA(ip) => addresses.push(IpAddr::V6(ip.0)),
                                _ => {}
                            }
                        }
                    }
                    Err(error) if error.is_no_records_found() && !error.is_nx_domain() => {}
                    Err(_) => return Err(Error::new(ErrorKind::Dns)),
                }
            }
            Ok(addresses)
        })
    }
}

pub(crate) struct PinnedResolver {
    pub host: String,
    pub address: std::net::SocketAddr,
}
impl reqwest::dns::Resolve for PinnedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let address = self.address;
        let allowed = self.host == name.as_str();
        Box::pin(async move {
            if !allowed {
                return Err(Box::new(std::io::Error::other("unpinned name"))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(std::iter::once(address)) as reqwest::dns::Addrs)
        })
    }
}
