use crate::error::{Error, ErrorKind, Result};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
};
use tokio::net::{TcpSocket, TcpStream};

/// Seam for the system's names and connections, and for controllable DNS tests. Implementations must
/// return every A and AAAA answer; callers validate the complete answer set.
pub trait Dns: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;

    /// Open a connection to an address of such an answer, once the caller has validated it. A
    /// process that may open none itself has another one do both.
    fn connect(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + '_>> {
        Box::pin(connect_directly(address, source))
    }
}

/// Connect from this process, from the local address `source` if one is given. There is no
/// fallback to another one.
pub async fn connect_directly(
    address: SocketAddr,
    source: Option<IpAddr>,
) -> io::Result<TcpStream> {
    let Some(source) = source else {
        return TcpStream::connect(address).await;
    };
    if source.is_ipv4() != address.is_ipv4() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let socket = if source.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }?;
    socket.bind(SocketAddr::new(source, 0))?;
    socket.connect(address).await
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
            use hickory_resolver::proto::rr::RecordType;
            let name = format!("{host}.");
            // lookup_ip's combined strategy suppresses an error in one family if the
            // other succeeds. A timeout/SERVFAIL must not hide denied AAAA answers.
            let (v4, v6) = tokio::join!(
                self.0.lookup(name.as_str(), RecordType::A),
                self.0.lookup(name.as_str(), RecordType::AAAA)
            );
            merge_answers([v4, v6])
        })
    }
}

fn merge_answers(
    results: [std::result::Result<hickory_resolver::lookup::Lookup, hickory_resolver::net::NetError>;
        2],
) -> Result<Vec<IpAddr>> {
    use hickory_resolver::proto::rr::RData;
    let mut addresses = Vec::new();
    for result in results {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::{
        lookup::Lookup,
        net::{DnsError, NetError, NoRecords},
        proto::{
            op::{Query, ResponseCode},
            rr::{
                Name, RData, RecordType,
                rdata::{A, AAAA},
            },
        },
    };

    #[test]
    fn merge_keeps_both_families_and_only_accepts_definitive_no_data() {
        let name = Name::from_ascii("sink.test.").unwrap();
        let a_query = Query::query(name.clone(), RecordType::A);
        let aaaa_query = Query::query(name, RecordType::AAAA);
        let a = Lookup::from_rdata(a_query.clone(), RData::A(A("8.8.8.8".parse().unwrap())));
        let aaaa = Lookup::from_rdata(
            aaaa_query.clone(),
            RData::AAAA(AAAA("::1".parse().unwrap())),
        );
        let addresses = merge_answers([Ok(a.clone()), Ok(aaaa.clone())]).unwrap();
        assert_eq!(
            addresses,
            ["8.8.8.8".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()]
        );
        assert_eq!(
            crate::NetworkPolicy::default()
                .validate(
                    crate::Destination::parse("https://sink.test").unwrap(),
                    &addresses
                )
                .unwrap_err()
                .kind,
            ErrorKind::AddressDenied
        );
        let nodata = || NetError::from(NoRecords::new(aaaa_query.clone(), ResponseCode::NoError));
        assert_eq!(
            merge_answers([Ok(a.clone()), Err(nodata())]).unwrap(),
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            merge_answers([Err(nodata()), Ok(aaaa.clone())]).unwrap(),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
        assert!(
            merge_answers([Err(nodata()), Err(nodata())])
                .unwrap()
                .is_empty()
        );
        for error in [
            NetError::from(DnsError::ResponseCode(ResponseCode::ServFail)),
            NetError::from(DnsError::ResponseCode(ResponseCode::Refused)),
            NetError::from(NoRecords::new(aaaa_query, ResponseCode::NXDomain)),
            NetError::from(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        ] {
            assert_eq!(
                merge_answers([Ok(a.clone()), Err(error.clone())])
                    .unwrap_err()
                    .kind,
                ErrorKind::Dns
            );
            assert_eq!(
                merge_answers([Err(error), Ok(aaaa.clone())])
                    .unwrap_err()
                    .kind,
                ErrorKind::Dns
            );
        }
    }
}
