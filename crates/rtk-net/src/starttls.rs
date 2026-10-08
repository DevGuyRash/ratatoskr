//! Only unauthenticated upgrade negotiation lives here. No credentials or mail
//! commands can be sent until the ordinary pinned TLS 1.3 handshake has succeeded.
use crate::{ErrorKind, Protocol};
use std::net::IpAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const MAX_NEGOTIATION_BYTES: usize = 16 * 1024;

pub(crate) async fn negotiate(stream: &mut TcpStream, protocol: Protocol) -> Result<(), ErrorKind> {
    let mut remaining = MAX_NEGOTIATION_BYTES;
    match protocol {
        Protocol::Smtp => {
            smtp_reply(stream, &mut remaining, b"220").await?;
            let local = stream.local_addr().map_err(|_| ErrorKind::Tls)?.ip();
            let literal = match local {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("IPv6:{ip}"),
            };
            stream
                .write_all(format!("EHLO [{literal}]\r\n").as_bytes())
                .await
                .map_err(|_| ErrorKind::Tls)?;
            if !smtp_reply(stream, &mut remaining, b"250").await? {
                return Err(ErrorKind::Tls);
            }
            stream
                .write_all(b"STARTTLS\r\n")
                .await
                .map_err(|_| ErrorKind::Tls)?;
            smtp_reply(stream, &mut remaining, b"220").await?;
        }
        Protocol::Imap => {
            let greeting = line(stream, &mut remaining, 8192).await?;
            let mut words = greeting.split(|b| *b == b' ');
            if words.next() != Some(b"*".as_slice())
                || !words
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case(b"OK"))
            {
                return Err(ErrorKind::Tls);
            }
            stream
                .write_all(b"rtk0 STARTTLS\r\n")
                .await
                .map_err(|_| ErrorKind::Tls)?;
            loop {
                let response = line(stream, &mut remaining, 8192).await?;
                let mut words = response.split(|b| *b == b' ');
                match (words.next(), words.next()) {
                    (Some(b"rtk0"), Some(status)) if status.eq_ignore_ascii_case(b"OK") => break,
                    (Some(b"*"), Some(status)) if !status.eq_ignore_ascii_case(b"BYE") => {}
                    _ => return Err(ErrorKind::Tls),
                }
            }
        }
        _ => {}
    }
    Ok(())
}

async fn smtp_reply(
    stream: &mut TcpStream,
    remaining: &mut usize,
    expected: &[u8; 3],
) -> Result<bool, ErrorKind> {
    let mut starttls = false;
    loop {
        let response = line(stream, remaining, 512).await?;
        if response.get(..3) != Some(expected) {
            return Err(ErrorKind::Tls);
        }
        if let Some(text) = response.get(4..) {
            starttls |= text.eq_ignore_ascii_case(b"STARTTLS");
        }
        match response.get(3) {
            None | Some(b' ') => return Ok(starttls),
            Some(b'-') => {}
            _ => return Err(ErrorKind::Tls),
        }
    }
}

async fn line(
    stream: &mut TcpStream,
    remaining: &mut usize,
    max: usize,
) -> Result<Vec<u8>, ErrorKind> {
    let mut bytes = Vec::new();
    // Read only through CRLF, never read ahead across the TLS upgrade boundary.
    loop {
        if *remaining == 0 || bytes.len() == max {
            return Err(ErrorKind::Tls);
        }
        *remaining -= 1;
        let byte = stream.read_u8().await.map_err(|_| ErrorKind::Tls)?;
        bytes.push(byte);
        if byte == b'\n' {
            if !bytes.ends_with(b"\r\n") {
                return Err(ErrorKind::Tls);
            }
            bytes.truncate(bytes.len() - 2);
            if bytes.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
                return Err(ErrorKind::Tls);
            }
            return Ok(bytes);
        }
    }
}
