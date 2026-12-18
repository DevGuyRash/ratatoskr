//! PRD §15.3 W8. One process per agent, identical for the X2 and direct paths.
#![forbid(unsafe_code)]

use std::env;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_us() -> Result<u64, Box<dyn std::error::Error>> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}

fn main() -> std::process::ExitCode {
    // Never include the request, URL, mount or response body in tool diagnostics.
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let start: u64 = args.next().ok_or("start")?.parse()?;
    let uses: u64 = args.next().ok_or("uses")?.parse()?;
    let period: u64 = args.next().ok_or("period")?.parse()?;
    let form = args.next().ok_or("form")?;
    let origin = args.next().ok_or("origin")?;
    let mounted = env::var("SERVICE").ok();
    let ca = std::fs::read(env::var("SSL_CERT_FILE")?)?;
    let mut builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .http1_only()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca)?])
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(10));
    if mounted.is_some() && form == "contained" {
        builder = builder.proxy(reqwest::Proxy::https(env::var("HTTPS_PROXY")?)?);
    }
    let client = builder.build()?;
    for i in 0..uses {
        let size = [256, 4096, 16384][(i % 3) as usize];
        let request = match (form.as_str(), mounted.as_deref()) {
            ("bound", Some(adapter)) => client.post(adapter).body(format!(
                r#"{{"use":"bound:acme-http:get_order","parameters":{{"order":"w8-{size}"}}}}"#
            )),
            ("bound", None) => client.get(format!("{origin}/v1/orders/w8-{size}")),
            ("contained", service) => {
                let get = client.get(format!("{origin}/resource/workload/w8-{size}"));
                match service {
                    Some(placeholder) => get.bearer_auth(placeholder),
                    None => get,
                }
            }
            _ => return Err("form".into()),
        };
        let due = start
            .checked_add(i.checked_mul(period).ok_or("period")?)
            .ok_or("due")?;
        let begin = loop {
            let now = now_us()?;
            if now >= due {
                break now;
            }
            std::thread::sleep(Duration::from_micros(due - now));
        };
        let started = Instant::now();
        let response = request.send()?.error_for_status()?;
        let status = response.status().as_u16();
        let bytes = response.bytes()?.len();
        let nanos = started.elapsed().as_nanos();
        println!("{status} {bytes} {nanos} {begin} {}", now_us()?);
    }
    Ok(())
}
