//! §4.9. A certificate that could not be renewed serves until it ends, and a later one replaces it.
use rtk_env::ManualClock;
use rtk_harness::Error;
use rtk_net::{acme::CertificateLifecycle, tls::TlsIdentity};
use rtk_types::Timestamp;
use std::sync::Arc;

fn certificate(from: i32, to: i32) -> Result<TlsIdentity, Error> {
    let key = rcgen::KeyPair::generate().map_err(|_| Error::Worker)?;
    let mut params = rcgen::CertificateParams::new(vec!["broker.example.test".into()])
        .map_err(|_| Error::Worker)?;
    params.not_before = rcgen::date_time_ymd(from, 1, 1);
    params.not_after = rcgen::date_time_ymd(to, 1, 1);
    let leaf = params.self_signed(&key).map_err(|_| Error::Worker)?;
    Ok(TlsIdentity::from_pkcs8(
        vec![leaf.der().clone()],
        zeroize::Zeroizing::new(key.serialize_der()),
    )?)
}

pub fn run() -> Result<(), Error> {
    // 1 January of 2027, 2028 and 2029.
    let [start, end, later] =
        [1_798_761_600_000, 1_830_297_600_000, 1_861_920_000_000].map(Timestamp::from_millis);
    let clock = Arc::new(ManualClock::new(start));
    let mut lifecycle = CertificateLifecycle::new(&certificate(2027, 2028)?, clock.clone())?;
    let fresh = !lifecycle.due() && lifecycle.current().is_some();
    clock.set(Timestamp::from_millis(end.as_millis() - 1));
    let kept = lifecycle.due()
        && lifecycle.current().is_some()
        && lifecycle.renewal_failed().serving_current_until == Some(end)
        // One that ends no later is no renewal.
        && lifecycle.install(&certificate(2027, 2028)?).is_err();
    clock.set(end);
    let ended = lifecycle.current().is_none();
    lifecycle
        .install(&certificate(2028, 2029)?)
        .map_err(|_| Error::Worker)?;
    let replaced = !lifecycle.due() && lifecycle.current().is_some();
    clock.set(later);
    if !(fresh && kept && ended && replaced && lifecycle.current().is_none()) {
        return Err(Error::Worker);
    }
    Ok(())
}
