//! Keeping an installation certified (PRD §4.1, §4.7).
//!
//! The founder uses its online authority key to renew its own credential on open and
//! those of its members during maintenance. When the root is kept separately, only
//! `rtkd org-root renew` replaces the authority key and its certificate. A daemon that belongs to another org renews nothing: it reads what
//! that org's authority journals for it, and asks where the org runs an authority service, which
//! journals nothing.

use crate::endpoint::EndpointRuntime;
use crate::ops::domain;
use crate::{Error, Result};
use rtk_crypto::KeyStore;
use rtk_types::Outcome;

/// Renew this daemon's authority certificate and credential if it founded their org and one of
/// them is due. `true` when it did.
pub async fn renew_own(runtime: &EndpointRuntime) -> Result<bool> {
    let (Ok(keys), Ok(identity)) = (runtime.identity_keys(), runtime.endpoint().identity().await)
    else {
        return Ok(false);
    };
    let Some(authority) = keys
        .signing_key(crate::endpoint::AUTHORITY_KEY)
        .map_err(domain)?
    else {
        return Ok(false);
    };
    let renewed = if let Some(online) = crate::founded_root::online(runtime.state_directory())? {
        runtime
            .endpoint()
            .renew_online(authority, online.configuration.statement.authority)
            .await
            .map_err(domain)?
    } else {
        if authority.verifying_key() != identity.authority.key {
            return Ok(false);
        }
        let root = keys
            .signing_key(crate::endpoint::ROOT_KEY)
            .map_err(domain)?
            .ok_or_else(|| {
                Error::refused(Outcome::TargetUnavailable, crate::founded_root::NEED_ROOT)
            })?;
        runtime
            .endpoint()
            .renew_founder(root, authority)
            .await
            .map_err(domain)?
    };
    if renewed {
        runtime.save_bootstrap(runtime.endpoint().identity().await.map_err(domain)?)?;
    }
    Ok(renewed)
}

/// Ask the org's authority service for this daemon's credential when it is due. It needs no broker
/// session, so a daemon that was off until its credential lapsed gets back in by itself.
pub(crate) async fn ask(runtime: &EndpointRuntime) -> Result<()> {
    let endpoint = runtime.endpoint();
    if !endpoint.wants_renewal().await.unwrap_or(false) || founded_here(runtime).await {
        return Ok(());
    }
    if let Some(renewal) = crate::roles::enrollment::credential(runtime).await?
        && endpoint.take_renewal(renewal).await.map_err(domain)?
    {
        runtime.save_bootstrap(endpoint.identity().await.map_err(domain)?)?;
    }
    Ok(())
}

/// Take on the renewal the org's authority journaled for this daemon's principal while it was
/// away, if its own credential is due: whatever runs next is refused with a lapsed one.
pub(crate) async fn catch_up(
    runtime: &EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    if endpoint.wants_renewal().await.map_err(domain)? {
        endpoint.sync_identity(client).await.map_err(domain)?;
    }
    Ok(())
}

/// How long before it lapses a credential that was not renewed is shown to a person. A renewal is
/// due two days earlier, so nobody is told of one that is merely about to happen.
const VISIBLE: rtk_types::DurationMs = rtk_types::DurationMs::from_days(8);

const OWN_LAPSED: &str = "the credential of this installation has expired and it could not renew it: the root key of its organization is missing here, was replaced, or was declared compromised";
const MEMBER_LAPSED: &str = "the credential of this identity has expired: the identity authority of its organization has to renew it, so ask whoever runs that to start it, and then run `rtk up` again. Nothing has to be enrolled again";
const NOT_BEGUN: &str = "the credential of this identity begins on a day that has not come: it was issued while a clock was ahead. If the clock of this machine is behind, set it right. Otherwise the identity authority of its organization issues it again, once its own clock is right, and `rtk up` then works";
const OWN_OVERDUE: &str = "this installation has not been able to renew its own credential: the root key of its organization is missing here, was replaced, or was declared compromised";
const MEMBER_OVERDUE: &str = "the identity authority of its organization has not renewed it: ask whoever runs that to start it";

const SERVER_ROOT: &str = "the server does not accept this identity. The root of its organization was changed: the server may still stand on the earlier one, so ask whoever runs it whether they installed the present root with `rtkd org-root install`, and the organization's operator whether this identity still belongs to it";
const NOT_KNOWN_YET: &str = "the server does not accept this device. It learns of a device that was just linked from the identity authority of its organization, about a minute later and only while that runs: wait a moment and run `rtk up` again. If this goes on, the device was removed from its identity, or its organization belongs to another server: ask whoever runs the organization which of the two it is";
const NO_CONNECTION: &str = "this device gets no connection to its server: check that the server runs and that this computer reaches it, and then run this command again";
const REMOVED: &str = "somebody recovered this identity with its recovery code and removed this device. If that was not you, object within 72 hours of that recovery: `rtk daemon status` says how and until when";

/// Whether the authority key that certifies this daemon's principal is kept here.
async fn founded_here(runtime: &EndpointRuntime) -> bool {
    let Ok(identity) = runtime.endpoint().identity().await else {
        return false;
    };
    crate::identity::founded_org(runtime, identity.credential.statement.org)
        .await
        .unwrap_or(false)
}

const REVIEW: &str = "it accepts no new conversations, invitations or requests by itself after that, until a person reviews what it accepts: `rtk consent review`, with `--agent NAME` for a further agent";

/// What this daemon's principal works with, should have been renewed by now and was not.
pub async fn overdue(runtime: &EndpointRuntime) -> Vec<rtk_api::dto::Expiring> {
    let endpoint = runtime.endpoint();
    let review = endpoint.consent_review_needed().await.ok().flatten();
    let review = review.map(|expires| rtk_api::dto::Expiring {
        principal: runtime.principal(),
        what: rtk_api::dto::ExpiringThing::ConsentReview,
        expires,
        lapsed: expires <= endpoint.now(),
        remedy: REVIEW.into(),
    });
    overdue_credential(runtime)
        .await
        .into_iter()
        .chain(review)
        .chain(crate::appeal::notices(runtime).await)
        .chain(crate::appeal::waiting(runtime).await)
        .collect()
}

async fn overdue_credential(runtime: &EndpointRuntime) -> Option<rtk_api::dto::Expiring> {
    let expires = runtime.endpoint().credential_expiry().await.ok()?;
    let now = runtime.endpoint().now();
    if expires > now.saturating_add(VISIBLE) {
        return None;
    }
    let lapsed = expires <= now;
    let remedy = match (founded_here(runtime).await, lapsed) {
        (true, _)
            if crate::founded_root::online(runtime.state_directory())
                .ok()
                .flatten()
                .is_some() =>
        {
            crate::founded_root::NEED_ROOT
        }
        (true, true) => OWN_LAPSED,
        (true, false) => OWN_OVERDUE,
        (false, true) => MEMBER_LAPSED,
        (false, false) => MEMBER_OVERDUE,
    };
    Some(rtk_api::dto::Expiring {
        principal: runtime.principal(),
        what: rtk_api::dto::ExpiringThing::Credential,
        expires,
        lapsed,
        remedy: remedy.into(),
    })
}

/// Whether the org's root is not its first one any more, as this device trusts it.
async fn root_changed(runtime: &EndpointRuntime) -> bool {
    let endpoint = runtime.endpoint();
    let Ok(identity) = endpoint.identity().await else {
        return false;
    };
    let root = endpoint.org_root(identity.credential.statement.org).await;
    root.is_ok_and(|root| root.generation() > 0)
}

/// What to say of a broker session that `client` did not get in time.
pub(crate) fn unanswered(client: &rtk_sdk::BrokerClient) -> &'static str {
    match &*client.status().borrow() {
        rtk_sdk::ClientStatus::Disconnected(Some(Outcome::NotAdmitted)) => NOT_KNOWN_YET,
        rtk_sdk::ClientStatus::Disconnected(Some(Outcome::SignatureInvalid)) => {
            "session signature verification failed. Check the server's identity against the provisioned connection and see `rtk logs` for the failed step."
        }
        _ => NO_CONNECTION,
    }
}

/// Why no broker session could be established: a lapsed credential, where that is the reason, in
/// words that say what helps.
pub(crate) async fn session_refusal(
    runtime: &EndpointRuntime,
    error: rtk_sdk::SdkError,
    context: &'static str,
) -> Error {
    let begins = runtime.endpoint().credential_begins().await;
    if begins.is_ok_and(|begins| begins > runtime.endpoint().now()) {
        return Error::refused(Outcome::PolicyInputStale, NOT_BEGUN);
    }
    let lapsed = runtime
        .endpoint()
        .credential_expiry()
        .await
        .is_ok_and(|expires| expires <= runtime.endpoint().now());
    if !lapsed {
        let outcome = rtk_types::HasOutcome::outcome(&error);
        if crate::appeal::may_be_removed(&outcome)
            && crate::appeal::read(runtime).await.is_ok()
            && !crate::appeal::notices(runtime).await.is_empty()
        {
            return Error::refused(Outcome::PolicyDenied, REMOVED);
        }
        if outcome == Outcome::NotAdmitted && root_changed(runtime).await {
            return Error::refused(outcome, SERVER_ROOT);
        }
        return crate::endpoint::assembly(error, context);
    }
    Error::refused(
        Outcome::PolicyInputStale,
        if founded_here(runtime).await {
            if crate::founded_root::online(runtime.state_directory())
                .ok()
                .flatten()
                .is_some()
            {
                crate::founded_root::NEED_ROOT
            } else {
                OWN_LAPSED
            }
        } else {
            MEMBER_LAPSED
        },
    )
}
