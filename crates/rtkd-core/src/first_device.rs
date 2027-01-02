//! A person's first device (PRD §4.2, §4.6, §20.1): the native client that enrolls it, on a computer
//! of theirs that hosts no agent.
//!
//! The invitation comes from the organization, after sign-in, by hand or behind a link (§13.5), and the device
//! makes every key itself: its own, two controller keys and the recovery signer. The person reads
//! in the terminal what that creates and confirms it, then authenticates with a passkey or a
//! security key. A browser is the only program that reaches those on every platform, so this
//! process serves it one page over loopback, from its own signed binary; no host's code takes part.
//! The organization's authority checks the confirmation and the passkey before it certifies
//! anybody, and once it did, the recovery code is shown here until the person confirms writing it down.
use crate::{
    Error, Result, endpoint::EndpointRuntime, ops::domain, recovery::CodeRecipient,
    secret_confirmation::DeviceInput,
};
use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use rtk_crypto::{KeyStore, OsRng, WebAuthnRelyingParty};
use rtk_identity::{EnrollmentAuthentication, EnrollmentTicket, FirstDeviceAuthentication};
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, ControllerSignature, KeyMaterial,
    Signed,
};
use rtk_sdk::{TicketBearer, TicketHandoff, TicketPresented, TypedDecision};
use rtk_types::{HasOutcome, Outcome};
use std::{path::Path, sync::Arc};
use tokio::sync::mpsc;

/// The relying party of an organization's enrollments, with its origin. The page belongs to the
/// person's own computer, so it is on no domain; `rtkd server init` gives the authority the same.
pub const RELYING_PARTY: (&str, &str) = ("localhost", "http://localhost:47654");
const HOST: &str = "localhost:47654";
const PORT: u16 = 47654;
/// What the page posts when there is no passkey.
const NO_PASSKEY: &str = r#"{"unavailable":true}"#;
const PAGE: &str = include_str!("first_device/passkey.html");

/// The key the recovery code is released to. It stays until the person confirms transcription, so that an answer
/// that got lost costs the person nothing.
const RECIPIENT: &str = "first-device-recovery";

/// Enroll this computer as a person's first device. Read the invitation file only
/// if enrollment still needs it. An installed device can finish transcription offline.
pub async fn enroll_from_file(state: &Path, invitation: &Path) -> Result<()> {
    enroll(state, Some(invitation), None, None).await
}

/// Enroll through the organization's own sign-in, optionally started by a daemon.
pub async fn org_sign_in(state: &Path, handover: Option<&Path>) -> Result<()> {
    enroll(state, None, handover, None).await
}

/// Enroll with an optional identity-only external attestation on this device.
pub async fn enroll(
    state: &Path,
    invitation: Option<&Path>,
    handover: Option<&Path>,
    attest: Option<&Path>,
) -> Result<()> {
    let agent = attest
        .map(crate::external_signing::Agent::read)
        .transpose()?;
    #[cfg(feature = "test-support")]
    let runtime = if std::env::var_os("RTK_E2E_LATE_ENROLLMENT").is_some() {
        use rtk_env::{Clock, ManualClock, SystemClock};
        let now = SystemClock
            .now()
            .saturating_add(rtk_types::DurationMs::from_hours(1));
        EndpointRuntime::open_at(
            state,
            &crate::endpoint::EnrollAs::Person,
            Arc::new(ManualClock::new(now)),
        )
        .await?
    } else {
        EndpointRuntime::open(state).await?
    };
    #[cfg(not(feature = "test-support"))]
    let runtime = EndpointRuntime::open(state).await?;
    let endpoint = runtime.endpoint();
    // No daemon ran here yet that would have given the endpoint its deployment's bounds (§3.9).
    let settings = state.join("daemon.toml");
    if settings.try_exists()? {
        let settings = crate::config::DaemonConfig::load(settings)?;
        endpoint
            .configure_security_bounds(settings.security_bounds()?)
            .await
            .map_err(domain)?;
    }
    let keys = runtime.identity_keys()?;
    crate::identity::install_webauthn(
        endpoint,
        WebAuthnRelyingParty::new(RELYING_PARTY.0, RELYING_PARTY.1).map_err(domain)?,
    )?;
    let held = CodeRecipient::load(&runtime, RECIPIENT)?;
    let mut input = DeviceInput::stdin();
    match endpoint.identity().await {
        Ok(_) => {
            let recipient = held.ok_or_else(|| Error::denied("this device is already enrolled"))?;
            return show_code(&runtime, &recipient, state, &mut input, agent.as_ref()).await;
        }
        Err(error) if error.outcome() == Outcome::NotAdmitted => {}
        Err(error) => return Err(domain(error)),
    }
    runtime.enrollment()?;
    let recipient = match held {
        Some(recipient) => recipient,
        None => CodeRecipient::create(&runtime, RECIPIENT)?,
    };
    let controllers = crate::identity::controller_set(&keys)?;
    let present = async |ticket, confirmation, authentication| {
        endpoint
            .present_enrollment_ticket(
                ticket,
                controllers.clone(),
                Some(recipient.public_key()),
                confirmation,
                authentication,
            )
            .await
    };
    let mut saved = match invitation {
        None => crate::oidc::saved(&runtime, &recipient)?,
        Some(_) => None,
    };
    let (proposal, invited, invitation) = loop {
        let resuming = saved.is_some();
        let text = match (invitation, saved.take()) {
            (Some(path), _) => zeroize::Zeroizing::new(std::fs::read_to_string(path)?),
            (_, Some(text)) => {
                println!("Resuming the enrollment you signed in for earlier.");
                text
            }
            _ => crate::oidc::sign_in(&runtime, handover, &recipient).await?,
        };
        let (invited, ticket) = Invited::read(&runtime, &text).await?;
        if ticket.mode != rtk_identity::EnrollmentMode::HumanFirstDevice {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this invitation is for an agent: ask for one made with `--human`, or for a link made with `--enroll person`",
            ));
        }
        if invited.resumed(&runtime).await? {
            return show_code(&runtime, &recipient, state, &mut input, agent.as_ref()).await;
        }
        // The SDK returns an earlier presentation even after expiry. Only
        // the issuer can tell whether that presentation reached it in time.
        match present(ticket, None, None).await {
            Ok(TicketPresented::Ceremony(proposal)) => break (proposal, invited, text),
            Ok(TicketPresented::Presentation(presentation)) => {
                println!("Going on with what you confirmed earlier.");
                match invited.admit(&runtime, *presentation).await {
                    Err(Error::Refused {
                        context: crate::identity::TICKET_REFUSED,
                        ..
                    }) if resuming => continue,
                    result => result?,
                }
                return show_code(&runtime, &recipient, state, &mut input, agent.as_ref()).await;
            }
            Err(rtk_sdk::SdkError::Identity(rtk_identity::IdentityError::TicketNotUsable))
                if resuming =>
            {
                continue;
            }
            Err(error) => return Err(domain(error)),
        }
    };
    let shown = endpoint.proposal(proposal).await.map_err(domain)?;
    let deadline = crate::secret_confirmation::decision_deadline(&runtime, &shown.proposal);
    // The page shows the same code, so that the person sees it belongs to this decision.
    let mut code = String::new();
    input
        .confirmed_by_human(deadline, |fresh| {
            println!(
                "{}\n\nDo this only on a computer of your own where no agent runs. To confirm, type: CONFIRM {fresh}",
                shown.text
            );
            fresh.clone_into(&mut code);
            Ok(())
        })
        .await?;
    let device = keys
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotAdmitted, "device key"))?;
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal,
            class: shown.proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: shown.digest,
            channel: CeremonyChannel::SeparateDevice,
            device: runtime.device(),
            confirmed_at: endpoint.now(),
        },
        &device,
    )
    .map_err(domain)?;
    let TypedDecision::FirstDeviceEnrollment(decision) =
        rtk_codec::from_slice(&shown.proposal.decision).map_err(domain)?
    else {
        return Err(Error::malformed("first-device ceremony"));
    };
    let challenge = FirstDeviceAuthentication {
        ticket: decision.ticket,
        principal: shown.proposal.principal,
        device: decision.device,
        device_key: decision.device_key,
        controllers: decision.controllers.clone(),
        recovery_key: decision.recovery_key,
        proposal,
    }
    .challenge()
    .map_err(domain)?;
    let authentication = authenticate(shown.proposal.principal, challenge, &code, deadline).await?;
    let TicketPresented::Presentation(presentation) = present(
        Invited::read(&runtime, &invitation).await?.1,
        Some(confirmation),
        Some(authentication),
    )
    .await
    .map_err(domain)?
    else {
        return Err(Error::denied("first-device presentation"));
    };
    println!("Asking the organization to admit you…");
    invited.admit(&runtime, *presentation).await?;
    show_code(&runtime, &recipient, state, &mut input, agent.as_ref()).await
}

/// Keep the recipient until the person acknowledges the sheet.
async fn show_code(
    runtime: &EndpointRuntime,
    recipient: &CodeRecipient,
    state: &Path,
    input: &mut DeviceInput,
    agent: Option<&crate::external_signing::Agent>,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    if endpoint
        .recovery_code_recorded()
        .await
        .map_err(domain)?
        .is_none()
    {
        runtime
            .start_remote_broker(&runtime.enrollment()?.endpoint)
            .await?;
        crate::identity::require_recorded_code(runtime).await?;
    } else {
        crate::roles::enrollment::require_registration(runtime).await?;
    }
    if let Some(agent) = agent
        && let Err(error) = agent.enroll(runtime, input).await
    {
        eprintln!(
            "Enrollment has completed but the external binding was not confirmed. Check key list before retrying with device sign. Continue to save your recovery code."
        );
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Admission,
            "enrolled device could not confirm its external identity statement",
            outcome = error.outcome()
        );
        show_recovery_sheet(runtime, recipient, state, input).await?;
        return Err(error);
    }
    show_recovery_sheet(runtime, recipient, state, input).await
}

async fn show_recovery_sheet(
    runtime: &EndpointRuntime,
    recipient: &CodeRecipient,
    state: &Path,
    input: &mut DeviceInput,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let identity = endpoint.identity().await.map_err(domain)?;
    let sealed = endpoint
        .first_device_recovery_code()
        .await
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "first-device recovery code"))?;
    let secret = recipient.open(sealed.proposal, &sealed.code)?;
    // The original envelope survives a rotation. Show it only while this
    // device still recognizes the signer the code would give the person.
    let key = crate::recovery::signer(&secret)?.verifying_key();
    if endpoint.recovery_signer().await.map_err(domain)? != Some(key) {
        recipient.discard(runtime)?;
        return Err(Error::denied(
            "the recovery code from enrollment is no longer in force on this device. Run `rtk daemon status` to see which device used it and the deadline for an objection. If that was not you, use the `rtk controller object` command shown there before that deadline. The 72 hours began when the recovery was announced",
        ));
    }
    println!(
        "You are enrolled as {principal}.\n\n  Recovery code   {}\n\nWrite down the code and the principal and keep them apart from this computer. You can repeat this command until you confirm. Whoever has it can take over your identity, so type it only into `rtkd recovery` on a device of your own. It also opens the backups you make. Without it and without a device, only the organization can give you a new identity.\n\nNext: rtk --state-dir {} daemon run",
        crate::recovery::written(&secret).as_str(),
        state.display(),
        principal = identity.certificate.statement.principal,
    );
    recipient
        .finish(runtime, input, |confirm| {
            println!("Once you have written it down, type: CONFIRM {confirm}");
            Ok(())
        })
        .await?;
    crate::oidc::forget(state);
    Ok(())
}

/// How the person was invited, beside the ticket itself.
enum Invited {
    /// They hold the ticket's bearer token.
    ByHand(TicketBearer),
    Service(TicketBearer),
    /// They hold a link whose creator compares a code with them (§13.5).
    ByLink(rtk_types::LinkId, rtk_net::Network),
}
/// How often a link is asked whether its creator decided.
const ASK_LINK: std::time::Duration = std::time::Duration::from_secs(3);
/// While it gives no answer: less and less often, and at least this often.
const ASK_LINK_AT_LEAST: std::time::Duration = std::time::Duration::from_mins(1);
/// After so many tries without an answer the person hears that the link may be gone.
const TOLD_AFTER: u32 = 3;

impl Invited {
    async fn read(runtime: &EndpointRuntime, invitation: &str) -> Result<(Self, EnrollmentTicket)> {
        let invitation = invitation.trim();
        if !invitation.starts_with("https://") {
            let TicketHandoff { ticket, bearer } =
                TicketHandoff::parse(invitation).map_err(|_| {
                    Error::malformed("invitation: copy it whole, with the part after `#`")
                })?;
            let issuer = match ticket.issuer {
                rtk_identity::TicketIssuer::Org(_) => Self::Service(bearer),
                rtk_identity::TicketIssuer::Principal(_) => Self::ByHand(bearer),
            };
            return Ok((issuer, ticket));
        }
        let url = rtk_links::urls::OpenUrl::parse(invitation).map_err(domain)?;
        let network = runtime
            .link_network(url.destination().origin().as_str())
            .await?;
        // Opened once, the ticket stays here, so this can be read again.
        let (link, ticket) = runtime
            .endpoint()
            .open_enrollment_link(invitation, None, &network)
            .await
            .map_err(domain)?;
        Ok((Self::ByLink(link, network), ticket))
    }

    /// Have the organization admit this device as `presentation` says, and take on the identity it
    /// grants.
    async fn admit(
        &self,
        runtime: &EndpointRuntime,
        presentation: rtk_identity::TicketPresentation,
    ) -> Result<()> {
        let endpoint = runtime.endpoint();
        let approval = match self {
            Self::Service(bearer) => {
                crate::roles::enrollment::enroll_person(
                    runtime,
                    bearer.claim(presentation).map_err(domain)?,
                )
                .await?
            }
            Self::ByHand(bearer) => {
                let claim = bearer.claim(presentation).map_err(domain)?;
                crate::identity::redeem_remotely(runtime, &claim).await?
            }
            Self::ByLink(link, network) => {
                let redeemed = endpoint.redeem_enrollment_link(*link, presentation).await;
                answered(endpoint, redeemed.map_err(domain)?, network).await?
            }
        };
        rtk_env::failpoint!("first-device.before-install").map_err(domain)?;
        take_on(runtime, approval).await
    }

    /// Go on with a link this device redeemed before. Its answer stays there for days, also when
    /// the link and its ticket have expired since. `false` when there is nothing to go on with.
    async fn resumed(&self, runtime: &EndpointRuntime) -> Result<bool> {
        let Self::ByLink(link, network) = self else {
            return Ok(false);
        };
        let endpoint = runtime.endpoint();
        let redeemed = endpoint.enrollment_link_redemption(*link).await;
        let Some(redeemed) = redeemed.map_err(domain)? else {
            return Ok(false);
        };
        let approval = answered(endpoint, redeemed, network).await?;
        take_on(runtime, approval).await?;
        Ok(true)
    }
}

async fn take_on(runtime: &EndpointRuntime, approval: rtk_identity::LinkApproval) -> Result<()> {
    let identity = crate::identity::install_link(runtime.endpoint(), approval).await?;
    runtime.save_bootstrap(identity)?;
    rtk_env::failpoint!("first-device.installed").map_err(domain)
}

/// What the creator of the link `redeemed` made of this device, once they compared its code.
async fn answered(
    endpoint: &rtk_sdk::Endpoint,
    redeemed: rtk_sdk::LinkRedemption,
    network: &rtk_net::Network,
) -> Result<rtk_identity::LinkApproval> {
    println!(
        "Compare this code with whoever sent you the link, in person or on a call:\n\n  Code   {}\n\nThis goes on once they said yes. You can stop it and run the same command again.",
        redeemed.code
    );
    let mut missed = 0_u32;
    loop {
        let answer = endpoint
            .enrollment_link_answer(redeemed.link, network)
            .await;
        missed = match &answer {
            Ok(_) => 0,
            Err(_) => missed.saturating_add(1),
        };
        match answer {
            Ok(Some(rtk_sdk::LinkAnswer::Approval(approval))) => return Ok(*approval),
            Ok(Some(rtk_sdk::LinkAnswer::OrgTicket(..))) => {
                return Err(Error::denied("an organization's ticket is for an agent"));
            }
            Ok(None) => {}
            Err(error @ rtk_sdk::SdkError::EnrollmentUnresolved) => return Err(domain(error)),
            Err(error) => match HasOutcome::outcome(&error) {
                Outcome::NotFound => {
                    return Err(Error::refused(
                        Outcome::NotAdmitted,
                        "the link's time is over. If its server may only have been too slow, run the same command again, which is safe. Otherwise tell whoever sent it, and ask for a new one",
                    ));
                }
                // The server or the network is away for a moment, or the server does not find the
                // link, which it says of one that ended as well as of a slow look-up (§13.4).
                Outcome::TargetUnavailable
                | Outcome::OutcomeUnknown { .. }
                | Outcome::Overloaded
                | Outcome::Failed => {}
                _ => return Err(domain(error)),
            },
        }
        if missed == TOLD_AFTER {
            println!(
                "\nThe link was not found, or its server is too slow or away. This goes on trying until the link's time is over. If whoever sent it said no, or somebody else used it, stop this and ask for a new one."
            );
        }
        let longer = 1 << missed.saturating_sub(1).min(5);
        tokio::time::sleep((ASK_LINK * longer).min(ASK_LINK_AT_LEAST)).await;
    }
}

/// What the page posts. The person's browser made it; the authority checks every byte again.
#[derive(serde::Deserialize)]
struct Posted {
    registration: Registration,
    assertion: Assertion,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Registration {
    id: String,
    attestation_object: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Assertion {
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    signature: String,
}

enum Answer {
    Signed(Box<EnrollmentAuthentication>),
    /// The person or their browser says that there is no passkey to use.
    Unavailable,
}

struct Page {
    html: String,
    policy: String,
    party: WebAuthnRelyingParty,
    registration: rtk_crypto::PasskeyRegistration,
    challenge: [u8; 32],
    done: mpsc::Sender<Answer>,
}

/// Have the person make a passkey and sign `challenge` with it, in their browser.
async fn authenticate(
    principal: rtk_types::PrincipalId,
    challenge: [u8; 32],
    code: &str,
    deadline: tokio::time::Instant,
) -> Result<EnrollmentAuthentication> {
    let base64 = &data_encoding::BASE64URL_NOPAD;
    let random = || {
        let mut bytes = [0; 18];
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
        data_encoding::BASE64URL_NOPAD.encode(&bytes)
    };
    let party = WebAuthnRelyingParty::new(RELYING_PARTY.0, RELYING_PARTY.1).map_err(domain)?;
    let (options, registration) =
        party.start_registration(principal.as_bytes(), &principal.to_string());
    let options =
        serde_json::to_string(&options).map_err(|_| Error::malformed("passkey options"))?;
    let nonce = random();
    let html = PAGE
        .replace("@NONCE@", &nonce)
        .replace("@CODE@", code)
        // `<` cannot end the script element from inside a JSON string.
        .replace("@REGISTRATION@", &options.replace('<', "\\u003c"))
        .replace("@CHALLENGE@", &base64.encode(&challenge));
    let listeners = listen().await.map_err(|_| {
        Error::refused(
            Outcome::TargetUnavailable,
            "port 47654 of this computer is taken, and passkeys are tied to it: close the program that uses it",
        )
    })?;
    // Only the page opened from this address can answer: other programs do not know the path.
    let path = format!("/{}", random());
    let (done, mut answered) = mpsc::channel(1);
    let page = Arc::new(Page {
        html,
        policy: format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        ),
        party,
        registration,
        challenge,
        done,
    });
    let router = Router::new()
        .route(&path, get(show).post(take))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(page);
    println!(
        "Now authenticate with a passkey or a security key. Open this in a browser on this computer:\n\n  {}{path}\n\nThe passkey is made for this computer and for no website. Another program here could ask your browser to use it, so confirm in the browser only when you started the step yourself.\n",
        RELYING_PARTY.1
    );
    let mut servers = tokio::task::JoinSet::new();
    for listener in listeners {
        let router = router.clone();
        servers.spawn(async move { serve_page(listener, router).await });
    }
    let answer = tokio::select! {
        _ = servers.join_next() => {
            return Err(Error::refused(Outcome::Failed, "passkey page"));
        }
        answer = tokio::time::timeout_at(deadline, answered.recv()) => answer.ok().flatten(),
    };
    // Let the browser read that its answer arrived.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    match answer {
        Some(Answer::Signed(authentication)) => Ok(*authentication),
        Some(Answer::Unavailable) => Err(Error::refused(
            Outcome::CapabilityAbsent,
            "this browser or device has no passkey, and a person enrolls with one: use another browser or a security key. Nothing was enrolled, and the invitation is still good",
        )),
        None => Err(Error::refused(
            Outcome::CeremonyRequired,
            "nobody used a passkey in time: ask for a new invitation",
        )),
    }
}

async fn serve_page(listener: rtk_ipc::Listening, router: Router) -> std::io::Result<()> {
    axum::serve(listener.socket, router).await
}

/// Listen on every loopback address a browser may try for `localhost`, so that no other account of
/// this computer receives the page's address on the one left out.
async fn listen() -> std::io::Result<Vec<rtk_ipc::Listening>> {
    let first = rtk_ipc::listen((std::net::Ipv4Addr::LOCALHOST, PORT).into()).await?;
    match rtk_ipc::listen((std::net::Ipv6Addr::LOCALHOST, PORT).into()).await {
        Ok(second) => Ok(vec![first, second]),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => Err(error),
        // This computer has no IPv6.
        Err(_) => Ok(vec![first]),
    }
}

/// Whether the request names exactly this page's `name`. A website whose own name leads to this
/// computer reaches the port under that name.
fn names(headers: &HeaderMap, name: header::HeaderName, expected: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    values.next().is_some_and(|value| value == expected) && values.next().is_none()
}

async fn show(State(page): State<Arc<Page>>, headers: HeaderMap) -> Response {
    if !names(&headers, header::HOST, HOST) {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
            (header::CONTENT_SECURITY_POLICY, page.policy.clone()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (header::REFERRER_POLICY, "no-referrer".to_owned()),
        ],
        page.html.clone(),
    )
        .into_response()
}

async fn take(State(page): State<Arc<Page>>, headers: HeaderMap, body: String) -> Response {
    // Browsers send both with every such request.
    if !names(&headers, header::HOST, HOST) || !names(&headers, header::ORIGIN, RELYING_PARTY.1) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let answer = if body == NO_PASSKEY {
        Some(Answer::Unavailable)
    } else {
        checked(&page, &body).map(|signed| Answer::Signed(Box::new(signed)))
    };
    match answer {
        Some(answer) => {
            let _ = page.done.try_send(answer);
            StatusCode::NO_CONTENT.into_response()
        }
        None => (
            StatusCode::BAD_REQUEST,
            "the passkey's answer does not verify",
        )
            .into_response(),
    }
}

/// The authentication `body` carries, when the passkey really signed this enrollment: an error is
/// better found here, where the person can try again, than at the authority.
fn checked(page: &Page, body: &str) -> Option<EnrollmentAuthentication> {
    let posted: Posted = serde_json::from_str(body).ok()?;
    let (credential_id, cose_key) = page
        .party
        .finish_registration(
            &page.registration,
            &posted.registration.id,
            &posted.registration.attestation_object,
            &posted.registration.client_data_json,
        )
        .ok()?;
    let bytes = |text: &str| data_encoding::BASE64URL_NOPAD.decode(text.as_bytes()).ok();
    let authenticator_data = bytes(&posted.assertion.authenticator_data)?;
    let client_data_json = bytes(&posted.assertion.client_data_json)?;
    let signature = bytes(&posted.assertion.signature)?;
    page.party
        .verify_assertion(
            &credential_id,
            &cose_key,
            &page.challenge,
            &authenticator_data,
            &client_data_json,
            &signature,
        )
        .ok()?;
    Some(EnrollmentAuthentication {
        key: KeyMaterial::Passkey {
            credential_id,
            cose_key,
        },
        assertion: ControllerSignature::WebAuthn {
            authenticator_data,
            client_data_json,
            signature,
        },
    })
}
