//! Operator commands for the separate identity authority (PRD §4.2, §4.7, §13.9, §20.1).
use crate::{
    Error, Result,
    ops::domain,
    org_root::{confirmed, print},
    roles::{AuthorityRequest, AuthorityResponse},
    secret_confirmation::DeviceInput,
};
use rtk_crypto::{KeyClass, KeyStore, SigningKey};
use rtk_proto::RevocationTarget;
use rtk_types::{DeviceId, Outcome, PrincipalId};
use std::path::Path;

const OPERATOR: &str = "org-operator";

/// Print only the public key to take to the offline root.
pub fn create(directory: &Path) -> Result<()> {
    let key = crate::org_root::made(directory, OPERATOR, KeyClass::Controller)?;
    print(&serde_json::json!({"key": key.verifying_key()}))
}

fn operator(state: &Path, directory: &Path) -> Result<(rtk_types::OrgId, SigningKey)> {
    let config = crate::roles::authority_provisioning(state)?
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "authority service"))?;
    let signer = crate::custody::key_store(directory)?
        .signing_key(OPERATOR)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "operator key"))?;
    if !config
        .organization
        .statement
        .operators
        .contains(&signer.verifying_key())
    {
        return Err(Error::denied("organization operator"));
    }
    Ok((config.organization.statement.org, signer))
}

async fn call(
    state: &Path,
    request: AuthorityRequest,
) -> Result<(AuthorityResponse, Option<crate::roles::AuthoritySecret>)> {
    let token = crate::api::shared_token(state).ok_or_else(|| {
        Error::refused(
            Outcome::TargetUnavailable,
            "run the authority daemon with --share-token",
        )
    })?;
    crate::roles::call_local_authority(
        &state.join("api/rtkd.sock"),
        rtk_ipc::current_user_id(),
        &token,
        &request,
        None,
    )
    .await
    .map_err(domain)
}

/// Confirm the exact scope before signing the journal-first revocation.
pub async fn revoke(
    state: &Path,
    directory: &Path,
    principal: PrincipalId,
    device: Option<DeviceId>,
    agents: AgentsToo,
) -> Result<()> {
    let (org, signer) = operator(state, directory)?;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let agents = if agents.all || agents.stolen_within.is_some() {
        let since = agents
            .stolen_within
            .filter(|_| !agents.all)
            .map(|within| now.checked_sub(within).unwrap_or_default());
        let members = roster(state, org, &signer).await?;
        through(&members, principal, since)
    } else {
        Vec::new()
    };
    let list: Vec<_> = agents.iter().map(ToString::to_string).collect();
    let (target, who) = match device {
        Some(device) => (
            RevocationTarget::Device { principal, device },
            format!("device {device} of {principal}"),
        ),
        None => (
            RevocationTarget::Principal(principal),
            format!("every device of {principal}"),
        ),
    };
    let agents_too = if list.is_empty() {
        String::new()
    } else {
        format!(
            " and every device of the agents that came in through it: {}",
            list.join(", ")
        )
    };
    confirmed(&mut DeviceInput::stdin(), format!("Revoke {who}{agents_too} in organization {org}. Sessions end and members remove the affected devices from their spaces. This is permanent.")).await?;
    for target in std::iter::once(target).chain(agents.into_iter().map(RevocationTarget::Principal))
    {
        let mut id = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut id);
        id[0] &= 0x7f;
        let action = rtk_authority::Revoke {
            id: rtk_proto::RevocationId::from_bytes(id),
            target,
            compromised_since: None,
        };
        let command = crate::identity_authority::command(
            org,
            &signer,
            action,
            rtk_env::Clock::now(&rtk_env::SystemClock),
        )?;
        let (AuthorityResponse::Revoked(event), None) =
            call(state, AuthorityRequest::Revoke(command)).await?
        else {
            return Err(Error::malformed("authority revocation reply"));
        };
        print(&serde_json::json!({"revoked": event}))?;
    }
    Ok(())
}

/// End the probation of a member that came in through an invitation link (§13.3), and with
/// `with_agents` that of the agents that came in through it.
pub async fn end_probation(
    state: &Path,
    directory: &Path,
    principal: PrincipalId,
    with_agents: bool,
) -> Result<()> {
    let (org, signer) = operator(state, directory)?;
    let roster = roster(state, org, &signer).await?;
    let on_probation = |who: &PrincipalId| {
        roster
            .iter()
            .any(|member| member.principal == *who && member.probation_since.is_some())
    };
    let mut agents = through(&roster, principal, None);
    agents.retain(on_probation);
    let mut members: Vec<_> = [principal].into_iter().filter(on_probation).collect();
    let left = if with_agents {
        members.append(&mut agents);
        Vec::new()
    } else {
        agents
    };
    if members.is_empty() {
        return Err(Error::refused(
            Outcome::NotFound,
            "this member is not on probation. `rtkd org-root members` says who is",
        ));
    }
    let list: Vec<_> = members.iter().map(ToString::to_string).collect();
    confirmed(&mut DeviceInput::stdin(), format!("End the probation of {} in organization {org}. From then on they may give secrets to people of other organizations and introduce themselves to them, wake several members at once, be listed and attach bridges, at the usual limits. This cannot be taken back short of revoking them, so check first that each of them is who you think.", list.join(", "))).await?;
    for principal in members {
        let command = crate::identity_authority::command(
            org,
            &signer,
            rtk_authority::EndProbation { principal },
            rtk_env::Clock::now(&rtk_env::SystemClock),
        )?;
        let (AuthorityResponse::ProbationEnded(status), None) =
            call(state, AuthorityRequest::EndProbation(command)).await?
        else {
            return Err(Error::malformed("probation reply"));
        };
        print(&serde_json::json!({"probation_ended": status}))?;
    }
    if !left.is_empty() {
        print(&serde_json::json!({
            "agents_on_probation": left,
            "end_with": format!("rtkd org-root end-probation --principal {principal} --with-agents"),
        }))?;
    }
    Ok(())
}

/// Which agents end with the member, or with its stolen device, that let them in (§4.2, §4.7).
#[derive(Clone, Copy, Default)]
pub struct AgentsToo {
    pub all: bool,
    /// Those let in within this time.
    pub stolen_within: Option<rtk_types::DurationMs>,
}

/// The members that came in through `principal`, over all generations.
fn through(
    members: &[rtk_authority::Member],
    principal: PrincipalId,
    since: Option<rtk_types::Timestamp>,
) -> Vec<PrincipalId> {
    // An authority lists members in the order they came in, so whoever let one in stands before it.
    let mut family = std::collections::BTreeSet::from([principal]);
    let mut agents = Vec::new();
    for member in members {
        if member
            .agent_of
            .is_some_and(|parent| family.contains(&parent))
            && family.insert(member.principal)
            && since.is_none_or(|since| member.added_at >= since)
        {
            agents.push(member.principal);
        }
    }
    agents
}

/// Sign a first-device invitation. The bearer goes only to a new private file.
pub async fn invite(state: &Path, directory: &Path, out: &Path) -> Result<()> {
    use std::io::Write;
    let (org, signer) = operator(state, directory)?;
    let (principal, nonce) = crate::identity::new_principal(org)?;
    confirmed(&mut DeviceInput::stdin(), format!("Invite one person to organization {org} as {principal}. Whoever holds the file can enroll with their own passkey. Give it only to the intended member.")).await?;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let authority = crate::roles::authority_provisioning(state)?
        .ok_or_else(|| Error::denied("authority configuration"))?
        .organization
        .statement
        .authority;
    let action = rtk_authority::IssueTicket {
        plan: rtk_authority::EnrollmentPlan {
            home_nonce: Some(nonce),
            principal,
            kind: rtk_proto::PrincipalKind::Human,
            controllers: None,
            client_class: rtk_types::ClientClass::Native,
            key_custody: rtk_types::KeyCustody::PrincipalHeld,
            credential_expiry: authority
                .expiry
                .min(now.saturating_add(rtk_identity::CREDENTIAL_LIFETIME)),
            recovery_key: None,
        },
        mode: rtk_identity::EnrollmentMode::HumanFirstDevice,
        admitting_device: None,
        lifetime: rtk_types::defaults::TICKET_LIFETIME,
    };
    let command = crate::identity_authority::command(org, &signer, action, now)?;
    let (AuthorityResponse::HumanInvitation(ticket, key), Some(token)) =
        call(state, AuthorityRequest::InviteHuman(command)).await?
    else {
        return Err(Error::malformed("human invitation reply"));
    };
    let invitation = rtk_sdk::TicketHandoff::issued(*ticket, key, token)
        .to_text()
        .map_err(domain)?;
    let mut file = rtk_crypto::private_fs::create(out)?;
    file.write_all(invitation.as_bytes())?;
    file.sync_all()?;
    print(&serde_json::json!({"principal": principal, "org": org}))
}

/// Follow private enrollment pages; no directory or public KT listing is involved.
pub async fn members(state: &Path, directory: &Path) -> Result<()> {
    let (org, signer) = operator(state, directory)?;
    let members = roster(state, org, &signer).await?;
    print(&serde_json::json!({"members": members, "org": org}))
}

async fn roster(
    state: &Path,
    org: rtk_types::OrgId,
    signer: &SigningKey,
) -> Result<Vec<rtk_authority::Member>> {
    let mut from = 1;
    let mut members = Vec::new();
    loop {
        let command = crate::identity_authority::command(
            org,
            signer,
            rtk_authority::MemberQuery { from },
            rtk_env::Clock::now(&rtk_env::SystemClock),
        )?;
        let (AuthorityResponse::Members(page), None) =
            call(state, AuthorityRequest::Members(command)).await?
        else {
            return Err(Error::malformed("membership page"));
        };
        members.extend(page.members);
        match page.next {
            Some(next) if next > from => from = next,
            Some(_) => return Err(Error::malformed("membership cursor")),
            None => break,
        }
    }
    Ok(members)
}
