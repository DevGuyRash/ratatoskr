//! Whom a new secret or a relay is sealed to, decided before anything is sealed (PRD §7.11,
//! §7.6, §12.9, §25 F2): each recipient's custodian as KT proves it, whether its class and
//! enforcement meet the policy, and whether the recipient's own endpoint takes such a secret.
use super::*;
use rtk_sdk::SecretRecipient;
use rtk_secrets::custody::{CarryMode, ClassBasis, Custody, RecipientPath, check_recipient};
use rtk_types::{EnforcementClass, PrincipalId, SpaceId};

/// How long a recipient's endpoint has to answer. One that is away answers when it returns, and
/// the caller asks again.
const ANSWER: std::time::Duration = std::time::Duration::from_secs(30);
/// Recipients one secret names.
pub(super) const MAX: usize = 16;

/// The custodian of each of `principals` in `space`, in order.
pub(super) async fn custodians(
    endpoint: &crate::endpoint::EndpointRuntime,
    space: SpaceId,
    principals: &[PrincipalId],
) -> Result<Vec<SecretRecipient>> {
    if principals.is_empty() {
        return Ok(Vec::new());
    }
    let source = endpoint.kt_lookups().await;
    let mut found = Vec::with_capacity(principals.len());
    for principal in principals {
        let recipient = endpoint
            .endpoint()
            .secret_recipient(space, *principal, source.as_ref())
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret recipient custodian"))?;
        found.push(recipient);
    }
    Ok(found)
}

/// Whether `recipient`, using secrets at `enforcement`, meets the custody floor of every use of
/// `policy`: `unsupported-for-recipient` otherwise (§7.11: never to X0 or SC-3).
fn floor(
    policy: &UsePolicy,
    recipient: &SecretRecipient,
    enforcement: EnforcementClass,
) -> Result<()> {
    let evidence = rtk_custodian::adapter::observed_capabilities(policy);
    for clause in &policy.uses {
        let path = RecipientPath {
            mode: if clause.class == UseClass::Mediated(MraClass::Mra4) {
                CarryMode::S2Contained
            } else {
                CarryMode::S2Bound
            },
            agent: recipient.agent,
            enforcement,
            custody: Custody {
                class: recipient.class,
                basis: ClassBasis::Declared,
            },
            veiled: clause.class == UseClass::Veiled,
            signed_same_host_ack: policy.acknowledgments.same_host_custody,
            require_attested: policy.require_attested,
        };
        check_recipient(&evidence, path)
            .map_err(|error| Error::refused(error.outcome(), "secret recipient custody class"))?;
    }
    Ok(())
}

/// Ask each recipient whether it takes a secret of `policy` from this principal, once its
/// custodian's class allows one. The enforcement class each answered with, in the same order.
pub(super) async fn admit(
    client: &rtk_sdk::BrokerClient,
    space: SpaceId,
    policy: &UsePolicy,
    recipients: &[SecretRecipient],
) -> Result<Vec<EnforcementClass>> {
    if recipients.is_empty() {
        return Ok(Vec::new());
    }
    // What KT alone rules out is refused without asking anyone.
    for recipient in recipients {
        floor(policy, recipient, EnforcementClass::X1)?;
    }
    let devices = recipients
        .iter()
        .map(|recipient| (recipient.principal, recipient.device))
        .collect();
    let offered = rtk_sdk::OfferedSecret {
        handle: policy.handle,
        generation: policy.generation,
        uses: policy
            .uses
            .iter()
            .map(|clause| (clause.name.clone(), clause.class))
            .collect(),
    };
    let consents = client
        .secret_consents(space, devices, offered, ANSWER)
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret recipient consent"))?;
    let mut classes = Vec::with_capacity(consents.len());
    for (recipient, consent) in recipients.iter().zip(consents) {
        if let Some(outcome) = consent.refusal {
            return Err(Error::refused(outcome, "secret recipient consent"));
        }
        floor(policy, recipient, consent.enforcement)?;
        classes.push(consent.enforcement);
    }
    Ok(classes)
}
