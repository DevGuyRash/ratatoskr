//! What a person accepts and refuses, on several devices of theirs (§12.9).
use super::{Member, Pki, SqliteBroker, WAIT, eventually, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    ControllerStatement, ControllerStatementBody, SignedControllerStatement,
};
use rtk_sdk::{BrokerClient, ControllerWrite, SpaceKind};
use rtk_types::{PrincipalId, SpaceId};

pub fn rule(
    subject: ConsentSubject,
    action: ConsentAction,
    decision: ConsentDecision,
) -> ConsentRule {
    let scope = ConsentScope::Global;
    ConsentRule::new(
        subject, action, decision, None, scope, None, false, None, None,
    )
    .unwrap()
}

pub fn denies(who: PrincipalId) -> [ConsentRule; 2] {
    [ConsentAction::Contact, ConsentAction::Admission].map(|action| {
        rule(
            ConsentSubject::Principal(who),
            action,
            ConsentDecision::Deny,
        )
    })
}

pub async fn manifest(device: &Member) -> ConsentManifest {
    let held = device.endpoint.consent_manifest(device.principal).await;
    held.unwrap().unwrap().statement
}

pub async fn blocks(device: &Member, who: PrincipalId) {
    let mut next = manifest(device).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.extend(denies(who));
    device.endpoint.narrow_consent(next).await.unwrap();
}

pub async fn refuses(device: &Member, who: PrincipalId) -> bool {
    let held = manifest(device).await;
    denies(who).iter().all(|rule| held.rules.contains(rule))
}

pub async fn comes_to_refuse(device: &Member, who: PrincipalId) {
    eventually(&device.endpoint, || refuses(device, who)).await;
}

pub async fn online(broker: &SqliteBroker, member: &Member) -> BrokerClient {
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client
}

/// The note-to-self that `desk` makes and lets `phone` into.
pub async fn note_to_self(
    pki: &Pki,
    desk: &Member,
    client: &BrokerClient,
    phone: &Member,
) -> SpaceId {
    let template = pki.template(SpaceTemplate::Solo);
    let made = desk.endpoint.create_space(template, SpaceKind::Solo).await;
    let space = made.unwrap();
    join(pki, desk, client, phone, space).await;
    space
}

/// What the controllers sign at `device` to lift its blocks of `who`, made from what is in force there.
pub async fn lifting(device: &Member, who: PrincipalId) -> SignedControllerStatement {
    let mut next = manifest(device).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.retain(|rule| !denies(who).contains(rule));
    decided(device, ControllerStatementBody::ConsentReplace(next))
}

/// `body` as both controllers of `device`'s principal sign it for the journal.
pub fn decided(device: &Member, body: ControllerStatementBody) -> SignedControllerStatement {
    as_it_reads(device, body.sealed(&mut rtk_crypto::OsRng).unwrap())
}

/// `body` signed as it is.
pub fn as_it_reads(device: &Member, body: ControllerStatementBody) -> SignedControllerStatement {
    let statement = ControllerStatement {
        principal: device.principal,
        body,
        signed_at: device.endpoint.now(),
    };
    let keys = super::controller_keys(device.principal);
    SignedControllerStatement::sign_ed25519(statement, &keys.iter().collect::<Vec<_>>()).unwrap()
}

pub async fn submits(device: &Member, client: &BrokerClient, signed: SignedControllerStatement) {
    let written = device.endpoint.submit_controller_statement(client, signed);
    assert!(matches!(written.await.unwrap(), ControllerWrite::Applied));
}

pub async fn no_longer_refuses(device: &Member, who: PrincipalId) {
    eventually(&device.endpoint, || async { !refuses(device, who).await }).await;
}
