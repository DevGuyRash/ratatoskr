//! Production projection into the single PRD §23.3 combination registry (spec 18).
//! Facts come from certified leaves, signed declarations, policy, and the endpoint's verified
//! release/KT state. The action's owning evaluator remains responsible for its operation facts.
use crate::{Result, endpoint::Ctx, space::SpacePolicy};
use rtk_labels::{
    ConfigFacts,
    inventory::{DestinationKind, PlaintextInventory},
    labels::LabelInputs,
};
use rtk_types::{ClientClass, ConfidentialityLabel};

pub(crate) fn facts(
    ctx: &Ctx<'_>,
    space: rtk_types::SpaceId,
    declarations: &[rtk_labels::inventory::SequencedDeclaration],
    policy: &SpacePolicy,
    history: &rtk_mls::HistoryPolicy,
    input: &LabelInputs,
    inventory: &PlaintextInventory,
) -> Result<ConfigFacts> {
    let decision = rtk_labels::labels::evaluate(input, ctx.now);
    let identity = ctx.identity()?;
    let set = if ctx.preview.is_some() {
        crate::identity_journal::state_of(ctx, ctx.principal()?)?
    } else {
        crate::identity_journal::settle(ctx)?
    }
    .controller_set;
    let set = set
        .as_ref()
        .or(identity.credential.statement.controller_set.as_ref());
    let mut facts = ConfigFacts {
        host_confidential: decision.label == ConfidentialityLabel::HostConfidential,
        admission_host_independent: input.admission
            == rtk_labels::labels::AdmissionPolicy::HostIndependent,
        present_host_satisfiable_member: input
            .roster
            .iter()
            .any(|m| m.admission.host_satisfiable()),
        host_trusting_device: input
            .roster
            .iter()
            .any(|m| m.certificate.client_class == ClientClass::HostTrusting),
        host_operated_plaintext: input
            .plaintext_services
            .iter()
            .any(|s| s.placement.host_operated(&input.host_parties)),
        witnesses_independent: input.kt.independent_witnesses >= input.kt.required_witnesses,
        bound_violated: !decision.unavailable_bounds.is_empty(),
        bound_parameter: decision.unavailable_bounds.first().copied(),
        kt_stale: !input.kt.fresh(ctx.now),
        release_signer_host: input.operator.declares_release_signer,
        enrollment_service_host: input.operator.declares_enrollment_service
            || input
                .roster
                .iter()
                .any(|m| m.admission.enrollment_host_operated),
        escrow_key_host: input.roster.iter().any(|m| {
            crate::space_archive::operator(history, &m.certificate)
                .is_some_and(|party| input.host_parties.contains(party))
        }),
        member_declaration_missing: inventory
            .members
            .iter()
            .any(|m| m.freshness != rtk_labels::inventory::DeclarationFreshness::Current),
        live_join_link_without_approval: input
            .join_links
            .iter()
            .any(|p| ctx.now < p.expires_at && !p.approve_on_redeem),
        embedded_sequencer_without_witnesses: input.member_embedded_sequencer
            && input.kt.independent_witnesses == 0,
        bridged_pair: matches!(policy.kind, crate::SpaceKind::BridgedPair { .. }),
        one_key_controller: set.is_some_and(|s| s.keys().len() == 1),
        one_key_takeover_label_shown: true,
        no_ceremony_channel: identity.credential.statement.kind == rtk_proto::PrincipalKind::Human
            && !ctx
                .inner
                .ceremony_client
                .load(std::sync::atomic::Ordering::Acquire),
        retention_floor: Some(policy.retention_floor),
        infinite_retention_ceiling: policy.retention_ceiling.is_none(),
        ..Default::default()
    };
    for member in &input.roster {
        facts.contained_use_granted |= policy
            .rules(member.certificate.principal)
            .is_some_and(|rules| !rules.revoked && !rules.contained_secret_uses.is_empty());
        facts.s2_recipient_unsupported |= member.custodian_class == rtk_types::CustodianClass::Sc3;
        if let Some(posture) = crate::posture::current(
            ctx.tx,
            &ctx.inner.trust,
            (member.certificate.principal, member.certificate.device),
            ctx.now,
        )? {
            facts.controller_unseparated |=
                posture.declaration.controller_separation == rtk_types::ControllerSeparation::Cc3;
        }
    }
    for destination in &input.plaintext_services {
        match &destination.kind {
            DestinationKind::Gateway
            | DestinationKind::Delegate {
                class: rtk_types::DelegateClass::Gd,
            } => facts.l3_gateway_or_delegate = true,

            DestinationKind::Bridge {
                mode: rtk_proto::BridgeMode::Mirror | rtk_proto::BridgeMode::RelaySealed,
                ..
            } => facts.mirror_or_relay_bridge = true,
            DestinationKind::Notify { .. } => facts.notify_registration = true,
            DestinationKind::IngestRelay
                if destination.placement.host_operated(&input.host_parties) =>
            {
                facts.host_terminated_ingest = true
            }
            DestinationKind::Shortener => facts.shortener_attached = true,
            DestinationKind::OpaqueServer => facts.opaque_backup = true,
            _ => {}
        }
    }
    facts.shortener_attached |= ctx
        .tx
        .scan::<crate::StandingPath>("standing-plaintext-path", space.as_bytes())?
        .into_iter()
        .any(|(_, path)| path.shortened && !path.revoked && ctx.now < path.expires);
    facts.gateway_custodian = declarations.iter().any(|d| {
        let declaration = d.declaration();
        let destinations = &declaration.destinations;
        input.roster.iter().any(|member| {
            member.certificate.device == declaration.device
                && member.certificate.principal == declaration.member
        }) && destinations.iter().any(|gateway| {
            matches!(gateway.kind, DestinationKind::Gateway)
                && matches!(
                    gateway.placement,
                    rtk_labels::inventory::Placement::Service {
                        operator: Some(_),
                        ..
                    }
                )
                && destinations.iter().any(|v| {
                    matches!(v.kind, DestinationKind::SecretCustodian { .. })
                        && v.placement == gateway.placement
                })
                && destinations.iter().any(|v| {
                    matches!(
                        v.kind,
                        DestinationKind::Delegate {
                            class: rtk_types::DelegateClass::Gd
                        }
                    ) && v.placement == gateway.placement
                })
        })
    });
    if !facts.witnesses_independent {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Policy,
            "host confidentiality needs independent witnesses",
            space,
            observed = input.kt.independent_witnesses,
            required = input.kt.required_witnesses
        );
    }
    if facts.controller_unseparated || facts.s2_recipient_unsupported {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Policy,
            "space reports members without controller or custody separation",
            space,
            cc3 = facts.controller_unseparated,
            sc3 = facts.s2_recipient_unsupported
        );
    }
    refresh(ctx, space, &mut facts)?;
    Ok(facts)
}
/// Only these predicates have all their inputs in the current space projection.
/// The owning operations check the others when submitted. A default false value
/// in this snapshot says nothing about the outcome of those checks.
pub(crate) fn scope_to_space(report: &mut rtk_labels::CombinationReport) {
    report.not_evaluated = rtk_labels::combinations::PROHIBITED
        .iter()
        .filter(|rule| {
            !report.prohibited.iter().any(|v| v.id.as_str() == rule.id)
                && !matches!(rule.id, "PC-01" | "PC-02" | "PC-03" | "PC-04" | "PC-08")
        })
        .map(|rule| rule.id.to_owned())
        .collect();
}

/// Inputs that can change independently of the sequenced space policy or MLS epoch.
pub(crate) fn refresh(
    ctx: &Ctx<'_>,
    space: rtk_types::SpaceId,
    facts: &mut ConfigFacts,
) -> Result<()> {
    facts.broker_consent = crate::broker_consent::disclosed(ctx.tx)?;
    let polling = ctx.bounds()?.external_key_status_polling();
    facts.external_role_stale = crate::identity_bindings::live(ctx, ctx.principal()?)?
        .iter()
        .any(|binding| {
            binding.revoked_at().is_none()
                && binding.compromised_since().is_none()
                && binding.validity_start() <= ctx.now
                && ctx.now < binding.expiry()
                && binding
                    .status_high_water()
                    .is_none_or(|at| !at.is_fresh(ctx.now, polling))
        });
    facts.async_replication_only = crate::sequencer::partner(ctx.tx, space)?.is_none()
        && ctx
            .inner
            .async_only
            .load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(feature = "calls")]
    crate::calls::label_facts(ctx, space, facts)?;
    Ok(())
}
