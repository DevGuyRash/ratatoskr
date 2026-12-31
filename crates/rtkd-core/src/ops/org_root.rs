//! An org's root as this endpoint trusts it (PRD §18.6). A statement proves itself against the
//! pinned root and its signers, and the people who signed it confirmed it where they hold those
//! keys ([`crate::org_root`]), so applying one asks nobody again.
use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    let org = match request {
        Request::OrgRootGet(input) => match input.org {
            Some(org) => org,
            None => {
                endpoint
                    .identity()
                    .await
                    .map_err(domain)?
                    .credential
                    .statement
                    .org
            }
        },
        Request::OrgRootMembers(mut input) => {
            crate::identity::require_founder(&runtime).await?;
            if input.space.is_some() {
                return Err(Error::malformed("organization membership takes no space"));
            }
            let authority = endpoint.identity().await.map_err(domain)?.authority.key;
            let records = endpoint.org_members(authority).await.map_err(|error| {
                if error.outcome() == Outcome::PolicyInputStale {
                    Error::refused(Outcome::PolicyInputStale,
                        "the list is incomplete while a removal finishes or the operator reads journals and waits for members after a restore. Keep the daemon running and try again")
                } else {
                    domain(error)
                }
            })?;
            let handles = endpoint.org_handles().await.map_err(domain)?;
            let names = crate::api::agent_names(&context.state_dir);
            let mut members = Vec::new();
            for (held, elsewhere) in [(records.issued, false), (records.strangers, true)] {
                for member in held {
                    let principal = member.credential.principal_id;
                    members.push(rtk_api::dto::OrgMember {
                        principal,
                        kind: crate::founded_root::kind(member.credential.kind).into(),
                        name: names.get(&principal).or_else(|| handles.get(&principal)).cloned().or(member.credential.handle),
                        first_device: member.device,
                        warning: if elsewhere {
                            Some("This organization's key signed the credential but this daemon has no record of issuing it. Check the principal ID with the member.".into())
                        } else if member.altered {
                            Some("The credential differs from the one issued here. Check the principal ID with the member.".into())
                        } else {
                            None
                        },
                    });
                }
            }
            members.sort_by_key(|member| member.principal);
            let mut ids = Vec::new();
            for member in &members {
                ids.extend_from_slice(member.principal.as_bytes());
            }
            let digest = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&ids));
            if let Some(cursor) = input.cursor.take() {
                let (position, previous) = cursor
                    .split_once('.')
                    .ok_or_else(|| Error::malformed("member cursor"))?;
                if previous != digest {
                    return Err(Error::refused(
                        Outcome::PolicyInputStale,
                        "the member list changed. Read it again from the start without a cursor",
                    ));
                }
                input.cursor = Some(position.to_owned());
            }
            let mut page = thread::page(members, &input)?;
            page.next_cursor = page
                .next_cursor
                .map(|position| format!("{position}.{digest}"));
            return crate::api::completed(operation, page);
        }
        Request::OrgRootApply(input) => {
            let statement = input
                .statement
                .decode()
                .map_err(|_| Error::malformed("org root statement"))?;
            let org = statement.org();
            if let rtk_identity::OrgRootStatement::Rotation { rotation } = &statement {
                let current = endpoint.org_root(org).await.map_err(domain)?;
                let step = &rotation.rotation;
                if let Some(since) = current.compromised_since()
                    && current.generation().checked_add(1) == Some(step.generation)
                    && step.issued_at >= since
                    && rotation.verify(&current).is_ok()
                {
                    use rtk_env::log::{Step, note};
                    note!(
                        Warn,
                        Step::Api,
                        "root compromise covers the proposed rotation, independent pin required",
                        org,
                        outcome = Outcome::PolicyDenied
                    );
                    return Err(Error::Explained {
                        outcome: Outcome::PolicyDenied,
                        reason: format!(
                            "The root compromise declaration for {org} begins at {} and covers the signed rotation to generation {} dated {}. Admissions stay stale. Compare the replacement fingerprint with the operator separately and run rtkd org-root repin.",
                            since.rfc3339(),
                            step.generation,
                            step.issued_at.rfc3339()
                        ),
                    });
                }
            }
            endpoint
                .publish_org_root(&*runtime.sequencer().await?, statement)
                .await
                .map_err(domain)?;
            org
        }
        _ => return Err(Error::malformed("org root operation mismatch")),
    };
    let root = endpoint.org_root(org).await.map_err(domain)?;
    let hex = |key: &rtk_crypto::VerifyingKey| data_encoding::HEXLOWER.encode(&key.to_bytes());
    crate::api::completed(
        operation,
        rtk_api::dto::OrgRootView {
            org,
            root: hex(&root.key()),
            generation: root.generation(),
            compromised_since: root.compromised_since(),
            signers: root
                .signers()
                .map(|signers| signers.keys.iter().map(hex).collect())
                .unwrap_or_default(),
            signer_threshold: root.signers().map_or(0, |signers| signers.threshold),
        },
    )
}
