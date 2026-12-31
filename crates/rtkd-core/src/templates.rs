//! Signing and installing an organization's space templates (§6.15, §12.3).
//! The file supplies no trust anchors. Endpoints check publishers and grants
//! against their live roots, including when they act after a preview.
use crate::{Error, Result, ops::domain, org_root, secret_confirmation::DeviceInput};
use rtk_policy::{
    GrantTarget, OperationRegistry, Right, ScopedGrant, SpaceTemplate, TemplateDocument,
    TemplatePolicy, TemplatePublisher,
};
use rtk_sdk::local_broker::TrustAnchor;
use rtk_types::{CapabilityId, Generation, OrgId, PrincipalId};
use std::path::Path;
use tokio::io::AsyncReadExt;

const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 1024 * 1024,
    max_seq_len: 1024,
    max_depth: 24,
};

fn decode(bytes: &[u8]) -> Result<Vec<TemplateDocument>> {
    let documents: Vec<TemplateDocument> = rtk_codec::from_slice_with_limits(bytes, LIMITS)
        .map_err(Error::unreadable("organization templates"))?;
    let mut ids = std::collections::BTreeSet::new();
    for document in &documents {
        if !matches!(document.publisher, TemplatePublisher::Org(_)) || !ids.insert(document.id()) {
            return Err(Error::malformed(
                "organization template publisher or duplicate name",
            ));
        }
        document.validate().map_err(|error| {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Policy,
                "the organization catalog contains an invalid template policy",
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
            domain(error)
        })?;
    }
    Ok(documents)
}

pub(crate) async fn installed(state: &Path) -> Result<Vec<TemplateDocument>> {
    let file = match tokio::fs::File::open(state.join("templates.rce")).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(LIMITS.max_size as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    decode(&bytes)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Entry {
    Publish {
        id: CapabilityId,
        base: SpaceTemplate,
        policy: Option<Box<TemplatePolicy>>,
    },
    Allow {
        publisher: OrgId,
        grantee: PrincipalId,
        document: rtk_api::dto::Rce<TemplateDocument>,
    },
}

pub(crate) async fn sign(
    input: &mut DeviceInput,
    anchor: &TrustAnchor,
    root: &rtk_crypto::SigningKey,
    out: &Path,
) -> Result<()> {
    let out = std::path::absolute(out)?;
    let destination = out
        .to_str()
        .ok_or_else(|| Error::malformed("template path"))?;
    let line = input
        .text(LIMITS.max_size, "organization templates")
        .await?;
    let entries: Vec<Entry> =
        serde_json::from_slice(&line).map_err(|_| Error::malformed("organization templates"))?;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let registry = OperationRegistry::core();
    let mut pending = Vec::new();
    let mut shown = format!(
        "Organization {}. Root fingerprint {}. Replace the template list in {}.\n",
        anchor.org,
        org_root::fingerprint(&anchor.root),
        serde_json::json!(destination)
    );
    for entry in entries {
        let (document, grant) = match entry {
            Entry::Publish { id, base, policy } => {
                let mut document = TemplateDocument::builtin(base);
                document.custom_id = Some(id.to_string());
                document.publisher = TemplatePublisher::Org(anchor.org);
                if let Some(policy) = policy {
                    document.policy = *policy;
                }
                let mut visible = serde_json::to_value(&document.policy)
                    .map_err(|_| Error::malformed("template policy"))?;
                visible["webhooks_allowed"] = document.policy.webhooks_allowed.into();
                let policy = serde_json::to_string_pretty(&visible)
                    .map_err(|_| Error::malformed("template policy"))?;
                shown.push_str(&format!(
                    "Publish {id} based on {} with this policy\n{policy}\n",
                    base.id()
                ));
                (document, None)
            }
            Entry::Allow {
                publisher,
                grantee,
                document,
            } => {
                let document = document.decode().map_err(domain)?;
                if publisher == anchor.org
                    || document.publisher != TemplatePublisher::Org(publisher)
                {
                    return Err(Error::malformed(
                        "expected a template from the named external publisher",
                    ));
                }
                document.validate().map_err(domain)?;
                let expiry = now.saturating_add(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME);
                let grant = ScopedGrant::new(
                    &registry,
                    grantee,
                    Right::new("template:apply").map_err(domain)?,
                    GrantTarget::TemplatePublisher {
                        issuer: anchor.org,
                        publisher,
                    },
                    now,
                    expiry,
                    Generation(anchor.generation),
                )
                .map_err(domain)?;
                shown.push_str(&format!("Grant {grantee} template:apply for all templates from {publisher} until {}, including {}. The endpoint checks the publisher's signature.\n", expiry.rfc3339(), document.id()));
                (document, Some(grant))
            }
        };
        pending.push((document, grant));
    }
    org_root::confirmed(input, shown).await?;
    let mut documents = Vec::new();
    for (mut document, grant) in pending {
        if let Some(grant) = grant {
            document.apply_grant = Some(rtk_proto::Signed::sign(grant, root).map_err(domain)?);
        } else {
            document = document.sign(root).map_err(domain)?;
        }
        documents.push(document);
    }
    let bytes = rtk_codec::to_vec(&documents).map_err(domain)?;
    decode(&bytes)?;
    org_root::write(&out, &bytes)?;
    org_root::print(
        &serde_json::json!({"organization": anchor.org, "templates": documents.len(), "file": destination}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn a_catalog_cannot_hide_trailing_entries(bytes in proptest::collection::vec(any::<u8>(), 1..2048)) {
            let mut catalog = rtk_codec::to_vec(&Vec::<TemplateDocument>::new()).unwrap();
            catalog.extend_from_slice(&bytes);
            prop_assert!(decode(&catalog).is_err());
            if let Ok(documents) = decode(&bytes) {
                prop_assert_eq!(rtk_codec::to_vec(&documents).unwrap(), bytes);
            }
        }
    }
}
