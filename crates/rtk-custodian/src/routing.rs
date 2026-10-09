//! Credential-bearing tool routing (§17.5). The daemon selects a service and operation;
//! this crate selects an existing policy clause and reports its evidence. Routing never
//! grants authority: the returned use name still requires a passport, the creator's policy,
//! a controller grant where applicable, and the ordinary journal/budget admission pipeline.
use crate::adapter::schema::outside;
use crate::{Custodian, Error, Result};
use rtk_secrets::policy::{Destination, UseForm};
use rtk_types::{EffectClass, EvidenceStatus, MraClass, SecretHandleId, UseClass};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolService {
    Aws,
    Gcp,
    Azure,
    Ssh,
    Postgres,
    GitHttps,
    Npm,
    Pypi,
    Oci,
    CratesIo,
    OpenAi,
    Anthropic,
    Other,
}
impl ToolService {
    fn adapter(self) -> Option<&'static str> {
        match self {
            Self::Gcp | Self::Azure => Some("assertion-exchange"),
            Self::Aws => Some("aws-sigv4"),
            Self::Ssh => Some("ssh"),
            Self::Postgres => Some("postgres"),
            Self::GitHttps => Some("git-http"),
            Self::Npm => Some("npm"),
            Self::Pypi => Some("pypi"),
            Self::Oci => Some("oci"),
            Self::CratesIo => Some("crates-io"),
            Self::OpenAi => Some("openai"),
            Self::Anthropic => Some("anthropic"),
            Self::Other => None,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRoute {
    pub use_name: String,
    pub adapter: Option<String>,
    pub effect: EffectClass,
    pub class: UseClass,
    pub evidence: EvidenceStatus,
    pub label: String,
}
impl Custodian {
    /// Prefer an installed adapter for the named service. A request outside its operation
    /// grammar never falls through to an unrestricted credential use. When the service has
    /// no adapter, only an explicit contained clause at the same origin can be selected.
    pub async fn route_tool(
        &self,
        handle: SecretHandleId,
        service: ToolService,
        operation: &str,
        origin: &str,
    ) -> Result<CredentialRoute> {
        let origin = rtk_net::Origin::parse(origin)?;
        self.read(|state,_| {
            let record=state.handles.get(&handle).ok_or_else(||Error::from(rtk_types::Outcome::NotFound))?;
            let policy=&record.bundle.policy;
            policy.validate(self.now())?;
            let same_origin=|destination:&Destination|matches!(destination,Destination::Origin {origin:pin,..} if rtk_net::Origin::parse(pin).ok().as_ref()==Some(&origin));
            if let Some(id)=service.adapter() && let Some(adapter)=self.inner.adapters.get(id) {
                adapter.manifest().operation(operation)?;
                let clause=policy.uses.iter().find(|c|same_origin(&c.destination)&&matches!(&c.form,UseForm::Bound {adapter,operation:op,..} if adapter==id&&op==operation)).ok_or_else(outside)?;
                let reviewed=self.inner.adapters.reviewed(adapter.manifest());
                if !reviewed && clause.class!=UseClass::Mediated(MraClass::Mra4) {return Err(outside());}
                let facts = crate::adapter::admission_metadata(adapter.manifest(), clause, reviewed, &state.reflection, state.twins.get(&handle));
                let class = facts.effective_class(clause, policy.lineage, policy.creator);
                return Ok(CredentialRoute {use_name:clause.name.clone(),adapter:Some(id.into()),effect:clause.effect,class,evidence:if reviewed {EvidenceStatus::Reviewed}else{EvidenceStatus::Unreviewed},label:crate::adapter::registry::review_label(self.inner.adapters.review_state(adapter.manifest())).into()});
            }
            let clause=policy.uses.iter().find(|c|same_origin(&c.destination)&&matches!(c.form,UseForm::Contained {..})).ok_or_else(outside)?;
            #[cfg(not(feature="egress-proxy"))]
            {let _=clause;Err(rtk_types::Outcome::CapabilityAbsent.into())}
            #[cfg(feature="egress-proxy")]
            {Ok(CredentialRoute {use_name:clause.name.clone(),adapter:None,effect:clause.effect,class:clause.class,evidence:EvidenceStatus::Unreviewed,label:rtk_secrets::labels::PASS_THROUGH.into()})}
        }).await
    }
}
