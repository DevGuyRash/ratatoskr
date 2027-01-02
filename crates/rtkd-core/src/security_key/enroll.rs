//! The daemon's part of making security keys the controllers: what is signed, and carrying it out.

use super::{KeyAnswer, KeyStep, Touch, domain};
use crate::{Error, Result, endpoint::EndpointRuntime, second_device};
use rtk_api::dto::Rce;
use rtk_crypto::SigningKey;
use rtk_identity::{AttestationSignature, IdentityAttestation};
use rtk_proto::{
    BindingRole, ControllerKeyId, ControllerSet, ControllerSetChange, ControllerSignature,
    ControllerStatement, ControllerStatementBody, KeyMaterial, RoleBinding,
    SignedControllerStatement,
};
use rtk_sdk::ControllerWrite;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

/// How many security keys one step takes: one, and one more for the day the first is lost.
pub const MOST: usize = 2;

/// What makes `keys` the controllers. It comes back with the signatures, so nothing is kept between.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    /// Each gives its key the controller's role until it expires.
    bindings: Vec<ControllerStatement>,
    /// What changes in the controller set, in order.
    changes: Vec<ControllerStatement>,
}

fn is_passkey(key: &KeyMaterial) -> bool {
    matches!(key, KeyMaterial::Passkey { .. })
}

fn role(statement: &ControllerStatement) -> Result<&RoleBinding> {
    match &statement.body {
        ControllerStatementBody::RoleBinding(binding)
            if binding.role == BindingRole::Controller && is_passkey(&binding.key) =>
        {
            Ok(binding)
        }
        _ => Err(Error::malformed("security key binding")),
    }
}

/// Whose decision this is. On a system install the operator's credential is their agents' too, so it
/// has to come from the account the installation names for the person, or from root (§17.5, §20.1).
fn by_the_person(runtime: &EndpointRuntime) -> Result<()> {
    if runtime.is_installed() && !crate::api::by_the_person() && !crate::api::by_administrator() {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            "on a system install the person enrolls their security key from their own account, which no agent uses: name it with `sudo /opt/ratatoskr/rtkd install --system --person ACCOUNT`, then run this there with `rtk --service endpoint`",
        ));
    }
    Ok(())
}

/// The set in force, and the controller keys of it that this installation holds.
async fn standing(runtime: &EndpointRuntime) -> Result<(ControllerSet, Vec<SigningKey>)> {
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer().await?;
    endpoint.sync_identity(&client).await.map_err(domain)?;
    let set = endpoint.controller_set().await.map_err(domain)?;
    let ours = second_device::held_in(runtime, &set)?;
    if ours.is_empty() && !set.keys().iter().any(is_passkey) {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            "the controllers of this principal are on another device of yours: decide there. A security key of this computer would be one more way in, not a safer one",
        ));
    }
    Ok((set, ours))
}

pub(crate) async fn step(runtime: &EndpointRuntime, step: KeyStep) -> Result<serde_json::Value> {
    by_the_person(runtime)?;
    let answer = match step {
        KeyStep::DeviceCode {
            ticket,
            selection,
            digest,
            touch,
        } => {
            return crate::roles::enrollment::approval::by_key(
                runtime, &ticket, selection, digest, touch,
            )
            .await;
        }
        KeyStep::Held => {
            let (set, _) = standing(runtime).await?;
            KeyAnswer::Held(
                set.keys()
                    .iter()
                    .filter(|key| is_passkey(key))
                    .map(rce)
                    .collect::<Result<_>>()?,
            )
        }
        KeyStep::Plan { keys, replaces } => {
            let keys = keys
                .iter()
                .map(|key| key.decode().map_err(|_| Error::malformed("security key")))
                .collect::<Result<Vec<KeyMaterial>>>()?;
            let (set, ours) = standing(runtime).await?;
            let plan = plan(runtime, &set, &ours, &keys, replaces)?;
            KeyAnswer::Plan {
                touches: wanted(&plan, &set, &ours, &keys)?
                    .into_iter()
                    .map(|(_, touch)| touch)
                    .collect(),
                plan: rce(&plan)?,
            }
        }
        KeyStep::Carry { plan, signatures } => {
            let plan = plan
                .decode()
                .map_err(|_| Error::malformed("security key plan"))?;
            let note = carry(runtime, plan, &signatures).await?;
            return crate::api::completed(
                rtk_api::OperationId::Enroll,
                rtk_api::dto::EnrollmentResult {
                    note: Some(note),
                    ..crate::identity::result(runtime)
                },
            );
        }
    };
    serde_json::to_value(answer).map_err(|_| Error::malformed("security key answer"))
}

fn rce<T: Serialize + serde::de::DeserializeOwned>(value: &T) -> Result<Rce<T>> {
    Rce::new(value).map_err(|_| Error::malformed("security key"))
}

fn plan(
    runtime: &EndpointRuntime,
    set: &ControllerSet,
    ours: &[SigningKey],
    keys: &[KeyMaterial],
    replaces: Option<ControllerKeyId>,
) -> Result<Plan> {
    if keys.is_empty() || keys.len() > MOST || !keys.iter().all(is_passkey) {
        return Err(Error::malformed("security keys"));
    }
    let now = runtime.endpoint().now();
    let state = |body| ControllerStatement {
        principal: runtime.principal(),
        body,
        signed_at: now,
    };
    let bindings = keys
        .iter()
        .map(|key| {
            state(ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: now,
                expiry: now.saturating_add(rtk_types::defaults::EXTERNAL_KEY_ROLE_BINDING_LIFETIME),
                status_sources: Vec::new(),
            }))
        })
        .collect();
    // The keys this computer holds go: while one of them counts, an agent decides with it.
    let mut old = ours
        .iter()
        .map(second_device::id)
        .chain(replaces.map(Ok))
        .collect::<Result<Vec<_>>>()?
        .into_iter();
    let mut changes = Vec::new();
    for key in keys.iter().filter(|key| !set.keys().contains(key)) {
        changes.push(match old.next() {
            Some(old) => ControllerSetChange::ReplaceKey {
                old,
                new: key.clone(),
            },
            None => ControllerSetChange::AddKey(key.clone()),
        });
    }
    changes.extend(old.map(ControllerSetChange::RemoveKey));
    let changes = (set.version()..)
        .zip(changes)
        .map(|(base_version, change)| {
            state(ControllerStatementBody::ControllerChange {
                base_version,
                change,
                proposed_at: now,
            })
        })
        .collect();
    Ok(Plan { bindings, changes })
}

/// What a touch signs.
enum Signs {
    /// The new key: "I belong to this principal".
    Joins(usize),
    /// A controller: "this key belongs to me".
    Vouches(usize),
    /// A controller: the binding.
    Binding(usize, ControllerKeyId),
    /// A controller: the change.
    Change(usize, ControllerKeyId),
}

/// The touches of `plan`, in the order they are asked for. The controllers this computer still holds
/// sign without the person; what they cannot carry alone, the security keys sign too.
fn wanted(
    plan: &Plan,
    set: &ControllerSet,
    ours: &[SigningKey],
    here: &[KeyMaterial],
) -> Result<Vec<(Signs, Touch)>> {
    let mut wanted = Vec::new();
    let mut ask = |signs, key: &KeyMaterial, what: String, bytes| {
        wanted.push((
            signs,
            Touch {
                key: rce(key)?,
                what,
                bytes,
            },
        ));
        Ok::<_, Error>(())
    };
    let bytes = |statement: &ControllerStatement| {
        rtk_crypto::signed_bytes(
            rtk_proto::Statement::statement_class(statement),
            &*statement.closed(),
        )
        .map_err(domain)
    };
    // A controller that was not brought cannot sign. What the others sign then waits out its
    // objection window, which is how a lost key is replaced.
    let brought = |set: &ControllerSet| {
        set.keys()
            .iter()
            .filter(|key| is_passkey(key) && here.contains(key))
            .cloned()
            .collect::<Vec<_>>()
    };
    for (index, statement) in plan.bindings.iter().enumerate() {
        let binding = role(statement)?;
        let [vouches, joins] = IdentityAttestation::requests(
            statement.principal,
            &binding.key,
            binding.validity_start,
            binding.expiry,
        )
        .map_err(domain)?;
        ask(
            Signs::Joins(index),
            &binding.key,
            format!(
                "this key belongs to principal {} until {}",
                statement.principal,
                binding.expiry.rfc3339()
            ),
            joins,
        )?;
        if ours.is_empty() {
            let controllers = brought(set);
            let first = controllers.first().ok_or_else(|| {
                Error::refused(
                    Outcome::SeparationRequired,
                    "a controller has to vouch for the new key: plug in a security key that is one already. If you have none left, `rtk enroll --recover-device` and your recovery code make another device decide for you",
                )
            })?;
            ask(
                Signs::Vouches(index),
                first,
                "the key above is mine".to_owned(),
                vouches,
            )?;
            for key in &controllers {
                ask(
                    Signs::Binding(index, key.id().map_err(domain)?),
                    key,
                    "the key above decides for me".to_owned(),
                    bytes(statement)?,
                )?;
            }
        }
    }
    let mut set = set.clone();
    for (index, statement) in plan.changes.iter().enumerate() {
        let ControllerStatementBody::ControllerChange { change, .. } = &statement.body else {
            return Err(Error::malformed("security key plan"));
        };
        let own = ours
            .iter()
            .filter(|key| set.keys().contains(&second_device::material(key)))
            .count();
        if own < usize::from(set.change_threshold()) {
            for key in brought(&set) {
                ask(
                    Signs::Change(index, key.id().map_err(domain)?),
                    &key,
                    rtk_policy::render_statement(statement).map_err(domain)?,
                    bytes(statement)?,
                )?;
            }
        }
        set = rtk_identity::apply_controller_change(&set, change, &[]).map_err(domain)?;
    }
    Ok(wanted)
}

async fn carry(
    runtime: &EndpointRuntime,
    plan: Plan,
    signatures: &[Rce<ControllerSignature>],
) -> Result<String> {
    let endpoint = runtime.endpoint();
    let (set, ours) = standing(runtime).await?;
    let keys = plan
        .bindings
        .iter()
        .map(|statement| role(statement).map(|binding| binding.key.clone()))
        .collect::<Result<Vec<_>>>()?;
    let touches = wanted(&plan, &set, &ours, &keys)?;
    if touches.len() != signatures.len() {
        return Err(Error::refused(
            Outcome::PolicyInputStale,
            "the controllers changed since the keys were asked: run the command again",
        ));
    }
    let mut joins = vec![None; plan.bindings.len()];
    let mut vouches = vec![None; plan.bindings.len()];
    let mut bindings = plan.bindings;
    let mut signed_bindings: Vec<Vec<(ControllerKeyId, ControllerSignature)>> =
        vec![Vec::new(); bindings.len()];
    let mut signed_changes: Vec<Vec<(ControllerKeyId, ControllerSignature)>> =
        vec![Vec::new(); plan.changes.len()];
    for ((signs, _), signature) in touches.into_iter().zip(signatures) {
        let signature = signature
            .decode()
            .map_err(|_| Error::malformed("security key signature"))?;
        match signs {
            Signs::Joins(at) => joins[at] = Some(AttestationSignature::WebAuthn(signature)),
            Signs::Vouches(at) => vouches[at] = Some(AttestationSignature::WebAuthn(signature)),
            Signs::Binding(at, id) => signed_bindings[at].push((id, signature)),
            Signs::Change(at, id) => signed_changes[at].push((id, signature)),
        }
    }
    let client = runtime.sequencer().await?;
    // The keys held here are stated before they are replaced, so they never count as separated.
    crate::identity::state_custody(runtime, &client).await?;
    crate::identity_authority::adopt(runtime).await?;
    let mut waits = None;
    for (index, statement) in bindings.drain(..).enumerate() {
        let binding = role(&statement)?.clone();
        let vouched = match ours.first() {
            Some(controller) => {
                IdentityAttestation::agent_request(
                    statement.principal,
                    &binding.key,
                    binding.validity_start,
                    binding.expiry,
                    controller,
                )
                .map_err(domain)?
                .0
            }
            None => vouches[index]
                .take()
                .ok_or_else(|| Error::malformed("security key signatures"))?,
        };
        let proof = IdentityAttestation::from_signatures(
            statement.principal,
            binding.key.clone(),
            binding.validity_start,
            binding.expiry,
            vouched,
            joins[index]
                .take()
                .ok_or_else(|| Error::malformed("security key signatures"))?,
            None,
        )
        .map_err(domain)?;
        let mut signed =
            SignedControllerStatement::sign_ed25519(statement, &ours.iter().collect::<Vec<_>>())
                .map_err(domain)?;
        signed.signatures.append(&mut signed_bindings[index]);
        waits = waits.max(written(
            endpoint
                .bind_external_key(&client, signed, proof.evidence(None, None))
                .await,
        )?);
    }
    for (index, statement) in plan.changes.into_iter().enumerate() {
        let set = endpoint.controller_set().await.map_err(domain)?;
        let ours = second_device::held_in(runtime, &set)?;
        let mut signed =
            SignedControllerStatement::sign_ed25519(statement, &ours.iter().collect::<Vec<_>>())
                .map_err(domain)?;
        signed.signatures.append(&mut signed_changes[index]);
        let pending = written(endpoint.submit_controller_statement(&client, signed).await)?;
        waits = waits.max(pending);
        if pending.is_some() {
            break;
        }
    }
    second_device::drop_replaced(runtime).await?;
    if crate::identity::maintain(runtime).await.is_err()
        && let Err(error) = crate::identity::maintain(runtime).await
    {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Admission,
            "the controllers' new class waits for the next maintenance round",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
    }
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "security keys were made controllers",
        keys = keys.len(),
        waits = waits.is_some()
    );
    let set = endpoint.controller_set().await.map_err(domain)?;
    let mut note = match waits {
        Some(ends) => format!(
            "This waits until {}, so that somebody who holds another of your devices can object. Run the same command again then. Until then nothing changes in who decides.",
            ends.rfc3339()
        ),
        None => "Your security key decides for this principal now, and no controller key is left on this computer.".to_owned(),
    };
    if set.is_single_key() && waits.is_none() {
        note.push_str(" It is your only controller. If you lose it, only your recovery code and `rtk enroll --recover-device` give this principal back to you, so keep that code. Better: plug in both this key and a second one and run the command again, or let a device of yours decide too with `rtk enroll --add-device`.");
    }
    note.push(' ');
    note.push_str(&crate::ceremony::touch_means(runtime).await?);
    note.push_str(&format!(
        " The role of a security key ends after {} days: run the command again before that.",
        rtk_types::defaults::EXTERNAL_KEY_ROLE_BINDING_LIFETIME.as_millis() / 86_400_000
    ));
    Ok(note)
}

/// When what was written takes effect, where it does not at once.
fn written(
    write: std::result::Result<ControllerWrite, rtk_sdk::SdkError>,
) -> Result<Option<rtk_types::Timestamp>> {
    match write.map_err(domain)? {
        ControllerWrite::Applied => Ok(None),
        ControllerWrite::Pending(pending) => Ok(Some(pending.window_ends)),
        ControllerWrite::Vetoed | ControllerWrite::Contested => Err(Error::refused(
            Outcome::PolicyDenied,
            "the controller change was vetoed",
        )),
    }
}
