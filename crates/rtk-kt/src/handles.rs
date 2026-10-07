//! Exact-match handle attributes and external-key role bindings.

use crate::error::KtError;
use rtk_types::{PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

/// The lifetime of an opt-in handle forward (§25 F4).
pub const MAX_HANDLE_FORWARD_DAYS: u64 = 90;

/// A live, retired, or forwarding handle binding recorded in KT history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleBinding {
    /// Normalized `name@org` value.
    pub handle: String,
    /// Principal that owned the binding.
    pub principal: PrincipalId,
    /// Binding lifecycle.
    pub status: HandleStatus,
    /// Sequenced issue/rename position.
    pub kt_position: u64,
    /// Optional end of an explicitly opted-in forward.
    pub forward_until: Option<Timestamp>,
}

/// Handle lifecycle state. Retired bindings stay in KT and are never treated as unissued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HandleStatus {
    /// The binding is current.
    Active,
    /// The name can be used as a time-limited forward only.
    Forwarding,
    /// The name can never be reissued.
    Retired,
}

/// The result of an exact handle resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HandleResolution {
    /// A current binding.
    Found(HandleBinding),
    /// A temporary opt-in forward.
    Forwarded {
        principal: PrincipalId,
        until: Timestamp,
    },
    /// A retired binding, with no new principal disclosed.
    Retired,
    /// Uniform absence for unknown and reserved names.
    NotFound,
}

/// Normalize a handle using the PRECIS UsernameCaseMapped shape used by the authority.
pub fn normalize_handle(handle: &str) -> Result<String, KtError> {
    if handle.len() > 512
        || handle
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(KtError::HandleUnavailable);
    }
    let mut parts = handle.split('@');
    let local = parts.next().ok_or(KtError::HandleUnavailable)?;
    let org = parts.next().ok_or(KtError::HandleUnavailable)?;
    if parts.next().is_some() || local.is_empty() || org.is_empty() {
        return Err(KtError::HandleUnavailable);
    }
    let normalize_part = |part: &str| -> String {
        part.nfkc()
            .flat_map(char::to_lowercase)
            .collect::<String>()
            .nfc()
            .collect()
    };
    let normalized = format!("{}@{}", normalize_part(local), normalize_part(org));
    if normalized.len() > 512
        || normalized
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(KtError::HandleUnavailable);
    }
    Ok(normalized)
}

/// Compute the stable UTS #39-style confusable skeleton used for collision checks. The mapping
/// covers the common mixed-script confusables; characters outside it retain their normalized form
/// so a future authority can replace this table without changing the KT wire shape.
pub fn confusable_skeleton(handle: &str) -> Result<String, KtError> {
    let normalized = normalize_handle(handle)?;
    let mut skeleton = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        let mapped = match ch {
            'а' | 'А' => 'a',
            'е' | 'Е' => 'e',
            'о' | 'О' => 'o',
            'р' | 'Р' => 'p',
            'с' | 'С' => 'c',
            'х' | 'Х' => 'x',
            'і' | 'І' => 'i',
            'ј' | 'Ј' => 'j',
            'ѕ' | 'Ѕ' => 's',
            'у' | 'У' => 'y',
            'к' | 'К' => 'k',
            'м' | 'М' => 'm',
            'н' | 'Н' => 'h',
            'в' | 'В' => 'b',
            'т' | 'Т' => 't',
            'ı' => 'i',
            'ℓ' => 'l',
            '０' => '0',
            '１' => '1',
            '２' => '2',
            '３' => '3',
            '４' => '4',
            '５' => '5',
            '６' => '6',
            '７' => '7',
            '８' => '8',
            '９' => '9',
            _ => ch,
        };
        skeleton.push(mapped);
    }
    Ok(skeleton)
}

/// In-memory exact-match authority index. Reservations deliberately do not become KT entries.
#[derive(Clone, Debug, Default)]
pub struct HandleRegistry {
    bindings: BTreeMap<String, HandleBinding>,
    skeletons: BTreeMap<String, String>,
    reserved: BTreeSet<String>,
}

impl HandleRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve a name in the registry's own organization namespace. The caller supplies the
    /// organization prefix so cross-org reservations are refused before this method is called.
    pub fn reserve(&mut self, handle: &str) -> Result<(), KtError> {
        let normalized = normalize_handle(handle)?;
        let skeleton = confusable_skeleton(&normalized)?;
        if self.skeletons.contains_key(&skeleton) {
            return Err(KtError::HandleUnavailable);
        }
        self.reserved.insert(normalized);
        self.skeletons.insert(skeleton, handle.to_owned());
        Ok(())
    }

    /// Issue a new handle to a principal at a KT position.
    pub fn issue(
        &mut self,
        handle: &str,
        principal: PrincipalId,
        kt_position: u64,
    ) -> Result<HandleBinding, KtError> {
        let normalized = normalize_handle(handle)?;
        let skeleton = confusable_skeleton(&normalized)?;
        if self.skeletons.contains_key(&skeleton) {
            return Err(KtError::HandleUnavailable);
        }
        let binding = HandleBinding {
            handle: normalized.clone(),
            principal,
            status: HandleStatus::Active,
            kt_position,
            forward_until: None,
        };
        self.skeletons.insert(skeleton, normalized.clone());
        self.bindings.insert(normalized, binding.clone());
        Ok(binding)
    }

    /// Rename a principal. The old name is retired permanently; no authority follows its text.
    pub fn rename(
        &mut self,
        old_handle: &str,
        new_handle: &str,
        principal: PrincipalId,
        kt_position: u64,
        now: Timestamp,
        forward_days: Option<u64>,
    ) -> Result<(HandleBinding, HandleBinding), KtError> {
        let old = normalize_handle(old_handle)?;
        let current = self.bindings.get(&old).ok_or(KtError::NotFound)?;
        if current.principal != principal || current.status == HandleStatus::Retired {
            return Err(KtError::HandleUnavailable);
        }
        let days = forward_days.unwrap_or(0);
        if days > MAX_HANDLE_FORWARD_DAYS {
            return Err(KtError::HandleUnavailable);
        }
        let new_binding = self.issue(new_handle, principal, kt_position)?;
        let until = if days == 0 {
            None
        } else {
            now.checked_add(rtk_types::DurationMs::from_days(days))
        };
        let current = self.bindings.get_mut(&old).ok_or(KtError::NotFound)?;
        current.status = if until.is_some() {
            HandleStatus::Forwarding
        } else {
            HandleStatus::Retired
        };
        current.forward_until = until;
        Ok((current.clone(), new_binding))
    }

    /// Permanently retire a binding (revocation and reissue use this path).
    pub fn retire(&mut self, handle: &str) -> Result<(), KtError> {
        let normalized = normalize_handle(handle)?;
        let binding = self
            .bindings
            .get_mut(&normalized)
            .ok_or(KtError::NotFound)?;
        binding.status = HandleStatus::Retired;
        binding.forward_until = None;
        Ok(())
    }

    /// Resolve an exact handle at `now`. Unknown and reserved handles return the same `NotFound`.
    pub fn resolve(&self, handle: &str, now: Timestamp) -> Result<HandleResolution, KtError> {
        let normalized = normalize_handle(handle)?;
        let Some(binding) = self.bindings.get(&normalized) else {
            return Ok(HandleResolution::NotFound);
        };
        match binding.status {
            HandleStatus::Active => Ok(HandleResolution::Found(binding.clone())),
            HandleStatus::Forwarding => match binding.forward_until {
                Some(until) if now < until => Ok(HandleResolution::Forwarded {
                    principal: binding.principal,
                    until,
                }),
                _ => Ok(HandleResolution::Retired),
            },
            HandleStatus::Retired => Ok(HandleResolution::Retired),
        }
    }

    /// Whether the exact normalized handle has a historical binding.
    pub fn binding(&self, handle: &str) -> Result<Option<&HandleBinding>, KtError> {
        Ok(self.bindings.get(&normalize_handle(handle)?))
    }
}

/// An external key role binding carried as a KT attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalKeyRoleBinding {
    /// Key fingerprint or stable external-key identifier.
    #[serde(with = "serde_bytes")]
    pub key_fingerprint: Vec<u8>,
    /// Role granted by the binding.
    pub role: String,
    /// KT position at which it was sequenced.
    pub kt_position: u64,
    /// Start time of the binding.
    pub valid_from: Timestamp,
    /// Optional expiry.
    pub expires_at: Option<Timestamp>,
    /// KT position at which revocation was sequenced.
    pub revoked_at: Option<u64>,
    /// KT position from which signed statements become suspect after compromise.
    pub compromised_since: Option<u64>,
}

/// Verify that a binding is live at a specific KT position. Signer-provided timestamps are not
/// consulted for revocation ordering.
pub fn verify_role_binding(
    binding: &ExternalKeyRoleBinding,
    kt_position: u64,
    now: Timestamp,
) -> Result<(), KtError> {
    if binding.kt_position > kt_position
        || binding
            .revoked_at
            .is_some_and(|position| position <= kt_position)
        || binding
            .compromised_since
            .is_some_and(|position| position <= kt_position)
        || now < binding.valid_from
        || binding.expires_at.is_some_and(|expiry| now >= expiry)
    {
        return Err(KtError::RoleBindingRevoked);
    }
    Ok(())
}

/// Whether an external-key statement remains authoritative after a compromise marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoleBindingState {
    /// The statement is within the live binding range.
    Active,
    /// The statement was sequenced at or after `compromised_since` and must not loosen policy.
    Suspect,
}

/// Classify a statement at its KT sequence position while ignoring signer-provided timestamps for
/// revocation ordering.
pub fn classify_role_binding(
    binding: &ExternalKeyRoleBinding,
    statement_position: u64,
    now: Timestamp,
) -> Result<RoleBindingState, KtError> {
    if binding
        .revoked_at
        .is_some_and(|position| position <= statement_position)
        || now < binding.valid_from
        || binding.expires_at.is_some_and(|expiry| now >= expiry)
    {
        return Err(KtError::RoleBindingRevoked);
    }
    if binding
        .compromised_since
        .is_some_and(|position| position <= statement_position)
    {
        Ok(RoleBindingState::Suspect)
    } else {
        Ok(RoleBindingState::Active)
    }
}
