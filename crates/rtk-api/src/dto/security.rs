use super::RevocationId;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One question of the §20 table. The answer is `rtk_labels::SecurityAnswer`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "question", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SecurityQuestion {
    /// Is this a new person, a new device, a recovery, or a re-issue?
    DeviceOrigin {
        #[schemars(with = "Via<DeviceId>")]
        device: DeviceId,
    },
    /// Has membership, egress, or a bridge grown since I last sent here?
    Growth {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Who can see what is sent here?
    Readers {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Is this really a two-person conversation?
    TwoPerson {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Who could find this space, or me? Without a space it is asked about the caller.
    Visibility {
        #[serde(default)]
        #[schemars(with = "Option<Via<SpaceId>>")]
        space: Option<SpaceId>,
    },
    /// Has this message left the group?
    Disclosures {
        #[schemars(with = "Via<MessageRef>")]
        message: MessageRef,
    },
    /// Who can open this link, and what can they do?
    Link {
        #[schemars(with = "Via<LinkId>")]
        link: LinkId,
    },
    /// Can my agent read this secret?
    Secret {
        #[schemars(with = "Via<SecretHandleId>")]
        handle: SecretHandleId,
    },
    /// Who may wake me, mention me, add me, or send me secrets?
    Consent {},
    /// Can my agent loosen its own consent?
    ConsentLoosening {},
    /// Who can take over my controller?
    Controller {},
    /// Which of my keys can do what?
    Keys {},
    /// Is verification missing, stale, or contradicted?
    Verification {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Will burning this destroy evidence I need?
    Burn {
        #[schemars(with = "Via<MessageRef>")]
        message: MessageRef,
    },
    /// What does revoking this stop, and what has already escaped?
    Revocation { revocation: RevocationId },
    /// If I lose every recovery secret, what is gone?
    RecoveryLoss {},
    /// Did my agent do something whose outcome is unknown? Without `space`, in every space.
    OutcomeUnknown {
        #[serde(default)]
        #[schemars(with = "Option<Via<SpaceId>>")]
        space: Option<SpaceId>,
    },
    /// Is a guarantee shown here actually in force? Without `guarantee`, every one.
    Guarantee {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        #[serde(default)]
        guarantee: Option<String>,
    },
}
