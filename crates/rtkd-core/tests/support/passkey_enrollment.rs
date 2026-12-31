//! Enrolling a first device with a [`Passkey`] (PRD §4.2). Apart from the passkey itself, because
//! only this needs the SDK, which `rtk-custodian`'s tests don't have.
use super::passkey::Passkey;

impl Passkey {
    /// The human's assertion over the first-device enrollment `proposal` shows, made at
    /// `origin` with authenticator-data `flags`.
    pub fn authenticate(
        &self,
        proposal: &rtk_proto::Proposal,
        origin: &str,
        flags: u8,
    ) -> rtk_identity::EnrollmentAuthentication {
        let rtk_sdk::TypedDecision::FirstDeviceEnrollment(decision) =
            rtk_codec::from_slice(&proposal.decision).unwrap()
        else {
            panic!("not a first-device enrollment");
        };
        let challenge = rtk_identity::FirstDeviceAuthentication {
            ticket: decision.ticket,
            principal: proposal.principal,
            device: decision.device,
            device_key: decision.device_key,
            controllers: decision.controllers.clone(),
            recovery_key: decision.recovery_key,
            proposal: proposal.id,
        }
        .challenge()
        .unwrap();
        rtk_identity::EnrollmentAuthentication {
            assertion: self.assert(origin, &challenge, flags),
            key: self.material(),
        }
    }
}
