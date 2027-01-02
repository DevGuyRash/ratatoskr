//! A valid OpenPGP revocation is self-authenticating in every form it is published in, and
//! nothing else revokes (PRD §4.11): a certificate carrying it, the standalone revocation
//! signature GnuPG emits, and a primary-key revocation of a bound signing subkey, whether the
//! evidence arrives by polling the status source or by anyone's submission.
#![cfg(feature = "openpgp")]
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_kt::{KtAttribute, LookupIdentifier, LookupResult};
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::{Fixture, openpgp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Service = Authority<SqlitePrimaryStore, SqliteJournalStore, MemoryKeyStore>;

struct World {
    f: Fixture,
    a: Service,
    principal: PrincipalId,
    /// Armor headers added to every registered certificate: valid, and as large as asked.
    padding: usize,
    /// Whether the fixtures' revocations state a compromise (which needs a clock that has
    /// reached the time they state).
    compromised: bool,
    /// When the world began: every binding made before the clock moves is valid from here.
    start: Timestamp,
    /// Times (seconds) at which each new key also signs a compromise revocation.
    dated: Vec<u32>,
}
/// How long every binding in these worlds is valid for.
const LIFETIME: DurationMs = DurationMs::from_days(30);
/// The time between the KT entries of a world that spreads them out.
const STEP: DurationMs = DurationMs::from_millis(1_000_000);
impl World {
    async fn new() -> Self {
        Self::build(Fixture::new(), false).await
    }
    /// A world whose clock reads a little after the time the fixtures' revocations give as the
    /// time of compromise, so that the compromise they state has already happened.
    async fn compromised() -> Self {
        let start = Timestamp::from_millis((openpgp::REVOKED_AT + 1_000) * 1_000);
        Self::build(Fixture::at(start), true).await
    }
    /// When a binding made at the start of the world expires.
    fn expiry(&self) -> Timestamp {
        self.start.saturating_add(LIFETIME)
    }
    async fn build(mut f: Fixture, compromised: bool) -> Self {
        let a = f
            .open(
                Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
                Arc::new(SqliteJournalStore::in_memory().unwrap()),
            )
            .await;
        let (human, _) = f.enroll(&a, 2, PrincipalKind::Human).await;
        Self {
            principal: human.credential.statement.principal_id,
            start: f.clock.now(),
            f,
            a,
            padding: 0,
            compromised,
            dated: Vec::new(),
        }
    }
    /// A new OpenPGP key bound to the principal, polled from `url`; `with_certificate` is
    /// whether the binding is registered with the certificate it was verified against.
    async fn bind(
        &mut self,
        subkey: bool,
        url: &str,
        with_certificate: bool,
    ) -> (openpgp::Fixture, ControllerKeyId) {
        self.attempt(subkey, url, with_certificate).await.unwrap()
    }
    async fn attempt(
        &mut self,
        subkey: bool,
        url: &str,
        with_certificate: bool,
    ) -> Result<(openpgp::Fixture, ControllerKeyId)> {
        let now = self.f.clock.now();
        let window = (now, now.saturating_add(LIFETIME));
        let controllers = self.f.controllers[&self.principal].clone();
        let (key, controller_signature) = openpgp::Fixture::generate(
            &mut self.f.rng,
            self.principal,
            window,
            &controllers[0],
            subkey,
            self.compromised,
            &self.dated,
        );
        let KeyMaterial::OpenPgp { fingerprint, .. } = &key.material else {
            unreachable!("an OpenPGP key")
        };
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: self.principal,
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    role: BindingRole::Controller,
                    key: key.material.clone(),
                    validity_start: window.0,
                    expiry: window.1,
                    status_sources: vec![url.to_owned()],
                }),
                signed_at: now,
            },
            &controllers.iter().collect::<Vec<_>>(),
        )
        .unwrap();
        let registration = MonitorRegistration::new(
            self.principal,
            key.material.clone(),
            vec![StatusSource::OpenPgp {
                url: url.to_owned(),
            }],
        );
        let command = self.f.command(registration);
        let mut evidence = ExternalBindingEvidence {
            controller_signature: BindingSignature::Ed25519(controller_signature),
            external_signature: BindingSignature::OpenPgp {
                signer: fingerprint.clone(),
                armored: key.external_signature.clone(),
            },
            authorization: BindingAuthorization::Controllers(authorization),
            openpgp_certificate: Some(key.certificate.clone()),
        };
        if self.padding > 0 {
            // Comment headers are part of the armor and change nothing the certificate says.
            let comments = "Comment: padding padding padding padding padding padding\n"
                .repeat(self.padding / 56);
            let armored = evidence.openpgp_certificate.take().unwrap();
            let (first, rest) = armored.split_once('\n').unwrap();
            evidence.openpgp_certificate = Some(format!("{first}\n{comments}{rest}"));
        }
        if with_certificate {
            let id = key.material.id().unwrap();
            self.a.register_monitor(command, evidence).await?;
            return Ok((key, id));
        } else {
            // The path of a caller that holds a verified binding but not its certificate.
            let certificate = evidence.openpgp_certificate.clone().unwrap();
            let cert = OpenPgpCert::from_armored(&certificate).unwrap();
            let attestation = rtk_identity::IdentityAttestation::from_signatures(
                self.principal,
                key.material.clone(),
                window.0,
                window.1,
                rtk_identity::AttestationSignature::Ed25519(controller_signature),
                rtk_identity::AttestationSignature::OpenPgp {
                    signer: fingerprint.clone(),
                    armored: key.external_signature.clone(),
                },
                None,
            )
            .unwrap();
            let BindingAuthorization::Controllers(authorization) = evidence.authorization else {
                unreachable!("controllers")
            };
            let record = self.a.principal(self.principal).await.unwrap();
            let binding = rtk_identity::ExternalRoleBinding::new_verified_external(
                self.principal,
                BindingRole::Controller,
                attestation,
                record
                    .enrollment
                    .credential
                    .statement
                    .controller_set
                    .as_ref()
                    .unwrap(),
                &[],
                &authorization,
                Some((&cert, fingerprint)),
                now,
                None,
                now,
                defaults::KT_MAX_STALENESS,
                None,
                None,
            )
            .unwrap();
            self.a
                .monitor_binding(
                    command,
                    binding,
                    BindingAuthorization::Controllers(authorization),
                )
                .await?;
        }
        let id = key.material.id().unwrap();
        Ok((key, id))
    }
    /// The binding as KT publishes it for the principal.
    async fn published(&self, id: ControllerKeyId) -> rtk_kt::ExternalKeyRoleBinding {
        let LookupResult::Found(found) = self
            .a
            .kt_lookup(LookupIdentifier::Principal(self.principal))
            .await
            .unwrap()
        else {
            panic!("the principal is published")
        };
        let entry = rtk_kt::verify_lookup(&found, self.a.kt_verification_keys().0).unwrap();
        entry
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                KtAttribute::ExternalKeyRole(binding) if binding.key_fingerprint == id.0 => {
                    Some(binding.clone())
                }
                _ => None,
            })
            .expect("the binding is published")
    }
    /// Whether KT shows the binding revoked, and with a compromise time.
    async fn state(&self, id: ControllerKeyId) -> (bool, bool) {
        let binding = self.published(id).await;
        (
            binding.revoked_at.is_some(),
            binding.compromised_since.is_some(),
        )
    }
    /// The controllers' threshold statement ending the binding, which states no compromise.
    async fn revoke_by_controllers(&mut self, id: ControllerKeyId) -> Result<AuthorityEvent> {
        let now = self.f.clock.now();
        let mut revocation = [0; 16];
        revocation.copy_from_slice(&id.0[..16]);
        revocation[0] &= 0x7f; // the high half of the ID space is the authority's own
        let request = BindingRevocation {
            revoke: Revoke {
                id: RevocationId::from_bytes(revocation),
                target: RevocationTarget::ExternalBinding {
                    principal: self.principal,
                    key: id,
                },
                compromised_since: None,
            },
            issued_at: now,
            expiry: now.saturating_add(DurationMs::from_hours(1)),
        };
        let signatures = self.f.controllers[&self.principal]
            .iter()
            .map(|key| {
                (
                    key.verifying_key(),
                    key.sign(request.statement_class(), &request).unwrap(),
                )
            })
            .collect();
        self.a
            .revoke_binding_by_controllers(request, signatures)
            .await
    }
    /// The key under test is bound when the world begins; two more bindings follow, then the
    /// controllers revoke the key, each a step after the one before. The key's compromise
    /// revocations are dated half a step, one and a half and two and a half steps in, so each
    /// falls between two of those KT entries and so at a different KT position.
    async fn revoked_first(&mut self) -> (openpgp::Fixture, ControllerKeyId) {
        let at = |halves: u64| {
            let offset = DurationMs::from_millis(halves * STEP.as_millis() / 2);
            (self.start.saturating_add(offset).as_millis() / 1_000) as u32
        };
        self.dated = vec![at(1), at(3), at(5)];
        let (key, id) = self.bind(true, SOURCE, true).await;
        self.dated.clear();
        for _ in 0..2 {
            self.f.clock.advance(STEP);
            self.bind(true, SOURCE, true).await;
        }
        self.f.clock.advance(STEP);
        self.revoke_by_controllers(id).await.unwrap();
        (key, id)
    }
    /// The external-binding revocations the authority has published on its feed, with the time of
    /// compromise each states.
    async fn revocations(&self) -> Vec<(ControllerKeyId, Option<Timestamp>)> {
        self.a
            .authority_feed(self.f.feed_request(1, 128))
            .await
            .unwrap()
            .events
            .into_iter()
            .filter_map(|(_, event)| match event {
                AuthorityEvent::Revocation {
                    target: RevocationTarget::ExternalBinding { key, .. },
                    compromised_since,
                    ..
                } => Some((key, compromised_since)),
                _ => None,
            })
            .collect()
    }
    async fn submit(&self, id: ControllerKeyId, document: &str) -> Result<()> {
        self.a
            .submit_external_revocation(self.principal, id, document.as_bytes().to_vec())
            .await
    }
}

const SOURCE: &str = "https://keys.example.org/key";

#[tokio::test]
async fn every_published_form_of_a_valid_revocation_revokes_a_primary_or_subkey_binding() {
    let mut w = World::new().await;
    for subkey in [false, true] {
        type Evidence = fn(&openpgp::Fixture) -> Option<&str>;
        let forms: [(&str, Evidence); 5] = [
            ("certificate carrying the revocation", |k| {
                Some(&k.revoked_certificate)
            }),
            ("standalone signature", |k| Some(&k.primary_revocation)),
            ("standalone signature in GnuPG's public-key armor", |k| {
                Some(&k.primary_revocation_gnupg)
            }),
            ("certificate stripped to the primary", |k| {
                Some(&k.stripped_revoked_certificate)
            }),
            ("revocation of exactly the bound subkey", |k| {
                k.subkey_revocation.as_deref()
            }),
        ];
        for (form, evidence) in forms {
            let (key, id) = w.bind(subkey, SOURCE, true).await;
            let Some(document) = evidence(&key) else {
                continue; // a primary binding has no subkey to revoke
            };
            assert_eq!(w.state(id).await, (false, false), "{form}, subkey={subkey}");
            w.submit(id, document)
                .await
                .unwrap_or_else(|e| panic!("{form}, subkey={subkey}: {e}"));
            assert_eq!(w.state(id).await, (true, false), "{form}, subkey={subkey}");
        }
    }
}

#[tokio::test]
async fn evidence_that_is_not_a_valid_revocation_of_the_bound_key_revokes_nothing() {
    let mut w = World::new().await;
    for subkey in [false, true] {
        let (key, id) = w.bind(subkey, SOURCE, true).await;
        let (other, _) = w.bind(subkey, SOURCE, true).await;
        let before = w.a.journal_head().await.unwrap();
        for (form, document, outcome) in [
            (
                "signed by an unrelated key",
                key.forged_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            (
                "not a revocation signature",
                key.not_a_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            (
                "another key's genuine revocation",
                key.other_keys_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            // The other binding's revocation names a different primary and subkey.
            (
                "another binding's revocation",
                other.primary_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            (
                "the live certificate",
                key.certificate.clone(),
                Outcome::PolicyDenied,
            ),
            (
                "garbage",
                "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----".into(),
                Outcome::Malformed,
            ),
        ] {
            let error = w.submit(id, &document).await.unwrap_err();
            assert_eq!(error.outcome(), outcome, "{form}, subkey={subkey}");
        }
        assert_eq!(w.state(id).await, (false, false), "subkey={subkey}");
        assert_eq!(
            w.a.journal_head().await.unwrap(),
            before,
            "nothing was journaled"
        );
    }
}

/// The compromise time the fixtures' revocations state.
fn compromise() -> Timestamp {
    Timestamp::from_millis(openpgp::REVOKED_AT * 1_000)
}

#[tokio::test]
async fn a_compromise_reaches_kt_and_the_feed_before_at_and_after_the_binding_expires() {
    let mut w = World::compromised().await;
    let (before, before_id) = w.bind(false, SOURCE, true).await;
    let (at, at_id) = w.bind(true, SOURCE, true).await;
    let (after, after_id) = w.bind(true, SOURCE, true).await;
    let expiry = w.expiry();
    // A key's binding ends at its expiry, but what the key signed while it was live is still
    // owed the compromise time: KT marks the statements sequenced after it suspect (PRD §4.11).
    let cases = [
        (
            "one millisecond before expiry",
            Timestamp::from_millis(expiry.as_millis() - 1),
            before_id,
            before.primary_revocation,
        ),
        (
            "exactly at expiry",
            expiry,
            at_id,
            at.primary_revocation_gnupg,
        ),
        (
            "a day after expiry",
            expiry.saturating_add(DurationMs::from_days(1)),
            after_id,
            after.stripped_revoked_certificate,
        ),
    ];
    for (when, now, id, document) in cases {
        w.f.clock.set(now);
        assert_eq!(w.state(id).await, (false, false), "{when}");
        w.submit(id, &document)
            .await
            .unwrap_or_else(|error| panic!("{when}: {error}"));
        assert_eq!(w.state(id).await, (true, true), "{when}");
    }
    assert_eq!(
        w.revocations().await,
        vec![
            (before_id, Some(compromise())),
            (at_id, Some(compromise())),
            (after_id, Some(compromise())),
        ]
    );
}

#[tokio::test]
async fn evidence_that_is_not_genuine_is_refused_live_at_expiry_and_after_it() {
    let mut w = World::compromised().await;
    let (key, id) = w.bind(true, SOURCE, true).await;
    let (other, _) = w.bind(true, SOURCE, true).await;
    let expiry = w.expiry();
    for (when, now) in [
        ("live", w.start),
        ("exactly at expiry", expiry),
        (
            "after expiry",
            expiry.saturating_add(DurationMs::from_days(1)),
        ),
    ] {
        w.f.clock.set(now);
        let before = w.a.journal_head().await.unwrap();
        for (form, document, outcome) in [
            (
                "signed by an unrelated key",
                key.forged_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            (
                "not a revocation signature",
                key.not_a_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            (
                "another key's genuine revocation",
                key.other_keys_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            (
                "another binding's revocation",
                other.primary_revocation.clone(),
                Outcome::SignatureInvalid,
            ),
            (
                "the live certificate",
                key.certificate.clone(),
                Outcome::PolicyDenied,
            ),
            (
                "garbage",
                "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----".into(),
                Outcome::Malformed,
            ),
            // Genuine, but it states a compromise that has not happened yet.
            (
                "a compromise time still ahead",
                key.future_compromise.clone(),
                Outcome::PolicyDenied,
            ),
        ] {
            let error = w.submit(id, &document).await.unwrap_err();
            assert_eq!(error.outcome(), outcome, "{form}, {when}");
        }
        assert_eq!(w.state(id).await, (false, false), "{when}");
        assert_eq!(
            w.a.journal_head().await.unwrap(),
            before,
            "nothing was journaled, {when}"
        );
        assert!(w.revocations().await.is_empty(), "{when}");
    }
}

#[tokio::test]
async fn an_expired_binding_still_authorizes_nothing_and_takes_no_repeat_of_its_evidence() {
    let mut w = World::compromised().await;
    let (network, url, document) = source().await;
    let (key, id) = w.bind(true, &url, true).await;
    *document.lock().unwrap() = key.certificate.clone();
    w.f.clock.set(w.expiry());
    // Expired, the binding is no longer served and no longer polled: its statements are not
    // accepted whatever the source says.
    assert_eq!(
        w.a.external_status(w.principal, id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        w.a.poll_external_key(w.principal, id, &network)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // Evidence is still taken. After the binding is revoked, the same compromise again says
    // nothing KT lacks: it is accepted and journals nothing.
    w.submit(id, &key.primary_revocation).await.unwrap();
    let head = w.a.journal_head().await.unwrap();
    w.submit(id, &key.revoked_certificate).await.unwrap();
    assert_eq!(w.a.journal_head().await.unwrap(), head);
    assert_eq!(w.revocations().await, vec![(id, Some(compromise()))]);
    assert_eq!(w.state(id).await, (true, true));
}

#[tokio::test]
async fn a_compromise_arriving_after_the_controllers_revoked_the_binding_is_still_recorded() {
    let mut w = World::compromised().await;
    let (key, id) = w.revoked_first().await;
    let revoked = w.published(id).await;
    let revoked_at = revoked.revoked_at.expect("the controllers revoked it");
    assert_eq!(revoked.compromised_since, None);

    // Genuine compromise evidence, dated between the second and third KT entries.
    let (when, document) = &key.dated_compromises[1];
    w.submit(id, document).await.unwrap();

    let after = w.published(id).await;
    let point = after
        .compromised_since
        .expect("the compromise point is recorded");
    assert_eq!(
        after.revoked_at,
        Some(revoked_at),
        "the revocation stands where it was"
    );
    assert!(point < revoked_at);
    // The historical classification KT gives statements by the key: what was sequenced before the
    // compromise stands, from the compromise to the revocation is suspect, and after it nothing is.
    let now = w.f.clock.now();
    assert_eq!(
        rtk_kt::classify_role_binding(&after, point - 1, now),
        Ok(rtk_kt::RoleBindingState::Active)
    );
    for position in [point, revoked_at - 1] {
        assert_eq!(
            rtk_kt::classify_role_binding(&after, position, now),
            Ok(rtk_kt::RoleBindingState::Suspect),
            "position {position}"
        );
    }
    assert!(rtk_kt::classify_role_binding(&after, revoked_at, now).is_err());
    // The feed carries the revocation and then the compromise, with its time.
    assert_eq!(
        w.revocations().await,
        vec![
            (id, None),
            (id, Some(Timestamp::from_millis(u64::from(*when) * 1_000)))
        ]
    );
    // Nothing here authorizes the key again.
    assert_eq!(
        w.a.external_status(w.principal, id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[tokio::test]
async fn an_earlier_compromise_point_narrows_the_suspect_range_and_nothing_else_is_journaled() {
    let mut w = World::compromised().await;
    let (key, id) = w.revoked_first().await;
    let revoked_at = w.published(id).await.revoked_at;
    let [early, mid, late] = [0, 1, 2].map(|n| key.dated_compromises[n].1.clone());

    // The latest point first, then each earlier one, which moves the boundary back every time.
    let mut points = Vec::new();
    for document in [&late, &mid, &early] {
        w.submit(id, document).await.unwrap();
        points.push(w.published(id).await.compromised_since.unwrap());
    }
    assert!(points[2] < points[1] && points[1] < points[0], "{points:?}");
    assert_eq!(w.published(id).await.revoked_at, revoked_at);

    // Now the same evidence again, and every later point: nothing is journaled.
    let head = w.a.journal_head().await.unwrap();
    let events = w.revocations().await;
    assert_eq!(events.len(), 4, "the revocation and the three points");
    for (what, document) in [
        ("the same evidence again", &early),
        ("a later point", &mid),
        ("a later point still", &late),
    ] {
        w.submit(id, document)
            .await
            .unwrap_or_else(|error| panic!("{what}: {error}"));
        assert_eq!(w.a.journal_head().await.unwrap(), head, "{what}");
    }
    assert_eq!(w.revocations().await, events);
    assert_eq!(w.published(id).await.compromised_since, Some(points[2]));
}

#[tokio::test]
async fn evidence_for_a_revoked_binding_is_judged_as_strictly_as_for_a_live_one() {
    let mut w = World::compromised().await;
    let (key, id) = w.revoked_first().await;
    let (other, _) = w.bind(true, SOURCE, true).await;
    let before = w.a.journal_head().await.unwrap();
    for (form, document, outcome) in [
        (
            "signed by an unrelated key",
            key.forged_revocation.clone(),
            Outcome::SignatureInvalid,
        ),
        (
            "not a revocation signature",
            key.not_a_revocation.clone(),
            Outcome::SignatureInvalid,
        ),
        (
            "another key's genuine revocation",
            key.other_keys_revocation.clone(),
            Outcome::SignatureInvalid,
        ),
        (
            "another binding's revocation",
            other.primary_revocation.clone(),
            Outcome::SignatureInvalid,
        ),
        (
            "the live certificate",
            key.certificate.clone(),
            Outcome::PolicyDenied,
        ),
        (
            "garbage",
            "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----".into(),
            Outcome::Malformed,
        ),
        (
            "a compromise time still ahead",
            key.future_compromise.clone(),
            Outcome::PolicyDenied,
        ),
    ] {
        let error = w.submit(id, &document).await.unwrap_err();
        assert_eq!(error.outcome(), outcome, "{form}");
    }
    assert_eq!(w.a.journal_head().await.unwrap(), before);
    assert_eq!(w.state(id).await, (true, false));

    // A genuine revocation that states no compromise adds nothing to a binding already revoked.
    w.submit(id, &key.plain_revocation).await.unwrap();
    assert_eq!(w.a.journal_head().await.unwrap(), before);
    assert_eq!(w.state(id).await, (true, false));

    // Once a point is known, a future-dated one is still refused and not mistaken for a repeat.
    w.submit(id, &key.dated_compromises[1].1).await.unwrap();
    let known = w.a.journal_head().await.unwrap();
    assert_eq!(
        w.submit(id, &key.future_compromise)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(w.a.journal_head().await.unwrap(), known);
}

#[tokio::test]
async fn evidence_is_not_taken_before_the_binding_is_valid() {
    let mut w = World::compromised().await;
    let (key, id) = w.bind(true, SOURCE, true).await;
    // The authority's clock reads earlier than the window the binding was made for.
    w.f.clock
        .set(Timestamp::from_millis(w.start.as_millis() - 1));
    let before = w.a.journal_head().await.unwrap();
    assert_eq!(
        w.submit(id, &key.primary_revocation)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(w.a.journal_head().await.unwrap(), before);
    assert_eq!(w.state(id).await, (false, false));
}

#[tokio::test]
async fn a_binding_revoked_by_the_controllers_and_then_expired_still_takes_a_compromise() {
    let mut w = World::compromised().await;
    let (key, id) = w.revoked_first().await;
    w.f.clock
        .set(w.expiry().saturating_add(DurationMs::from_days(1)));
    w.submit(id, &key.dated_compromises[1].1).await.unwrap();
    assert_eq!(w.state(id).await, (true, true));
}

#[tokio::test]
async fn a_standalone_signature_needs_the_certificate_the_binding_was_registered_with() {
    let mut w = World::new().await;
    // A caller that built the verified binding itself has no certificate to judge against, so a
    // standalone signature is refused rather than trusted; a certificate document still works.
    let (key, id) = w.bind(true, SOURCE, false).await;
    assert_eq!(
        w.submit(id, &key.primary_revocation)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    assert_eq!(w.state(id).await, (false, false));
    w.submit(id, &key.revoked_certificate).await.unwrap();
    assert_eq!(w.state(id).await, (true, false));
}

#[tokio::test]
async fn a_certificate_past_the_bound_is_refused_before_anything_is_verified() {
    let mut w = World::new().await;
    // Padded to just under the bound it is a valid certificate and registers.
    w.padding = 200 * 1024;
    let (key, id) = w.bind(true, SOURCE, true).await;
    w.submit(id, &key.primary_revocation).await.unwrap();
    // Past the bound the same valid certificate is refused, whatever it says.
    w.padding = 260 * 1024;
    let error = w.attempt(true, SOURCE, true).await.err().unwrap();
    assert_eq!(error.outcome(), Outcome::Malformed);
    assert_eq!(w.a.monitor_page(0, 128).await.unwrap().due.len(), 1);
}

/// A TLS status source on loopback and the network that reaches it. The document it serves is
/// set once the key it must revoke exists.
async fn source() -> (rtk_net::Network, String, Arc<std::sync::Mutex<String>>) {
    let ca = rtk_testkit::TestCa::new();
    let cert = ca.issue_localhost();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}/key",
        listener.local_addr().unwrap().port()
    );
    let destination = rtk_net::Destination::parse(&url).unwrap();
    let mut policy = rtk_net::NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((destination.protocol(), destination.port()));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: destination.origin().clone(),
            addresses: ["127.0.0.1".parse().unwrap()].into(),
        });
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
        None,
        None,
        Arc::new(rtk_env::ManualClock::new(Timestamp::from_millis(
            1_791_000_000_000,
        ))),
    )
    .unwrap();
    let network = rtk_net::Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()));
    let document = Arc::new(std::sync::Mutex::new(String::new()));
    let served = document.clone();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(socket).await else {
                continue;
            };
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                if stream.read_u8().await.map(|b| header.push(b)).is_err() || header.len() > 8192 {
                    break;
                }
            }
            let body = served.lock().unwrap().clone();
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (network, url, document)
}

#[tokio::test]
async fn polling_sees_a_standalone_or_primary_only_revocation_of_a_bound_subkey() {
    type Evidence = fn(&openpgp::Fixture) -> String;
    let forms: [(&str, Evidence); 4] = [
        ("standalone signature", |k| k.primary_revocation.clone()),
        ("GnuPG armor", |k| k.primary_revocation_gnupg.clone()),
        ("certificate stripped to the primary", |k| {
            k.stripped_revoked_certificate.clone()
        }),
        ("revocation of exactly the bound subkey", |k| {
            k.subkey_revocation.clone().unwrap()
        }),
    ];
    let mut w = World::new().await;
    for (form, evidence) in forms {
        let (network, url, document) = source().await;
        let (key, id) = w.bind(true, &url, true).await;
        // The live certificate refreshes the status: the fixture's subkey is validly bound.
        *document.lock().unwrap() = key.certificate.clone();
        let live =
            w.a.poll_external_key(w.principal, id, &network)
                .await
                .unwrap();
        assert!(!live.statement.advisory_only, "{form}");
        assert_eq!(w.state(id).await, (false, false), "{form}");
        // Then the key's revocation is published at the source.
        w.f.clock.advance(DurationMs::from_hours(25));
        *document.lock().unwrap() = evidence(&key);
        let error =
            w.a.poll_external_key(w.principal, id, &network)
                .await
                .unwrap_err();
        assert_eq!(error.outcome(), Outcome::PolicyDenied, "{form}");
        assert_eq!(w.state(id).await, (true, false), "{form}");
    }
}

#[tokio::test]
async fn polling_a_forged_or_foreign_revocation_revokes_nothing_and_refreshes_nothing() {
    let mut w = World::new().await;
    let (network, url, document) = source().await;
    let (key, id) = w.bind(true, &url, true).await;
    let (other, _) = w.bind(true, SOURCE, true).await;
    for (form, evidence) in [
        ("signed by an unrelated key", key.forged_revocation.clone()),
        ("not a revocation signature", key.not_a_revocation.clone()),
        (
            "another key's genuine revocation",
            key.other_keys_revocation.clone(),
        ),
        (
            "another binding's revocation",
            other.primary_revocation.clone(),
        ),
    ] {
        *document.lock().unwrap() = evidence;
        let error =
            w.a.poll_external_key(w.principal, id, &network)
                .await
                .unwrap_err();
        assert_eq!(error.outcome(), Outcome::SignatureInvalid, "{form}");
        assert_eq!(w.state(id).await, (false, false), "{form}");
        assert!(
            w.a.external_status(w.principal, id)
                .await
                .unwrap()
                .high_water
                .is_none(),
            "{form}"
        );
    }
}

/// §4.11. A signed recovery can be read after expiry, but the exact same mandate
/// cannot let a new device in at the expiry boundary.
#[tokio::test]
async fn detached_openpgp_recovery_uses_the_enrolled_role_at_the_authority() {
    detached_recovery(false).await;
}

#[tokio::test]
async fn journal_grants_register_recovery_without_an_operator() {
    detached_recovery(true).await;
}

async fn detached_recovery(journal: bool) {
    use rtk_identity::{
        RecoveryAction, RecoveryAdmission, RecoveryAnnouncement, RecoveryCode, RecoveryKeyRotation,
        RecoveryMandate, RecoveryRoleUse,
    };
    let mut world = World::new().await;
    let principal = world.principal;
    let now = world.start;
    let expiry = world.expiry();
    let keys = world.f.controllers[&principal].clone();
    let (key, controller_signature) = openpgp::Fixture::generate(
        &mut SeededRng::from_u64(103),
        principal,
        (now, expiry),
        &keys[0],
        false,
        false,
        &[],
    );
    let KeyMaterial::OpenPgp { fingerprint, .. } = &key.material else {
        panic!()
    };
    let url = "https://keys.example/recovery".to_owned();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            signed_at: now,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::RecoverySigner,
                key: key.material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![url.clone()],
            }),
        },
        &keys.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let id = key.material.id().unwrap();
    if !journal {
        let registration = MonitorRegistration::new(
            principal,
            key.material.clone(),
            vec![StatusSource::OpenPgp { url }],
        );
        let command = world.f.command(registration);
        world
            .a
            .register_monitor(
                command,
                ExternalBindingEvidence {
                    controller_signature: BindingSignature::Ed25519(controller_signature),
                    external_signature: BindingSignature::OpenPgp {
                        signer: fingerprint.clone(),
                        armored: key.external_signature.clone(),
                    },
                    authorization: BindingAuthorization::Controllers(authorization.clone()),
                    openpgp_certificate: Some(key.certificate.clone()),
                },
            )
            .await
            .unwrap();
    }
    let evidence = rtk_identity::BindingEvidence {
        controller_signature: rtk_identity::AttestationSignature::Ed25519(controller_signature),
        external_signature: rtk_identity::AttestationSignature::OpenPgp {
            signer: fingerprint.clone(),
            armored: key.external_signature,
        },
        openpgp_certificate: Some(key.certificate),
        external_key_expiry: None,
        status: None,
    };
    if journal {
        use rtk_identity::{IdentityEvent, IdentityRecord, JournaledIdentity};
        let grant = |evidence| {
            [
                JournaledIdentity {
                    position: 1,
                    sequenced_at: now,
                    event: IdentityEvent::Record(IdentityRecord::BindingEvidence {
                        principal,
                        statement: authorization.digest().unwrap(),
                        evidence,
                    }),
                },
                JournaledIdentity {
                    position: 2,
                    sequenced_at: now,
                    event: IdentityEvent::Statement(authorization.clone()),
                },
            ]
        };
        let mut forged = evidence.clone();
        forged.openpgp_certificate = None;
        world
            .a
            .follow_journal(principal, &grant(forged))
            .await
            .unwrap();
        assert!(world.a.key_bindings(principal).await.unwrap().is_empty());
        for _ in 0..2 {
            world
                .a
                .follow_journal(principal, &grant(evidence.clone()))
                .await
                .unwrap();
            assert_eq!(
                world.a.monitor_page(0, 8).await.unwrap().due,
                vec![(principal, id)]
            );
        }
    }
    let delegate = RecoveryCode::generate(&mut world.f.rng);
    let next = RecoveryCode::generate(&mut world.f.rng);
    let device = SigningKey::generate(&mut world.f.rng, KeyClass::Device);
    let certificate = DeviceCertificate {
        principal,
        device: DeviceId::from_bytes([82; 16]),
        device_key: device.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: now,
    };
    let mandate = RecoveryMandate {
        authorization,
        evidence,
        action: RecoveryAction::Admit(Box::new(certificate.clone())),
        delegate: delegate.verifying_key(),
        next: Some(next.verifying_key()),
    };
    let role = RecoveryRoleUse {
        signature: openpgp::recovery_signature(103, &mandate),
        mandate,
    };
    let set = ControllerSet::new(
        1,
        keys.iter()
            .map(|k| KeyMaterial::Ed25519(k.verifying_key()))
            .collect(),
        1,
        2,
    )
    .unwrap();
    assert!(
        role.verify(principal, &role.mandate.action, expiry, &set, None)
            .is_err()
    );
    assert!(
        role.verify(
            principal,
            &RecoveryAction::Remove(certificate.device),
            now,
            &set,
            None
        )
        .is_err()
    );
    let rotation = RecoveryKeyRotation {
        role: Some(Box::new(role)),
        controllers: None,
        principal,
        backup_key: None,
        new_key: next.verifying_key(),
        old_key: None,
        rotated_at: now,
    };
    let admission = RecoveryAdmission {
        device_signature: device
            .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        announcement: Signed::sign(RecoveryAnnouncement::recovered(&certificate), &device).unwrap(),
        controllers: None,
        certificate: Signed {
            signature: delegate.sign(&certificate).unwrap(),
            statement: certificate,
        },
        rotation: Signed {
            signature: delegate.sign(&rotation).unwrap(),
            statement: rotation,
        },
    };
    let recovered = world.a.recover_device(admission).await.unwrap();
    assert_eq!(recovered.recovery_key, Some(next.verifying_key()));
    assert_eq!(
        recovered.devices.last().unwrap().statement.device_key,
        device.verifying_key()
    );
    let notice = recovered.recoveries.last().unwrap().notice().unwrap();
    world.revoke_by_controllers(id).await.unwrap();
    let refreshed = world.a.principal(principal).await.unwrap();
    assert!(
        refreshed
            .enrollment
            .credential
            .statement
            .external_roles
            .is_empty()
    );
    let entries = [rtk_identity::JournaledIdentity {
        position: 1,
        sequenced_at: now,
        event: rtk_identity::IdentityEvent::Record(notice),
    }];
    let standing = world
        .a
        .follow_journal(principal, &entries)
        .await
        .unwrap()
        .unwrap();
    assert!(
        standing
            .active
            .contains(&recovered.devices.last().unwrap().statement.device)
    );
    assert!(world.state(id).await.0);
}
