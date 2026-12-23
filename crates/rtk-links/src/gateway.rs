//! Separate endpoint-side L3 serving. Its private store and plaintext never enter LinkStore.
use crate::{Error, LinkLevel, Result, machine::*, pages, serving::*};
use rtk_crypto::{ComputePool, KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{LedgerId, Signed, Statement};
use rtk_types::{LinkId, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadRequest {
    pub link: LinkId,
    pub space: SpaceId,
    pub scope_digest: [u8; 32],
    pub ledger: LedgerId,
    pub expiry: Timestamp,
    pub method: Method,
    pub ip: IpClass,
}
impl Statement for ReadRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.read-request/1", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadPermit {
    pub request: ReadRequest,
    pub at: Timestamp,
}
impl Statement for ReadPermit {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.read-permit/1", KeyClass::Broker)
    }
}

/// Gateway-authenticated deposit claim. Only receiver-encrypted ciphertext accompanies it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostRequest {
    pub request: rtk_types::RequestId,
    pub link: LinkId,
    pub space: SpaceId,
    pub deposit_digest: [u8; 32],
    pub expiry: Timestamp,
    pub ip: IpClass,
}
impl Statement for PostRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.post-request/1", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostPermit {
    pub request: PostRequest,
    pub redemption: u32,
    pub at: Timestamp,
}
impl Statement for PostPermit {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.post-permit/1", KeyClass::Broker)
    }
}
/// What the broker tells a gateway of its post. A post that was refused, or that nobody took in
/// time, is not found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PostAnswer {
    /// It waits for its receiver; the gateway asks again.
    Waiting,
    /// The link was redeemed for it.
    Redeemed(Signed<PostPermit>),
}
pub struct GatewayStore {
    private: rtk_store::EndpointStore,
    row: LinkRecord,
    principal: PrincipalId,
    broker_key: VerifyingKey,
}
impl GatewayStore {
    /// Install a verified creation frame at the named gateway. Persist the signed frame in
    /// endpoint storage for reload; the broker cannot deserialize its way into this constructor.
    pub fn new(
        private: rtk_store::EndpointStore,
        link: NewLink,
        principal: PrincipalId,
        broker_key: VerifyingKey,
    ) -> Result<Self> {
        if link.declaration().level != LinkLevel::L3
            || link
                .declaration()
                .gateway
                .as_ref()
                .is_none_or(|g| g.principal != principal)
        {
            return Err(Error::denied());
        }
        Ok(Self {
            private,
            row: link.into_record(),
            principal,
            broker_key,
        })
    }
    /// Authenticate an R1 post locally, seal its content to the box's receiver, and have
    /// `authorize` send the signed claim and the deposit to the broker
    /// ([`LinkStore::post_through_gateway`]). Keep `id` stable on retries: a repeated request is
    /// the redemption it already had.
    #[allow(clippy::too_many_arguments)]
    pub async fn deposit<F, Fut>(
        &self,
        request: ServeRequest<'_>,
        id: rtk_types::RequestId,
        content: Zeroizing<Vec<u8>>,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        clock: &dyn rtk_env::Clock,
        compute: &ComputePool,
        authorize: F,
    ) -> Result<u32>
    where
        F: FnOnce(PostRequest, crate::dropbox::Deposit) -> Fut,
        Fut: std::future::Future<Output = Result<Signed<PostPermit>>>,
    {
        uniform(async {
            let facts = facts.await?;
            let d = self.row.declaration();
            if request.link != d.link
                || request.method != Method::Post
                || d.verb != crate::LinkVerb::Post
            {
                return Err(Error::hidden());
            }
            self.row.check(&facts, clock.now())?;
            self.row
                .authorize_header(request.authorization, Some(self.principal))?;
            let declaration = d.clone();
            let (deposit, digest) = compute
                .submit(move || {
                    let deposit = crate::dropbox::Deposit::seal_external(&declaration, &content)?;
                    let digest = deposit.digest()?;
                    Ok::<_, Error>((deposit, digest))
                })?
                .await??;
            let claim = PostRequest {
                request: id,
                link: d.link,
                space: d.space,
                deposit_digest: digest,
                expiry: d.expiry,
                ip: request.ip,
            };
            let permit = authorize(claim.clone(), deposit).await?;
            let key = self.broker_key;
            compute
                .submit(move || {
                    let permit = permit.verify(&key)?;
                    if permit.request != claim
                        || permit.at >= claim.expiry
                        || permit.redemption == 0
                    {
                        return Err(Error::hidden());
                    }
                    Ok(permit.redemption)
                })?
                .await?
        })
        .await
    }
    /// `authorize` transports a device-signed ReadRequest to the broker and returns its
    /// signed permit. It receives neither plaintext nor the reader's Authorization header.
    /// The gateway evaluates its own current delegate/burn/consent facts before this call.
    /// `prepare_read` journals the disclosure and resolves plaintext only after authentication.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve<F, Fut, ReadFuture>(
        &self,
        request: ServeRequest<'_>,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        prepare_read: impl FnOnce() -> ReadFuture,
        clock: &dyn rtk_env::Clock,
        compute: &ComputePool,
        authorize: F,
    ) -> Result<http::Response<Zeroizing<Vec<u8>>>>
    where
        F: FnOnce(ReadRequest) -> Fut,
        Fut: std::future::Future<Output = Result<Signed<ReadPermit>>>,
        ReadFuture: std::future::Future<Output = Result<GatewayRead>>,
    {
        let result = uniform(async {
            let facts = facts.await?;
            let now = clock.now();
            if request.link != self.row.declaration().link {
                return Err(Error::hidden());
            }
            self.row.check(&facts, now)?;
            // A drop box has nothing to read: whoever asks is told how to post (§13.5).
            if request.method == Method::Get
                && (self.row.declaration().mode == crate::RetrievalMode::Once
                    || self.row.declaration().verb == crate::LinkVerb::Post)
            {
                return Ok(instructions(&self.row, &facts));
            }
            self.row
                .authorize_header(request.authorization, Some(self.principal))?;
            let read = prepare_read().await?;
            if read.link != request.link
                || read.space != self.row.declaration().space
                || read.expiry <= clock.now()
            {
                return Err(Error::hidden());
            }
            let scope = self.row.declaration().scope.clone();
            let scope_digest = compute.submit(move || scope.digest())?.await??;
            if scope_digest != read.scope_digest {
                return Err(Error::hidden());
            }
            let claim = ReadRequest {
                link: request.link,
                space: read.space,
                scope_digest,
                ledger: read.ledger,
                expiry: read.expiry,
                method: request.method,
                ip: request.ip,
            };
            let private = self.private.clone();
            let key = rtk_codec::to_vec(&("gateway-read", read.link, read.ledger))?;
            // Reserve once locally before contacting the broker. Ambiguous calls never
            // release plaintext or re-use a disclosure intent after a restart.
            tokio::task::spawn_blocking(move || {
                private.with_txn(|tx| {
                    let changed = tx
                        .execute(
                            "INSERT OR IGNORE INTO endpoint_kv(key, value) VALUES (?1, ?2)",
                            [&key[..], &[][..]],
                        )
                        .map_err(|e| rtk_store::StoreError::Backend(e.to_string()))?;
                    if changed != 1 {
                        return Err(rtk_store::StoreError::Refused(rtk_types::Outcome::NotFound));
                    }
                    Ok(())
                })
            })
            .await
            .map_err(|_| {
                Error::new(
                    rtk_types::Outcome::JournalUnavailable,
                    "gateway reservation worker",
                )
            })??;
            let permit = authorize(claim.clone()).await?;
            let broker_key = self.broker_key;
            let issued = compute
                .submit(move || {
                    let p = permit.verify(&broker_key)?;
                    if p.request != claim {
                        return Err(Error::hidden());
                    }
                    Ok::<_, Error>(p.at)
                })?
                .await??;
            // The per-read ledger ID and local reservation supply freshness across hosts;
            // their clocks need not be exactly equal. Both sides still enforce expiry.
            if issued >= read.expiry || read.expiry <= clock.now() {
                return Err(Error::hidden());
            }
            Ok(pages::response(
                200,
                "text/plain; charset=utf-8",
                read.body.to_vec(),
            ))
        })
        .await;
        match result {
            Err(e) if rtk_types::HasOutcome::outcome(&e) == rtk_types::Outcome::NotFound => {
                Ok(pages::not_found())
            }
            other => other,
        }
    }
}
