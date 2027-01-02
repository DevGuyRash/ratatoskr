//! Matrix relay-sealed attachment (§17.6, §22.3–4, §25 E3). A dedicated Matrix
//! device per attachment. The SDK owns all cryptography and the custodian owns
//! the device, authenticated HTTP, and the irreversible end of local access.
#[cfg(feature = "postgres")]
mod pg;
mod store;
use super::{
    transfer::{effect_id, field, json_bytes, object, segment, whole},
    *,
};
use matrix_sdk_crypto::{
    AttachmentDecryptor, AttachmentEncryptor, CollectStrategy, DecryptionSettings,
    EncryptionSettings, EncryptionSyncChanges, LocalTrust, OlmMachine, OlmMachineBuilder,
    TrustRequirement,
    types::requests::{AnyOutgoingRequest, ToDeviceRequest},
};
use rtk_types::RegistrationId;
use ruma::{
    DeviceId, OwnedUserId, RoomId, UserId,
    api::client::{
        keys::{claim_keys, get_keys, upload_keys},
        to_device::send_event_to_device,
    },
};
use serde_json::{Value, json};
use std::io::Read;

pub(super) fn reviewed(record: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(record) else {
        return false;
    };
    v["component"] == "matrix-sdk-crypto"
        && v["release"] == matrix_sdk_crypto::VERSION
        && v["olm"] == "vodozemac 0.12.0"
        && v["features"] == json!([])
        && v["scope"]
            == "Ratatoskr Matrix relay v1 including custody, identity, files, lifecycle and wire protocol"
        && ["reviewer", "date"]
            .iter()
            .all(|k| v[*k].as_str().is_some_and(|s| !s.trim().is_empty()))
        && v["open_findings"] == json!([])
}

// The credential creator fixes the room, login device and out-of-band device
// fingerprints. No key learned from a homeserver can add a recipient.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Routing {
    room: String,
    device: String,
    pins: BTreeMap<String, BTreeMap<String, String>>,
}

struct Client<'a> {
    custody: &'a Custodian,
    plan: &'a PlatformPlan,
    dest: &'a Destination,
    token: &'a SecretValue,
    received: &'a crate::usepath::Received,
    machine: OlmMachine,
    room: ruma::OwnedRoomId,
    base: String,
    route: Routing,
}
const SETTINGS: DecryptionSettings = DecryptionSettings {
    sender_device_trust_requirement: TrustRequirement::Untrusted,
};
fn failed<T>(_: T) -> Error {
    Error::failed("Matrix SDK operation failed")
}
fn parse<T: serde::de::DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| fixed_error())
}

impl Custodian {
    /// Where this custodian keeps its Matrix devices.
    async fn devices(&self) -> store::Db {
        match &self.inner.store {
            crate::store::Store::Sqlite(db) => store::Db::Sqlite(db.clone()),
            #[cfg(feature = "postgres")]
            crate::store::Store::Postgres(pool, _) => {
                let fencing = self.inner.durable.lock().await.anchor.head().fencing;
                store::Db::Postgres(pool.clone(), fencing)
            }
        }
    }

    pub(crate) async fn retire_matrix(
        &self,
        handle: SecretHandleId,
        through: Generation,
    ) -> Result<()> {
        let db = self.devices().await;
        let _exclusive = self.inner.platform_sessions.2.lock().await;
        if let Some(name) = store::DeviceStore::owner(db.clone(), handle.to_string(), through.0)
            .await
            .map_err(failed)?
        {
            store::DeviceStore::bind(
                db.clone(),
                handle.to_string(),
                name.clone(),
                through.0,
                true,
            )
            .await
            .map_err(failed)?;
            self.key_store().remove(&name).map_err(failed)?;
            store::DeviceStore::erase(db, name).await.map_err(failed)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn matrix_relay(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        token: &SecretValue,
        handle: SecretHandleId,
        generation: Generation,
        received: &crate::usepath::Received,
        registration: RegistrationId,
        room: &str,
        action: &Relay,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let route: Routing = serde_json::from_str(&plan.gateway).map_err(|_| outside())?;
        if route.room != room || route.device.is_empty() || route.pins.is_empty() {
            return Err(outside());
        }
        let db = self.devices().await;
        let room = RoomId::parse(room).map_err(|_| outside())?;
        let account = UserId::parse(&plan.account).map_err(|_| outside())?;
        let name = format!(
            "matrix-{}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&rtk_codec::to_vec(&(
                handle,
                registration
            ))?))
        );
        // No simultaneous Olm machines using the same ratchet, including during retirement.
        let _exclusive = self.inner.platform_sessions.2.lock().await;
        let retired = self
            .inner
            .platform_sessions
            .0
            .lock()
            .map_err(failed)?
            .retired
            .get(&handle)
            .is_some_and(|last| *last >= generation);
        if retired
            || !store::DeviceStore::bind(
                db.clone(),
                handle.to_string(),
                name.clone(),
                generation.0,
                matches!(action, Relay::End),
            )
            .await
            .map_err(failed)?
        {
            return Err(outside());
        }
        if matches!(action, Relay::End) {
            self.key_store().remove(&name).map_err(failed)?;
            store::DeviceStore::erase(db, name).await.map_err(failed)?;
            return Ok((200, Zeroizing::new(Vec::new())));
        }
        let key = match self.key_store().agreement_key(&name).map_err(failed)? {
            Some(k) => k,
            None => {
                let key = rtk_crypto::X25519Secret::generate(&mut **self.rng());
                self.key_store()
                    .put_agreement_key(&name, &key)
                    .map_err(failed)?;
                key
            }
        };
        let store = store::DeviceStore::open(db, name, Arc::new(key))
            .await
            .map_err(failed)?;
        let device = <&DeviceId>::from(route.device.as_str());
        let machine = OlmMachineBuilder::new(&account, device)
            .with_crypto_store(store)
            .build()
            .await
            .map_err(failed)?;
        let client = Client {
            custody: self,
            plan,
            dest,
            token,
            received,
            machine,
            base: format!("/_matrix/client/v3/rooms/{}", segment(room.as_str())),
            room,
            route,
        };
        let identity = client.get("/_matrix/client/v3/account/whoami").await?;
        if identity["user_id"] != account.as_str() || identity["device_id"] != client.route.device {
            return Err(outside());
        }
        let state = client
            .get(&format!("{}/state/m.room.encryption/", client.base))
            .await?;
        if state["algorithm"] != "m.megolm.v1.aes-sha2" {
            return Err(outside());
        }
        client.upload().await?;
        let bytes = match action {
            Relay::End => return Err(outside()),
            Relay::Post { text, files, only } => {
                // Only this preflight can return a hold. After a send starts,
                // uncertainty about delivery must never cause a fresh post.
                if let Err(error) = client.prepare(only.as_deref()).await {
                    if only.is_none() && error.outcome == Outcome::VerificationStale {
                        return Ok((409, Zeroizing::new(Vec::new())));
                    }
                    return Err(error);
                }
                client.post(text, files).await?
            }
            Relay::Keys { user } => client.pinned(user).await?,
            Relay::Read { since, from, late } => {
                client.read(since.as_deref(), from.as_deref(), late).await?
            }
            Relay::File { event } => client.file(event).await?,
        };
        if bytes.len() > MAX_DOCUMENT {
            return Err(Outcome::Overloaded.into());
        }
        Ok((200, bytes))
    }
}
impl Client<'_> {
    async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let (status, bytes) = self
            .custody
            .matrix(
                self.plan,
                self.dest,
                self.token,
                self.received,
                method,
                path,
                body,
            )
            .await?;
        if status == 429 || status >= 500 {
            return Err(Outcome::TargetUnavailable.into());
        }
        object(status, &bytes)
    }
    async fn get(&self, path: &str) -> Result<Value> {
        self.call("GET", path, None).await
    }
    async fn upload(&self) -> Result<()> {
        for request in self.machine.outgoing_requests().await.map_err(failed)? {
            if let AnyOutgoingRequest::KeysUpload(keys) = request.request() {
                let mut body =
                    json!({"one_time_keys":keys.one_time_keys,"fallback_keys":keys.fallback_keys});
                if let Some(device) = &keys.device_keys {
                    body["device_keys"] = json!(device);
                }
                let response = self
                    .call("POST", "/_matrix/client/v3/keys/upload", Some(&body))
                    .await?;
                let reply =
                    upload_keys::v3::Response::new(parse(response["one_time_key_counts"].clone())?);
                self.machine
                    .mark_request_as_sent(request.request_id(), &reply)
                    .await
                    .map_err(failed)?;
            }
        }
        Ok(())
    }
    async fn query(&self, users: &[OwnedUserId]) -> Result<Value> {
        let (id, req) = self
            .machine
            .query_keys_for_users(users.iter().map(|u| u.as_ref()));
        let mut result = self
            .call(
                "POST",
                "/_matrix/client/v3/keys/query",
                Some(&json!({"device_keys":req.device_keys})),
            )
            .await?;
        if result["failures"]
            .as_object()
            .is_some_and(|v| !v.is_empty())
        {
            return Err(Outcome::TargetUnavailable.into());
        }
        let mut response = get_keys::v3::Response::new();
        response.device_keys = parse(result["device_keys"].clone())?;
        if !result["master_keys"].is_null() {
            response.master_keys = parse(result["master_keys"].take())?;
        }
        if !result["self_signing_keys"].is_null() {
            response.self_signing_keys = parse(result["self_signing_keys"].take())?;
        }
        self.machine
            .mark_request_as_sent(&id, &response)
            .await
            .map_err(failed)?;
        Ok(result["device_keys"].take())
    }
    async fn share(&self, req: &ToDeviceRequest) -> Result<()> {
        let path = format!(
            "/_matrix/client/v3/sendToDevice/{}/{}",
            segment(req.event_type.to_string().as_str()),
            segment(req.txn_id.as_str())
        );
        self.call("PUT", &path, Some(&json!({"messages":req.messages})))
            .await?;
        self.machine
            .mark_request_as_sent(&req.txn_id, &send_event_to_device::v3::Response::new())
            .await
            .map_err(failed)
    }
    /// Who is in the room besides the bridge.
    async fn members(&self) -> Result<Vec<OwnedUserId>> {
        let joined = self.get(&format!("{}/joined_members", self.base)).await?;
        let members = joined["joined"].as_object().ok_or_else(fixed_error)?;
        if !members.contains_key(self.machine.user_id().as_str()) {
            return Err(outside());
        }
        let users: Vec<_> = members
            .keys()
            .filter(|u| u.as_str() != self.machine.user_id().as_str())
            .map(|u| UserId::parse(u).map_err(|_| outside()))
            .collect::<Result<_>>()?;
        if users.is_empty() {
            return Err(outside());
        }
        Ok(users)
    }
    /// The keys that the credential's creator pinned for `user`, where nobody else reads along: what
    /// is said to them there reaches the holder of one of these keys and nobody else.
    async fn pinned(&self, user: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.alone(&self.members().await?, user)?;
        let pins = self.route.pins.get(user).ok_or_else(outside)?;
        let keys: Vec<_> = pins.values().collect();
        Ok(Zeroizing::new(json_bytes(&json!({"keys": keys}))?))
    }
    fn alone(&self, members: &[OwnedUserId], user: &str) -> Result<()> {
        if !matches!(members, [only] if only.as_str() == user) {
            return Err(Error::denied("Others are in this Matrix room"));
        }
        Ok(())
    }
    async fn prepare(&self, only: Option<&str>) -> Result<()> {
        let users = self.members().await?;
        if let Some(user) = only {
            self.alone(&users, user)?;
        }
        let keys = self.query(&users).await?;
        let mut recipients = std::collections::BTreeSet::new();
        for user in &users {
            let pins = self.route.pins.get(user.as_str()).ok_or_else(|| {
                Error::new(Outcome::VerificationStale, "Unverified Matrix member")
            })?;
            let devices = keys[user.as_str()].as_object().ok_or_else(|| {
                Error::new(Outcome::VerificationStale, "Missing Matrix device listing")
            })?;
            if devices.is_empty() {
                return Err(Error::new(
                    Outcome::VerificationStale,
                    "No verified Matrix device",
                ));
            }
            for (id, device) in devices {
                let pin = pins.get(id).ok_or_else(|| {
                    Error::new(Outcome::VerificationStale, "Unverified Matrix device")
                })?;
                let key = device["keys"][format!("ed25519:{id}")]
                    .as_str()
                    .ok_or_else(fixed_error)?;
                let verified = self
                    .machine
                    .get_device(user, id.as_str().into(), None)
                    .await
                    .map_err(failed)?
                    .ok_or_else(fixed_error)?;
                if key != pin
                    || verified.ed25519_key().is_none_or(|k| k.to_base64() != *pin)
                    || verified
                        .curve25519_key()
                        .is_none_or(|k| device["keys"][format!("curve25519:{id}")] != k.to_base64())
                {
                    return Err(Error::new(
                        Outcome::VerificationStale,
                        "Matrix device key changed",
                    ));
                }
                recipients.insert((user.clone(), id.clone()));
                verified
                    .set_local_trust(LocalTrust::Verified)
                    .await
                    .map_err(failed)?;
            }
        }
        if let Some((id, req)) = self
            .machine
            .get_missing_sessions(users.iter().map(|u| u.as_ref()))
            .await
            .map_err(failed)?
        {
            let result = self
                .call(
                    "POST",
                    "/_matrix/client/v3/keys/claim",
                    Some(&json!({"one_time_keys":req.one_time_keys})),
                )
                .await?;
            if result["failures"]
                .as_object()
                .is_some_and(|m| !m.is_empty())
            {
                return Err(Outcome::TargetUnavailable.into());
            }
            let reply = claim_keys::v3::Response::new(parse(result["one_time_keys"].clone())?);
            self.machine
                .mark_request_as_sent(&id, &reply)
                .await
                .map_err(failed)?;
            if self
                .machine
                .get_missing_sessions(users.iter().map(|u| u.as_ref()))
                .await
                .map_err(failed)?
                .is_some()
            {
                return Err(Outcome::TargetUnavailable.into());
            }
        }
        // Start a fresh Megolm session for each post. No departed user may
        // receive a subsequent message under the former membership's key.
        self.machine
            .discard_room_key(&self.room)
            .await
            .map_err(failed)?;
        let settings = EncryptionSettings {
            sharing_strategy: CollectStrategy::OnlyTrustedDevices,
            ..Default::default()
        };
        let shares = self
            .machine
            .share_room_key(&self.room, users.iter().map(|u| u.as_ref()), settings)
            .await
            .map_err(failed)?;
        // Reject partial delivery and stale cached recipients before sending
        // even the first room key.
        for req in &shares {
            if req.event_type.to_string() != "m.room.encrypted" {
                return Err(Error::denied("Matrix key withheld"));
            }
            for (user, devices) in &req.messages {
                for id in devices.keys() {
                    if !recipients.remove(&(user.clone(), id.to_string())) {
                        return Err(Error::denied("Unexpected Matrix recipient"));
                    }
                }
            }
        }
        if !recipients.is_empty() {
            return Err(Error::denied(
                "Matrix key not shared with every pinned recipient",
            ));
        }
        for req in shares {
            self.share(&req).await?;
        }
        Ok(())
    }
    async fn post(&self, text: &str, files: &[File]) -> Result<Zeroizing<Vec<u8>>> {
        let mut events = Vec::new();
        if !text.is_empty() || files.is_empty() {
            events.push(json!({"msgtype":"m.text","body":text}));
        }
        for file in files {
            let mut source = file.bytes.as_slice();
            let mut reader = AttachmentEncryptor::new(&mut source);
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).map_err(failed)?;
            let mut metadata = serde_json::to_value(reader.finish()).map_err(failed)?;
            let upload = File {
                name: "attachment".into(),
                media_type: "application/octet-stream".into(),
                bytes,
            };
            let (status, reply) = self
                .custody
                .matrix_upload(self.plan, self.dest, self.token, self.received, &upload)
                .await?;
            metadata["url"] = json!(field(&object(status, &reply)?, "/content_uri")?);
            events.push(json!({"msgtype":"m.file","file":metadata,"filename":file.name,"body":file.name,"info":{"mimetype":file.media_type,"size":file.bytes.len()}}));
        }
        let txn = effect_id(self.plan)?;
        let mut ids = vec![self.room.to_string()];
        for (index, mut content) in events.into_iter().enumerate() {
            content["org.ratatoskr.bridge"] = json!(true);
            content["m.mentions"] = json!({});
            let encrypted = self
                .machine
                .encrypt_room_event_raw(&self.room, "m.room.message", &parse(content)?)
                .await
                .map_err(failed)?;
            let path = format!("{}/send/m.room.encrypted/{txn}-{index}", self.base);
            let reply = self
                .call("PUT", &path, Some(&json!(encrypted.content)))
                .await
                .map_err(|_| Error::unknown("Matrix encrypted post incomplete"))?;
            ids.push(
                field(&reply, "/event_id")
                    .map_err(|_| Error::unknown("Matrix event ID missing"))?,
            );
        }
        whole(b"{}", &ids)
    }
}

impl Client<'_> {
    async fn event(&self, id: &str) -> Result<Value> {
        let v = self
            .get(&format!("{}/event/{}", self.base, segment(id)))
            .await?;
        if v["event_id"] != id || v["room_id"] != self.room.as_str() {
            return Err(outside());
        }
        Ok(v)
    }

    /// What `event` says, how its device stands, and the device's key where it is a pinned one.
    async fn open(
        &self,
        event: &Value,
        listing: &Value,
    ) -> Result<(Value, &'static str, Option<String>)> {
        let raw = parse(event.clone())?;
        let clear = self
            .machine
            .decrypt_room_event(&raw, &self.room, &SETTINGS)
            .await
            .map_err(|error| match error {
                matrix_sdk_crypto::MegolmError::MissingRoomKey(_) => {
                    Error::from(Outcome::DecryptFailed)
                }
                _ => fixed_error(),
            })?;
        let info = &clear.encryption_info;
        let mut status = "unverified device";
        let mut key = None;
        if let Some(id) = &info.sender_device
            && let Some(pin) = self
                .route
                .pins
                .get(info.sender.as_str())
                .and_then(|pins| pins.get(id.as_str()))
        {
            let keys = &listing[info.sender.as_str()][id.as_str()]["keys"];
            let signing = keys[format!("ed25519:{id}")].as_str();
            let curve = keys[format!("curve25519:{id}")].as_str();
            let changed_curve = matches!(&info.algorithm_info,
                matrix_sdk_common::deserialized_responses::AlgorithmInfo::MegolmV1AesSha2 {curve25519_key,..}
                if curve.is_some_and(|key| key != curve25519_key));
            if signing.is_some_and(|key| key != pin) || changed_curve {
                status = "changed device key";
            }
            if signing == Some(pin.as_str())
                && let Some(device) = self
                    .machine
                    .get_device(&info.sender, id, None)
                    .await
                    .map_err(failed)?
                && device.ed25519_key().is_some_and(|k| k.to_base64() == *pin)
                && let matrix_sdk_common::deserialized_responses::AlgorithmInfo::MegolmV1AesSha2 {
                    curve25519_key,
                    sender_claimed_keys,
                    ..
                } = &info.algorithm_info
                && curve == Some(curve25519_key.as_str())
                && device
                    .curve25519_key()
                    .is_some_and(|k| k.to_base64() == *curve25519_key)
                && sender_claimed_keys.get(&ruma::DeviceKeyAlgorithm::Ed25519) == Some(pin)
                && info.forwarder.is_none()
            {
                status = "pinned device";
                key = Some(pin.clone());
            }
        }
        let content: Value = serde_json::from_str(clear.event.json().get()).map_err(failed)?;
        if content["type"] != "m.room.message"
            || info.sender.as_str() != event["sender"].as_str().ok_or_else(fixed_error)?
        {
            return Err(outside());
        }
        Ok((content, status, key))
    }

    async fn file(&self, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let event = self.event(id).await?;
        let (clear, _, _) = self.open(&event, &Value::Null).await?;
        let file = &clear["content"]["file"];
        let uri = file["url"]
            .as_str()
            .and_then(|s| s.strip_prefix("mxc://"))
            .and_then(|s| s.split_once('/'))
            .ok_or_else(outside)?;
        if [uri.0, uri.1]
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains('/'))
        {
            return Err(outside());
        }
        let path = format!(
            "/_matrix/client/v1/media/download/{}/{}",
            segment(uri.0),
            segment(uri.1)
        );
        let (status, bytes) = self
            .custody
            .matrix(
                self.plan,
                self.dest,
                self.token,
                self.received,
                "GET",
                &path,
                None,
            )
            .await?;
        if super::retry_download(status) {
            return Err(Outcome::TargetUnavailable.into());
        }
        if status != 200 || bytes.len() > MAX_FILE {
            return Err(outside());
        }
        let mut data = bytes.as_slice();
        let mut plaintext = Zeroizing::new(Vec::new());
        AttachmentDecryptor::new(&mut data, parse(file.clone())?)
            .map_err(failed)?
            .read_to_end(&mut plaintext)
            .map_err(|_| Error::from(Outcome::DecryptFailed))?;
        Ok(plaintext)
    }

    async fn read(
        &self,
        since: Option<&str>,
        from: Option<&str>,
        late: &[String],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let filter = json!({"room":{"rooms":[self.room],"timeline":{"limit":1,"types":["m.room.encrypted","m.room.redaction"]},"state":{"types":[]},"ephemeral":{"types":[]}},"presence":{"types":[]},"account_data":{"types":[]}});
        let mut path = format!(
            "/_matrix/client/v3/sync?timeout=0&filter={}",
            segment(&filter.to_string())
        );
        if let Some(token) = since {
            path.push_str(&format!("&since={}", segment(token)));
        }
        let sync = self.get(&path).await?;
        let next = field(&sync, "/next_batch")?;
        let devices = sync
            .pointer("/to_device/events")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let change = EncryptionSyncChanges {
            to_device_events: parse(devices)?,
            changed_devices: &parse(
                sync.get("device_lists")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
            )?,
            one_time_keys_counts: &parse(
                sync.get("device_one_time_keys_count")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
            )?,
            unused_fallback_keys: None,
            next_batch_token: Some(next.clone()),
        };
        self.machine
            .receive_sync_changes(change, &SETTINGS)
            .await
            .map_err(failed)?;
        let mut events = Vec::new();
        let mut end = None;
        if let Some(start) = from.or(since)
            && start != next
        {
            let filter =
                segment(&json!({"types":["m.room.encrypted","m.room.redaction"]}).to_string());
            let page = self
                .get(&format!(
                    "{}/messages?dir=f&limit=4&from={}&to={}&filter={filter}",
                    self.base,
                    segment(start),
                    segment(&next)
                ))
                .await?;
            events.extend(
                page["chunk"]
                    .as_array()
                    .ok_or_else(fixed_error)?
                    .iter()
                    .cloned(),
            );
            end = page["end"]
                .as_str()
                .filter(|s| *s != next)
                .map(str::to_owned);
        }
        let mut senders = BTreeMap::new();
        let mut waiting: Vec<String> = late.iter().skip(2).cloned().collect();
        for id in late.iter().take(2) {
            match self.event(id).await {
                Ok(event) => events.push(event),
                Err(_) => waiting.push(id.clone()),
            }
        }
        let users: Vec<_> = events
            .iter()
            .filter_map(|v| UserId::parse(v["sender"].as_str()?).ok())
            .filter(|user| self.route.pins.contains_key(user.as_str()))
            .collect();
        // Only a successful query can say a pinned device is absent. A failed
        // one leaves the page at the old cursor, including any late retries.
        let devices = if users.is_empty() {
            Value::Null
        } else {
            self.query(&users).await?
        };
        let mut chunk = Vec::new();
        let mut refused = 0usize;
        for event in events {
            let Some(id) = event["event_id"].as_str() else {
                refused += 1;
                continue;
            };
            if event["sender"] == self.plan.account
                || event.pointer("/unsigned/redacted_because").is_some()
            {
                continue;
            }
            let mut content = json!({});
            let mut pinned = None;
            let mut receipt = None;
            if event["type"] == "m.room.redaction" {
                let target = event
                    .pointer("/content/redacts")
                    .or_else(|| event.get("redacts"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                waiting.retain(|v| v != target);
                content["body"] = json!(format!("[Matrix redaction of {target}]"));
            } else {
                let (clear, trust, key) = match self.open(&event, &devices).await {
                    Ok(result) => result,
                    Err(error) => {
                        if error.outcome == Outcome::DecryptFailed
                            && !waiting.iter().any(|held| held == id)
                            && let Some(sender) =
                                event["sender"].as_str().filter(|s| s.len() <= 256)
                            && !id.is_empty()
                            && id.len() <= 256
                            && !id.chars().any(char::is_control)
                        {
                            senders.insert(id.to_owned(), sender.to_owned());
                            waiting.push(id.to_owned());
                        }
                        refused += 1;
                        continue;
                    }
                };
                // Only after successful decryption. The server chooses event IDs,
                // but the same authenticated Megolm position is one message.
                let encrypted = &event["content"];
                let session = encrypted["session_id"].as_str().ok_or_else(fixed_error)?;
                let ciphertext = encrypted["ciphertext"].as_str().ok_or_else(fixed_error)?;
                let message =
                    matrix_sdk_crypto::vodozemac::megolm::MegolmMessage::from_base64(ciphertext)
                        .map_err(failed)?;
                let position =
                    rtk_codec::to_vec(&(self.room.as_str(), session, message.message_index()))?;
                receipt = Some(format!(
                    "megolm-{}",
                    data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&position))
                ));
                pinned = key;
                let msg = &clear["content"];
                let edit = msg.pointer("/m.relates_to/rel_type") == Some(&json!("m.replace"));
                let body = if edit { &msg["m.new_content"] } else { msg };
                let prefix = if edit {
                    format!(
                        "edit of {} · ",
                        msg.pointer("/m.relates_to/event_id")
                            .and_then(Value::as_str)
                            .unwrap_or("?")
                    )
                } else {
                    String::new()
                };
                content["body"] = json!(format!(
                    "[Matrix {prefix}{trust}] {}",
                    body["body"].as_str().unwrap_or("")
                ));
                if body["file"].is_object() && !edit {
                    content["filename"] = json!(
                        body["filename"]
                            .as_str()
                            .or_else(|| body["body"].as_str())
                            .unwrap_or("attachment")
                    );
                    content["info"] = json!({"mimetype":body["info"]["mimetype"]});
                    content["encrypted_file"] = json!(true);
                }
            }
            // Project only the message. The encrypted attachment's key stays here.
            chunk.push(json!({"type":"m.room.message","event_id":id,"sender":event["sender"],"origin_server_ts":event["origin_server_ts"],"content":content,"pinned":pinned,"receipt":receipt}));
        }
        Ok(Zeroizing::new(json_bytes(
            &json!({"next":next,"from":end,"late":waiting,"senders":senders,"chunk":chunk,"undecryptable":refused}),
        )?))
    }
}
