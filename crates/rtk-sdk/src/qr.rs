//! Bounded SDK QR transport for signed bundles (§5.1, C1). Rendering/scanning pixels belongs
//! to the frontend; this receiver owns one reassembly and applies only a complete signed file.
use crate::{BundleImport, Endpoint, Result};
use rtk_proto::{QrPart, QrReassembly};
use rtk_types::{Outcome, Param, Seq, SpaceId, Timestamp};

pub struct QrReceiver {
    endpoint: Endpoint,
    pending: Option<QrReassembly>,
    started: Option<Timestamp>,
}
impl QrReceiver {
    pub fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            pending: None,
            started: None,
        }
    }
    pub fn reset(&mut self) {
        self.pending = None;
        self.started = None;
    }
    pub async fn scan(&mut self, bytes: &[u8]) -> Result<Option<BundleImport>> {
        let part = QrPart::decode(bytes)?;
        let now = self.endpoint.now();
        let settings = self.endpoint.operational_defaults().await?;
        if u64::from(part.total()) > settings.bundle_max_qr_parts {
            return Err(Outcome::BoundViolated {
                parameter: Param::BundleMaxQrParts,
            }
            .into());
        }
        let started = self.started.get_or_insert(now);
        if now.saturating_since(*started) > settings.bundle_reassembly_timeout {
            self.reset();
            return Err(Outcome::BoundViolated {
                parameter: Param::BundleReassemblyTimeout,
            }
            .into());
        }
        let assembly = self
            .pending
            .get_or_insert_with(|| QrReassembly::start(&part, now));
        let complete = match assembly.add(&part, now) {
            Ok(value) => value,
            Err(error) => {
                if assembly.expired(now) {
                    self.reset();
                }
                return Err(error.into());
            }
        };
        if let Some(bundle) = complete {
            self.reset();
            return self.endpoint.import_bundle(bundle).await.map(Some);
        }
        Ok(None)
    }
}
impl Endpoint {
    /// Numbered QR sequences, one for each signed split bundle. Parts obey the protocol's
    /// size and count bounds and the deployment's configured lower limits.
    pub async fn export_qr(&self, space: SpaceId, after: Seq) -> Result<Vec<Vec<Vec<u8>>>> {
        self.export_qr_with_options(space, after, true).await
    }

    /// QR export with the same explicit outbox inclusion choice as bundle export.
    pub async fn export_qr_with_options(
        &self,
        space: SpaceId,
        after: Seq,
        include_outbox: bool,
    ) -> Result<Vec<Vec<Vec<u8>>>> {
        let files = self.qr_files(space, after, include_outbox).await?;
        let mut sequences = Vec::new();
        for bytes in files {
            sequences.push(self.encode_sequence(&bytes).await?);
        }
        Ok(sequences)
    }

    /// Return the number of sequences and only the requested sequence's parts.
    /// A caller spanning spaces can skip a space without encoding its symbols.
    pub async fn export_qr_sequence(
        &self,
        space: SpaceId,
        after: Seq,
        include_outbox: bool,
        index: usize,
    ) -> Result<(usize, Option<Vec<Vec<u8>>>)> {
        let files = self.qr_files(space, after, include_outbox).await?;
        let parts = match files.get(index) {
            Some(bytes) => Some(self.encode_sequence(bytes).await?),
            None => None,
        };
        Ok((files.len(), parts))
    }

    async fn qr_files(
        &self,
        space: SpaceId,
        after: Seq,
        include_outbox: bool,
    ) -> Result<Vec<Vec<u8>>> {
        let settings = self.operational_defaults().await?;
        let max_parts = usize::try_from(settings.bundle_max_qr_parts)
            .unwrap_or(usize::MAX)
            .min(rtk_proto::MAX_QR_PARTS);
        self.export_bundle_with_options(
            space,
            after,
            DATA_LEN * max_parts,
            rtk_proto::MAX_BUNDLE_ITEMS,
            include_outbox,
        )
        .await
    }

    async fn encode_sequence(&self, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        let id = self.run(|ctx| Ok(ctx.random::<16>())).await?;
        Ok(rtk_proto::qr_parts(id, bytes, DATA_LEN)?
            .iter()
            .map(QrPart::encode)
            .collect::<std::result::Result<_, _>>()?)
    }
}

// A printable byte-mode symbol at error correction M fits 2,331 bytes.
// Leave room for the RCE envelope, base64url and the scanner prefix.
const DATA_LEN: usize = 1024;
