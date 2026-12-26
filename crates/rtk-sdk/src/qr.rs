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
        // A printable byte-mode symbol at error correction M fits 2,331 bytes.
        // Leave room for the RCE envelope, base64url and the scanner prefix.
        let data_len = 1024;
        let settings = self.operational_defaults().await?;
        let max_parts = usize::try_from(settings.bundle_max_qr_parts)
            .unwrap_or(usize::MAX)
            .min(rtk_proto::MAX_QR_PARTS);
        let files = self
            .export_bundle_with_options(
                space,
                after,
                data_len * max_parts,
                rtk_proto::MAX_BUNDLE_ITEMS,
                include_outbox,
            )
            .await?;
        let mut sequences = Vec::new();
        for bytes in files {
            let id = self.run(|ctx| Ok(ctx.random::<16>())).await?;
            sequences.push(
                rtk_proto::qr_parts(id, &bytes, data_len)?
                    .iter()
                    .map(QrPart::encode)
                    .collect::<std::result::Result<_, _>>()?,
            );
        }
        Ok(sequences)
    }
}
