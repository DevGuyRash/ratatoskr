//! §19 SQLite catch-up. Keep the normal single page in memory. Spill longer suffixes
//! to an anonymous file so an unbounded history neither consumes unbounded memory
//! nor forces a partial apply if the last page is missing.
use super::*;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

pub(super) struct Suffix {
    page: Vec<JournalEntry>,
    earlier: Option<tokio::fs::File>,
    remaining: u64,
}

fn error(e: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(format!("journal staging: {e}"))
}

pub(super) async fn fetch<J: JournalStore>(
    journal: &J,
    mut cursor: JournalHead,
    head: JournalHead,
    directory: std::path::PathBuf,
) -> StoreResult<Suffix> {
    let mut earlier: Option<tokio::fs::File> = None;
    let mut remaining = 0;
    loop {
        let mut page = journal
            .read_from(head.scope, cursor.position + 1, 128)
            .await?;
        let count = page
            .iter()
            .take_while(|entry| entry.position() <= head.position)
            .count();
        page.truncate(count);
        if page.is_empty() {
            return Err(StoreError::Invalid("journal suffix missing".into()));
        }
        cursor = rtk_proto::verify_chain(&cursor, &page)
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        if cursor.position == head.position {
            check_head(cursor, head)?;
            if let Some(file) = &mut earlier {
                AsyncSeekExt::rewind(file).await.map_err(error)?;
            }
            return Ok(Suffix {
                page,
                earlier,
                remaining,
            });
        }
        if earlier.is_none() {
            let directory = directory.clone();
            let file = tokio::task::spawn_blocking(move || tempfile::tempfile_in(directory))
                .await
                .map_err(error)?
                .map_err(error)?;
            earlier = Some(tokio::fs::File::from_std(file));
        }
        let file = earlier.as_mut().expect("opened for earlier pages");
        for entry in page {
            let bytes = rtk_codec::to_vec(&entry).map_err(error)?;
            file.write_u64(bytes.len() as u64).await.map_err(error)?;
            file.write_all(&bytes).await.map_err(error)?;
            remaining += 1;
        }
    }
}

impl Suffix {
    pub(super) async fn next(&mut self) -> StoreResult<Vec<JournalEntry>> {
        if self.remaining == 0 {
            return Ok(std::mem::take(&mut self.page));
        }
        let file = self.earlier.as_mut().expect("earlier entries were spooled");
        let mut page = Vec::new();
        for _ in 0..self.remaining.min(128) {
            let size = usize::try_from(file.read_u64().await.map_err(error)?).map_err(error)?;
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(size).map_err(error)?;
            bytes.resize(size, 0);
            file.read_exact(&mut bytes).await.map_err(error)?;
            let limits = rtk_codec::Limits {
                max_size: size,
                ..Default::default()
            };
            page.push(rtk_codec::from_slice_with_limits(&bytes, limits).map_err(error)?);
            self.remaining -= 1;
        }
        Ok(page)
    }
}
