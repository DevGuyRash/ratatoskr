//! Account-private segmented JSON lines (§§7.5, 9.3, 16.2d). Only this thread touches storage.
use super::{Command, Event, LOG, Level, Logger, Record, Step, now};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::Ordering::Relaxed,
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::Duration,
};

/// Bound to the same OS primitives as the private key store by the program entry point.
#[derive(Clone, Copy)]
pub struct Files {
    pub directory: fn(&Path) -> io::Result<()>,
    pub create: fn(&Path) -> io::Result<File>,
    pub open: fn(&Path) -> io::Result<File>,
}
const SEGMENT: u64 = 1024 * 1024;
const SEGMENTS: usize = 64;
const WEEK: u64 = 7 * 24 * 3600 * 1_000_000;
const HOUR: u64 = 3600 * 1_000_000;

fn segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|s| s.strip_prefix("events-"))
            .and_then(|s| s.strip_suffix(".jsonl"))
        else {
            continue;
        };
        let Some((time, pid)) = name.split_once('-') else {
            continue;
        };
        if let (Ok(time), Ok(_)) = (time.parse::<u64>(), pid.parse::<u32>()) {
            result.push((time, path));
        }
    }
    result.sort_unstable();
    Ok(result)
}

struct Writer {
    log: &'static Logger,
    files: Files,
    active: Option<File>,
    created: u64,
    bytes: u64,
}

impl Writer {
    fn rotate(&mut self) -> io::Result<()> {
        self.active = None;
        let dir = &self.log.directory;
        (self.files.directory)(dir)?;
        let mut time = now();
        let entries = segments(dir)?;
        let mut remaining = entries.len();
        for (timestamp, path) in entries {
            if remaining < SEGMENTS && time.saturating_sub(timestamp) < WEEK {
                break;
            }
            if let Ok(f) = (self.files.open)(&path)
                && f.try_lock().is_ok()
                && fs::remove_file(path).is_ok()
            {
                remaining -= 1;
            }
        }
        if remaining >= SEGMENTS {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        // Exclusive creation prevents a PID reuse, a partial write or a clock step
        // from ever appending to a previous process's bytes.
        for _ in 0..=SEGMENTS {
            let path = dir.join(format!("events-{time}-{}.jsonl", std::process::id()));
            match (self.files.create)(&path) {
                Ok(file) => {
                    #[cfg(not(windows))]
                    file.try_lock().map_err(io::Error::other)?;
                    self.created = time;
                    self.bytes = 0;
                    self.active = Some(file);
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => time = time.saturating_add(1),
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
    fn write(&mut self, r: &Record) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(r)?;
        bytes.push(b'\n');
        let len = bytes.len() as u64;
        if self.active.is_none()
            || self.bytes + len > SEGMENT
            || now().saturating_sub(self.created) >= HOUR
        {
            self.rotate()?;
        }
        let file = self.active.as_mut().ok_or(io::ErrorKind::NotFound)?;
        if let Err(e) = file.write_all(&bytes) {
            self.active = None;
            return Err(e);
        }
        self.bytes += len;
        Ok(())
    }
    fn report_loss(&mut self) {
        let lost = self.log.lost.swap(0, Relaxed);
        if lost > 0 {
            let mut r = self.log.record(Step::Storage, Event::Lost, Level::Warn);
            r.number = Some(lost);
            if self.write(&r).is_err() {
                self.log.lost.fetch_add(lost, Relaxed);
            }
        }
    }
}

pub(super) fn run(files: Files, rx: Receiver<Command>) {
    let Some(log) = LOG.get() else { return };
    let mut writer = Writer {
        log,
        files,
        active: None,
        created: 0,
        bytes: 0,
    };
    loop {
        let command = rx.recv_timeout(Duration::from_secs(30));
        writer.report_loss();
        match command {
            Ok(Command::Write(r)) => {
                if writer.write(&r).is_err() {
                    log.lost.fetch_add(1, Relaxed);
                }
            }
            Ok(Command::Flush(record, reply)) => {
                if writer.write(&record).is_err() {
                    log.lost.fetch_add(1, Relaxed);
                }
                if let Some(f) = &writer.active
                    && f.sync_data().is_err()
                {
                    log.lost.fetch_add(1, Relaxed);
                }
                let _ = reply.try_send(());
            }
            Err(RecvTimeoutError::Timeout) => {
                if writer.active.is_some() && now().saturating_sub(writer.created) >= HOUR {
                    let _ = writer.rotate();
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

#[derive(Default)]
pub struct Filter<'a> {
    pub id: Option<&'a str>,
    pub level: Option<&'a str>,
    pub since_us: u64,
}

pub fn read(files: Files, dir: &Path, filter: Filter<'_>) -> io::Result<Vec<serde_json::Value>> {
    (files.directory)(dir)?;
    let mut rows = Vec::new();
    for (timestamp, path) in segments(dir)?.into_iter().rev().take(SEGMENTS) {
        if now().saturating_sub(timestamp) >= WEEK {
            continue;
        }
        let Ok(file) = (files.open)(&path) else {
            continue;
        };
        let mut bytes = Vec::new();
        file.take(SEGMENT).read_to_end(&mut bytes)?;
        for line in bytes.split(|b| *b == b'\n') {
            let Ok(row) = serde_json::from_slice::<serde_json::Value>(line) else {
                continue;
            };
            if row["version"] == 1
                && row["story"]
                    .as_str()
                    .is_some_and(|id| super::Story::local(id).is_some())
            {
                rows.push(row);
            }
        }
    }
    select(&mut rows, filter);
    Ok(rows)
}

/// Join only explicit link events. A request can have several attempts and a retry can be
/// in another process. Build the index before applying level or time constraints.
pub fn select(rows: &mut Vec<serde_json::Value>, filter: Filter<'_>) {
    use std::collections::{HashMap, HashSet};
    let mut selected = HashSet::new();
    if let Some(id) = filter.id {
        let mut graph = HashMap::<&str, Vec<&str>>::new();
        for row in rows.iter().filter(|r| r["event"] == "link") {
            let Some(story) = row["story"].as_str() else {
                continue;
            };
            for key in [
                &row["request"],
                &row["attempt"],
                &row["message"]["header_digest"],
            ] {
                if let Some(key) = key.as_str() {
                    graph.entry(story).or_default().push(key);
                    graph.entry(key).or_default().push(story);
                }
            }
        }
        let mut pending = vec![id];
        while let Some(id) = pending.pop() {
            if selected.insert(id.to_owned())
                && let Some(next) = graph.remove(id)
            {
                pending.extend(next);
            }
        }
    }
    rows.retain(|row| {
        row["time_us"]
            .as_u64()
            .is_some_and(|t| t >= filter.since_us)
            && filter.level.is_none_or(|level| row["level"] == level)
            && (filter.id.is_none()
                || row["story"]
                    .as_str()
                    .is_some_and(|id| selected.contains(id)))
    });
    rows.sort_by_key(|r| r["time_us"].as_u64());
}
