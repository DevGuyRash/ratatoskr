//! Account-private segmented JSON lines (§§7.5, 9.3, 16.2d). Only this thread touches storage.
use super::{Command, Event, LOG, Level, Logger, Record, Step, now};
use serde_json::Value;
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
    /// Make the next segment in the directory, and say when. This is [`next_segment`] except for a
    /// process that cannot open files itself.
    pub next: fn(&Path, &Files) -> io::Result<(u64, File)>,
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

/// Make room and a new segment for this process, which holds a lock on it while it writes.
pub fn next_segment(dir: &Path, files: &Files) -> io::Result<(u64, File)> {
    (files.directory)(dir)?;
    let mut time = now();
    let entries = segments(dir)?;
    let mut remaining = entries.len();
    for (timestamp, path) in entries {
        if remaining < SEGMENTS && time.saturating_sub(timestamp) < WEEK {
            break;
        }
        if let Ok(f) = (files.open)(&path)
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
        match (files.create)(&path) {
            Ok(file) => {
                #[cfg(not(windows))]
                file.try_lock().map_err(io::Error::other)?;
                return Ok((time, file));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => time = time.saturating_add(1),
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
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
        let (time, file) = (self.files.next)(&self.log.directory, &self.files)?;
        self.created = time;
        self.bytes = 0;
        self.active = Some(file);
        Ok(())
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

pub fn read(files: Files, dir: &Path, filter: Filter<'_>) -> io::Result<Vec<Value>> {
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

// A frequently shared identifier (space, device, generation) selects the
// stories that mention it. It must never become a bridge between stories.
fn mentions(value: &Value, id: &str) -> bool {
    if id.contains(':') && value.as_str() == Some(id) {
        return true;
    }
    let Some(object) = value.as_object() else {
        return false;
    };
    object.iter().any(|(key, v)| match key.as_str() {
        "header_digest" | "space" | "broker" => v.as_str() == Some(id),
        "seq" | "generation" => id.split_once(':').is_some_and(|(kind, number)| {
            kind == key && v.as_u64().is_some_and(|n| number.parse() == Ok(n))
        }),
        _ => false,
    })
}

/// Accepted minimum levels in increasing severity.
pub const LEVELS: [&str; 4] = ["debug", "info", "warn", "error"];
fn severity(level: &str) -> Option<usize> {
    LEVELS.iter().position(|s| *s == level)
}

/// Join only explicit link events. A request can have several attempts and a retry can be
/// in another process. Build the index before applying level or time constraints.
pub fn select(rows: &mut Vec<Value>, filter: Filter<'_>) {
    use std::collections::{HashMap, HashSet};
    let mut selected = HashSet::new();
    if let Some(id) = filter.id {
        let mut graph = HashMap::<&str, Vec<&str>>::new();
        let mut pending = vec![id];
        for row in rows.iter() {
            let Some(story) = row["story"].as_str() else {
                continue;
            };
            if mentions(&row["message"], id)
                || row["fields"]
                    .as_object()
                    .is_some_and(|fields| fields.values().any(|v| mentions(v, id)))
            {
                pending.push(story);
            }
            if row["event"] != "link" {
                continue;
            }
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
            && filter.level.is_none_or(|level| {
                severity(level).is_some_and(|min| {
                    row["level"]
                        .as_str()
                        .and_then(severity)
                        .is_some_and(|n| n >= min)
                })
            })
            && (filter.id.is_none()
                || row["story"]
                    .as_str()
                    .is_some_and(|id| selected.contains(id)))
    });
    rows.sort_by_key(|r| r["time_us"].as_u64());
}

/// Render the same selected row for a terminal. Even development text or a
/// damaged service file must not inject a second line or terminal controls.
pub fn human(row: &Value) -> String {
    use std::fmt::Write;
    let text = |key: &str| row[key].as_str().unwrap_or("?");
    let us = row["time_us"].as_u64().unwrap_or_default();
    let time = rtk_types::Timestamp::from_millis(us / 1000).rfc3339();
    let mut line = format!(
        "{}{:03}Z {}[{}] {} {}:{} {} {}",
        time.trim_end_matches('Z'),
        us % 1000,
        text("program"),
        row["pid"],
        text("level"),
        text("file"),
        row["line"],
        text("step"),
        text("event")
    );
    if let Some(sentence) = row["sentence"].as_str() {
        line.push(' ');
        line.push_str(sentence);
    }
    for key in [
        "operation",
        "outcome",
        "request",
        "attempt",
        "message",
        "number",
        "limit_us",
        "elapsed_us",
    ] {
        if !row[key].is_null() {
            let _ = write!(line, " {key}={}", row[key]);
        }
    }
    if let Some(fields) = row["fields"].as_object() {
        for (key, value) in fields {
            let _ = write!(line, " {key}={value}");
        }
    }
    if row["detail_omitted"] == true {
        line.push_str(" detail=omitted");
    } else if !row["detail"].is_null() {
        let _ = write!(line, " detail={}", row["detail"]);
    }
    let _ = write!(line, " story={}", text("story"));
    if !line.chars().any(char::is_control) {
        return line;
    }
    let mut safe = String::new();
    for ch in line.chars() {
        if ch.is_control() {
            safe.extend(ch.escape_debug());
        } else {
            safe.push(ch);
        }
    }
    safe
}
