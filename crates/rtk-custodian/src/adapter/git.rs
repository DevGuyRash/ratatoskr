//! Forge-independent smart HTTP (§25 E1-8). Credential placement is Basic auth at the
//! pinned origin; the secret is a login (`user:password`). Fetch responses are decoded by
//! the installed git pack implementation in an isolated temporary object database, then
//! sorted by object ID before twin comparison. No shell, hook, credential helper or git
//! network command runs. All subprocesses are bounded, kill-on-drop, and reaped.
use super::schema::{AdapterManifest, fixed_error, git_http, outside};
use super::{BoundAdapter, Finish, HttpPlan, Plan, PlanInput, Projection, StepResult};
use crate::value::SecretValue;
use crate::{Error, Result};
use http::{HeaderValue, Method, header};
use rtk_secrets::policy::Destination;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const CAP: usize = 524288;
#[derive(Clone)]
pub struct GitPlan {
    request: HttpPlan,
    operation: &'static str,
    want: Option<String>,
    reference: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Object {
    pub id: String,
    pub kind: String,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}
pub(crate) struct Adapter;
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &git_http::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        use git_http::Operation;
        let op = Operation::parse(input.operation.name, input.params)?;
        let mut reference = None;
        let (repo, path, method, body, want) = match op {
            Operation::ListRefs(p) => (
                p.repository,
                "info/refs?service=git-upload-pack",
                Method::GET,
                Vec::new(),
                None,
            ),
            Operation::Fetch(p) => {
                object_id(&p.want)?;
                let mut body =
                    packet(format!("want {} side-band-64k ofs-delta\n", p.want).as_bytes())?;
                body.extend_from_slice(b"0000");
                body.extend(packet(b"done\n")?);
                (
                    p.repository,
                    "git-upload-pack",
                    Method::POST,
                    body,
                    Some(p.want),
                )
            }
            Operation::Push(p) => {
                object_id(&p.old)?;
                object_id(&p.new)?;
                branch(&p.branch)?;
                if p.new.bytes().all(|b| b == b'0') {
                    return Err(outside());
                }
                reference = Some(format!("refs/heads/{}", p.branch));
                let mut body = packet(
                    format!(
                        "{} {} refs/heads/{}\0report-status\n",
                        p.old, p.new, p.branch
                    )
                    .as_bytes(),
                )?;
                body.extend_from_slice(b"0000");
                body.extend_from_slice(input.content.ok_or_else(outside)?);
                (
                    p.repository,
                    "git-receive-pack",
                    Method::POST,
                    body,
                    Some(p.new),
                )
            }
        };
        let repo = repository(&repo)?;
        let mut headers = vec![(
            header::ACCEPT,
            HeaderValue::from_static("application/x-git-upload-pack-result"),
        )];
        if method == Method::POST {
            let content_type = if input.operation.name == "push" {
                "application/x-git-receive-pack-request"
            } else {
                "application/x-git-upload-pack-request"
            };
            headers.push((header::CONTENT_TYPE, HeaderValue::from_static(content_type)));
        }
        Ok(Plan::Git(GitPlan {
            request: HttpPlan {
                method,
                path: format!("/{repo}/{path}"),
                headers,
                body,
                credential: true,
            },
            operation: input.operation.name,
            want,
            reference,
        }))
    }
    fn finish(&self, _input: &PlanInput<'_>, _result: StepResult<'_>) -> Result<Finish> {
        // The asynchronous pack decoder produces the schema projection in execute_git.
        Err(fixed_error())
    }
}
fn repository(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 1024
        || name
            .split('/')
            .any(|p| p.is_empty() || matches!(p, "." | ".."))
        || name.chars().any(|c| c.is_control())
    {
        return Err(outside());
    }
    Ok(name
        .split('/')
        .map(super::schema::encode_segment)
        .collect::<Vec<_>>()
        .join("/"))
}
fn object_id(id: &str) -> Result<()> {
    if !matches!(id.len(), 40 | 64)
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(outside());
    }
    Ok(())
}
fn branch(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('-')
        || name.contains("..")
        || name.contains("@{")
        || name.ends_with('.')
        || name
            .split('/')
            .any(|s| s.is_empty() || s.starts_with('.') || s.ends_with(".lock"))
        || name.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
    {
        return Err(outside());
    }
    Ok(())
}
fn packet(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() > 65516 {
        return Err(outside());
    }
    let mut result = format!("{:04x}", bytes.len() + 4).into_bytes();
    result.extend_from_slice(bytes);
    Ok(result)
}

/// Bound every length before slicing. Flush/delim/end packets do not contribute fields.
pub fn packets(mut bytes: &[u8]) -> Result<Vec<&[u8]>> {
    if bytes.len() > CAP {
        return Err(fixed_error());
    }
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let prefix = bytes
            .get(..4)
            .and_then(|p| std::str::from_utf8(p).ok())
            .ok_or_else(fixed_error)?;
        let n = usize::from_str_radix(prefix, 16).map_err(|_| fixed_error())?;
        if n <= 2 {
            bytes = &bytes[4..];
            continue;
        }
        if !(4..=65520).contains(&n) || n > bytes.len() {
            return Err(fixed_error());
        }
        result.push(&bytes[4..n]);
        bytes = &bytes[n..];
        if result.len() > 4096 {
            return Err(fixed_error());
        }
    }
    Ok(result)
}
fn refs(body: &[u8]) -> Result<String> {
    let mut canonical = BTreeMap::new();
    for pkt in packets(body)? {
        if pkt.starts_with(b"# service=") {
            continue;
        }
        let text = std::str::from_utf8(pkt).map_err(|_| fixed_error())?;
        let text = text
            .split('\0')
            .next()
            .ok_or_else(fixed_error)?
            .trim_end_matches('\n');
        let (id, name) = text.split_once(' ').ok_or_else(fixed_error)?;
        object_id(id)?;
        if name != "HEAD" && !name.starts_with("refs/") {
            return Err(fixed_error());
        }
        if canonical.insert(name.to_owned(), id.to_owned()).is_some() {
            return Err(fixed_error());
        }
    }
    Ok(canonical
        .into_iter()
        .map(|(name, id)| format!("{id} {name}\n"))
        .collect())
}
fn pack(body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if body.starts_with(b"PACK") {
        return Ok(Zeroizing::new(body.to_vec()));
    }
    let mut pack = Zeroizing::new(Vec::new());
    for pkt in packets(body)? {
        match pkt.first() {
            Some(1) => pack.extend_from_slice(&pkt[1..]),
            Some(2) => {}
            _ if pkt == b"NAK\n" || pkt.starts_with(b"ACK ") => {}
            _ => return Err(fixed_error()),
        }
    }
    if !pack.starts_with(b"PACK") {
        return Err(fixed_error());
    }
    Ok(pack)
}

async fn git(
    dir: &std::path::Path,
    args: &[&str],
    input: &[u8],
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut command = tokio::process::Command::new("/usr/bin/bwrap");
    command
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
        ])
        .arg(dir)
        .args([
            "/work",
            "--chdir",
            "/work",
            "--",
            "/usr/bin/prlimit",
            "--as=268435456:268435456",
            "--cpu=5:5",
            "--fsize=16777216:16777216",
            "--",
            "/usr/bin/git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
        ])
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|_| Error::from(rtk_types::Outcome::CapabilityAbsent))?;
    let mut stdin = child.stdin.take().ok_or_else(fixed_error)?;
    let stdout = child.stdout.take().ok_or_else(fixed_error)?;
    let run = async {
        let send = async move {
            stdin.write_all(input).await?;
            stdin.shutdown().await?;
            drop(stdin);
            Ok::<_, std::io::Error>(())
        };
        let receive = async {
            let mut output = Zeroizing::new(Vec::new());
            stdout
                .take((cap + 1) as u64)
                .read_to_end(&mut output)
                .await
                .map_err(|_| fixed_error())?;
            if output.len() > cap {
                return Err(fixed_error());
            }
            Ok(output)
        };
        let (sent, output) = tokio::join!(send, receive);
        sent.map_err(|_| fixed_error())?;
        let output = output?;
        if !child.wait().await.map_err(|_| fixed_error())?.success() {
            return Err(fixed_error());
        }
        Ok(output)
    };
    match tokio::time::timeout(std::time::Duration::from_secs(10), run).await {
        Ok(Ok(output)) => Ok(output),
        _ => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(fixed_error())
        }
    }
}

/// Decode every delta through git's adopted pack parser in a fresh, hook-free object database.
/// The total expanded object size and count are bounded before any object content is collected.
async fn canonical_objects(pack: &[u8], want: Option<&str>) -> Result<Vec<Object>> {
    let count = pack
        .get(8..12)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(fixed_error)?;
    if !pack.starts_with(b"PACK") || count > 4096 || pack.len() > CAP {
        return Err(fixed_error());
    }
    // A private 0700 directory in memory; never inherit a disk-backed TMPDIR.
    let dir = tempfile::Builder::new()
        .prefix("rtk-git-")
        .tempdir_in("/dev/shm")
        .map_err(|_| Error::from(rtk_types::Outcome::CapabilityAbsent))?;
    let hash = if want.is_some_and(|w| w.len() == 64) {
        "--object-format=sha256"
    } else {
        "--object-format=sha1"
    };
    git(dir.path(), &["init", "--bare", "--quiet", hash], b"", 1024).await?;
    git(
        dir.path(),
        &["index-pack", "--stdin", "--strict"],
        pack,
        1024,
    )
    .await?;
    let sizes = git(
        dir.path(),
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
        b"",
        CAP,
    )
    .await?;
    let mut total = 0usize;
    let mut entries = BTreeMap::new();
    for line in std::str::from_utf8(&sizes)
        .map_err(|_| fixed_error())?
        .lines()
    {
        let fields = line.split(' ').collect::<Vec<_>>();
        if fields.len() != 3 {
            return Err(fixed_error());
        }
        object_id(fields[0])?;
        if !matches!(fields[1], "commit" | "tree" | "blob" | "tag") {
            return Err(fixed_error());
        }
        let size: usize = fields[2].parse().map_err(|_| fixed_error())?;
        total = total.checked_add(size).ok_or_else(fixed_error)?;
        if total > CAP || entries.len() >= 4096 {
            return Err(fixed_error());
        }
        entries.insert(fields[0].to_owned(), (fields[1].to_owned(), size));
    }
    if want.is_some_and(|w| !entries.contains_key(w)) {
        return Err(fixed_error());
    }
    let input = entries
        .keys()
        .map(|id| format!("{id}\n"))
        .collect::<String>();
    let output = git(
        dir.path(),
        &["cat-file", "--batch"],
        input.as_bytes(),
        CAP + entries.len() * 100,
    )
    .await?;
    let mut remaining = output.as_slice();
    let mut objects = Vec::new();
    for (id, (kind, size)) in entries {
        let prefix = format!("{id} {kind} {size}\n");
        remaining = remaining
            .strip_prefix(prefix.as_bytes())
            .ok_or_else(fixed_error)?;
        let data = remaining.get(..size).ok_or_else(fixed_error)?.to_vec();
        remaining = remaining
            .get(size..)
            .and_then(|b| b.strip_prefix(b"\n"))
            .ok_or_else(fixed_error)?;
        objects.push(Object { id, kind, data });
    }
    if !remaining.is_empty() {
        return Err(fixed_error());
    }
    Ok(objects)
}

impl crate::Custodian {
    pub(crate) async fn execute_git(
        &self,
        plan: &GitPlan,
        destination: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<Projection> {
        // A push pack is validated before any external request can begin.
        if plan.operation == "push" {
            let n = plan
                .request
                .body
                .get(..4)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| usize::from_str_radix(s, 16).ok())
                .ok_or_else(outside)?;
            let end = n.checked_add(4).ok_or_else(outside)?;
            if plan.request.body.get(n..end) != Some(b"0000") {
                return Err(outside());
            }
            canonical_objects(&plan.request.body[end..], plan.want.as_deref()).await?;
        }
        let (status, body) = self
            .send_http(
                &git_http::MANIFEST,
                destination,
                &plan.request,
                value,
                received,
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(fixed_error());
        }
        let result = match plan.operation {
            "list_refs" => serde_json::json!({ "refs": refs(&body)? }),
            "fetch" => {
                let pack = pack(&body)?;
                let mut objects = canonical_objects(&pack, plan.want.as_deref()).await?;
                let scrubber =
                    crate::scrub::Scrubber::for_kind(value.expose(), rtk_types::SecretKind::Login);
                for object in &mut objects {
                    // Decompressed, an object shows what its pack hid.
                    received.keep(&object.data);
                    let clean = received.scrub(&scrubber, &object.data, b"[sealed credential]");
                    zeroize::Zeroize::zeroize(&mut object.data);
                    object.data = clean;
                }
                serde_json::json!({ "objects_base64": data_encoding::BASE64.encode(&rtk_codec::to_vec(&objects)?) })
            }
            "push" => {
                let packets = packets(&body)?;
                if packets.first().copied() != Some(b"unpack ok\n") {
                    return Err(fixed_error());
                }
                let reference = plan.reference.as_deref().ok_or_else(fixed_error)?;
                if packets.len() != 2 {
                    return Err(fixed_error());
                }
                let response = packets.get(1).ok_or_else(fixed_error)?;
                let verdict = if *response == format!("ok {reference}\n").as_bytes() {
                    "accepted"
                } else if response.starts_with(format!("ng {reference} ").as_bytes()) {
                    "rejected"
                } else {
                    return Err(fixed_error());
                };
                serde_json::json!({ "status": verdict })
            }
            _ => return Err(outside()),
        };
        git_http::project(plan.operation, &result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn packet(payload: &[u8]) -> Vec<u8> {
        [format!("{:04x}", payload.len() + 4).as_bytes(), payload].concat()
    }

    proptest! {
        /// §22.8: a git server's answer is untrusted. What it lists comes back sorted, once each,
        /// and in the grammar it was read by.
        #[test]
        fn a_servers_answer_never_panics_and_reads_the_same_again(
            packets in prop::collection::vec(
                prop_oneof![
                    prop::collection::vec(any::<u8>(), 0..64),
                    "[0-9a-f]{40} refs/heads/[a-z]{1,8}\n".prop_map(String::into_bytes),
                    prop::collection::vec(any::<u8>(), 0..64)
                        .prop_map(|data| [&b"\x01PACK"[..], &data].concat()),
                ],
                0..8,
            ),
            raw in prop::collection::vec(any::<u8>(), 0..512),
        ) {
            let framed: Vec<u8> = packets.iter().flat_map(|payload| packet(payload)).collect();
            for body in [&framed, &raw] {
                if let Ok(listed) = refs(body) {
                    let again: Vec<u8> = listed
                        .split_inclusive('\n')
                        .flat_map(|line| packet(line.as_bytes()))
                        .collect();
                    prop_assert_eq!(refs(&again).unwrap(), listed);
                }
                if let Ok(objects) = pack(body) {
                    prop_assert!(objects.starts_with(b"PACK"));
                }
            }
        }
    }
}
