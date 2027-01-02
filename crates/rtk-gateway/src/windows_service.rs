//! Windows virtual account provisioning (§17.4, §17.5). Administrators cannot
//! log on as the service. An ACL-restricted pipe carries a first enrollment
//! from this same computer, management requests and one-time handoffs. It
//! never dispatches custodian requests from the administrator.
use crate::{Error, Result, control, launch};
use rtk_sdk::services::{
    api::{OperationId, Request},
    crypto::private_fs,
    ipc,
    types::{Outcome, ProposalId},
};
use std::{
    io::{Read, Write},
    path::Path,
    time::Duration,
};
use zeroize::Zeroizing;

const PIPE: &str = "admin.sock";
const FILES: [&str; 8] = [
    "endpoint-keys/machine.key",
    "endpoint-keys/keys",
    "endpoint-keys/keys.params",
    "endpoint.db",
    "declaration.json",
    "connection.toml",
    "server.crt",
    "server.key",
];
const LIMIT: usize = 64 * 1024 * 1024;

fn denied(_: impl std::fmt::Display) -> Error {
    Outcome::PolicyDenied.into()
}
fn account(root: &Path) -> Result<u32> {
    let (sid, _) = ipc::account_named(r"NT SERVICE\rtk-gateway").map_err(denied)?;
    ipc::contained(&sid, "rtk-gateway", root);
    ipc::account_id(&sid).map_err(denied)
}

async fn send(pipe: &mut ipc::LocalStream, data: &[u8]) -> Result<()> {
    ipc::write_frame(pipe, data, ipc::MAX_FRAME_SIZE)
        .await
        .map_err(denied)
}
async fn read(pipe: &mut ipc::LocalStream) -> Result<Zeroizing<Vec<u8>>> {
    ipc::read_secret_frame(pipe, ipc::MAX_FRAME_SIZE)
        .await
        .map_err(denied)
}

/// Transfer only the fixed files of a stopped, freshly enrolled gateway.
/// No caller-selected path is ever opened by the virtual account.
async fn upload(pipe: &mut ipc::LocalStream, path: &Path) -> Result<()> {
    let config = launch::load(path)?;
    if config.custodian.is_some()
        || !config.links.is_empty()
        || !config.delegates.is_empty()
        || config.acme.is_some()
        || !config.examinations.is_empty()
        || config.release_trust.is_some()
    {
        return Err(Outcome::UnsupportedForReachClass.into());
    }
    let state = &config.state;
    private_fs::check_directory(state).map_err(denied)?;
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .open(state.join("gateway.lock"))
        .map_err(denied)?;
    lock.try_lock().map_err(|_| Outcome::CasConflict)?;
    if state
        .join("endpoint.db-wal")
        .metadata()
        .is_ok_and(|m| m.len() > 0)
    {
        return Err(Outcome::CasConflict.into());
    }
    send(pipe, b"provision").await?;
    send(
        pipe,
        &serde_json::to_vec(&(config.listen, config.origin)).map_err(denied)?,
    )
    .await?;
    let mut bytes = Zeroizing::new(vec![0; 65536]);
    for name in FILES {
        let path = match name {
            "connection.toml" => config.connection.clone(),
            "server.crt" => config.tls_certificate.clone(),
            "server.key" => config.tls_key.clone(),
            _ => state.join(name),
        };
        let mut file = private_fs::open(path).map_err(denied)?;
        loop {
            let n = file.read(&mut bytes).map_err(denied)?;
            send(pipe, &bytes[..n]).await?;
            if n == 0 {
                break;
            }
        }
    }
    Ok(())
}

async fn provision(pipe: &mut ipc::LocalStream, root: &Path) -> Result<()> {
    let active = root.join("active");
    if active.try_exists().map_err(denied)? {
        return Err(Outcome::CasConflict.into());
    }
    let (listen, origin): (std::net::SocketAddr, String) =
        serde_json::from_slice(&read(pipe).await?).map_err(denied)?;
    let stage = root.join("provisioning");
    if stage.try_exists().map_err(denied)? {
        std::fs::remove_dir_all(&stage).map_err(denied)?;
    }
    private_fs::directory(&stage).map_err(denied)?;
    private_fs::directory(stage.join("endpoint-keys")).map_err(denied)?;
    for name in FILES {
        let mut file = private_fs::create(stage.join(name)).map_err(denied)?;
        let mut left = LIMIT;
        loop {
            let block = read(pipe).await?;
            if block.is_empty() {
                break;
            }
            left = left.checked_sub(block.len()).ok_or(Outcome::Malformed)?;
            file.write_all(&block).map_err(denied)?;
        }
        file.sync_all().map_err(denied)?;
    }
    let config = serde_json::json!({"state":active,"listen":listen,"origin":origin,
        "connection":active.join("connection.toml"),"tls_certificate":active.join("server.crt"),"tls_key":active.join("server.key")});
    let mut file = private_fs::create(stage.join("gateway.json")).map_err(denied)?;
    serde_json::to_writer(&file, &config).map_err(denied)?;
    file.flush().map_err(denied)?;
    file.sync_all().map_err(denied)?;
    drop(file);
    std::fs::rename(stage, active).map_err(denied)
}

async fn handle(root: &Path, mut pipe: ipc::LocalStream) -> Result<()> {
    let action = read(&mut pipe).await?;
    let active = root.join("active");
    match action.as_slice() {
        b"provision" => {
            provision(&mut pipe, root).await?;
            send(&mut pipe, b"{}").await
        }
        b"evidence" => {
            send(
                &mut pipe,
                &serde_json::to_vec(&launch::evidence(root).await?).map_err(denied)?,
            )
            .await
        }
        b"handoff" => {
            let bytes = read(&mut pipe).await?;
            let id: ProposalId = std::str::from_utf8(&bytes)
                .map_err(denied)?
                .parse()
                .map_err(denied)?;
            let path = active.join("delegate-handoffs").join(id.to_string());
            let mut token = Zeroizing::new(Vec::new());
            private_fs::open(&path)
                .map_err(denied)?
                .take(ipc::MAX_FRAME_SIZE as u64)
                .read_to_end(&mut token)
                .map_err(denied)?;
            std::fs::remove_file(path).map_err(denied)?;
            send(&mut pipe, &token).await
        }
        b"call" => {
            let request = Request::from_json(&read(&mut pipe).await?).map_err(denied)?;
            let answer = control::call(&active, &request).await?;
            send(&mut pipe, &serde_json::to_vec(&answer).map_err(denied)?).await
        }
        _ => Err(Outcome::Malformed.into()),
    }
}

pub async fn run(root: &Path) -> Result<()> {
    if !private_fs::in_container() || account(root)? != ipc::current_user_id() {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "the installed gateway runs only in its service's own container and account",
        ));
    }
    let refused = |error: String| Error::new(Outcome::PolicyDenied, error);
    private_fs::check_directory(root).map_err(|error| refused(error.to_string()))?;
    let pipe = root.join(PIPE);
    let listener = ipc::PeerListener::bind(&pipe, ipc::ADMINISTRATORS)
        .await
        .map_err(|error| {
            refused(format!(
                "listening for the administrators at {}: {error}",
                pipe.display()
            ))
        })?;
    let active = root.join("active");
    let serve = async {
        loop {
            if let Ok((pipe, _)) = listener.accept().await {
                let _ = tokio::time::timeout(Duration::from_secs(90), handle(root, pipe)).await;
            }
        }
    };
    tokio::select! {
        result=launch::run_installed(&active,root)=>result,
        _=serve=>Err(Outcome::TargetUnavailable.into()),
        ()=crate::custodian::parent_closed()=>Err(Outcome::TargetUnavailable.into()),
    }
}

pub async fn admin(root: &Path, args: &[&str]) -> Result<()> {
    let uid = account(root)?;
    let mut pipe = ipc::connect_stream(root.join(PIPE)).await.map_err(denied)?;
    if ipc::peer_credentials(&pipe).map_err(denied)?.uid != uid {
        return Err(Outcome::PolicyDenied.into());
    }
    match args {
        ["provision", path] => upload(&mut pipe, Path::new(path)).await?,
        ["evidence"] => send(&mut pipe, b"evidence").await?,
        ["handoff", id] => {
            send(&mut pipe, b"handoff").await?;
            send(&mut pipe, id.as_bytes()).await?;
        }
        ["call", name, args] => {
            let id: OperationId = name.parse().map_err(|_| Outcome::Malformed)?;
            let request = id.spec().decode_request(args.as_bytes()).map_err(denied)?;
            send(&mut pipe, b"call").await?;
            send(&mut pipe, &serde_json::to_vec(&request).map_err(denied)?).await?;
        }
        _ => return Err(Outcome::Malformed.into()),
    }
    let answer = read(&mut pipe).await?;
    std::io::stdout().write_all(&answer).map_err(denied)?;
    if matches!(args, ["call", ..]) {
        let value: serde_json::Value = serde_json::from_slice(&answer).map_err(denied)?;
        if value["reply"]["status"] != "completed" {
            return Err(
                serde_json::from_value::<Outcome>(value["reply"]["outcome"].clone())
                    .map_err(denied)?
                    .into(),
            );
        }
    }
    Ok(())
}
