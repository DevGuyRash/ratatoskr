//! Windows virtual account provisioning (§17.4, §17.5). Administrators cannot
//! log on as the service. An ACL-restricted pipe carries a first enrollment
//! from this same computer, management requests and one-time handoffs. It
//! never dispatches custodian requests from the administrator.
use crate::{Error, Result, control, launch};
use rtk_sdk::services::{
    api::{OperationId, Request},
    crypto::{self, private_fs},
    env::log::{Step, note},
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
/// The one of them that is under the protection of the account it belongs to. So it goes over the
/// pipe as the key itself, and the service puts it under its own account's.
const PROTECTED: &str = FILES[0];
const LIMIT: usize = 64 * 1024 * 1024;

fn denied(_: impl std::fmt::Display) -> Error {
    Outcome::PolicyDenied.into()
}
/// The error of a step, which the log names together with the place of the file in [`FILES`] that it
/// was about. Never what was read or sent.
macro_rules! during {
    ($step:literal $(, file = $file:expr)?) => {
        |error| {
            let os_error = os_error(&error);
            note!(
                Warn,
                Step::Gateway,
                $step,
                os_error
                $(, file = $file)?,
                development_detail = error.to_string()
            );
            let about = None::<usize>$(.or(Some($file)))?.map(|file| FILES[file]);
            Error::new(
                Outcome::PolicyDenied,
                format!("{} ({}): {error}", $step, about.unwrap_or("installed gateway")),
            )
        }
    };
}
/// The number of the operating system's refusal behind `error`, if that is its cause.
fn os_error(error: &(dyn std::error::Error + 'static)) -> Option<i32> {
    std::iter::successors(Some(error), |error| error.source())
        .take(8)
        .find_map(|error| error.downcast_ref::<std::io::Error>()?.raw_os_error())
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
    private_fs::check_directory(state).map_err(during!(
        "the state directory of the gateway to provision was refused"
    ))?;
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .open(state.join("gateway.lock"))
        .map_err(during!(
            "the gateway to provision has no lock that opens, as enrolling makes one"
        ))?;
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
    for (index, name) in FILES.into_iter().enumerate() {
        if name == PROTECTED {
            let key = crypto::MachineKey::unprotected(&state.join(name)).map_err(during!(
                "a file of the gateway to provision did not open",
                file = index
            ))?;
            send(pipe, key.as_slice()).await?;
            send(pipe, &[]).await?;
            continue;
        }
        let path = match name {
            "connection.toml" => config.connection.clone(),
            "server.crt" => config.tls_certificate.clone(),
            "server.key" => config.tls_key.clone(),
            _ => state.join(name),
        };
        let mut file = private_fs::open(path).map_err(during!(
            "a file of the gateway to provision did not open",
            file = index
        ))?;
        loop {
            let n = file.read(&mut bytes).map_err(during!(
                "a file of the gateway to provision could not be read",
                file = index
            ))?;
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
        std::fs::remove_dir_all(&stage).map_err(during!(
            "an earlier, unfinished provisioning could not be removed"
        ))?;
    }
    for directory in [stage.clone(), stage.join("endpoint-keys")] {
        private_fs::directory(&directory).map_err(during!(
            "a directory for the provisioned gateway could not be made"
        ))?;
    }
    for (index, name) in FILES.into_iter().enumerate() {
        if name == PROTECTED {
            let key = read(pipe).await?;
            let key = key.as_slice().try_into().map_err(|_| Outcome::Malformed)?;
            if !read(pipe).await?.is_empty() {
                return Err(Outcome::Malformed.into());
            }
            crypto::MachineKey::protect(&stage.join(name), key).map_err(during!(
                "a file of the provisioned gateway could not be written",
                file = index
            ))?;
            continue;
        }
        let mut file = private_fs::create(stage.join(name)).map_err(during!(
            "a file of the provisioned gateway could not be made",
            file = index
        ))?;
        let mut left = LIMIT;
        loop {
            let block = read(pipe).await?;
            if block.is_empty() {
                break;
            }
            left = left.checked_sub(block.len()).ok_or(Outcome::Malformed)?;
            file.write_all(&block).map_err(during!(
                "a file of the provisioned gateway could not be written",
                file = index
            ))?;
        }
        file.sync_all().map_err(during!(
            "a file of the provisioned gateway could not be written",
            file = index
        ))?;
    }
    let config = serde_json::json!({"state":active,"listen":listen,"origin":origin,
        "connection":active.join("connection.toml"),"tls_certificate":active.join("server.crt"),"tls_key":active.join("server.key")});
    let mut file = private_fs::create(stage.join("gateway.json")).map_err(during!(
        "the provisioned gateway's configuration could not be written"
    ))?;
    serde_json::to_writer(&file, &config)
        .map_err(std::io::Error::from)
        .map_err(during!(
            "the provisioned gateway's configuration could not be written"
        ))?;
    file.flush().map_err(during!(
        "the provisioned gateway's configuration could not be written"
    ))?;
    file.sync_all().map_err(during!(
        "the provisioned gateway's configuration could not be written"
    ))?;
    drop(file);
    std::fs::rename(stage, active).map_err(during!(
        "the provisioned gateway could not be put in its place"
    ))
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
    private_fs::check_directory(root)
        .map_err(during!("the installed gateway's directory was refused"))?;
    let listener = ipc::PeerListener::bind(&root.join(PIPE), ipc::ADMINISTRATORS)
        .await
        .map_err(during!(
            "the installed gateway could not listen for the administrators"
        ))?;
    let active = root.join("active");
    let serve = async {
        loop {
            if let Ok((pipe, _)) = listener.accept().await {
                let handled = tokio::time::timeout(Duration::from_secs(90), handle(root, pipe))
                    .await
                    .unwrap_or_else(|_| Err(Outcome::TimedOut.into()));
                // The administrator sees only that the pipe closed.
                if let Err(error) = handled {
                    note!(
                        Refused,
                        Step::Gateway,
                        "an administrator's request to the installed gateway was not carried out",
                        outcome = error.outcome.clone(),
                        development_detail = error.reason.to_string()
                    );
                }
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
    let mut pipe = ipc::connect_stream(root.join(PIPE))
        .await
        .map_err(during!("the installed gateway could not be reached"))?;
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
