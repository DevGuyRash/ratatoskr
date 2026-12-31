//! PRD §§7.11 and 17.2. Exercise both clients and the real daemon API with a slow executor.
#![cfg(unix)]
mod support;

use rtk_api::{OperationId, Request, dto::*};
use rtk_types::{EnforcementClass, RequestId, SecretHandleId, SpaceId, Timestamp, UseClass};
use rtkd_core::api::{ApiCaller, ApiExecutor, LocalApi, completed};
use serde_json::{Value, json};
use std::{process::Stdio, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, sync::watch};

struct SlowUse(watch::Sender<u64>);

impl ApiExecutor for SlowUse {
    async fn execute(&self, _: ApiCaller, request: Request) -> rtkd_core::Result<Value> {
        // 38 seconds of startup, 15 to release, and 9 for authority and publication.
        tokio::time::sleep(Duration::from_secs(62)).await;
        let id = request.operation();
        match request {
            Request::SecretUse(input) => completed(
                id,
                SecretUseResult {
                    handle: input.handle,
                    output: json!({"symbol": 2}),
                    use_class: UseClass::Veiled,
                    attempt: None,
                    reveal_equivalent: false,
                },
            ),
            Request::Run(input) => completed(
                id,
                RunResult {
                    refusals: Vec::new(),
                    request: RequestId::from_bytes([1; 16]),
                    enforcement: input.enforcement,
                    exit: Some(0),
                    output: json!({"symbol": 2}).to_string(),
                },
            ),
            _ => panic!("unexpected operation"),
        }
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }
}

#[tokio::test]
async fn slow_veiled_use_reaches_the_local_api_cli_and_mcp() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let uid = rtk_ipc::current_user_id();
    let api = LocalApi::bind(
        &socket,
        uid,
        tokens,
        Arc::new(SlowUse(watch::channel(0).0)),
        &Default::default(),
    )
    .await
    .unwrap();
    let (stop, done) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        api.run(async {
            let _ = done.await;
        })
        .await
    });
    let mut client = rtk_api::LocalClient::new(&socket, uid);
    client.set_token(token.authorization_header());
    let handle = SecretHandleId::from_bytes([2; 16]);
    let direct = SecretUseRequest {
        handle,
        space: SpaceId::from_bytes([3; 16]),
        request: RequestId::from_bytes([4; 16]),
        use_name: "veiled-0".into(),
        args: json!({}),
        deadline: Timestamp::from_millis(1_900_000_000_000),
    };
    let mounted = RunRequest {
        command: vec!["check".into()],
        enforcement: EnforcementClass::X2,
        budget: None,
        secrets: vec![SecretMount {
            handle,
            environment_name: "V".into(),
            placement: Default::default(),
            destination: "veiled".into(),
        }],
    };
    let command = |path| {
        let mut cmd = Command::new(path);
        cmd.env_clear()
            .env("RTK_API_SOCKET", &socket)
            .env("RTK_API_TOKEN", token.authorization_header().as_str())
            .kill_on_drop(true);
        cmd
    };
    let mut cli = command(support::binary("rtk-cli", "rtk").await);
    cli.args([
        "--json",
        "secret",
        "use",
        "--args",
        &json!(direct).to_string(),
    ]);
    let mut mcp = command(support::binary("rtk-mcp", "rtk-mcp").await)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let message = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name": OperationId::Run.spec().mcp_name(), "arguments": mounted
    }});
    mcp.stdin
        .take()
        .unwrap()
        .write_all(format!("{message}\n").as_bytes())
        .await
        .unwrap();
    let wait = Duration::from_secs(110);
    let (direct, mounted, cli, mcp) = tokio::join!(
        client.call::<rtk_api::ops::SecretUse>(&direct, wait),
        client.call::<rtk_api::ops::Run>(&mounted, wait),
        cli.output(),
        mcp.wait_with_output()
    );
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    let cli: Value = serde_json::from_slice(&cli.unwrap().stdout).unwrap();
    let mcp: Value = serde_json::from_slice(&mcp.unwrap().stdout).unwrap();
    let replies = [
        json!(direct.unwrap()),
        json!(mounted.unwrap()),
        cli,
        mcp["result"]["structuredContent"].clone(),
    ];
    for (index, reply) in replies.iter().enumerate() {
        let output = &reply["reply"]["result"]["output"];
        if index % 2 == 0 {
            assert_eq!(output, &json!({"symbol": 2}), "{replies:?}");
        } else {
            assert_eq!(output, &json!(r#"{"symbol":2}"#), "{replies:?}");
        }
    }
}
