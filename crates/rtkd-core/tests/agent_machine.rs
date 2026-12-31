//! X2 in a virtual machine (PRD §17.5), on Linux: the guest runs in a container without a network
//! that `bwrap` makes, in place of the machine that Apple's `container` or `wslc` starts. What the
//! real runtimes do with the arguments is not shown here.
#[cfg(target_os = "linux")]
fn main() {
    if let Some(code) = rtkd_core::sandbox::reexec_entry().unwrap() {
        std::process::exit(code);
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(linux::the_only_way_out_is_the_gate());
    runtime.block_on(linux::a_machine_with_a_way_out_is_refused());
}
#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use rtkd_core::sandbox::{
        SandboxRequest, ToolBootstrap,
        machine::{IMAGE, Runtime},
    };
    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, path::Path, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A program that takes the runtime's arguments and runs the guest under `bwrap`.
    fn stand_in(directory: &Path, network: &str) -> Runtime {
        let guest = std::env::current_exe().unwrap();
        let script = format!(
            r#"#!/bin/sh
[ "$1 $2 $3" = "image inspect {IMAGE}" ] && exit 0
[ "$1" = run ] || exit 1
case "$*" in *"--network none --cap-drop ALL"*) ;; *) exit 1 ;; esac
workspace=
while [ $# -gt 0 ]; do
    [ "$1" = --volume ] && workspace="--bind ${{2%:/workspace}} /workspace"
    shift
done
exec bwrap --unshare-user --unshare-pid {network} --uid 0 --gid 0 --cap-drop ALL \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --proc /proc --dev /dev --tmpfs /tmp --ro-bind {guest} /rtkd $workspace \
    /rtkd sandbox guest
"#,
            guest = guest.display()
        );
        let program = directory.join("runtime");
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        Runtime::at(program)
    }

    pub async fn the_only_way_out_is_the_gate() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = directory.path().join("work");
        std::fs::create_dir(&workspace).unwrap();
        let runtime = stand_in(directory.path(), "--unshare-net");
        let support = runtime.probe().await;
        assert!(support.complete_construction, "{:?}", support.failed_layer);

        let mut request = SandboxRequest::new("bash");
        request.args = vec![
            "-c".into(),
            // Asks the gate, writes what it answered into the workspace, and ends with its input.
            r#"read -r line; exec 3<>"/dev/tcp/${GATE%:*}/${GATE#*:}"; echo "$line" >&3
               read -r answer <&3; echo "$answer" > answer
               (exec 4<>/dev/tcp/192.0.2.1/80) 2>/dev/null && echo leaked; echo done; exit 7"#
                .into(),
        ];
        request.workspace = Some(workspace.clone());
        let mut machine = runtime.launch(request).await.unwrap();
        let environment = BTreeMap::from([
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("GATE".to_owned(), machine.address().to_string()),
        ]);
        let bootstrap = ToolBootstrap {
            environment,
            files: BTreeMap::new(),
            input: None,
        };
        let mut connections = machine.connections().unwrap();
        let mut gate = machine.release(&bootstrap).await.unwrap();
        gate.write_all(b"question\n").await.unwrap();
        gate.shutdown().await.unwrap();

        let limit = Duration::from_secs(20);
        let mut connection = tokio::time::timeout(limit, connections.recv())
            .await
            .unwrap()
            .unwrap();
        let mut asked = [0; 9];
        connection.read_exact(&mut asked).await.unwrap();
        assert_eq!(&asked, b"question\n");
        connection.write_all(b"answer\n").await.unwrap();

        let mut printed = String::new();
        tokio::time::timeout(limit, gate.read_to_string(&mut printed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(printed, "done\n");
        let ended = tokio::time::timeout(limit, async {
            loop {
                if let Some(ended) = machine.try_wait().unwrap() {
                    break ended;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!((ended.code, ended.unread), (Some(7), false));
        assert_eq!(
            std::fs::read_to_string(workspace.join("answer")).unwrap(),
            "answer\n"
        );
        machine.terminate().await;
    }

    pub async fn a_machine_with_a_way_out_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let support = stand_in(directory.path(), "").probe().await;
        assert!(!support.complete_construction);
        assert_eq!(
            support.failed_layer.as_deref(),
            Some("the machine has a route out")
        );
    }
}
