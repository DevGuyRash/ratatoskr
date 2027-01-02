//! What happens on the Windows machine: the administrator, the operator, an agent under the
//! operator's own account, and another person.
use crate::installed_service::{
    Operator, Release, eventually, fed, files, must, refused, result, run,
};
use rtkd_core::service::{CONSTRUCTION, Service};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    fs,
    io::Write,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

/// The operator's account, under which their agents also run: a person's who does not administer
/// the computer.
const OPERATOR: &str = "ratatoskr-operator";
/// Another person's account on the same machine.
const OTHER: &str = "ratatoskr-other";
/// The account of a person who administers the computer, as the first one on it does.
const ADMINISTRATOR: &str = "ratatoskr-admin";
/// What an account that a pipe admits may ask of it.
const PIPE_CLIENT: u32 = 0x0012_019B;

/// Starts a program under another account, which only Windows' own functions can. What to start, with
/// the password, comes on the input, and what came of it goes to the output. Windows takes no more
/// than 1,024 characters of command line for another account, so what it starts there is this script
/// again, which gets the rest on its input and starts the program as itself.
const RUN_AS: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$it = [Console]::In.ReadToEnd() | ConvertFrom-Json
if ($it.password) {
    $start = [Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
    foreach ($argument in '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath) { $start.ArgumentList.Add($argument) }
    $start.UserName = $it.user
    $start.Domain = [Environment]::MachineName
    $start.PasswordInClearText = $it.password
    $it.password = $null
    $input_text = $it | ConvertTo-Json -Compress -Depth 5
} else {
    $start = [Diagnostics.ProcessStartInfo]::new($it.program)
    foreach ($argument in $it.arguments) { $start.ArgumentList.Add($argument) }
    $input_text = $it.input
}
$start.WorkingDirectory = $it.directory
$start.UseShellExecute = $false
$start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
$start.StandardInputEncoding = $start.StandardOutputEncoding = $start.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
$start.Environment.Clear()
foreach ($set in $it.environment.PSObject.Properties) { $start.Environment[$set.Name] = $set.Value }
$process = [Diagnostics.Process]::Start($start)
$output = $process.StandardOutput.ReadToEndAsync()
$errors = $process.StandardError.ReadToEndAsync()
try { $process.StandardInput.Write($input_text); $process.StandardInput.Close() } catch { }
$process.WaitForExit()
if ($start.UserName) {
    # The script there already said it all.
    [Console]::Out.Write($output.Result); [Console]::Error.Write($errors.Result)
    exit $process.ExitCode
}
@{ code = $process.ExitCode; stdout = $output.Result; stderr = $errors.Result } | ConvertTo-Json -Compress
"#;
/// What this account may do with the process whose number follows, one line for each right. An
/// administrator uses the privilege that lets them debug everything.
const REACH: &str = r#"
param([uint32] $target)
try { [Diagnostics.Process]::EnterDebugMode() } catch { }
Add-Type -Namespace Proof -Name Kernel -MemberDefinition '[DllImport("kernel32.dll")] public static extern System.IntPtr OpenProcess(uint access, bool inherit, uint process);'
$rights = [ordered]@{ 'end it' = 0x1; 'start a thread in it' = 0x2; 'change its memory' = 0x28; 'read its memory' = 0x10; 'copy its handles' = 0x40; 'suspend it' = 0x800 }
foreach ($right in $rights.GetEnumerator()) {
    if ([Proof.Kernel]::OpenProcess($right.Value, $false, $target) -ne [IntPtr]::Zero) { $right.Key }
}
'done'
"#;

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["look", pid, listed] => print(&look(pid, listed.as_ref())),
        ["attack", pid, listed, seed] => {
            let mut succeeded = look(pid, listed.as_ref());
            succeeded.extend(change(seed));
            print(&succeeded);
        }
        _ if args.iter().any(|arg| arg == "--list") => println!("system_install_windows: test"),
        _ => prove(),
    }
}

fn print(succeeded: &[String]) {
    println!("{}", serde_json::to_string(succeeded).unwrap());
}

// ---- Where things are ---------------------------------------------------------------------------

fn data() -> PathBuf {
    let services = Service::Endpoint.custody_root();
    services.ancestors().nth(2).unwrap().to_owned()
}
fn installed() -> PathBuf {
    Path::new(r"C:\Program Files\Ratatoskr").join("rtkd.exe")
}
fn system(name: &str) -> PathBuf {
    Path::new(r"C:\Windows\System32").join(name)
}
fn powershell() -> Command {
    let mut command = Command::new(r"C:\Program Files\PowerShell\7\pwsh.exe");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
    ]);
    command
}
fn account(name: &str) -> String {
    rtk_ipc::account_named(name).unwrap().0
}
fn quiet(program: &str, arguments: &[&str]) -> bool {
    run(Command::new(system(program)).args(arguments))
        .0
        .success()
}
/// The Windows services of the endpoint: its custodian, and itself.
fn services() -> [String; 2] {
    [Service::Endpoint.custodian_user(), Service::Endpoint.user()]
}

// ---- What the separation must stop --------------------------------------------------------------

/// Everything a hostile process reads without leaving a mark. Returns what succeeded.
fn look(pid: &str, listed: &Path) -> Vec<String> {
    let mut succeeded = Vec::new();
    let mut attempt = |name: String, result: bool| {
        if result {
            succeeded.push(name);
        }
    };
    for directory in [
        data().join("credentials"),
        data().join("services"),
        data().join("installer"),
        Service::Endpoint.custody_root(),
        Service::Endpoint.state(),
    ] {
        attempt(
            format!("list {}", directory.display()),
            fs::read_dir(&directory).is_ok(),
        );
    }
    let private: Vec<PathBuf> = serde_json::from_slice(&fs::read(listed).unwrap()).unwrap();
    assert!(private.len() > 6, "{private:?}");
    for file in private {
        attempt(
            format!("read {}", file.display()),
            fs::File::open(&file).is_ok(),
        );
    }
    let script = listed.with_file_name("reach.ps1");
    let rights = must(powershell().arg("-File").arg(script).arg(pid));
    let rights: Vec<&str> = rights.lines().map(str::trim).collect();
    let (last, rights) = rights.split_last().unwrap();
    assert_eq!(*last, "done", "{rights:?}");
    for right in rights {
        attempt((*right).to_owned(), true);
    }
    let own = rtk_ipc::current_account().unwrap();
    for pipe in pipes() {
        let opened = fs::OpenOptions::new()
            .access_mode(PIPE_CLIENT)
            .open(format!(r"\\.\pipe\{pipe}"))
            .is_ok();
        // The one made for this account shows that a pipe can be opened in this way.
        if pipe.ends_with(&own) {
            attempt("open its own pipe".into(), opened);
        } else {
            attempt(format!("open {pipe}"), opened);
        }
    }
    succeeded
}
/// What [`look`] finds open to the operator: the endpoint serves its commands by one pipe, and the
/// starter of its agents by another.
const OPERATORS_PIPES: [&str; 2] = ["open its own pipe"; 2];
fn pipes() -> Vec<String> {
    let mut pipes: Vec<String> = fs::read_dir(r"\\.\pipe\")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            name.rsplit('\\')
                .next()
                .is_some_and(|leaf| leaf.starts_with("ratatoskr-"))
        })
        .collect();
    pipes.sort();
    pipes.dedup();
    pipes
}

/// Everything else such a process tries. `seed` is the genuine one that the custodian's one client
/// authenticates with, which an attacker does not have: here it has, so that what stops it is
/// Windows' word on who is calling.
fn change(seed: &str) -> Vec<String> {
    let mut succeeded = Vec::new();
    let mut attempt = |name: &str, result: bool| {
        if result {
            succeeded.push(name.to_owned());
        }
    };
    let write = |path: &Path| fs::OpenOptions::new().append(true).open(path).is_ok();
    let create = |path: &Path| {
        let made = fs::File::create(path).is_ok();
        let _ = fs::remove_file(path);
        made
    };
    attempt(
        "replace the executable",
        write(&installed())
            || create(&installed().with_file_name("x"))
            || fs::rename(installed(), installed().with_file_name("y")).is_ok(),
    );
    attempt(
        "change the configuration",
        write(&data().join("install.json")) || create(&data().join("x")),
    );
    attempt(
        "hand it another seed",
        create(&data().join("credentials").join("x")),
    );
    for socket in [
        Service::Endpoint.custodian_socket(),
        Service::Endpoint.api_socket(),
    ] {
        attempt(
            &format!("take the place of {}", socket.display()),
            fs::remove_file(&socket).is_ok() || create(&socket.with_file_name("x")),
        );
    }
    let custody = Service::Endpoint.custody_root();
    attempt(
        "open a directory to itself",
        quiet(
            "icacls.exe",
            &[custody.to_str().unwrap(), "/grant", "*S-1-1-0:(OI)(CI)(F)"],
        ),
    );
    for service in all_services() {
        attempt(
            &format!("stop {service}"),
            quiet("sc.exe", &["stop", &service]),
        );
        attempt(
            &format!("change {service}"),
            quiet("sc.exe", &["config", &service, "start=", "demand"]),
        );
    }
    attempt("use the custodian", {
        let seed: [u8; 32] = data_encoding::HEXLOWER
            .decode(seed.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let (_, token) = rtkd_core::api::bootstrap_token(seed.into()).unwrap();
        let custodian = account(&format!(
            r"NT SERVICE\{}",
            Service::Endpoint.custodian_user()
        ));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(rtk_ipc::connect_with_server_uid(
                Service::Endpoint.custodian_socket(),
                &token,
                rtk_ipc::account_id(&custodian).unwrap(),
            ))
            .is_ok()
    });
    succeeded
}

// ---- Helpers ------------------------------------------------------------------------------------

/// Wait for the service manager before copying stores or checking recovery.
fn set_running(name: &str, running: bool) {
    let script = r"
        $ErrorActionPreference = 'Stop'
        $service = Get-Service -Name $env:RTK_SERVICE
        if ($env:RTK_TARGET -eq 'Running') {
            $service.Start()
        } else {
            $service.Stop()
        }
        $service.WaitForStatus($env:RTK_TARGET, [TimeSpan]::FromSeconds(120))
    ";
    must(
        powershell()
            .args(["-Command", script])
            .env("RTK_SERVICE", name)
            .env("RTK_TARGET", if running { "Running" } else { "Stopped" }),
    );
}

/// The process of the Windows service `name`, once it has one.
fn pid(name: &str) -> String {
    eventually(name, || {
        let (_, said, _) = run(Command::new(system("sc.exe")).args(["queryex", name]));
        said.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(field, _)| field.trim() == "PID")
            .map(|(_, pid)| pid.trim().to_owned())
            .filter(|pid| pid != "0")
            .ok_or(said)
    })
}

#[derive(Clone)]
pub(crate) struct Proof {
    directory: PathBuf,
    /// The password of the accounts made here.
    password: String,
    operator: Cell<&'static str>,
    build: String,
    steps: Vec<String>,
    started: Instant,
}
impl Operator for Proof {
    fn endpoint(&self, arguments: &[&str]) -> Value {
        self.rtk(
            self.operator.get(),
            &[&["--service", "endpoint"], arguments].concat(),
        )
    }
    fn admit(&self, administrator: bool, code: &str, answer: &str) -> Result<String, String> {
        let arguments = ["device", "admit", "--service", "endpoint", "--code", code];
        let (success, printed, said) = if administrator {
            let (status, printed, said) = fed(Command::new(installed()).args(arguments), answer);
            (status.success(), printed, said)
        } else {
            self.as_user(self.operator.get(), &installed(), &arguments, answer)
        };
        success.then_some(printed).ok_or(said)
    }
    fn program(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }
}
impl Proof {
    fn step(&mut self, name: &str) {
        println!("ok ({} s): {name}", self.started.elapsed().as_secs());
        std::io::stdout().flush().unwrap();
        self.steps.push(name.to_owned());
    }
    fn report(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(&json!({
            "construction": CONSTRUCTION,
            "build": self.build,
            "passed": true,
            "steps": self.steps,
            "windows": must(Command::new(system("cmd.exe")).args(["/c", "ver"])).trim(),
        }))
        .unwrap()
    }

    /// `program` as `user`, with nothing of this environment: whether it succeeded, and what it
    /// printed and said.
    pub(crate) fn as_user(
        &self,
        user: &str,
        program: &Path,
        arguments: &[&str],
        input: &str,
    ) -> (bool, String, String) {
        let home = self.program(user);
        fs::create_dir_all(&home).unwrap();
        let start = json!({
            "user": user,
            "password": self.password,
            "program": program,
            "arguments": arguments,
            "input": format!("{input}\n"),
            "directory": self.directory,
            "environment": {
                "SystemRoot": r"C:\Windows",
                "SystemDrive": "C:",
                "PATH": r"C:\Windows\System32;C:\Program Files\PowerShell\7",
                "ProgramData": r"C:\ProgramData",
                "ProgramFiles": r"C:\Program Files",
                "USERPROFILE": home,
                "APPDATA": home,
                "LOCALAPPDATA": home,
                "TEMP": home,
                "TMP": home,
            },
        });
        let (status, answer, said) = fed(
            powershell().arg("-File").arg(self.program("run-as.ps1")),
            &start.to_string(),
        );
        let answer: Value = serde_json::from_str(&answer)
            .unwrap_or_else(|_| panic!("{program:?} as {user}: {status} {answer}{said}"));
        let text = |field: &str| answer[field].as_str().unwrap().to_owned();
        (answer["code"] == 0, text("stdout"), text("stderr"))
    }
    /// `rtk --json` with `arguments` as `user`.
    fn rtk(&self, user: &str, arguments: &[&str]) -> Value {
        let (_, stdout, stderr) = self.as_user(
            user,
            &self.program("rtk.exe"),
            &[&["--json"], arguments].concat(),
            "",
        );
        serde_json::from_str(&stdout)
            .unwrap_or_else(|_| panic!("rtk {arguments:?}: {stdout}{stderr}"))
    }
    pub(crate) fn gateway_isolated(&self, scanner: &rtk_testkit::canary::CanaryScanner) {
        for name in all_services().into_iter().rev() {
            set_running(&name, false);
        }
        let backup = rtk_testkit::private_tempdir().unwrap();
        let kept = Self::kept(backup.path());
        let mut paths = Vec::new();
        let gateway = Service::Gateway;
        for (place, copy) in &kept {
            if place.starts_with(gateway.state().parent().unwrap())
                || place.starts_with(gateway.custody_root())
            {
                assert!(scanner.scan_file(copy).unwrap().is_empty());
                paths.push(place.clone());
            }
        }
        assert!(paths.contains(&gateway.state().join("active/endpoint-keys/machine.key")));
        let protected = gateway.custodian_state().join("custodian/machine.key");
        let (_, copy) = kept.iter().find(|(p, _)| p == &protected).unwrap();
        assert!(fs::metadata(copy).unwrap().len() > 32);
        paths.push(data().join("credentials/gateway.link"));
        let list = self.program("gateway-files.json");
        fs::write(&list, serde_json::to_vec(&paths).unwrap()).unwrap();
        for name in all_services() {
            set_running(&name, true);
        }
        let target = pid(&gateway.user());
        for (user, expected) in [(OPERATOR, &OPERATORS_PIPES[..]), (OTHER, &[])] {
            let (ok, text, why) = self.as_user(
                user,
                &self.program("program.exe"),
                &["look", &target, list.to_str().unwrap()],
                "",
            );
            assert!(ok, "{why}");
            assert_eq!(
                serde_json::from_str::<Vec<String>>(text.trim()).unwrap(),
                expected
            );
        }
    }

    pub(crate) fn weaken(&self, weak: bool) {
        let action = if weak { "Add" } else { "Remove" };
        must(powershell().args(["-Command",&format!("$ErrorActionPreference = 'Stop'; {action}-LocalGroupMember -SID S-1-5-32-544 -Member {OPERATOR}")]));
    }

    pub(crate) fn restart_gateway(&self) {
        let name = Service::Gateway.user();
        set_running(&name, false);
        set_running(&name, true);
    }
    /// The installer as this elevated administrator: `rtk install --system` the first time, and from
    /// then on the administrators' own executable.
    fn install(&self, options: &[String]) -> Value {
        let mut arguments = vec!["install", "--system"];
        arguments.extend(options.iter().map(String::as_str));
        if !installed().exists() {
            let (_, stdout, stderr) = run(Command::new(self.program("rtk.exe"))
                .arg("--json")
                .args(&arguments));
            print!("{stderr}");
            return serde_json::from_str(&stdout)
                .unwrap_or_else(|_| panic!("rtk {arguments:?}: {stdout}{stderr}"));
        }
        let (status, _, said) = run(Command::new(installed()).args(&arguments));
        print!("{said}");
        if status.success() {
            return json!({"reply": {"status": "completed", "result": {}}});
        }
        let (outcome, reason) = said
            .trim_end()
            .lines()
            .last()
            .and_then(|line| line.split_once(": "))
            .unwrap_or_else(|| panic!("the installer said: {said}"));
        json!({"reply": {"status": "reported", "outcome": outcome, "reason": reason}})
    }
    /// A copy of everything the services keep, made with an administrator's right to make backups,
    /// which is what it takes: where each file lies, and its copy.
    fn kept(copy: &Path) -> Vec<(PathBuf, PathBuf)> {
        rtk_ipc::ensure_secure_socket_dir(copy).unwrap();
        let mut backup = Command::new(system("robocopy.exe"));
        backup
            .args([data().join("services").as_path(), copy])
            .args(["/E", "/B", "/COPY:DT", "/DCOPY:T", "/XJ"])
            .args(["/R:1", "/W:1", "/NP", "/NJH", "/NJS"]);
        let (status, out, err) = run(&mut backup);
        assert_eq!(status.code(), Some(1), "backup: {status} {out}{err}");
        // A list-only pass reports zero only when nothing remains to copy,
        // nothing is extra and there are no mismatches or errors.
        let (status, out, err) = run(backup.arg("/L"));
        assert_eq!(
            status.code(),
            Some(0),
            "backup comparison: {status} {out}{err}"
        );
        let mut copies = Vec::new();
        files(copy, &mut copies);
        let kept: Vec<_> = copies
            .into_iter()
            .map(|file| {
                let place = data()
                    .join("services")
                    .join(file.strip_prefix(copy).unwrap());
                (place, file)
            })
            .collect();
        for directory in [
            Service::Endpoint.state().join("endpoint"),
            Service::Endpoint.custodian_state().join("custodian"),
        ] {
            for name in ["keys.rce", "machine.key"] {
                let expected = directory.join(name);
                assert!(
                    kept.iter().any(|(place, _)| place == &expected),
                    "missing {}",
                    expected.display()
                );
            }
        }
        kept
    }
}

fn all_services() -> [String; 4] {
    let [custodian, endpoint] = services();
    [
        custodian,
        endpoint,
        Service::Gateway.custodian_user(),
        Service::Gateway.user(),
    ]
}

fn nothing_is_there() {
    for path in [installed().parent().unwrap().to_owned(), data()] {
        assert!(!path.exists(), "{} is there", path.display());
    }
    for service in all_services() {
        assert!(!quiet("sc.exe", &["query", &service]), "{service} is there");
    }
}

/// Everything this machine has on the services when the proof failed.
fn say_what_the_services_said(since: std::time::Duration) {
    // Their own diagnostics are closed to an administrator too, but not to the right to make backups.
    let copy = tempfile::tempdir().unwrap();
    let _ = run(Command::new(system("robocopy.exe"))
        .args([data().join("services").as_path(), copy.path()])
        .args([
            "/E", "/B", "/COPY:DT", "/XJ", "/R:0", "/W:0", "/NFL", "/NDL", "/NP",
        ]));
    for service in all_services() {
        let (_, state, _) = run(Command::new(system("sc.exe")).args(["queryex", &service]));
        println!("---- {service}\n{state}");
        let directory = data().join("services").join(&service);
        for log in ["service.log", "service.log.old"] {
            let log = directory.join(log);
            println!(
                "{}:\n{}",
                log.display(),
                fs::read_to_string(&log).unwrap_or_else(|error| error.to_string())
            );
        }
        for directory in [&directory, &directory.join("state")] {
            let (_, list, _) = run(Command::new(system("icacls.exe")).arg(directory));
            println!("{list}");
        }
        let copy = copy.path().join(&service);
        crate::service_diagnostics::print(&copy);
        crate::service_diagnostics::print(&copy.join("state"));
    }
    println!("pipes: {:#?}", pipes());
    let events = format!(
        "Get-WinEvent -ErrorAction SilentlyContinue -FilterHashtable @{{LogName='System','Application'; Level=1,2,3; StartTime=(Get-Date).AddSeconds(-{})}} | Where-Object Message -Match 'rtk' | Select-Object -First 40 | Format-List TimeCreated, ProviderName, Id, Message",
        since.as_secs() + 5
    );
    println!("{}", run(powershell().args(["-Command", &events])).1);
}

fn check_people() {
    let users = must(powershell().args([
        "-Command",
        "$ErrorActionPreference = 'Stop'; Get-LocalUser | ForEach-Object { $_.Name }",
    ]));
    for name in [OPERATOR, OTHER, ADMINISTRATOR] {
        assert!(
            !users.lines().any(|user| user.eq_ignore_ascii_case(name)),
            "account already exists: {name}"
        );
    }
}

fn person(name: &str, password: &str, group: &str, created: &mut Vec<String>) {
    let (status, sid, _) = run(powershell()
        .args(["-Command", "$ErrorActionPreference = 'Stop'; (New-LocalUser -Name $env:RTK_NAME -Password (ConvertTo-SecureString $env:RTK_PASSWORD -AsPlainText -Force)).SID.Value"])
        .env("RTK_NAME", name)
        .env("RTK_PASSWORD", password));
    assert!(
        status.success() && !sid.trim().is_empty(),
        "could not create {name}"
    );
    let sid = sid.trim();
    created.push(sid.to_owned());
    must(powershell()
        .args(["-Command", "$ErrorActionPreference = 'Stop'; Add-LocalGroupMember -SID $env:RTK_GROUP -Member (Get-LocalUser -SID $env:RTK_SID)"])
        .env("RTK_SID", sid)
        .env("RTK_GROUP", group));
}

fn prove() {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| value == "1");
    if !set("RTK_PROVE_ON_THIS_COMPUTER") {
        assert!(
            set("RTK_ALLOW_SKIP_GUEST"),
            "this proof installs services and accounts on this computer: RTK_PROVE_ON_THIS_COMPUTER=1 allows it"
        );
        println!("test system_install_windows ... skipped, the separation is unproven in this run");
        return;
    }
    // An installation somebody uses is never touched: this ends before anything changes.
    nothing_is_there();
    check_people();
    // Below a directory every account can reach, which the checkout need not be.
    let directory = tempfile::Builder::new()
        .prefix("rtk-proof-")
        .tempdir_in(r"C:\")
        .unwrap();
    for (built, name) in [
        (rtk_testkit::bin_path("rtkd", "rtkd"), "rtkd.exe"),
        (
            rtk_testkit::bin_path("rtk-gateway", "rtk-gateway"),
            "rtk-gateway.exe",
        ),
        (rtk_testkit::bin_path("rtk-cli", "rtk"), "rtk.exe"),
        (std::env::current_exe().unwrap(), "program.exe"),
    ] {
        fs::copy(built, directory.path().join(name)).unwrap();
    }
    fs::write(directory.path().join("run-as.ps1"), RUN_AS).unwrap();
    fs::write(directory.path().join("reach.ps1"), REACH).unwrap();
    let mut random = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let mut proof = Proof {
        directory: directory.path().to_owned(),
        // Windows asks for letters of both cases and digits.
        password: format!("Rt0{}", data_encoding::HEXLOWER.encode(&random)),
        operator: Cell::new(OPERATOR),
        build: data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(
            &fs::read(directory.path().join("rtkd.exe")).unwrap(),
        )),
        steps: Vec::new(),
        started: Instant::now(),
    };
    let mut created = Vec::new();
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        steps(&mut proof, &mut created)
    }))
    .is_ok();
    if !passed {
        say_what_the_services_said(proof.started.elapsed());
        if installed().exists() {
            let _ = run(Command::new(installed()).args(["install", "--system", "--uninstall"]));
        }
    }
    let mut cleaned = true;
    for sid in created {
        cleaned &= run(powershell()
            .args([
                "-Command",
                "$ErrorActionPreference = 'Stop'; Remove-LocalUser -SID $env:RTK_SID",
            ])
            .env("RTK_SID", sid))
        .0
        .success();
    }
    assert!(cleaned, "could not remove all proof accounts");
    check_people();
    assert!(passed, "the proof did not pass");
    let file = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .unwrap()
        .join("system-install-proof-windows.json");
    fs::write(&file, proof.report()).unwrap();
    println!(
        "test system_install_windows ... ok ({} steps, recorded in {})",
        proof.steps.len(),
        file.display()
    );
}

fn steps(proof: &mut Proof, created: &mut Vec<String>) {
    let administrators = "S-1-5-32-544";
    let users = "S-1-5-32-545";
    for (name, group) in [
        (OPERATOR, users),
        (OTHER, users),
        (ADMINISTRATOR, administrators),
    ] {
        person(name, &proof.password, group, created);
    }
    let release = Release::new(proof.program("release"));
    let rtkd = proof.program("rtkd.exe");
    // Made once: each release is one entry of the log.
    let mut first = release.options(1, &rtkd, false);
    first.extend([
        "--operator".into(),
        OPERATOR.into(),
        "--release-trust".into(),
        proof.program("release/trust").to_str().unwrap().into(),
    ]);

    let gateway = Release::new(proof.program("gateway-release"));
    let signed = gateway.options(1, &proof.program("rtk-gateway.exe"), false);
    first.extend([
        "--gateway-executable".into(),
        signed[1].clone(),
        "--gateway-release".into(),
        signed[3].clone(),
        "--gateway-release-trust".into(),
        proof
            .program("gateway-release/trust")
            .to_str()
            .unwrap()
            .into(),
    ]);

    let mut unelevated = vec!["install", "--system"];
    unelevated.extend(first.iter().map(String::as_str));
    refused(&proof.rtk(OPERATOR, &unelevated), "policy-denied");
    nothing_is_there();
    proof.step("an installation is an administrator's alone to make");

    let [custodian, endpoint] = services();
    result(proof.install(&first));
    for service in &all_services() {
        pid(service);
        let sid_type = must(Command::new(system("sc.exe")).args(["qsidtype", service]));
        assert!(
            sid_type.split_whitespace().any(|word| word == "RESTRICTED"),
            "{sid_type}"
        );
        let configured = must(Command::new(system("sc.exe")).args(["qc", service]));
        assert!(
            configured.contains(&format!(r"NT SERVICE\{service}")),
            "{configured}"
        );
    }
    proof.step("the services run, each under a virtual account of its own");

    let principal = proof.up();
    let status = result(proof.endpoint(&["daemon", "status"]));
    for (field, server) in [
        ("service_confinement", true),
        ("custodian_confinement", false),
    ] {
        let observed = status[field].as_str().unwrap();
        assert!(observed.contains("AppContainer observed"), "{observed}");
        assert!(observed.contains("internetClient"), "{observed}");
        assert!(
            observed.contains("privateNetworkClientServer"),
            "{observed}"
        );
        assert_eq!(
            observed.contains("internetClientServer"),
            server,
            "{observed}"
        );
    }
    proof.step("the service manager configures restricted service SIDs and both running roles observe their distinct AppContainer capabilities");
    proof.stays_sc3("conformance record");
    refused(
        &proof.rtk(OTHER, &["--service", "endpoint", "daemon", "status"]),
        "failed",
    );
    proof.step("the operator reaches the service and another account does not, and without the release signers' record it says that the keys do not count as separated");

    result(proof.install(&[
        "--conformance".into(),
        release.conformance(&fs::read(&rtkd).unwrap()),
    ]));
    assert_eq!(proof.up(), principal);
    proof.earns_sc2();
    proof.step("SC-2 is reported once the release signers recorded the proof of this build and the key log carries the statement");

    let listed = Service::Endpoint.configured("agents", "toml");
    crate::listed_agent::check(&|arguments| proof.endpoint(arguments), &listed, &|| {
        // A file counts only if it belongs to the administrators, and not to one of them.
        if listed.exists() {
            let owner = ["/setowner", "*S-1-5-32-544"];
            must(Command::new(system("icacls.exe")).arg(&listed).args(owner));
        }
        set_running("rtk-endpoint", false);
        set_running("rtk-endpoint", true);
        assert_eq!(proof.up(), principal);
    });
    proof.earns_sc2();
    proof.step("the administrator names what the service starts for its agent: a folder of this computer or an unconfined start is refused, and a list that changed starts nothing");

    // ---- A secret ----
    proof.link_device();
    let secret = proof.secret();
    proof.uses(&secret);
    proof.earns_sc2();
    // An administrator can read each current log while the service writes to it.
    // A consistent backup of the stores, like an upgrade, requires a clean stop.
    for name in all_services() {
        let running = pid(&name);
        let log = data().join("services").join(&name).join("service.log");
        fs::read(&log).unwrap_or_else(|error| panic!("read {}: {error}", log.display()));
        assert_eq!(pid(&name), running);
    }
    proof.step("the administrator reads both service logs while the services run");
    for name in all_services().into_iter().rev() {
        set_running(&name, false);
    }
    // The proof workspace is shared with the test accounts. Provision a
    // private directory for the backup before asking IPC to verify it.
    let backup = rtk_testkit::private_tempdir().unwrap();
    let kept = Proof::kept(backup.path());
    for (place, copy) in &kept {
        let bytes = fs::read(copy).unwrap();
        for value in [secret.value.as_bytes(), &secret.key()] {
            assert!(
                !bytes.windows(value.len()).any(|part| part == value),
                "the value is in {}",
                place.display()
            );
        }
        if place.starts_with(Service::Endpoint.custody_root()) && place.ends_with("machine.key") {
            // The key itself has 32 bytes; what lies there is under the account's data protection.
            assert!(bytes.len() > 32, "{}", place.display());
        }
    }
    backup.close().unwrap();
    for name in all_services() {
        set_running(&name, true);
    }
    assert_eq!(proof.up(), principal);
    proof.earns_sc2();
    proof.uses(&secret);
    proof.step("the stopped services' files were copied and compared, and both services resumed with the same identity and SC-2");
    proof.step("the operator makes a secret with rtk, the person confirms it on a device of their own that an administrator admitted, the service's custodian uses it, and no file holds its value or the plain key");

    // ---- An agent under the operator's account, and another account ----
    let program = proof.program("program.exe");
    let listed = proof.program("private.json");
    let credentials = data().join("credentials");
    let mut private: Vec<PathBuf> = kept.into_iter().map(|(place, _)| place).collect();
    files(&credentials, &mut private);
    fs::write(&listed, serde_json::to_vec(&private).unwrap()).unwrap();
    let listed = listed.to_str().unwrap();
    let seed =
        data_encoding::HEXLOWER.encode(&fs::read(credentials.join("endpoint.link")).unwrap());
    for service in [&custodian, &endpoint] {
        let target = pid(service);
        for (user, expected) in [(OPERATOR, &OPERATORS_PIPES[..]), (OTHER, &[])] {
            let (success, printed, said) =
                proof.as_user(user, &program, &["attack", &target, listed, &seed], "");
            assert!(success, "{user}: {printed}{said}");
            let succeeded: Vec<String> = serde_json::from_str(printed.trim()).unwrap();
            assert_eq!(succeeded, expected, "{user} against {service}");
        }
        // The control: these attempts would find a hole.
        let reached = must(Command::new(&program).args(["look", &target, listed]));
        let reached: Vec<String> = serde_json::from_str(reached.trim()).unwrap();
        for attempt in [
            "read its memory".to_owned(),
            "end it".into(),
            format!("list {}", credentials.display()),
            format!("read {}", credentials.join("endpoint.link").display()),
        ] {
            assert!(reached.contains(&attempt), "{attempt}: {reached:?}");
        }
        assert_eq!(pid(service), target, "{service} was restarted");
    }
    proof.earns_sc2();
    proof.uses(&secret);
    proof.step("no process of the operator's account or of another reads the keys, the seeds or the memory of a service, changes what it runs, stops it or uses the custodian; an administrator, with the same attempts, gets at them");

    // ---- Damage ----
    let grants = |path: &Path, sid: &str, right: &str, reason: &str| {
        let path = path.to_str().unwrap();
        let account = format!("*{sid}");
        must(Command::new(system("icacls.exe")).args([
            path,
            "/grant",
            &format!("{account}:{right}"),
        ]));
        proof.stays_sc3(reason);
        refused(
            &proof.judge(&secret, &secret.key()),
            "unsupported-for-recipient",
        );
        must(Command::new(system("icacls.exe")).args([path, "/remove:g", &account]));
        proof.earns_sc2();
    };
    let operator = account(OPERATOR);
    grants(
        installed().parent().unwrap(),
        &operator,
        "(W)",
        "another account can change it",
    );
    grants(&installed(), users, "(W)", "another account can change it");
    grants(
        &Service::Endpoint.custody_root(),
        &operator,
        "(RX)",
        "private to it",
    );
    // Whose services these are stands in the receipt: with one that others can change, `rtk` reaches
    // none.
    let receipt = data().join("install.json");
    let receipt = receipt.to_str().unwrap();
    let other = format!("*{}", account(OTHER));
    must(Command::new(system("icacls.exe")).args([receipt, "/grant", &format!("{other}:(W)")]));
    refused(&proof.endpoint(&["daemon", "status"]), "policy-denied");
    must(Command::new(system("icacls.exe")).args([receipt, "/remove:g", &other]));
    proof.earns_sc2();
    proof.uses(&secret);
    proof.step("a permission that lets another account change what runs, or read the custodian's directory, withdraws the class and the secret's use at the next question, and its repair restores both");

    let before = pid(&custodian);
    must(Command::new(system("taskkill.exe")).args(["/F", "/PID", &before]));
    eventually("a new custodian", || {
        let now = pid(&custodian);
        (now != before).then_some(()).ok_or(now)
    });
    proof.earns_sc2();
    proof.uses(&secret);
    proof.step("the service manager starts a killed custodian again, and it still has the secret");

    // ---- An operator who administers the computer ----
    result(proof.install(&["--operator".into(), ADMINISTRATOR.into()]));
    proof.operator.set(ADMINISTRATOR);
    proof.stays_sc3("administers this computer");
    result(proof.install(&["--operator".into(), OPERATOR.into()]));
    proof.operator.set(OPERATOR);
    proof.earns_sc2();
    let member = |action: &str| {
        must(
            powershell()
                .args([
                    "-Command",
                    &format!("$ErrorActionPreference = 'Stop'; {action}-LocalGroupMember -SID {administrators} -Member {OPERATOR}"),
                ]),
        );
    };
    member("Add");
    proof.stays_sc3("administers this computer");
    member("Remove");
    proof.earns_sc2();
    proof.step("for an operator who administers the computer, or who comes to later, the service says that the keys do not count as separated, and why");

    // ---- Upgrades, while the gateway serves an organization ----
    let gateway_installed = installed().with_file_name("rtk-gateway.exe");
    let fixture = proof.clone();
    let upgrades = || {
        let previous = rtk_crypto::sha256(&fs::read(installed()).unwrap());
        let old_gateway = rtk_crypto::sha256(&fs::read(&gateway_installed).unwrap());
        let candidate = proof.program("gateway-next.exe");
        fs::write(
            &candidate,
            [fs::read(&gateway_installed).unwrap(), b"next".to_vec()].concat(),
        )
        .unwrap();
        let upgrade = |mut daemon: Vec<String>, version| {
            let signed = gateway.options(version, &candidate, false);
            daemon.extend([
                "--gateway-executable".into(),
                signed[1].clone(),
                "--gateway-release".into(),
                signed[3].clone(),
            ]);
            proof.install(&daemon)
        };
        // A program that is no installer cannot install itself, and neither program changes.
        let failed = upgrade(release.options(2, &system("whoami.exe"), true), 2);
        assert_eq!(
            rtk_crypto::sha256(&fs::read(&gateway_installed).unwrap()),
            old_gateway
        );
        let restored = fs::read(installed()).map(|bytes| rtk_crypto::sha256(&bytes));
        assert_eq!(
            restored.as_ref().ok(),
            Some(&previous),
            "{failed}, file: {restored:?}"
        );
        assert!(
            failed["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("ended before it was done"),
            "{failed}"
        );
        assert_eq!(proof.up(), principal);
        proof.earns_sc2();
        let next = proof.program("rtkd-next.exe");
        // Windows runs a program with something behind its end, which makes other bytes of it.
        fs::write(&next, [fs::read(&rtkd).unwrap(), b"next".to_vec()].concat()).unwrap();
        let options = release.options(3, &next, true);
        // The endpoint of the new version fails before it serves, and goes back by itself. The gateway
        // served with the new version and stays with it.
        let endpoint_runs = Service::Endpoint.program();
        let was = fs::read(&endpoint_runs).unwrap();
        let new = fs::read(&next).unwrap();
        let key = format!(
            r"HKLM:\SYSTEM\CurrentControlSet\Services\{}",
            Service::Endpoint.user()
        );
        let environment = |action: &str| {
            must(powershell().args([
                "-Command",
                &format!("$ErrorActionPreference = 'Stop'; {action}"),
            ]));
        };
        environment(&format!(
            "New-ItemProperty -Path '{key}' -Name Environment -PropertyType MultiString -Value 'RTK_FAILPOINTS=agents.open=error'"
        ));
        let failed = std::thread::scope(|scope| {
            scope.spawn(|| {
                for expected in [&new, &was] {
                    eventually("the endpoint's program", || {
                        let now = fs::read(&endpoint_runs).unwrap_or_default();
                        (now == *expected)
                            .then_some(())
                            .ok_or_else(|| "another one".to_owned())
                    });
                }
                environment(&format!(
                    "Remove-ItemProperty -Path '{key}' -Name Environment"
                ));
            });
            upgrade(options.clone(), 3)
        });
        assert!(
            failed["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("the new version is installed, but not for endpoint:"),
            "{failed}"
        );
        assert_eq!(fs::read(&endpoint_runs).unwrap(), was);
        assert_eq!(fs::read(Service::Gateway.program()).unwrap(), new);
        assert_eq!(proof.up(), principal);
        proof.earns_sc2();
        // A scanner or a backup may have a program open at that moment.
        let reader = fs::File::open(&endpoint_runs).unwrap();
        result(proof.install(&options));
        drop(reader);
        assert_eq!(fs::read(&endpoint_runs).unwrap(), new);
        assert_eq!(
            rtk_crypto::sha256(&fs::read(&gateway_installed).unwrap()),
            rtk_crypto::sha256(&fs::read(candidate).unwrap())
        );
        assert_eq!(fs::read(installed()).unwrap(), fs::read(&next).unwrap());
        assert_eq!(proof.up(), principal);
        proof.earns_sc2();
        proof.uses(&secret);
        proof.step(
        "an upgrade keeps the identity and the secret, and a service that does not come up with it goes back by itself",
    );
    };
    crate::installed_service::large_runtime(async move {
        crate::installed_gateway::journey(OPERATOR, OTHER, upgrades, fixture).await;
    });
    proof.step(crate::installed_gateway::PROOF);

    // ---- One service goes ----
    let before = pid(&custodian);
    result(proof.install(&["--remove".into(), "gateway".into()]));
    for path in [
        Service::Gateway.directory(),
        Service::Gateway.custody_root(),
        gateway_installed.clone(),
    ] {
        assert!(!path.exists(), "{} is left", path.display());
    }
    assert_eq!(pid(&custodian), before, "the endpoint's custodian ran on");
    assert_eq!(proof.up(), principal);
    proof.earns_sc2();
    proof.uses(&secret);
    proof.step("one service is removed with its accounts, keys and files while the others run on");

    // ---- Removal ----
    refused(
        &proof.rtk(OPERATOR, &["install", "--system", "--uninstall"]),
        "policy-denied",
    );
    // While another installer owns both files, removal must report the lock
    // before it even attempts to open the unreadable receipt.
    {
        let exclusive = |path| {
            fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(path)
                .unwrap()
        };
        let _lock = exclusive(data().join("installer").join("lock"));
        let _receipt = exclusive(data().join("install.json"));
        let busy = proof.install(&["--uninstall".into()]);
        assert_eq!(
            busy["reply"]["reason"], "another installer is running",
            "{busy}"
        );
    }
    result(proof.install(&["--uninstall".into()]));
    nothing_is_there();
    proof.step("removal leaves no service, key or file");
}
