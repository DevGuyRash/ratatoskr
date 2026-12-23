//! `rtkd server`: an organization's server, for the person who runs it (PRD §4.1, §7.6, §17.5, §19).
use clap::{Args, Subcommand};
use rtk_types::Outcome;
use rtkd_core::{
    Error, Result,
    server::{Certificate, Layout, Setup},
};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum Step {
    /// Set up a broker, an organization with its identity authority, and the connection file other
    /// machines join with.
    Init(InitArgs),
    /// Run the broker and the operator's daemon in the foreground until interrupted.
    Run {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Write the connection file of the broker inside one person's own installation (`rtk up`),
    /// for another program on the same machine, such as a gateway. It works nowhere else.
    LocalConnection {
        /// The installation's state directory.
        #[arg(long)]
        state_dir: PathBuf,
        /// The file to write.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
pub struct InitArgs {
    /// A new directory for everything this server keeps. Back it up; it holds the organization's
    /// root key.
    #[arg(long)]
    dir: PathBuf,
    /// The organization's domain: its people and agents are `name@DOMAIN`.
    #[arg(long)]
    domain: String,
    /// The host name or IP address members reach the server at, with `:PORT` unless it is 443.
    #[arg(long)]
    address: String,
    /// Where the broker listens [default: every address, at the port of --address].
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// An address members use instead of what the host name resolves to. Needed for a private
    /// address; repeatable.
    #[arg(long = "member-address", value_name = "IP")]
    member_addresses: Vec<IpAddr>,
    /// Who runs the server. Every member can read this and the next two.
    #[arg(long)]
    operator: String,
    #[arg(long)]
    jurisdiction: String,
    /// Whose machines it runs on, such as a hosting provider.
    #[arg(long)]
    infrastructure: String,
    /// Your own certificate chain (PEM). Without it and without --acme the server gets an
    /// authority of its own, which the connection file carries.
    #[arg(long, requires = "tls_key", conflicts_with = "acme")]
    tls_cert: Option<PathBuf>,
    /// Its PKCS#8 key (PEM), readable by this account only.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// The authority (PEM) your certificate or ACME server chains to, when it is not a public one.
    #[arg(long)]
    tls_authority: Option<PathBuf>,
    /// Order and renew the certificate from this ACME directory.
    #[arg(long, value_name = "URL", requires = "accept_terms")]
    acme: Option<String>,
    /// You have read and accept the terms of the ACME certificate authority.
    #[arg(long, requires = "acme")]
    accept_terms: bool,
    /// Contact for the ACME account, such as `mailto:ops@example.org`; repeatable.
    #[arg(long, requires = "acme")]
    acme_contact: Vec<String>,
    /// Where the broker answers ACME challenges; public port 80 has to lead there.
    #[arg(long, requires = "acme", default_value = "0.0.0.0:80")]
    acme_listen: SocketAddr,
    /// The address of a private ACME server; repeatable.
    #[arg(long, value_name = "IP", requires = "acme")]
    acme_address: Vec<IpAddr>,
}

impl InitArgs {
    fn setup(self) -> Result<Setup> {
        let port = self
            .address
            .rsplit_once(':')
            .filter(|(host, _)| !host.contains(':') || host.ends_with(']'))
            .map(|(_, port)| {
                port.parse::<u16>()
                    .map_err(|_| Error::refused(Outcome::Malformed, "port of --address"))
            })
            .transpose()?
            .unwrap_or(443);
        let certificate = match (self.tls_cert, self.tls_key, self.acme) {
            (Some(chain), Some(key), _) => Certificate::Files {
                chain,
                key,
                authority: self.tls_authority,
            },
            (_, _, Some(directory)) => Certificate::Acme {
                directory,
                contacts: self.acme_contact,
                http_listen: self.acme_listen,
                authority: self.tls_authority,
                addresses: self.acme_address,
            },
            _ => Certificate::PrivateAuthority,
        };
        Ok(Setup {
            directory: self.dir,
            domain: self.domain,
            address: self.address,
            listen: self
                .listen
                .unwrap_or_else(|| SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))),
            addresses: self.member_addresses,
            certificate,
            operator: self.operator,
            jurisdiction: self.jurisdiction,
            infrastructure: self.infrastructure,
        })
    }
}

pub async fn run(step: Step) -> Result<()> {
    match step {
        Step::Init(args) => init(args.setup()?).await,
        Step::Run { dir } => serve(&dir).await,
        Step::LocalConnection { state_dir, out } => local_connection(&state_dir, &out),
    }
}

async fn init(setup: Setup) -> Result<()> {
    let layout = Layout::new(&setup.directory)?;
    let connection = rtkd_core::server::initialize(&setup).await?;
    let certificate = match setup.certificate {
        Certificate::PrivateAuthority => {
            "a certificate from an authority made for this server alone, valid for 397 days"
        }
        Certificate::Files { .. } => "your certificate, read from where it is at every start",
        Certificate::Acme { .. } => {
            "ACME: the broker orders its certificate when it first runs, which has not happened yet"
        }
    };
    println!(
        "The server for {domain} is set up in {dir}.\n\
         \n  Organization  {org}\n  Broker        {address}\n  Certificate   {certificate}\n  Connection    {connection}\n  Fingerprint   {fingerprint}\n\
         \nNot done: nothing runs yet, nobody is invited, and no independent witness watches the transparency log, so spaces here are sealed and never host-confidential. The retention practice in {config} says \"not declared by the operator\" until you declare it.\n\
         \nNext:\n\
         1. Start it: rtkd server run --dir {dir}\n\
         2. Give people {connection}. It is public. Tell them the fingerprint over another channel, such as a call: whoever replaces the file decides whom they trust.\n\
         3. Invite each agent: rtk --state-dir {operator} enroll --issue-ticket\n\
         4. Back up {dir}. It holds the root key of {domain}; losing it loses the organization.",
        domain = connection.domain().unwrap_or_default(),
        dir = setup.directory.display(),
        org = connection.broker.anchor.org,
        address = connection.broker.endpoint,
        connection = layout.connection().display(),
        fingerprint = connection
            .fingerprint()
            .map_err(|_| Error::refused(Outcome::Failed, "connection fingerprint"))?,
        config = layout.broker_configuration().display(),
        operator = layout.operator().display(),
    );
    Ok(())
}

fn local_connection(state: &Path, out: &Path) -> Result<()> {
    let connection = rtkd_core::server::local_connection(state)?;
    let unusable = |_| Error::refused(Outcome::Failed, "connection file");
    std::fs::write(out, connection.to_toml().map_err(unusable)?)?;
    println!(
        "Wrote {}, with the fingerprint {}.\nIt leads to {}, which only programs on this machine can reach, and only while this installation's daemon runs. For other machines set up a server: rtkd server init --help",
        out.display(),
        connection.fingerprint().map_err(unusable)?,
        connection.broker.endpoint,
    );
    Ok(())
}

/// Both processes live and die together, so one service entry is enough: if either ends, the other
/// is stopped and this returns an error for the service manager to restart them.
async fn serve(dir: &Path) -> Result<()> {
    use tokio::process::Command;
    let layout = Layout::new(dir)?;
    layout.require()?;
    let executable = std::env::current_exe()?;
    let mut broker = Command::new(&executable);
    broker
        .args(["broker", "--config"])
        .arg(layout.broker_configuration());
    #[cfg(target_os = "linux")]
    broker.args(["--parent-pid", &std::process::id().to_string()]);
    #[cfg(not(target_os = "linux"))]
    broker.arg("--parent-stdin");
    let mut broker = broker
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut daemon = Command::new(&executable)
        .args(["run", "--state-dir"])
        .arg(layout.operator())
        .args(["--token-stdin", "--share-token"])
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    {
        use tokio::io::AsyncWriteExt;
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut *seed);
        let mut input = daemon
            .stdin
            .take()
            .ok_or_else(|| Error::refused(Outcome::Failed, "daemon input"))?;
        input.write_all(&*seed).await?;
    }
    eprintln!(
        "The broker and the operator's daemon of {} are running. Stop both with Ctrl-C.",
        dir.display()
    );
    let ended = tokio::select! {
        signal = crate::shutdown_signal() => { signal?; None }
        status = broker.wait() => Some(("the broker", status?)),
        status = daemon.wait() => Some(("the operator's daemon", status?)),
    };
    // The daemon first: it finishes what it is sending while the broker still answers.
    for child in [&mut daemon, &mut broker] {
        stop(child).await;
    }
    match ended {
        None => Ok(()),
        Some((what, status)) => {
            eprintln!("{what} ended by itself ({status}); both are stopped");
            Err(Error::refused(Outcome::Failed, "server process ended"))
        }
    }
}

async fn stop(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(id) = child.id().and_then(|id| i32::try_from(id).ok()) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(id),
            nix::sys::signal::Signal::SIGTERM,
        );
        if tokio::time::timeout(std::time::Duration::from_secs(20), child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
}
