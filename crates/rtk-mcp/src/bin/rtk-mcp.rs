//! PRD §§4.8 and 17.2. Stdio, Streamable HTTP, SSE and WebSocket entry points.
#![forbid(unsafe_code)]

use clap::Parser;
use rtk_net::tls::TlsIdentity;
use std::{io, path::PathBuf};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "rtk-mcp",
    version,
    about = "Ratatoskr MCP adapter (stdio by default)"
)]
#[command(group = clap::ArgGroup::new("network").args(["http", "https"]))]
struct Options {
    /// Serve /mcp, /sse and /ws on loopback HTTP.
    #[arg(long)]
    http: bool,
    /// Serve HTTPS and WSS with TLS 1.3. Non-loopback requires issuer validation.
    #[arg(long, requires_all = ["tls_cert", "tls_key"])]
    https: bool,
    /// PEM certificate chain, leaf first.
    #[arg(long, requires = "https")]
    tls_cert: Option<PathBuf>,
    /// Private PKCS#8 PEM key file (owner only).
    #[arg(long, requires = "https")]
    tls_key: Option<PathBuf>,
    /// Listen address. Fixed bearer grants are loopback only.
    #[arg(long, default_value = "127.0.0.1:8765")]
    listen: std::net::SocketAddr,
    /// Exact MCP tool name authorized for this OAuth grant. Repeat for more tools.
    #[arg(long, requires = "network")]
    allow_tool: Vec<String>,
    /// Expiration of the prevalidated access token (Unix seconds).
    #[arg(long, env = "RTK_MCP_OAUTH_EXPIRES_AT", requires = "network")]
    oauth_expires_at: Option<u64>,
    /// HTTPS authorization server advertised in protected resource metadata.
    #[arg(long, requires_all = ["https", "oauth_introspection","oauth_resource","allow_tool"], conflicts_with="oauth_expires_at")]
    oauth_issuer: Option<String>,
    /// Fixed HTTPS introspection endpoint. Require active, iss, aud, exp and scope.
    /// For internal addresses use a literal IP and --oauth-ca.
    #[arg(long, requires = "oauth_issuer")]
    oauth_introspection: Option<url::Url>,
    /// Public HTTPS URL ending in /mcp, used as the required OAuth audience.
    #[arg(long, requires = "oauth_issuer")]
    oauth_resource: Option<url::Url>,
    /// DER root for a private introspection service at a literal IP address.
    #[arg(long, requires = "oauth_introspection")]
    oauth_ca: Option<PathBuf>,
    /// State directory used when this process starts an owned daemon.
    #[arg(long, env = "RTK_STATE_DIR")]
    state_dir: Option<PathBuf>,
    /// Act as this agent of the installation, added with `rtk up --agent NAME`.
    #[arg(long, env = "RTK_AGENT", value_name = "NAME")]
    agent: Option<String>,
    /// Use this account's running daemon, or start one, when no local API token is configured.
    #[arg(long)]
    start_daemon: bool,
}

async fn run(options: Options) -> io::Result<()> {
    let network = if options.http || options.https {
        let access = if let (Some(issuer), Some(resource), Some(endpoint)) = (
            options.oauth_issuer,
            options.oauth_resource,
            options.oauth_introspection,
        ) {
            let auth = Zeroizing::new(
                std::env::var("RTK_MCP_INTROSPECTION_AUTHORIZATION").map_err(|_| {
                    io::Error::other("RTK_MCP_INTROSPECTION_AUTHORIZATION is required")
                })?,
            );
            let ca = options
                .oauth_ca
                .map(std::fs::read)
                .transpose()?
                .into_iter()
                .collect::<Vec<_>>();
            rtk_mcp::Access::oauth(issuer, resource, endpoint, auth, options.allow_tool, &ca)?
        } else {
            if !options.listen.ip().is_loopback() {
                return Err(io::Error::other(
                    "non-loopback MCP requires HTTPS and OAuth introspection",
                ));
            }
            let mut value = Zeroizing::new(std::env::var("RTK_MCP_OAUTH_TOKEN").map_err(|_| {
                io::Error::other("RTK_MCP_OAUTH_TOKEN is required for local HTTP MCP")
            })?);
            if !value.starts_with("Bearer ") {
                value.insert_str(0, "Bearer ");
            }
            if rtk_cli::authorization_from_environment()
                .is_some_and(|local| local.eq_ignore_ascii_case(&value))
            {
                return Err(io::Error::other(
                    "MCP and local API credentials must be distinct",
                ));
            }
            rtk_mcp::Access::local(value, options.allow_tool, options.oauth_expires_at)?
        };
        let tls = match (&options.tls_cert, &options.tls_key) {
            (Some(cert), Some(key)) => Some(TlsIdentity::from_files(cert, key)?),
            (None, None) if !options.https => None,
            _ => return Err(io::Error::other("HTTPS requires a certificate and key")),
        };
        Some((
            tokio::net::TcpListener::bind(options.listen).await?,
            access,
            tls,
        ))
    } else {
        None
    };
    let server = rtk_mcp::configured_server(
        options.state_dir.as_deref(),
        options.agent.as_deref(),
        options.start_daemon,
    )
    .await
    .map_err(io::Error::other)?;
    let result = match network {
        Some((listener, access, tls)) => {
            rtk_mcp::Network::new(server.clone(), access)
                .serve(listener, tls)
                .await
        }
        None => rtk_mcp::run_stdio(server.clone()).await,
    };
    server.close().await;
    result
}

fn main() -> std::process::ExitCode {
    rtk_crypto::log::init(rtk_env::log::Program::Mcp, None);
    rtk_api::register_diagnostics();
    let code = rtk_env::on_main_stack(serve);
    rtk_env::log::exit(code == std::process::ExitCode::SUCCESS);
    code
}

fn serve() -> std::process::ExitCode {
    let options = match Options::try_parse() {
        Ok(options) => options,
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayVersion => {
            let _ = error.print();
            println!("{}", rtk_env::evidence_reference());
            return std::process::ExitCode::SUCCESS;
        }
        Err(error) => {
            rtk_env::log::exit(error.exit_code() == 0);
            error.exit()
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(rtk_env::STACK)
        .enable_all()
        .build()
        .expect("MCP runtime");
    let result = runtime.block_on(run(options));
    // Tokio stdin may be blocked on an OS read after the owned daemon is reaped.
    runtime.shutdown_timeout(std::time::Duration::from_millis(100));
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    /// clap checks a command's arguments only when it is used, and some exist on one platform only.
    #[test]
    fn every_command_names_arguments_that_exist_here() {
        super::Options::command().debug_assert();
    }
}
