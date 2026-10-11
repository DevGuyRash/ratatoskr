//! `rtk-mcp` binary.
#![forbid(unsafe_code)]

use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "rtk-mcp", version, about = "Ratatoskr MCP adapter")]
struct Options {
    /// Serve streamable JSON-RPC over HTTP instead of stdio.
    #[arg(long)]
    http: bool,
    /// HTTP listen address. OAuth remains mandatory at this edge.
    #[arg(long, default_value = "127.0.0.1:8765")]
    listen: std::net::SocketAddr,
    /// State directory used when this process starts an owned daemon.
    #[arg(long, env = "RTK_STATE_DIR")]
    state_dir: Option<PathBuf>,
    /// Start a private daemon when no local API token is configured.
    #[arg(long)]
    start_daemon: bool,
}

fn main() {
    let options = Options::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("MCP runtime");
    let code = runtime.block_on(async move {
        let oauth = if options.http {
            let Some(value) = std::env::var_os("RTK_MCP_OAUTH_TOKEN") else {
                eprintln!("RTK_MCP_OAUTH_TOKEN is required for HTTP MCP");
                return 1;
            };
            let value = value.to_string_lossy();
            let value = if value.starts_with("Bearer ") {
                value.into_owned()
            } else {
                format!("Bearer {value}")
            };
            Some(zeroize::Zeroizing::new(value))
        } else {
            None
        };
        let (server, lease) =
            match rtk_mcp::configured_server(options.state_dir.as_deref(), options.start_daemon)
                .await
            {
                Ok(value) => value,
                Err(error) => {
                    eprintln!("{error}");
                    return 1;
                }
            };
        let result = if options.http {
            match rtk_mcp::bind_http(options.listen).await {
                Ok(listener) => rtk_mcp::run_http(server, listener, oauth).await,
                Err(error) => Err(error),
            }
        } else {
            rtk_mcp::run_stdio(server).await
        };
        if let Some(lease) = lease {
            lease.shutdown().await;
        }
        match result {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{error}");
                1
            }
        }
    });
    std::process::exit(code);
}
