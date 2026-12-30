//! Owner's local diagnostics (§§7.5, 17.5). Deliberately absent from the operation registry.
use clap::Parser;
use rtk_crypto::log::{self, Filter};
use std::io::{self, Write};

#[derive(Parser)]
#[command(
    name = "rtk logs",
    about = "Read this account's private diagnostics, oldest first"
)]
struct Options {
    /// A local story or protocol ID, including a header digest, seq:N or generation:N.
    #[arg(long)]
    id: Option<String>,
    /// Render one readable line per entry instead of JSON lines.
    #[arg(long)]
    human: bool,
    /// Minimum severity to show.
    #[arg(long, value_parser = log::LEVELS)]
    level: Option<String>,
    /// Unix seconds, inclusive.
    #[arg(long, default_value_t = 0)]
    since: u64,
    /// Include installed service accounts using existing OS permissions.
    #[arg(long)]
    system: bool,
}

pub fn show() -> io::Result<()> {
    if ["RTK_API_TOKEN", "RTK_API_SOCKET", "RTK_MCP_OAUTH_TOKEN"]
        .iter()
        .any(|key| std::env::var_os(key).is_some())
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let args = match Options::try_parse_from(std::env::args_os().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            error.print()?;
            return if error.exit_code() == 0 {
                Ok(())
            } else {
                Err(io::ErrorKind::InvalidInput.into())
            };
        }
    };
    let root = log::directory().ok_or(io::ErrorKind::NotFound)?;
    let mut rows = log::read(log::PRIVATE, &root, Filter::default())?;
    if args.system {
        use rtkd_core::{process::BridgePlatform, service::Service};
        for service in [Service::Endpoint, Service::Gateway]
            .into_iter()
            .chain(BridgePlatform::ALL.into_iter().map(Service::Bridge))
        {
            for state in [service.state(), service.custodian_state()] {
                let dir = state.join(".ratatoskr-logs");
                if dir.try_exists()? {
                    rows.extend(log::read(log::SERVICE_READER, &dir, Filter::default())?);
                }
            }
        }
    }
    log::select(
        &mut rows,
        Filter {
            id: args.id.as_deref(),
            level: args.level.as_deref(),
            since_us: args.since.saturating_mul(1_000_000),
        },
    );
    let mut output = io::stdout().lock();
    for row in rows {
        if args.human {
            writeln!(output, "{}", log::human(&row))?;
        } else {
            writeln!(output, "{row}")?;
        }
    }
    Ok(())
}
