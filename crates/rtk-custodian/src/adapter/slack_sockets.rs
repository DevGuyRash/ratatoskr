//! The one address of a use that may stand for more than one host: Slack's socket. Slack names
//! that host anew in each answer of `apps.connections.open` and publishes no list, so a policy
//! cannot name it. The app-level token goes only to the pinned API origin; the host gets the
//! ticket Slack put into the address.

use rtk_secrets::policy::{Destination, ParameterRule, UseClause, UseForm};

use crate::{Error, Result};

/// The `gateway` of a Slack `receive` use that accepts whichever socket host Slack names.
pub const SLACK_SOCKETS: &str = "wss://*.slack.com";

/// Whether `clause` accepts every host directly below `slack.com` for its socket. A `*` that
/// stands anywhere else is refused: there the credential itself would go to the host.
fn wide(clause: &UseClause) -> Result<bool> {
    let starred = |rule: &ParameterRule| match rule {
        ParameterRule::Enumeration(values) => values.iter().any(|value| value.contains('*')),
        _ => false,
    };
    let to_any =
        matches!(&clause.destination, Destination::Origin { origin, .. } if origin.contains('*'));
    let gateway = clause.parameters.get("gateway").is_some_and(starred);
    if !to_any && !gateway {
        return Ok(false);
    }
    let only = |name: &str, wanted: &str| {
        matches!(clause.parameters.get(name), Some(ParameterRule::Enumeration(values))
            if values.len() == 1 && values.contains(wanted))
    };
    if !to_any
        && matches!(&clause.form, UseForm::Bound { adapter, operation, .. }
            if adapter == "bridge-platform" && operation == "receive")
        && only("platform", "slack")
        && only("gateway", SLACK_SOCKETS)
        && only("gateway_pin", &"0".repeat(64))
    {
        return Ok(true);
    }
    Err(Error::policy(
        "a use names each host exactly; only the socket of a Slack `receive` use may be \
         `wss://*.slack.com`, with a `gateway_pin` of 64 zeros",
    ))
}

/// Refuses a policy with a `*` in an address, except [`SLACK_SOCKETS`] where it belongs.
pub(crate) fn check(uses: &[UseClause]) -> Result<()> {
    uses.iter().try_for_each(|clause| wide(clause).map(|_| ()))
}

/// What the person confirming a use, and whoever looks at the secret afterwards, reads about it.
pub fn said_of(clause: &UseClause) -> Option<&'static str> {
    matches!(wide(clause), Ok(true)).then_some(
        "its socket may be at any host directly below slack.com, whichever Slack names each time; the token is not sent there, but what that host sends counts as coming from Slack",
    )
}

/// The same for a handle's labels, each with the name of its use.
pub(crate) fn labels(uses: &[UseClause]) -> impl Iterator<Item = String> + '_ {
    uses.iter()
        .filter_map(|clause| Some(format!("{}: {}", clause.name, said_of(clause)?)))
}

/// Whether `socket`, which Slack named, is a host directly below `slack.com` at the ordinary
/// port. [`rtk_net::Destination`] accepts no user part, capital letter, trailing dot or odd
/// spelling of an address.
#[cfg(feature = "adapter-platform")]
pub(super) fn named(socket: &rtk_net::Destination) -> bool {
    let wss = rtk_net::Protocol::Wss;
    socket.protocol() == wss
        && socket.port() == wss.default_port()
        && socket
            .host()
            .strip_suffix(".slack.com")
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}
