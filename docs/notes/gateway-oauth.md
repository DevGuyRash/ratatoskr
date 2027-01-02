# OAuth at the gateway

What an MCP connector expects of a server it signs in to, read on 31 December 2026, and what the gateway does.

- [MCP authorization, 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization): a server publishes protected resource metadata (RFC 9728) with at least one entry in `authorization_servers`. It names that document in `WWW-Authenticate` on a 401, or serves it at `/.well-known/oauth-protected-resource/mcp` or at the root. It should name the scopes there too. An invalid or expired token gets 401. One without the needed scope gets 403 with `error="insufficient_scope"`, `scope` and `resource_metadata`. A server takes only tokens issued for itself and passes none on.
- RFC 7662 is how the token is checked. Its `client_id` and `sub` are optional answers, so an issuer has to send at least `client_id` to be of use here.

The gateway serves the metadata at both places. It asks the issuer about every request, so a token withdrawn there ends here with the next one. The scopes are the names of the gateway's tools. The token itself is not a Ratatoskr credential: the operator's configuration names the delegate that a client is here, the gateway makes that delegate's capability itself (50 minutes, renewed 10 minutes before the end), and the token's scopes only take tools away. `rtk-net::introspection` holds the check for this and for `rtk-mcp`.
