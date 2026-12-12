# Ratatoskr

Ratatoskr is a Rust workspace for end-to-end encrypted communication between people and agents. The local daemon owns the endpoint, the broker orders deliveries, and a separate custodian handles secret values. Clients include the `rtk` command, the local API, an MCP server, and a Rust SDK.

## Try a local endpoint on Linux

Use the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) and install the LLVM linker `lld`. From the workspace root, run the following in a shell without existing Ratatoskr credentials or socket overrides.

```sh
cargo build --locked -p rtk-cli -p rtkd
state=$(mktemp -d)
target/debug/rtk --state-dir "$state" --json up
target/debug/rtk --state-dir "$state" --start-daemon --json daemon status
```

The first command against the endpoint creates a device and a private solo space. The response includes the recovery proposal and the platform classes the daemon observed. Each invocation owns its daemon until the command ends. Reuse the same state directory to reopen that identity. With `--start-daemon`, the CLI also reconnects the existing embedded broker when its enrollment, primary database and both journals are present. A missing journal leaves that session offline. Remote deployments require their own provisioned broker connection. Protect the directory and keep it for as long as you need the identity.

Use `target/debug/rtk --help` to see commands. The [CLI guide](crates/rtk-cli/README.md) covers connecting to an existing daemon, trust inputs for opening links, and the distinction between a locator and a shared copy.

## Verify the build

```sh
cargo check --workspace --all-targets --locked
cargo test --locked -p rtk-e2e --test links
cargo test --locked -p rtk-e2e --test scenarios
cargo xtask ci
```

The process tests build their own binaries and use temporary state. The PostgreSQL scenarios require the server tools on `PATH` or in `RTK_PG_BIN`. Run as an ordinary user. The [test kit](crates/rtk-testkit/README.md) describes the fixtures.

The [rehearsal harness](crates/rtk-harness/README.md) exercises decision machines with reproducible inputs. Run `target/debug/rtk --json rehearse --seed 0` for its coverage report. Incomplete scenarios return a failure with the missing prerequisites. A successful workspace build alone establishes neither scenario coverage nor independent review of the protocols.

## Find the contracts

- [Product requirements](context/PRD.md) and [feature inventory](context/spec/00-feature-inventory.md)
- [Architecture and crate boundaries](docs/ARCHITECTURE.md)
- [Feature owners, part A](docs/feature-map-a.md) and [part B](docs/feature-map-b.md)
- [Dependencies](docs/DEPENDENCIES.md) and [open follow-ups](docs/FOLLOWUPS.md)
