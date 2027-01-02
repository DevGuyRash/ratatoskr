# Where a service's standard error goes

For PRD §16.2 (d), logs are size-limited. The log itself (`rtk_env::log`) ends its segments by size and age in the service's own state. This note is about the other file: what a program says before that log is open, and why it ended.

| System | Where | Who limits it |
|---|---|---|
| Linux | the journal | `journald` |
| macOS | `/var/log/ratatoskr/LABEL.log`, by `StandardErrorPath` | the service, `rtkd_core::kept_small::watch` |
| FreeBSD | `/var/log/ratatoskr/NAME.log`, by `daemon -o` | `newsyslog`, by `/usr/local/etc/newsyslog.conf.d/ratatoskr*.conf` |
| Windows | `service.log` in the service's directory | the service, `rtkd_core::kept_small::add` |

- FreeBSD's `daemon(8)` closes and opens its output file again on `SIGHUP` when it was started with `-H`, "for interoperability with newsyslog(8)". `-P` holds the process ID of `daemon` itself, which is the one to signal. Its manual page for 15.0-RELEASE, read on 2026-12-30: <https://man.freebsd.org/cgi/man.cgi?query=daemon&sektion=8>.
- `newsyslog.conf(5)` takes a line of file, owner, mode, count, size in kilobytes, time, flags and the file with the process ID, and signals that process with `SIGHUP`. The system's own `newsyslog.conf` includes `/usr/local/etc/newsyslog.conf.d/[!.]*.conf`. Both of 15.0, read on 2026-12-30: <https://man.freebsd.org/cgi/man.cgi?query=newsyslog.conf&sektion=5>.
- launchd opens the file of `StandardErrorPath` once for each start and has no way to be told to open it again. A tool that renames the file would leave the service writing into the renamed one. That it opens the file for appending was not looked up. If it did not, the file would have a hole at its beginning after it was emptied, and be emptied again a minute later.

None of the three was run on its system yet.
