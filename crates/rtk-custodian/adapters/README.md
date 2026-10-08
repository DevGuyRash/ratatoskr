# Bound-use adapter schemas

Each `*.toml` file here declares one bound-use adapter (§7.11, §22.8): its closed operation set, the
typed parameters of each operation, the credential placement, and for HTTP adapters the method, URL
template and typed response projection. `build.rs` generates the adapter's Rust types from the
schema at build time (an operation enum, one parameter struct per operation and one projection
struct per HTTP operation), so no request builder that takes a credential is untyped, and an
operation outside the schema is refused with `secret-use-denied: outside adapter`.

A schema names the cargo `feature` that compiles it. Fields:

- `id`, `domain`, `kind` (`http`, `crypto` or `decrypt`), `review` (`unreviewed` until an
  independent review is recorded, §22.3), `queue` (the E1 queue position, 0 outside it),
  `placement`, `reflection` (the reflection declaration), `leaks` (what leaks anyway).
- Per operation: `name`, `effect` (E1, E2 or E3), `class` (MRA-1 to MRA-4), `safe_idempotent`,
  `params` (`text` with `max` bytes and a `charset`, `integer` with `min`/`max`, `boolean`, or
  `enum` with `values`; `fixed = true` requires the creator's policy to pin the parameter to one
  value), optional `content` (`max` bytes of a document bound by its SHA-256 in the parameter
  `content_sha256`), and for HTTP operations `method`, `path` (typed `{param}` segments only),
  optional `body = "json"`, `projection` fields with their twin-gating `rule`, and an optional
  charged `predicate`.
