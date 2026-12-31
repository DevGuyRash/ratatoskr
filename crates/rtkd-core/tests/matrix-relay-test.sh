#!/usr/bin/env bash
# PRD §22.3, §25 E3. Run through the repository's build lane from its root.
# Only this test build sees the fixture. Its target directory is never reused.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
tmp=$(mktemp -d "$root/target-matrix-test.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
record="$root/crates/rtk-custodian/src/adapter/platform/matrix-review.json"
sed -e 's/"reviewer": ""/"reviewer": "local stand-in test only"/' \
    -e 's/"date": ""/"date": "2000-01-01"/' \
    -e 's/"open_findings": \["Independent review pending"\]/"open_findings": []/' \
    "$record" > "$tmp/fixture.json"
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$tmp/build"
bwrap --die-with-parent --bind / / --ro-bind "$tmp/fixture.json" "$record" \
    cargo test --locked --offline --target-dir "$tmp/build" -p rtkd-core --features notify \
    --test bridge_platforms encrypted_matrix_two_devices -- --exact --ignored
