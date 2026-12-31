#!/bin/bash
# PRD §17.5. Run from the workspace root on the Mac signing the release.
set -euo pipefail
identity=${1:?supply the Developer ID Application identity}
out=${2:?supply a new output directory}
mkdir "$out"
out=$(cd "$out" && pwd -P)
unset RTK_MACOS_SERVICES
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
sign() {
    /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" \
        --identifier "org.ratatoskr.$1" --entitlements "$2" "$3"
    /usr/bin/codesign --verify --strict --verbose "$3"
}
# The ordinary gateway and user daemon keep their own signatures.
cargo build --locked --release -p rtkd -p rtk-gateway
cp target/release/rtkd "$stage/rtkd-service"
cp target/release/rtk-gateway "$out/rtk-gateway"
sign rtkd-service packaging/macos/inherit.plist "$stage/rtkd-service"
sign rtk-gateway-service packaging/macos/inherit.plist "$out/rtk-gateway"
rustc --edition 2024 -C opt-level=s packaging/macos/start.rs -o "$stage/start"
cargo run --locked --release -p rtkd-core --example service-entitlements -- "$stage"
for plist in "$stage"/rtk-*.plist; do
    name=$(basename "$plist" .plist)
    cp "$stage/start" "$stage/$name"
    sign "$name" "$plist" "$stage/$name"
done
RTK_MACOS_SERVICES="$stage" cargo build --locked --release -p rtkd
cp target/release/rtkd "$out/rtkd"
/usr/bin/codesign --force --options runtime --timestamp --sign "$identity" \
    --identifier org.ratatoskr.rtkd "$out/rtkd"
/usr/bin/codesign --verify --strict --verbose "$out/rtkd"
