#!/bin/bash
# PRD §17.5. Makes the programs that put the services of a macOS system install into the App Sandbox,
# one for every account, for this Mac's processor. Run from the root of the workspace:
#
#   packaging/macos/sign-services.sh IDENTITY NEW-DIRECTORY
#
# IDENTITY is the Developer ID Application certificate. `-` signs for a test on this machine alone.
# An `rtkd` built with RTK_MACOS_SERVICES=NEW-DIRECTORY, or from a tree that has the directory as
# release/macos-services/aarch64 or x86_64, installs its services confined (docs/RELEASING.md).
set -euo pipefail
identity=${1:?name the signing identity, or - for a test on this Mac}
out=${2:?name a new directory}
mkdir -p "$(dirname "$out")"
mkdir "$out"
out=$(cd "$out" && pwd -P)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
timestamp=--timestamp
[ "$identity" != - ] || timestamp=--timestamp=none
# What is made here must not depend on starters made before.
RTK_MACOS_SERVICES='' cargo run --locked -p rtkd-core --example service-entitlements -- "$stage"
for entitlements in "$stage"/*.entitlements; do
    name=$(basename "$entitlements" .entitlements)
    # The sandbox names a program's container by the identifier in its information.
    rustc --edition 2024 -C opt-level=z -C lto=fat -C panic=abort -C strip=symbols \
        -C "link-arg=-Wl,-sectcreate,__TEXT,__info_plist,$stage/$name.info" \
        packaging/macos/start.rs -o "$out/$name"
    /usr/bin/codesign --force --options runtime "$timestamp" --sign "$identity" \
        --identifier "org.ratatoskr.$name" --entitlements "$entitlements" "$out/$name"
    /usr/bin/codesign --verify --strict --verbose "$out/$name"
done
