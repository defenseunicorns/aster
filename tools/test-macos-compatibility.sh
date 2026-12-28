#!/bin/sh
set -eu

if [ "$(uname -s)" != Darwin ]; then
    echo "macOS compatibility lane requires macOS" >&2
    exit 2
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

sh tools/with-test-resources.sh cargo test --locked --offline --workspace --all-features --no-run
sh tools/with-test-resources.sh cargo test --locked --offline --workspace --all-features platform_compat_
