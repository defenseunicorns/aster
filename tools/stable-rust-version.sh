#!/bin/sh
# Copyright 2026 Defense Unicorns, Inc.
# SPDX-License-Identifier: Apache-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
awk -F '"' '
    $1 ~ /^[[:space:]]*channel[[:space:]]*=[[:space:]]*$/ {
        version = $2
        count++
    }
    END {
        if (count != 1 || version !~ /^[0-9]+\.[0-9]+\.[0-9]+$/) exit 1
        print version
    }
' "$root/rust-toolchain.toml" || {
    echo "Expected an exact stable Rust channel in rust-toolchain.toml." >&2
    exit 1
}
