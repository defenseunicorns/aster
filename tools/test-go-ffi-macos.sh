#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu

if [ "$(uname -s)" != Darwin ]; then
    echo "The Go FFI check requires macOS." >&2
    exit 2
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
target_dir="$root/target"

export CGO_ENABLED=1 GOTOOLCHAIN=local
git rev-parse HEAD
sw_vers
uname -m
rustc --version --verbose
go version
xcode-select -p
xcrun --show-sdk-version
xcrun clang --version
xcrun ld -version_details

# The workspace cgo flags and Go fixture both use target/debug.
cargo build --locked -p aster-ffi --lib --example prepare_binding_test_state \
    --target-dir "$target_dir"

test_dir=$(mktemp -d "${TMPDIR:-/tmp}/aster-go-ffi.XXXXXX")
trap 'rm -rf "$test_dir"' EXIT
test_binary="$test_dir/go-ffi.test"
dyld_log="$test_dir/dyld.log"

# Go's build cache does not track changes to C libraries.
go -C bindings/go test -a -c -tags aster_workspace -o "$test_binary" .
otool -L "$test_binary"
(
    cd bindings/go
    DYLD_PRINT_LIBRARIES=1 "$test_binary" -test.v
) 2>"$dyld_log" || {
    cat "$dyld_log" >&2
    exit 1
}

# Rust can embed the path to the copy in target/debug/deps as the install name.
if ! grep -F -e " $target_dir/debug/libaster_ffi.dylib" \
    -e " $target_dir/debug/deps/libaster_ffi.dylib" "$dyld_log"; then
    echo "The Go tests did not load the workspace FFI library." >&2
    cat "$dyld_log" >&2
    exit 1
fi
