#!/bin/sh
# Keep capacity fixtures runnable without inheriting unbounded host parallelism.
set -eu
if [ "$#" -eq 0 ]; then
    echo "usage: with-test-resources.sh command [argument ...]" >&2
    exit 2
fi

# Several security fixtures create owner-only state and deliberately validate
# it. Match the CI shell instead of inheriting a collaborative login umask.
umask 077

# Cargo otherwise scales compilation and the Rust test harness to every host
# CPU. Large all-feature test binaries can exhaust memory and grow incremental
# artifacts by tens of GiB on high-core developer systems. Keep the established
# full-check defaults while allowing an explicit caller override.
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"
# The all-feature node test binary contains several deliberately complete
# end-to-end futures. Rust's platform-default 2-MiB test thread stack can
# overflow while constructing or dropping those futures even though the same
# cases pass in production worker threads. Keep one bounded shared test default
# rather than wrapping individual tests or relying on CI-runner defaults.
export RUST_MIN_STACK="${RUST_MIN_STACK:-8388608}"
default_test_threads=4
online_cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)
case "$online_cpus" in
    ''|*[!0-9]*) ;;
    *)
        if [ "$online_cpus" -gt 0 ] && [ "$online_cpus" -lt "$default_test_threads" ]; then
            default_test_threads=$online_cpus
        fi
        ;;
esac
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-$default_test_threads}"

# Leave room for parallel network fixtures. Change only this process's soft
# limit; never lower a larger existing limit or modify the hard limit.
minimum=4096
current=$(ulimit -S -n)
if [ "$current" != unlimited ] && [ "$current" -lt "$minimum" ]; then
    if ! ulimit -S -n "$minimum"; then
        echo "network tests require at least $minimum open files; soft=$current hard=$(ulimit -H -n)" >&2
        exit 1
    fi
fi

exec "$@"
