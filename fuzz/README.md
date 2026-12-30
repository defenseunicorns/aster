# Aster hostile-input fuzzing

This is an isolated test workspace. It is not a release dependency and does not
change the protocol or application API. The pinned nightly is used only because
`cargo-fuzz` requires unstable compiler instrumentation.

Run bounded smoke campaigns (mise installs the pinned nightly and cargo-fuzz
0.13.2 automatically for this task):

```sh
mise run fuzz-smoke
```

The task selects `nightly-2026-08-18` explicitly and runs targets from the
isolated `fuzz/` workspace. Linux and macOS run the same targets.
`fragment_decode` and `selected_frame_decode` require accepted input bytes to
equal their deterministic canonical encoding. The selected-frame target reaches the exact production
decoder through an opt-in, doc-hidden fuzz seam that is absent from normal
`aster-node` builds; each case exercises both the raw hostile input and one
structured candidate distributed across all 78 current mechanics-frame tags,
including the five semantic-v7 profile/plan/page codecs. The same target drives
the production-shared `ASTU\x01` preamble, frame-length, per-frame, and aggregate
uni-turn bound checks with arbitrary input and wraps every structured mechanics
candidate in one valid complete uni turn.
`selected_negentropy` drives both arbitrary hostile frames and valid stateful
exchanges while asserting the selected wrapper's byte, cardinality, and round
limits. These mechanics-only targets earn no mission semantics or security
credit.

`envelope_inspect` uses only the public `adapter-sdk` provisioning and
reference-envelope APIs. It tests arbitrary hostile bytes and structured
mutations of a freshly sealed valid envelope carrying exactly 4,096 causal
predecessors. Its retained `M` seed is a nonsecret mutation recipe; credentials
and generated envelope bytes are never written to the retained corpus.

Each smoke campaign runs 10,000 cases with a fixed seed and a 262,144-byte
maximum input. Retained corpora are copied to a temporary directory before each
campaign, so libFuzzer cannot mutate the checked-in seed corpus. Targets without
a retained corpus start from an empty temporary directory. The root release
workspace excludes this package, so neither libFuzzer nor its compiler
instrumentation enters shipped artifacts.

Release assurance should run longer campaigns on Linux and macOS, retain each
minimized crashing input and seed corpus, and record toolchain, target, command,
elapsed time, corpus hash, and result in the release test report.
