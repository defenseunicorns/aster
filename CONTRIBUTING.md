# Contributing to Aster

Thank you for helping improve Aster.

Repository: [Aster](https://github.com/defenseunicorns/aster).

Open pull requests against `main`.

Follow the product requirements in [DESIGN.md](DESIGN.md) and read the
[documentation](docs/README.md) relevant to your change.

## Setup

On Linux, install `pkg-config` and the D-Bus development headers used by the
evaluation-only BlueZ adapter (`libdbus-1-dev` on Ubuntu/Debian).

Choose either setup below from the repository root. Both use the stable Rust
version pinned in [`rust-toolchain.toml`](rust-toolchain.toml).

### With mise

```sh
mise install
```

### With Nix and devenv

Install Nix and [devenv](https://devenv.sh/), then enter the development shell.

```sh
devenv shell
```

[`devenv.nix`](devenv.nix) supplies mise and the Rust toolchain, including
`rust-analyzer` and `rust-src`. The shell runs `mise install` on entry. Run the
same `mise run` commands below inside the shell.

Entering the shell also installs Git pre-commit hooks. When a commit includes
staged Rust files, the hooks use nightly Rust to run Clippy with all features
and format the workspace with the import rules in [`rustfmt.toml`](rustfmt.toml). If
rustfmt changes files, review and stage the intended edits before retrying
the commit.

## Testing

After changing code, run:

```sh
mise run check
```

The full check treats Clippy warnings as errors even though the pre-commit
hook allows warnings.

For local Go binding tests on macOS, see the
[Go binding test instructions](bindings/go/README.md#testing-on-macos).

Also run fuzz tests after changing parsers, framing, envelopes, fragmentation,
or their input limits:

```sh
mise run fuzz-smoke
```

## Reporting issues

Check existing issues before opening a new one. For bug reports, explain how
to reproduce the problem, what you expected, what happened, and the environment
you used. Discuss larger changes before starting work.

## Pull requests

Keep each pull request focused on one change. Explain the problem, describe
your solution, and summarize your testing. Link related issues and address
review feedback.

## Versioning and changelog

Follow the [release versioning policy](docs/release/versioning.md). Use
[Keep a Changelog](https://keepachangelog.com/en/2.0.0/) for changelog entries.

- Identify changes to public interfaces and any migration effects in the PR
  description.
- Record notable changes for Aster users under `Unreleased` in
  [CHANGELOG.md](CHANGELOG.md). Include any steps users need to take.
- Identify breaking changes in final release entries. For prereleases, describe
  the changes under the usual changelog categories without a breaking-change
  label.

## Other ways to contribute

You can also help by improving documentation, reproducing reported bugs,
suggesting clearer text, or helping other users get started.
