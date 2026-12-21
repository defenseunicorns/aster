# Release versioning policy

## Project version

The [Cargo workspace version](../../Cargo.toml) is the canonical project
version. All Aster workspace crates inherit it, including the libraries,
`aster-agent`, `asterctl`, and `asteradm`.

- **Debian** uses the Debian representation of the project version and a
  separate packaging revision. Record the package version in
  [debian/changelog](../../debian/changelog). A packaging-only change advances
  the Debian revision independently.
- **Compose** identifies the images for a release by source revision and image
  digests in the [release manifest](docker-compose.md#download-and-verify-a-release-bundle).
- **UDS agent images** use the Cargo workspace version as the registry tag.
  The [publish workflow](kubernetes-image.md#publish-from-github-actions) records
  the image digest and source revision.

## Version changes

Follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). During
`0.x`, a breaking change to a public interface advances the minor version.
For example, `0.4.2` becomes `0.5.0`. From `1.0.0` onward, a breaking
change to a public interface advances the major version. Compatible features
and deprecations advance the minor version. Compatible fixes advance the
patch version. The largest change determines the release bump.

Update the project version and its lockstep packages during release
preparation.

Wire framing, negotiated protocol versions, API and ABI versions, and storage
schemas change when their own contracts require it. See
[protocol versioning](../protocol.md#17-versioning-and-extensions) and the
[compatibility and deprecation policy](../deprecation-policy.md) for those
rules and support commitments.

## Compatibility mapping

Add a **Compatibility and upgrade** matrix under each released version in
[CHANGELOG.md](../../CHANGELOG.md). The heading gives the project version.
Record what the release supports and link to the applicable specifications,
procedures, or artifact records.

| Surface | What to record |
| --- | --- |
| Rust API and C ABI | Compatible library or client versions, the C ABI version, and any required caller changes |
| RPC and CLI | Compatible clients and any required changes to commands or scripts |
| Configuration | Accepted formats and any required edits |
| Peer interoperability | Supported wire and negotiated protocol versions, and what mixed-version peers can do together |
| Storage | Accepted schemas and [migration and rollback details](#migration) |
| Distribution | Corresponding Debian package version and Compose release manifest, where applicable |

### Example for `0.1.0-alpha.1`

This example uses the source revision and arm64 CI package from the
[two-Pi package lab](../quickstart/two-raspberry-pi-ci-package-lab.md#1-get-the-exact-ci-package).
`Unverified` marks rows where that record gives no compatibility result.

| Item | Recorded value | Basis or scope |
| --- | --- | --- |
| Rust workspace version | `0.1.0-alpha.1` | Cargo manifest at source revision `71669176` |
| C ABI version | `1` | ABI declared in that source revision |
| RPC client compatibility | Unverified | The lab used a disposable Event client |
| CLI compatibility | Unverified | The lab used the CLI supplied by the same package |
| Agent configuration schema | `1` | Configuration accepted by both packaged agents |
| Replication wire version | `1` | Wire version declared in that source revision |
| Negotiated semantic versions | `1`–`6` | Versions offered by that source revision |
| Peer interoperability | Two-way Event delivery | Both peers ran the same arm64 build |
| Debian package version | `0.1.0~alpha.1-1` | arm64 CI run `35210078468` |
| Compose artifact | Unverified | The lab used Debian packages |
| Storage schema compatibility | Unverified | The lab started with clean systems |
| Upgrade from an earlier release | Unverified | The lab used fresh installs |
| Rollback | Unverified | The lab exercised reboot with the same build |

## Migration

Record the release and schema versions that can upgrade to this release and
any required migration. State whether rollback works in place, requires
restoring a backup, or is unsupported. Link to the procedure when operators
need to take action.
