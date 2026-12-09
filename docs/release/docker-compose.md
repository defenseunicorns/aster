# Docker Compose container delivery

This is the operator procedure for Aster's ordinary Docker Compose delivery.
It uses a dedicated, statically composed Compose credential provider. Debian
packages retain the statically composed systemd credential provider and schema
v1 behavior. Docker Swarm and Swarm secrets are excluded.

One invocation of the checked-in Compose model deploys exactly one Aster agent:
one explicit project name, one credential generation, one configuration, and
one user-owned state directory. It is not a scaling template. Do not use
`--scale`, replicas, or a shared project for multiple agents because that would
clone credential and durable-state ownership. A prior two-container local run
was a disposable verification spike, not supported deployment evidence.
Separate Aster deployments may be connected through site-designed networking
and explicit authenticated peer configuration, but that topology is outside
this bounded Compose delivery profile.

No Docker host profile is qualified by this increment. In particular,
rootless Docker, Docker Desktop, remote context deployments, user namespace
remapping, alternate filesystems, and mandatory-access-control combinations
are unqualified. The repository does not automatically reject or approve
those environments: operators must evaluate them before deployment.

## Custody boundary

Compose file-backed secrets are bind mounts. For these sources Compose `uid`,
`gid`, and `mode` controls are ignored, so the host files must already have the
required UID, GID, and exact mode `0400` or `0600`. Compose does not add
encryption at rest or inherit the Debian profile's systemd-managed host key.

Aster validates and consumes one immutable, generation-bound set of three
files. The operator or an external credential service owns encrypted
persistent storage, access protection, rotation, backup, recovery, retention,
rollback authorization, and destruction/cleanup of host copies, snapshots,
backups, swap, and media. Removing a generation is logical cleanup; it is not
a claim of physical erasure.

The supported Compose path requires one protected current-generation policy.
Preflight and agent startup check that policy before use. The site protects the
policy source and its history.

Run the shell blocks in one Bash session. Stop on the first failed command:

```sh
set -euo pipefail

stop_after_failed_switch() {
  if ! docker compose "$@" stop -t 40 aster-agent; then
    printf '%s\n' 'INCIDENT: the agent stop failed' >&2
    return 1
  fi
  local running_agent_ids
  if ! running_agent_ids="$(
    docker compose "$@" ps --status running -q aster-agent
  )"; then
    printf '%s\n' 'INCIDENT: the agent stop check failed' >&2
    return 1
  fi
  if test -n "$running_agent_ids"; then
    printf '%s\n' 'INCIDENT: the agent is still running' >&2
    return 1
  fi
}

activate_selected_generation() {
  if ! docker compose "$@" run --rm preflight; then
    return 1
  fi
  if ! docker compose "$@" up -d --force-recreate preflight aster-agent; then
    if ! stop_after_failed_switch "$@"; then
      return 1
    fi
    return 1
  fi
  if ! docker compose "$@" run --rm verify; then
    if ! stop_after_failed_switch "$@"; then
      return 1
    fi
    return 1
  fi
}
```

## Download and verify a release bundle

The normal deployment path does not build Aster locally. A release operator
manually starts the `Build: Compose images` workflow (`workflow_dispatch`) at
the reviewed source revision. Its two native jobs retain separate artifacts:

- `aster-compose-images-amd64-<40-hex-source-revision>` for Linux `amd64`;
- `aster-compose-images-arm64-<40-hex-source-revision>` for Linux `arm64`.

Select the host architecture explicitly. Do not use an artifact built for a
different architecture and do not use QEMU output as release evidence.

```sh
case "$(uname -m)" in
  x86_64) export ASTER_RELEASE_ARCH=amd64 ;;
  aarch64|arm64) export ASTER_RELEASE_ARCH=arm64 ;;
  *) printf 'unsupported release architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
export ASTER_SOURCE_REVISION='<reviewed-40-lowercase-hex>'
export ASTER_WORKFLOW_RUN='<successful-workflow-run-id>'
export ASTER_ARTIFACT_DIR="$(pwd -P)/aster-compose-images-$ASTER_RELEASE_ARCH-$ASTER_SOURCE_REVISION"
mkdir "$ASTER_ARTIFACT_DIR"
gh run download "$ASTER_WORKFLOW_RUN" \
  --repo defenseunicorns/aster \
  --name "aster-compose-images-$ASTER_RELEASE_ARCH-$ASTER_SOURCE_REVISION" \
  --dir "$ASTER_ARTIFACT_DIR"
cd "$ASTER_ARTIFACT_DIR"
sha256sum --check SHA256SUMS
test "$(jq -er '.source_revision' release-manifest.json)" = "$ASTER_SOURCE_REVISION"
test "$(jq -er '.architecture' release-manifest.json)" = "linux/$ASTER_RELEASE_ARCH"
```

For a disconnected deployment host, download on an approved connected staging
system, transfer the complete directory under site policy, and begin on the
deployment host with `sha256sum --check SHA256SUMS`. Checksum verification and
review of the source revision and architecture occur before either Docker
archive is imported. A checksum is not a signature or authorization decision.

The OCI archives retain provenance and static-inspection evidence. The
`.docker.tar` files are the Docker-loadable offline transport. Import both,
then compare Docker's immutable local image ID with the config and selected
manifest digests authenticated in `release-manifest.json`. Docker image-store
implementations may expose either digest as `.Id`:

```sh
docker image load --input "aster-compose-agent-$ASTER_RELEASE_ARCH.docker.tar"
docker image load --input "aster-compose-admin-$ASTER_RELEASE_ARCH.docker.tar"
agent_tag=$(jq -er '.images.agent.transport_tag' release-manifest.json)
admin_tag=$(jq -er '.images.admin.transport_tag' release-manifest.json)
agent_image_id=$(docker image inspect --format '{{.Id}}' "$agent_tag")
admin_image_id=$(docker image inspect --format '{{.Id}}' "$admin_tag")
agent_config_digest=$(jq -er '.images.agent.config_digest' release-manifest.json)
agent_manifest_digest=$(jq -er '.images.agent.manifest_digest' release-manifest.json)
admin_config_digest=$(jq -er '.images.admin.config_digest' release-manifest.json)
admin_manifest_digest=$(jq -er '.images.admin.manifest_digest' release-manifest.json)
case "$agent_image_id" in
  "$agent_config_digest"|"$agent_manifest_digest") ;;
  *) exit 1 ;;
esac
case "$admin_image_id" in
  "$admin_config_digest"|"$admin_manifest_digest") ;;
  *) exit 1 ;;
esac
export ASTER_AGENT_IMAGE_DIGEST="$agent_image_id"
export ASTER_ADMIN_IMAGE_DIGEST="$admin_image_id"
```

These `sha256:<64-lowercase-hex>` values are local image IDs, not mutable
transport tags. `compose.yaml` sets `pull_policy: never` on every service, so a
missing imported image fails locally rather than contacting a registry. Keep
these exports for generation administration, static validation, preflight,
activation, and verification below.

## Developer-only local image builds

Run from a clean committed checkout. The pinned Rust base image is declared in
each Dockerfile. Build secrets supply only the builder CA bundle; never pass
credentials as build arguments, environment variables, or image content.

```sh
docker build --pull=false --progress=plain \
  --secret id=aster_build_ca,src=/etc/ssl/certs/ca-certificates.crt \
  --file docker/compose-agent/Dockerfile.agent \
  --tag aster-compose-agent:local .
docker build --pull=false --progress=plain \
  --secret id=aster_build_ca,src=/etc/ssl/certs/ca-certificates.crt \
  --file docker/compose-agent/Dockerfile.admin \
  --tag aster-compose-admin:local .
```

Registry-based sites may publish or import the images through the site's
registry and record immutable references such as
`registry.example/aster-agent@sha256:<64-lowercase-hex>`. Do not deploy the
local tags above. Both registry digests and verified local image IDs are
immutable deployment inputs; mutable tags remain invalid. The manually
triggered `build-compose-images.yml` workflow is packaging automation, not
runtime qualification. It retains architecture-specific Docker-loadable
archives, digest-pinned OCI archives, and five binary-rooted CycloneDX SBOMs
grouped as the two-binary agent image set and three-binary administration image
set, which includes `asterctl`. Each
SBOM retains its binary component identity, carries the corresponding OCI
digest as an explicit property, passes schema and root/dependency license
checks, and is listed in the release manifest. The bundle also retains
`LICENSE`, notices, `compose.yaml`, the opt-in `compose.remote-mesh.yaml`, the
`agent.example.json` configuration template, their digests, architecture, source
revision, builder versions,
checksums, and build provenance. A repository-owned bounded static
inspector selects the requested Linux `amd64` or Linux `arm64` image manifest
instead of provenance attestations, checks the config and exact scratch
filesystem, and scans
decompressed content plus retained metadata for fixed credential canaries. It
authenticates the OCI layout wrapper's sole inner-index descriptor against the
Buildx `containerimage.digest`; the wrapper `index.json` hash is not substituted
for that digest. It does not run or create a container. Generated
evidence is not included until produced by a successful workflow run and
reviewed. Put plainly: generated evidence is not included until produced; this
document does not fabricate artifact digests or provenance.

## Prepare user-owned deployment paths

Use the invoking user's nonzero numeric identity. All persistent paths remain
owned by that user; this profile requires Docker and Compose access but no host
root or `sudo`; in short, no root is assumed and no sudo is required. Use the
same values for generation creation, preflight, validation, and runtime.

```sh
export ASTER_UID="$(id -u)" ASTER_GID="$(id -g)"
test "$ASTER_UID" -ne 0 && test "$ASTER_GID" -ne 0
export ASTER_DEPLOYMENT_ROOT="$(pwd -P)/aster-site-a"
export ASTER_GENERATION_PARENT="$ASTER_DEPLOYMENT_ROOT/credential-generations"
export ASTER_CONTROL_DIR="$ASTER_DEPLOYMENT_ROOT/control"
export ASTER_CREDENTIAL_POLICY_FILE="$ASTER_CONTROL_DIR/aster-credential-policy.json"
export ASTER_STATE_DIR="$ASTER_DEPLOYMENT_ROOT/state"
export ASTER_TRANSFER_DIR="$ASTER_DEPLOYMENT_ROOT/transfer"
export ASTER_TOKEN_INPUT="$ASTER_DEPLOYMENT_ROOT/input/client-token"
export ASTER_BUNDLE_INPUT="$ASTER_DEPLOYMENT_ROOT/input/mission.astpb03"
install -d -m 0700 "$ASTER_DEPLOYMENT_ROOT" "$ASTER_GENERATION_PARENT" \
  "$ASTER_CONTROL_DIR" \
  "$ASTER_STATE_DIR" "$ASTER_TRANSFER_DIR" "$ASTER_DEPLOYMENT_ROOT/input"
cleanup_failed_generation_inputs() {
  rm -f -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
}
trap cleanup_failed_generation_inputs EXIT
test ! -e "$ASTER_TOKEN_INPUT"
test ! -L "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
test ! -L "$ASTER_BUNDLE_INPUT"
```

Protect both inputs under site policy. The generation creator wraps the token
for the provider-aware agent, while Compose mounts the owner-only plaintext
`ASTER_TOKEN_INPUT` only into the one-shot `asterctl` service. Supply this input
as an absolute, singly linked, owner-matched regular file with mode `0400` or
`0600` and valid token contents. Confirm that both
inputs belong to the intended issuance and authorization transaction before
creation.

After the approved source writes both files, set and check their modes:

```sh
test -f "$ASTER_TOKEN_INPUT" && test -f "$ASTER_BUNDLE_INPUT"
chmod 0600 "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
```

## Create an immutable generation

Use the verified local admin image ID imported above, or a reviewed registry
digest for a registry-based site. Standard input carries the canonical
`ASTRPB03` bundle; no secret bytes are placed in argv or environment variables.

```sh
: "${ASTER_ADMIN_IMAGE_DIGEST:?set verified local image ID or registry digest}"
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$ASTER_UID:$ASTER_GID" \
  --mount "type=bind,src=$ASTER_GENERATION_PARENT,dst=/host/generations" \
  --mount "type=bind,src=$ASTER_TOKEN_INPUT,dst=/host/input/client-token,readonly" \
  --interactive "$ASTER_ADMIN_IMAGE_DIGEST" \
  /usr/local/bin/aster-compose-credential-admin create \
  --output-parent /host/generations \
  --token-file /host/input/client-token < "$ASTER_BUNDLE_INPUT"
```

The sole success line is
`CREATE disposition=created generation=<64-lowercase-hex>`. Select the matching
`generation-<hex>` directory, inspect its non-secret `manifest.json`, and
verify the directory and four files are owned by `$ASTER_UID:$ASTER_GID`.
Credential files must be exactly `0400` or `0600`, singly linked, and unchanged.
Remove both plaintext inputs after creation. Supply the token again only for a
bounded operator command group. Remove it when that group ends. On a creation
failure, clean up plaintext input before any retry. Stop if cleanup fails.

```sh
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_GENERATION_PARENT/generation-<64-hex>"
export ASTER_CREDENTIAL_GENERATION='<64-hex>'
chmod 0500 "$ASTER_CREDENTIAL_GENERATION_DIR"
find "$ASTER_CREDENTIAL_GENERATION_DIR" -maxdepth 1 -printf '%u:%g %m %f\n'
rm -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
trap - EXIT
```

The host-side `chmod` is idempotent and closes the directory if a desktop
bind-mount implementation did not preserve the creator container's final
`0500` mode. Stop if ownership or file modes do not match these requirements.

## Permit one generation

Review all authorization entries for the selected generation in the linked
site change record. Copy the reviewed result into these variables. Stop if a
remove entry exists, the latest decision is not `permit`, or retention ended:

```sh
export ASTER_AUTHORIZATION_GENERATION='<64-lowercase-hex>'
export ASTER_AUTHORIZATION_DECISION=permit
export ASTER_AUTHORIZATION_REMOVE_FOUND=false
export ASTER_AUTHORIZATION_RETENTION_END='<UTC time or none>'
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
if test "$ASTER_AUTHORIZATION_RETENTION_END" != none; then
  test "$(date -u -d "$ASTER_AUTHORIZATION_RETENTION_END" +%s)" \
    -ge "$(date -u +%s)"
fi
```

Record the approval and retention limit in the evidence. Then update the
current policy through one same-directory rename:

```sh
export ASTER_POLICY_TEMP="$(mktemp "$ASTER_CONTROL_DIR/.aster-credential-policy.XXXXXX")"
umask 077
printf '{"schema":"aster-compose-credential-policy/v1","generation":"%s"}\n' \
  "$ASTER_CREDENTIAL_GENERATION" > "$ASTER_POLICY_TEMP"
chmod 0400 "$ASTER_POLICY_TEMP"
sync -f "$ASTER_POLICY_TEMP"
mv -fT -- "$ASTER_POLICY_TEMP" "$ASTER_CREDENTIAL_POLICY_FILE"
sync -f "$ASTER_CONTROL_DIR"
test -f "$ASTER_CREDENTIAL_POLICY_FILE"
```

The site protects the host source and its change history. Compose mounts this
source read-only at `/run/secrets/aster-credential-policy`.

## Configure and validate without a daemon lifecycle test

Copy the packaged `agent.example.json` to a deployment-owned absolute path,
edit only documented schema v2 values, and select that exact file. Retain the
verified local image IDs imported above, or set reviewed registry digests for
a registry-based site, and choose a unique project name.

```sh
install -m 0644 agent.example.json "$ASTER_DEPLOYMENT_ROOT/agent.json"
export ASTER_AGENT_CONFIG_FILE="$ASTER_DEPLOYMENT_ROOT/agent.json"
sha256sum "$ASTER_AGENT_CONFIG_FILE"
export ASTER_AGENT_CONFIG_SHA256='<reviewed-64-lowercase-hex>'
: "${ASTER_AGENT_IMAGE_DIGEST:?set verified local image ID or registry digest}"
: "${ASTER_ADMIN_IMAGE_DIGEST:?set verified local image ID or registry digest}"
: "${COMPOSE_PROJECT_NAME:=aster-site-a}"
export COMPOSE_PROJECT_NAME
docker compose -f ./compose.yaml config --format json \
  > /tmp/aster-compose.rendered.json
```

Preflight and the agent hash the exact configuration bytes they parse and fail
closed if they differ from `ASTER_AGENT_CONFIG_SHA256`.
The render command is `docker compose config --format json`;
the explicit file option above selects the checked-in model. Confirm
that the rendered state mount binds the exact reviewed `ASTER_STATE_DIR` to
`/var/lib/aster`, the CLI transfer mount binds the exact reviewed
`ASTER_TRANSFER_DIR` to `/transfer`, and the rendered service and network names
carry the same project prefix. These remain project-qualified Compose resources. Reusing a
project name means intentionally addressing that existing deployment; it never
creates a second agent.

Inspect the render for the two image digests, numeric identity, the exact state
and transfer bind mounts, three sources below the selected generation, and the
fixed policy source. It must not
contain credential bytes, a Docker socket, host namespaces, extra capabilities,
or Swarm `deploy` configuration.

## Run preflight

Create and inspect `ASTER_STATE_DIR` and `ASTER_TRANSFER_DIR` as
absolute, non-symlinked directories owned by `ASTER_UID:ASTER_GID` with exact
mode `0700`. No service runs as container root and no service receives an added
capability.

```sh
docker compose -f ./compose.yaml run --rm preflight
```

The preflight has `network_mode: none`, no state mount, a read-only root
filesystem, the runtime UID/GID, and the same credential and policy mounts as
the agent. Do not proceed after any preflight failure.

## Activate and verify

```sh
if ! activate_selected_generation -f ./compose.yaml; then
  printf '%s\n' 'ERROR: activation failed' >&2
  exit 1
fi
```

For the operator status command, use the site mechanism to supply
`ASTER_TOKEN_INPUT` again. Then check and remove it:

```sh
test -f "$ASTER_TOKEN_INPUT"
test ! -L "$ASTER_TOKEN_INPUT"
case "$(stat -c '%u:%g %a %h' "$ASTER_TOKEN_INPUT")" in
  "$ASTER_UID:$ASTER_GID 400 1"|"$ASTER_UID:$ASTER_GID 600 1") ;;
  *) exit 1 ;;
esac
cleanup_operator_token() {
  rm -f -- "$ASTER_TOKEN_INPUT"
}
trap cleanup_operator_token EXIT
docker compose -f ./compose.yaml run --rm asterctl --json status
rm -- "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
trap - EXIT
```

The verify helper makes an authenticated status request and compares the
returned `credential_generation` with the selected manifest. `VERIFY
status=pass` confirms that comparison; it does not authorize rollback or
qualify the host. Never use plain `docker compose restart` for rotation because
restart does not apply changed Compose configuration.

If recreation starts and verification fails, stop the agent and verify the
stop. Record the failure. If the stop fails, treat the deployment as an
incident.

The `asterctl` service uses the same admin image, shares the agent network
namespace, and receives only the selected client token plus the operator-owned
transfer directory. Arguments after the service name replace its default
`status` command while retaining the fixed token-file entrypoint.
See the [operator runbook](../operator-guide.md#3-docker-compose-runbook) for
copyable Event, durable and finite-TTL Blob, and agent-replacement checks using
only these downloaded artifacts.

## Opt in to remote mesh traffic

The default Compose file publishes no host port. For a reviewed physical-peer
test, bind UDP 8183 only to the intended host IPv4 interface and add the shipped
override to all lifecycle commands:

```sh
export ASTER_MESH_BIND_ADDRESS='<reviewed-host-ipv4>'
export ASTER_MESH_PUBLISHED_PORT=8183
docker compose -f compose.yaml -f compose.remote-mesh.yaml config --format json
if ! activate_selected_generation \
  -f compose.yaml -f compose.remote-mesh.yaml; then
  printf '%s\n' 'ERROR: remote-mesh activation failed' >&2
  exit 1
fi
```

The bind address is required and the published port must be in `1..65535`.
Configure the other Aster node with the host address and published UDP port,
and permit that UDP port in applicable host firewall policy. The override does
not make ZeroTier or any other carrier trusted; Aster authentication remains
required.

## Rotate, roll back, and retain

Use the site mechanism to supply the approved new token and bundle. Install
cleanup before either write. Then repeat the immutable generation creation
block above:

```sh
cleanup_failed_generation_inputs() {
  rm -f -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
}
trap cleanup_failed_generation_inputs EXIT
test ! -e "$ASTER_TOKEN_INPUT"
test ! -L "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
test ! -L "$ASTER_BUNDLE_INPUT"
# The approved site mechanism writes both new inputs here.
test -f "$ASTER_TOKEN_INPUT"
test -f "$ASTER_BUNDLE_INPUT"
chmod 0600 "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
```

Select the new generation from its manifest:

```sh
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_GENERATION_PARENT/generation-<64-hex>"
export ASTER_CREDENTIAL_GENERATION="$(
  jq -er '.generation' "$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
)"
test "$(basename "$ASTER_CREDENTIAL_GENERATION_DIR")" = \
  "generation-$ASTER_CREDENTIAL_GENERATION"
```

Rerun static validation and render inspection. Stop the old agent and verify
the stop. Run the authorization checks and update the policy through the
approved site procedure. Then run preflight, recreate, and verify. Use
`activate_selected_generation -f ./compose.yaml` for that switch. The state
directory remains in place.

Retain the prior generation only for the site's rollback time limit. An
explicit rollback is allowed only when the authority confirms that the prior
generation is still authorized, unexpired, present, and intact. Stop the
current agent and verify the stop. Select the prior directory with the same
manifest commands, rerun the full authorization checks, change the current
policy through an approved site action, confirm the selected record, rerun
preflight, recreate, and verify.
Use the same `activate_selected_generation` command for rollback.
Never roll back a revoked, expired, destroyed, or otherwise unauthorized
generation; successful startup alone is not authorization.

After the reviewed window, stop using the old generation, remove it according
to site retention and cleanup policy, and separately handle backups, snapshots,
logs, and media under the site's destruction procedure. Never delete the state
directory as part of credential rotation.

## Backup, recovery, and incidents

Back up credential generations only into the site's encrypted persistent
storage. The storage needs access controls, audit, restore testing, and
retention for its classification. Stop the one agent, verify the stop, and
archive the exact credential generation:

```sh
: "${ASTER_BACKUP_WORK:=$ASTER_DEPLOYMENT_ROOT/backup-work/aster-site-a-20261008}"
export ASTER_BACKUP_WORK
install -d -m 0700 "$ASTER_BACKUP_WORK"
docker compose -f ./compose.yaml stop -t 40 aster-agent
ASTER_RUNNING_AGENT_IDS="$(
  docker compose -f ./compose.yaml ps --status running -q aster-agent
)"
test -z "$ASTER_RUNNING_AGENT_IDS"
umask 077
cleanup_plaintext_backup() {
  rm -f -- "$ASTER_BACKUP_WORK/credential-generation.tar" \
    "$ASTER_BACKUP_WORK/SHA256SUMS"
}
trap cleanup_plaintext_backup EXIT
test ! -e "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -L "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -e "$ASTER_BACKUP_WORK/SHA256SUMS"
test ! -L "$ASTER_BACKUP_WORK/SHA256SUMS"
tar --acls --xattrs -cpf "$ASTER_BACKUP_WORK/credential-generation.tar" \
  -C "$ASTER_GENERATION_PARENT" "$(basename "$ASTER_CREDENTIAL_GENERATION_DIR")"
(cd "$ASTER_BACKUP_WORK" && \
  sha256sum credential-generation.tar > SHA256SUMS)
```

Record the project name, image digests, configuration digest, selected
generation name, and `SHA256SUMS` with the backup. The archive is a logical
copy that contains credentials. Encryption and media custody remain site
responsibilities. The site mechanism must encrypt the archive before it
accepts the backup. It must then remove the plaintext work files. Keep the
agent stopped until encryption, decryption, hash, and plaintext-cleanup checks
pass. Then restart through the selected-site procedure and run live
verification. Keep the cleanup trap active until the site mechanism removes
the plaintext work files.

For a tested restore, first authorize the exact generation and stop the agent
through the site procedure. Verify approval, retention, and integrity. Reject
unsafe archive members, links, devices, extra files, and wrong file modes.
Decrypt the archive into `ASTER_BACKUP_WORK`. Check its hash. Then check its
exact member names and types before extraction:

```sh
export ASTER_RECOVERY_ARCHIVE="$ASTER_BACKUP_WORK/credential-generation.tar"
export ASTER_RECOVERY_CHECKSUMS="$ASTER_BACKUP_WORK/SHA256SUMS"
cleanup_plaintext_recovery_input() {
  rm -f -- "$ASTER_RECOVERY_ARCHIVE" "$ASTER_RECOVERY_CHECKSUMS"
}
trap cleanup_plaintext_recovery_input EXIT
export ASTER_CREDENTIAL_GENERATION='<authorized-64-hex>'
printf '%s\n' "$ASTER_CREDENTIAL_GENERATION" | \
  grep -Eq '^[0-9a-f]{64}$'
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
if test "$ASTER_AUTHORIZATION_RETENTION_END" != none; then
  test "$(date -u -d "$ASTER_AUTHORIZATION_RETENTION_END" +%s)" \
    -ge "$(date -u +%s)"
fi
ASTER_RUNNING_AGENT_IDS="$(
  docker compose -f ./compose.yaml ps --status running -q aster-agent
)"
test -z "$ASTER_RUNNING_AGENT_IDS"
export ASTER_PRIOR_GENERATION_PARENT="$ASTER_GENERATION_PARENT"
test -d "$ASTER_BACKUP_WORK"
test ! -L "$ASTER_BACKUP_WORK"
test "$(stat -c '%u:%g %a' "$ASTER_BACKUP_WORK")" = \
  "$ASTER_UID:$ASTER_GID 700"
ASTER_RECOVERY_QUARANTINE_CREATED=false
ASTER_RECOVERY_INSTALLED=false
cleanup_failed_recovery() {
  rm -f -- "$ASTER_RECOVERY_ARCHIVE" "$ASTER_RECOVERY_CHECKSUMS"
  if test "$ASTER_RECOVERY_INSTALLED" = true; then
    test ! -L "$ASTER_RECOVERY_GENERATION_DIR"
    chmod 0700 "$ASTER_RECOVERY_GENERATION_DIR"
    rm -f -- \
      "$ASTER_RECOVERY_GENERATION_DIR/aster-client-token" \
      "$ASTER_RECOVERY_GENERATION_DIR/aster-mission-activation" \
      "$ASTER_RECOVERY_GENERATION_DIR/aster-provisioning-bundle" \
      "$ASTER_RECOVERY_GENERATION_DIR/manifest.json"
    rmdir -- "$ASTER_RECOVERY_GENERATION_DIR"
  fi
  if test "$ASTER_RECOVERY_QUARANTINE_CREATED" = true; then
    test ! -L "$ASTER_RECOVERY_QUARANTINE_DIR"
    chmod -R u+rwX "$ASTER_RECOVERY_QUARANTINE_DIR"
    rm -f -- \
      "$ASTER_RECOVERY_QUARANTINE_DIR/members" \
      "$ASTER_RECOVERY_QUARANTINE_DIR/expected" \
      "$ASTER_RECOVERY_QUARANTINE_DIR/actual"
    if test -d "$ASTER_RECOVERY_QUARANTINE_DIR/$ASTER_RECOVERY_BASENAME"; then
      rm -f -- \
        "$ASTER_RECOVERY_QUARANTINE_DIR/$ASTER_RECOVERY_BASENAME/aster-client-token" \
        "$ASTER_RECOVERY_QUARANTINE_DIR/$ASTER_RECOVERY_BASENAME/aster-mission-activation" \
        "$ASTER_RECOVERY_QUARANTINE_DIR/$ASTER_RECOVERY_BASENAME/aster-provisioning-bundle" \
        "$ASTER_RECOVERY_QUARANTINE_DIR/$ASTER_RECOVERY_BASENAME/manifest.json"
      rmdir -- "$ASTER_RECOVERY_QUARANTINE_DIR/$ASTER_RECOVERY_BASENAME"
    fi
    rmdir -- "$ASTER_RECOVERY_QUARANTINE_DIR"
  fi
}
trap cleanup_failed_recovery EXIT
export ASTER_RECOVERY_BASENAME="generation-$ASTER_CREDENTIAL_GENERATION"
: "${ASTER_RECOVERY_PARENT:=$ASTER_GENERATION_PARENT}"
export ASTER_RECOVERY_PARENT
case "$ASTER_RECOVERY_PARENT" in
  "$ASTER_GENERATION_PARENT") ;;
  "${ASTER_APPROVED_RECOVERY_PARENT:-}")
    test -n "${ASTER_APPROVED_RECOVERY_PARENT:-}" ;;
  *) exit 1 ;;
esac
test -d "$ASTER_RECOVERY_PARENT"
test ! -L "$ASTER_RECOVERY_PARENT"
test "$(stat -c '%u:%g %a' "$ASTER_RECOVERY_PARENT")" = \
  "$ASTER_UID:$ASTER_GID 700"
export ASTER_RECOVERY_QUARANTINE_DIR="$ASTER_RECOVERY_PARENT/.recovery-$ASTER_CREDENTIAL_GENERATION"
test -f "$ASTER_RECOVERY_ARCHIVE"
test -f "$ASTER_RECOVERY_CHECKSUMS"
test ! -L "$ASTER_RECOVERY_ARCHIVE"
test ! -L "$ASTER_RECOVERY_CHECKSUMS"
for file in "$ASTER_RECOVERY_ARCHIVE" "$ASTER_RECOVERY_CHECKSUMS"; do
  test "$(stat -c '%u:%g %a %h' "$file")" = \
    "$ASTER_UID:$ASTER_GID 600 1"
done
(cd "$ASTER_BACKUP_WORK" && sha256sum --check SHA256SUMS)
test ! -e "$ASTER_RECOVERY_QUARANTINE_DIR"
install -d -m 0700 "$ASTER_RECOVERY_QUARANTINE_DIR"
ASTER_RECOVERY_QUARANTINE_CREATED=true
tar -tf "$ASTER_RECOVERY_ARCHIVE" \
  > "$ASTER_RECOVERY_QUARANTINE_DIR/members"
printf '%s\n' \
  "$ASTER_RECOVERY_BASENAME/" \
  "$ASTER_RECOVERY_BASENAME/aster-client-token" \
  "$ASTER_RECOVERY_BASENAME/aster-mission-activation" \
  "$ASTER_RECOVERY_BASENAME/aster-provisioning-bundle" \
  "$ASTER_RECOVERY_BASENAME/manifest.json" | sort \
  > "$ASTER_RECOVERY_QUARANTINE_DIR/expected"
sort "$ASTER_RECOVERY_QUARANTINE_DIR/members" \
  > "$ASTER_RECOVERY_QUARANTINE_DIR/actual"
cmp "$ASTER_RECOVERY_QUARANTINE_DIR/expected" \
  "$ASTER_RECOVERY_QUARANTINE_DIR/actual"
tar -tvf "$ASTER_RECOVERY_ARCHIVE" | \
  awk 'substr($1, 1, 1) != "d" && substr($1, 1, 1) != "-" { exit 1 }'
tar --extract --file "$ASTER_RECOVERY_ARCHIVE" \
  --directory "$ASTER_RECOVERY_QUARANTINE_DIR" \
  --no-same-owner --same-permissions --delay-directory-restore
export ASTER_RECOVERY_CHECKED_DIR="$ASTER_RECOVERY_QUARANTINE_DIR/$ASTER_RECOVERY_BASENAME"
test "$(jq -er '.generation' "$ASTER_RECOVERY_CHECKED_DIR/manifest.json")" \
  = "$ASTER_CREDENTIAL_GENERATION"
test "$(stat -c '%u:%g %a' "$ASTER_RECOVERY_CHECKED_DIR")" \
  = "$ASTER_UID:$ASTER_GID 500"
for name in aster-client-token aster-mission-activation \
  aster-provisioning-bundle manifest.json; do
  test "$(stat -c '%u:%g %a' "$ASTER_RECOVERY_CHECKED_DIR/$name")" \
    = "$ASTER_UID:$ASTER_GID 400"
done
export ASTER_RECOVERY_GENERATION_DIR="$ASTER_RECOVERY_PARENT/$ASTER_RECOVERY_BASENAME"
test ! -e "$ASTER_RECOVERY_GENERATION_DIR"
chmod 0700 "$ASTER_RECOVERY_CHECKED_DIR"
mv -T -- "$ASTER_RECOVERY_CHECKED_DIR" "$ASTER_RECOVERY_GENERATION_DIR"
ASTER_RECOVERY_INSTALLED=true
chmod 0500 "$ASTER_RECOVERY_GENERATION_DIR"
test "$(stat -c '%u:%g %a' "$ASTER_RECOVERY_GENERATION_DIR")" \
  = "$ASTER_UID:$ASTER_GID 500"
rm -- "$ASTER_RECOVERY_QUARANTINE_DIR/members" \
  "$ASTER_RECOVERY_QUARANTINE_DIR/expected" \
  "$ASTER_RECOVERY_QUARANTINE_DIR/actual"
rmdir -- "$ASTER_RECOVERY_QUARANTINE_DIR"
ASTER_RECOVERY_QUARANTINE_CREATED=false
rm -f -- "$ASTER_RECOVERY_ARCHIVE" "$ASTER_RECOVERY_CHECKSUMS"
test ! -e "$ASTER_RECOVERY_ARCHIVE"
test ! -e "$ASTER_RECOVERY_CHECKSUMS"
trap - EXIT
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_RECOVERY_GENERATION_DIR"
export ASTER_GENERATION_PARENT="$ASTER_RECOVERY_PARENT"
```

Select the new directory only after these checks. Do not replace or merge an
existing directory. Update the policy through the approved site procedure.
Run `activate_selected_generation -f ./compose.yaml`. Keep the old generation
until the checked
generation passes preflight and live verification. Never merge files from
generations. Keep the state directory in its original path.

Remove the held prior generation only after live verification and the site
recovery policy permits its cleanup. If recovery fails before install, remove
the recovery work directory and keep the original generation. If recovery fails after
the recovery directory is selected or the policy changes, keep the agent
stopped and preserve both generations under the incident retention rule. Stop
further use if cleanup fails.

This credential procedure does not back up or recover Aster application
state. The Blob store binds its owner record to the exact database path and
backing. A copied database can fail closed after restore. Do not claim
copied-state recovery until Aster supplies and tests a supported mechanism.

For suspected credential disclosure, stop the affected service if policy
requires it, preserve approved forensic evidence without copying secrets into
tickets or logs, revoke the generation through the external authority, issue a
fresh generation, recreate, and verify. Do not use rollback to a revoked
generation. For partial `.staging-` directories, keep them inactive and remove
them only under the site's incident and cleanup procedure.

## Stop, cleanup, and logical destruction

`docker compose down` removes this project's containers and default network but
preserves `ASTER_STATE_DIR`; use it for ordinary service cleanup. Final
decommissioning is a separate authorized action.

After the authority confirms that rollback and recovery are no longer allowed,
stop the agent and verify the stop. If the stop fails, do not remove permission,
clean up, or claim destruction. Then remove the current policy record, sync the
directory, and check that the policy path is absent. Run preflight. Record
either the Aster
`credential policy is unavailable` error or the Compose missing-source error. A
different failure does not prove permission removal. A non-current generation
is already not permitted. Inspect the exact selected generation path and remove
only that directory. Then remove the project. Inspect the exact state path
before state cleanup:

```sh
stop_after_failed_switch -f ./compose.yaml
test -f "$ASTER_CREDENTIAL_POLICY_FILE"
test ! -L "$ASTER_CREDENTIAL_POLICY_FILE"
test "$(stat -c '%u:%g %a %h' "$ASTER_CREDENTIAL_POLICY_FILE")" = \
  "$ASTER_UID:$ASTER_GID 400 1"
chmod 0600 "$ASTER_CREDENTIAL_POLICY_FILE"
rm -- "$ASTER_CREDENTIAL_POLICY_FILE"
sync -f "$ASTER_CONTROL_DIR"
test ! -e "$ASTER_CREDENTIAL_POLICY_FILE"
export ASTER_POLICY_REJECT_OUTPUT="$(mktemp "$ASTER_CONTROL_DIR/.policy-reject.XXXXXX")"
if docker compose -f ./compose.yaml run --rm preflight \
  > "$ASTER_POLICY_REJECT_OUTPUT" 2>&1; then
  rm -- "$ASTER_POLICY_REJECT_OUTPUT"
  exit 1
fi
if grep -Fq 'credential policy is unavailable' "$ASTER_POLICY_REJECT_OUTPUT"; then
  :
elif grep -Fq "$ASTER_CREDENTIAL_POLICY_FILE" "$ASTER_POLICY_REJECT_OUTPUT" && \
  grep -Eqi 'does not exist|not found|no such file' "$ASTER_POLICY_REJECT_OUTPUT"; then
  :
else
  sed -n '1,20p' "$ASTER_POLICY_REJECT_OUTPUT" >&2
  rm -- "$ASTER_POLICY_REJECT_OUTPUT"
  exit 1
fi
rm -- "$ASTER_POLICY_REJECT_OUTPUT"
test ! -e "$ASTER_CREDENTIAL_POLICY_FILE"
test "$ASTER_CREDENTIAL_GENERATION_DIR" = \
  "$ASTER_GENERATION_PARENT/generation-$ASTER_CREDENTIAL_GENERATION"
test -d "$ASTER_CREDENTIAL_GENERATION_DIR"
test ! -L "$ASTER_CREDENTIAL_GENERATION_DIR"
test "$(stat -c '%u:%g %a' "$ASTER_CREDENTIAL_GENERATION_DIR")" = \
  "$ASTER_UID:$ASTER_GID 500"
find "$ASTER_CREDENTIAL_GENERATION_DIR" -maxdepth 1 -printf '%u:%g %m %f\n'
chmod 0700 "$ASTER_CREDENTIAL_GENERATION_DIR"
rm -f -- \
  "$ASTER_CREDENTIAL_GENERATION_DIR/aster-client-token" \
  "$ASTER_CREDENTIAL_GENERATION_DIR/aster-mission-activation" \
  "$ASTER_CREDENTIAL_GENERATION_DIR/aster-provisioning-bundle" \
  "$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
rmdir -- "$ASTER_CREDENTIAL_GENERATION_DIR"
docker compose -f ./compose.yaml down
test "$ASTER_STATE_DIR" = "$ASTER_DEPLOYMENT_ROOT/state"
test -d "$ASTER_STATE_DIR"
test ! -L "$ASTER_STATE_DIR"
find "$ASTER_STATE_DIR" -maxdepth 1 -printf '%u:%g %m %f\n'
rm --one-file-system -r -- "$ASTER_STATE_DIR"
rm -f -- "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
```

Repeat only for explicitly authorized retained generations. These commands do
not erase encrypted backups, snapshots, logs, swap, storage-controller copies,
or physical media; those remain under the site's destruction procedure.
