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
: "${ASTER_COMPOSE_FILE:=./compose.yaml}"
: "${ASTER_REMOTE_MESH_FILE:=./compose.remote-mesh.yaml}"
export ASTER_COMPOSE_FILE ASTER_REMOTE_MESH_FILE
ASTER_ACTIVE_COMPOSE_FILES=(-f "$ASTER_COMPOSE_FILE")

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
ASTER_RUN_JSON="$(gh run view "$ASTER_WORKFLOW_RUN" \
  --repo defenseunicorns/aster \
  --json conclusion,headSha,workflowName)"
test "$(jq -er '.conclusion' <<<"$ASTER_RUN_JSON")" = success
test "$(jq -er '.headSha' <<<"$ASTER_RUN_JSON")" = "$ASTER_SOURCE_REVISION"
test "$(jq -er '.workflowName' <<<"$ASTER_RUN_JSON")" = \
  'Build: Compose images'
mkdir "$ASTER_ARTIFACT_DIR"
gh run download "$ASTER_WORKFLOW_RUN" \
  --repo defenseunicorns/aster \
  --name "aster-compose-images-$ASTER_RELEASE_ARCH-$ASTER_SOURCE_REVISION" \
  --dir "$ASTER_ARTIFACT_DIR"
cd "$ASTER_ARTIFACT_DIR"
test -z "$(find . -mindepth 1 -maxdepth 1 ! -type f -print -quit)"
test "$(find . -mindepth 1 -maxdepth 1 -type f -printf '%P\n' | \
  LC_ALL=C sort)" = \
  "$(awk '{sub(/^\.\//, "", $2); print $2} END {print "SHA256SUMS"}' \
    SHA256SUMS | LC_ALL=C sort)"
sha256sum --check --strict SHA256SUMS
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
archives, digest-pinned OCI archives, and binary-rooted CycloneDX SBOMs for the
normal agent, BTLE agent, and administration images. The administration image
includes `asterctl`. Each
SBOM retains its binary component identity, carries the corresponding OCI
digest as an explicit property, passes schema and root/dependency license
checks, and is listed in the release manifest. The bundle also retains
`LICENSE`, notices, `compose.yaml`, the opt-in remote-mesh and BTLE files, the
BTLE host-policy files, the `agent.example.json` configuration template, their
digests, architecture, source revision, builder versions,
checksums, and build provenance. A repository-owned bounded static
inspector selects the requested Linux `amd64` or Linux `arm64` image manifest
instead of provenance attestations, checks the config and exact scratch
filesystem, and scans
decompressed content plus retained metadata for fixed credential canaries. It
authenticates the OCI layout wrapper's sole inner-index descriptor against the
Buildx `containerimage.digest`; the wrapper `index.json` hash is not substituted
for that digest. It does not run or create a container. Generated
evidence is not included until produced by a successful workflow run and
reviewed.

Use the [Docker Compose BTLE procedure](docker-compose-btle.md) only for the
opt-in BTLE evaluation.

## Prepare user-owned deployment paths

Use the invoking user's nonzero numeric identity. All persistent paths remain
owned by that user; this profile requires Docker and Compose access but no host
root or `sudo`. Use the same values for generation creation, preflight,
validation, and runtime.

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
for directory in "$ASTER_DEPLOYMENT_ROOT" "$ASTER_GENERATION_PARENT" \
  "$ASTER_CONTROL_DIR" "$ASTER_STATE_DIR" "$ASTER_TRANSFER_DIR" \
  "$ASTER_DEPLOYMENT_ROOT/input"; do
  test "$directory" = "$(realpath -e -- "$directory")"
  test -d "$directory"
  test ! -L "$directory"
  test "$(stat -c '%u:%g %a' "$directory")" = "$ASTER_UID:$ASTER_GID 700"
done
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
for input in "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"; do
  test -f "$input"
  test ! -L "$input"
  test "$(stat -c '%u:%g %h' "$input")" = "$ASTER_UID:$ASTER_GID 1"
  chmod 0600 "$input"
  test "$(stat -c '%a' "$input")" = 600
done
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
export ASTER_CREDENTIAL_GENERATION="$(
  jq -er '.generation' "$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
)"
test "$ASTER_CREDENTIAL_GENERATION_DIR" = \
  "$ASTER_GENERATION_PARENT/generation-$ASTER_CREDENTIAL_GENERATION"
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

Use this approval procedure before each activation, rotation, recovery,
rollback, or removal:

1. Acquire the exclusive lifecycle change lock in the protected site change
   system.
2. The operator reads the full history for the generation. Reject the action if
   any final removal exists.
3. The lifecycle authority records the action, generation, decision, retention
   end, authority, and source revision in the protected site change system.
4. The operator reads the history again. Require the latest decision to permit
   the exact action and generation. For use, require current retention. For
   removal, require the retention end to have passed.
5. Read back and retain that result with the lifecycle evidence. Hold the lock
   through the policy update and verified switch, or through final cleanup.

For removal, the retained result must state that removal is final. Any later
activation, recovery, or rollback of that generation is rejected.
A retry of that same removal uses its retained result under the same lock. It
does not record a new action.

Operator-entered shell values are not approval. Stop if the site mechanism
rejects the action or cannot complete its checks.

After approval for activation, rotation, recovery, or rollback, update the
current policy through one same-directory rename. Removal approval does not
permit the target generation. Go to **Stop, clean up, and remove** instead.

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
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" config --format json \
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

## Activate and verify

Create and inspect `ASTER_STATE_DIR` and `ASTER_TRANSFER_DIR` as
absolute, non-symlinked directories owned by `ASTER_UID:ASTER_GID` with exact
mode `0700`. No service runs as container root and no service receives an added
capability.

Activation runs preflight before it starts the agent. Preflight has
`network_mode: none`, no state mount, a read-only root
filesystem, the runtime UID/GID, and the same credential and policy mounts as
the agent. Do not proceed after any preflight failure.

```sh
if ! activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"; then
  printf '%s\n' 'ERROR: activation failed' >&2
  exit 1
fi
```

The verify helper makes an authenticated status request and compares the
returned `credential_generation` with the selected manifest. `VERIFY
status=pass` confirms that comparison. It does not authorize rollback or
qualify the host. Do not use `docker compose restart` for rotation. Restart
does not apply changed Compose configuration.

If recreation starts and verification fails, stop the agent and verify the
stop. Record the failure. If the stop fails, treat the deployment as an
incident.

## Run bounded operator commands

Use the site mechanism to supply `ASTER_TOKEN_INPUT` for one command group.
Start the group with these checks:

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
```

Run approved `asterctl` commands. For example:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" \
  run --rm asterctl --json status
```

Then close the group:

```sh
rm -- "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
trap - EXIT
```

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
ASTER_ACTIVE_COMPOSE_FILES=(
  -f "$ASTER_COMPOSE_FILE"
  -f "$ASTER_REMOTE_MESH_FILE"
)
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" config --format json
if ! activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"; then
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

Use this sequence for rotation:

1. Create a new immutable generation.
2. Get site approval for the exact `rotate` action and new generation.
3. Set a retention limit for the old generation.
4. Stop the agent and verify that it stopped.
5. Select the new directory and update the current policy.
6. Run preflight, recreate the container, and verify the live generation.
7. Keep the old generation until the new generation passes all checks.

Call `activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"` for the
switch. Do not use `docker compose restart`. It does not apply changed Compose
configuration.

For rollback, get approval for the exact `roll back` action and prior
generation. The authority must confirm that the generation is present, intact,
not expired, and not finally removed. Stop the agent, select the prior
directory, update the policy, and run the same switch. Reject an expired,
removed, damaged, or unapproved generation.

After the retention limit, remove an old generation only through the removal
procedure below. Do not remove the state directory during credential rotation.

## Back up and recover

The site backup mechanism must provide encrypted storage, access control,
retention, audit records, and restore tests. A backup contains one complete
credential generation. It does not contain Aster application state.

Use this backup procedure:

1. Stop the agent and verify that it stopped.
2. Check the selected directory, manifest, ownership, modes, and file list.
3. Copy that directory to a private temporary area.
4. Record the generation, project, image digests, configuration digest, and a
   checksum of the copy.
5. Encrypt the copy with the named site mechanism.
6. Decrypt a test copy and verify its checksum and exact contents.
7. Remove all plaintext backup work.
8. Start and verify the selected generation if service can resume.

Reject a partial or unencrypted backup. Keep the agent stopped if encryption,
the restore test, or plaintext cleanup fails.

Use this recovery procedure:

1. Get site approval for the exact `recover` action and generation.
2. Reject a final removal, an expired retention limit, a failed integrity
   check, or a missing approval.
3. Stop the agent and verify that it stopped.
4. Decrypt the backup into a private temporary area.
5. Before extraction, reject links, devices, extra members, and unsafe paths.
6. Verify the checksum, manifest generation, exact four files, ownership, and
   modes.
7. Install the checked generation into a new, empty directory. Do not merge it
   with an existing directory.
8. Select it, update the current policy, run preflight, recreate the container,
   and verify the live generation.
9. Remove plaintext recovery work. Keep the prior generation until all checks
   pass.

If recovery fails before install, remove the temporary work and keep the prior
generation. If it fails after install or a policy change, keep the agent
stopped and retain both generations for incident review.

This procedure does not recover Aster application state. Do not claim copied
state recovery until Aster supplies and tests a supported method.

For suspected disclosure, stop the affected service when site policy requires
it. Keep approved forensic evidence, but do not put credentials in tickets or
logs. Revoke and rekey through the mission authority. Create and verify a new
generation. Never roll back to a revoked generation.

## Stop, clean up, and remove

`docker compose down` removes this project's containers and default network.
It keeps `ASTER_STATE_DIR`. Final removal is a separate approved action.

Use this sequence for one generation:

1. Select the exact approved target generation and its expected directory.
2. Record and read back final lifecycle approval for the exact `remove` action
   and generation.
3. Record the separate mission revocation or rekey result.
4. Read the current policy and compare its generation with the approved target.
   If a prior attempt removed the policy, require retained evidence that the
   same target was current when that attempt removed it.
5. Stop the agent and verify that it stopped. A failed stop blocks all later
   steps.
6. If the target is current, remove the policy and prove that preflight rejects
   the missing policy. If it is inactive, require the policy to name a different
   generation and do not change the policy. For a resumed current removal,
   prove the same missing-policy rejection again.
7. Check the exact target path, manifest, owner, modes, and links. Remove only
   its four files and directory.
8. Record all remaining backups, snapshots, peers, logs, swap, and media.

Select the approved target before validation:

```sh
export ASTER_CREDENTIAL_GENERATION='<approved-64-lowercase-hex>'
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_GENERATION_PARENT/generation-$ASTER_CREDENTIAL_GENERATION"
```

First, validate the policy and target. The helper removes only the checked
generation files:

```sh
printf '%s\n' "$ASTER_CREDENTIAL_GENERATION" | \
  grep -Eq '^[0-9a-f]{64}$'
test "$ASTER_GENERATION_PARENT" = "$(realpath -e -- "$ASTER_GENERATION_PARENT")"
test -d "$ASTER_GENERATION_PARENT"
test ! -L "$ASTER_GENERATION_PARENT"
test "$ASTER_CREDENTIAL_GENERATION_DIR" = \
  "$ASTER_GENERATION_PARENT/generation-$ASTER_CREDENTIAL_GENERATION"
test "$ASTER_CREDENTIAL_GENERATION_DIR" = \
  "$(realpath -e -- "$ASTER_CREDENTIAL_GENERATION_DIR")"
test -d "$ASTER_CREDENTIAL_GENERATION_DIR"
test ! -L "$ASTER_CREDENTIAL_GENERATION_DIR"
test "$(stat -c '%u:%g %a' "$ASTER_CREDENTIAL_GENERATION_DIR")" = \
  "$ASTER_UID:$ASTER_GID 500"
test "$(find "$ASTER_CREDENTIAL_GENERATION_DIR" -mindepth 1 -maxdepth 1 \
  -printf '%f\n' | LC_ALL=C sort)" = \
  "$(printf '%s\n' aster-client-token aster-mission-activation \
    aster-provisioning-bundle manifest.json | LC_ALL=C sort)"
for name in aster-client-token aster-mission-activation \
  aster-provisioning-bundle manifest.json; do
  test -f "$ASTER_CREDENTIAL_GENERATION_DIR/$name"
  test ! -L "$ASTER_CREDENTIAL_GENERATION_DIR/$name"
  case "$(stat -c '%u:%g %a %h' "$ASTER_CREDENTIAL_GENERATION_DIR/$name")" in
    "$ASTER_UID:$ASTER_GID 400 1"|"$ASTER_UID:$ASTER_GID 600 1") ;;
    *) exit 1 ;;
  esac
done
ASTER_GENERATION_MANIFEST="$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
test "$(stat -c '%s' "$ASTER_GENERATION_MANIFEST")" -le 4096
jq -e --arg generation "$ASTER_CREDENTIAL_GENERATION" '
  type == "object" and
  keys == ["created_at_unix_seconds", "created_at_utc", "files",
    "generation", "provider_contract", "schema"] and
  .schema == "aster-compose-secret-generation/v1" and
  .provider_contract == "aster-compose-secret-store/v1" and
  .generation == $generation and
  (.created_at_unix_seconds | type == "number") and
  (.created_at_utc | type == "string") and
  (.files | type == "object") and
  (.files | keys == ["aster-client-token", "aster-mission-activation",
    "aster-provisioning-bundle"]) and
  all(.files[];
    type == "object" and keys == ["sha256", "size"] and
    (.size | type == "number") and
    (.sha256 | type == "string" and test("^[0-9a-f]{64}$")))
' "$ASTER_GENERATION_MANIFEST" >/dev/null
for name in aster-client-token aster-mission-activation \
  aster-provisioning-bundle; do
  test "$(stat -c '%s' "$ASTER_CREDENTIAL_GENERATION_DIR/$name")" = \
    "$(jq -er --arg name "$name" '.files[$name].size' \
      "$ASTER_GENERATION_MANIFEST")"
  test "$(sha256sum "$ASTER_CREDENTIAL_GENERATION_DIR/$name" | cut -d ' ' -f 1)" = \
    "$(jq -er --arg name "$name" '.files[$name].sha256' \
      "$ASTER_GENERATION_MANIFEST")"
done
test "$ASTER_CONTROL_DIR" = "$(realpath -e -- "$ASTER_CONTROL_DIR")"
test -d "$ASTER_CONTROL_DIR"
test ! -L "$ASTER_CONTROL_DIR"
test "$(stat -c '%u:%g %a' "$ASTER_CONTROL_DIR")" = \
  "$ASTER_UID:$ASTER_GID 700"
test "$ASTER_CREDENTIAL_POLICY_FILE" = \
  "$ASTER_CONTROL_DIR/aster-credential-policy.json"
ASTER_POLICY_GENERATION=''
if test -e "$ASTER_CREDENTIAL_POLICY_FILE"; then
  test -f "$ASTER_CREDENTIAL_POLICY_FILE"
  test ! -L "$ASTER_CREDENTIAL_POLICY_FILE"
  test "$(stat -c '%u:%g %a %h' "$ASTER_CREDENTIAL_POLICY_FILE")" = \
    "$ASTER_UID:$ASTER_GID 400 1"
  test "$(stat -c '%s' "$ASTER_CREDENTIAL_POLICY_FILE")" -le 4096
  ASTER_POLICY_GENERATION="$(
    jq -er 'select(type == "object" and keys == ["generation", "schema"] and
      .schema == "aster-compose-credential-policy/v1") | .generation' \
      "$ASTER_CREDENTIAL_POLICY_FILE"
  )"
  printf '%s\n' "$ASTER_POLICY_GENERATION" | grep -Eq '^[0-9a-f]{64}$'
  test "$ASTER_POLICY_GENERATION" != \
    '0000000000000000000000000000000000000000000000000000000000000000'
  cmp --silent "$ASTER_CREDENTIAL_POLICY_FILE" \
    <(printf '{"schema":"aster-compose-credential-policy/v1","generation":"%s"}\n' \
      "$ASTER_POLICY_GENERATION")
else
  test ! -L "$ASTER_CREDENTIAL_POLICY_FILE"
fi
remove_checked_generation() {
  chmod 0700 "$ASTER_CREDENTIAL_GENERATION_DIR"
  rm -- \
    "$ASTER_CREDENTIAL_GENERATION_DIR/aster-client-token" \
    "$ASTER_CREDENTIAL_GENERATION_DIR/aster-mission-activation" \
    "$ASTER_CREDENTIAL_GENERATION_DIR/aster-provisioning-bundle" \
    "$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
  rmdir -- "$ASTER_CREDENTIAL_GENERATION_DIR"
}
prove_missing_policy() {
  local reject_output
  reject_output="$(mktemp "$ASTER_CONTROL_DIR/.policy-reject.XXXXXX")"
  if docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm preflight \
    > "$reject_output" 2>&1; then
    rm -- "$reject_output"
    return 1
  fi
  if grep -Fq 'credential policy is unavailable' "$reject_output"; then
    :
  elif grep -Fq "$ASTER_CREDENTIAL_POLICY_FILE" "$reject_output" && \
    grep -Eqi 'does not exist|not found|no such file' "$reject_output"; then
    :
  else
    sed -n '1,20p' "$reject_output" >&2
    rm -- "$reject_output"
    return 1
  fi
  rm -- "$reject_output"
  printf 'REMOVE permission-denial=pass generation=%s\n' \
    "$ASTER_CREDENTIAL_GENERATION"
}
```

For an inactive generation, require this check and then remove it:

```sh
test -n "$ASTER_POLICY_GENERATION"
test "$ASTER_POLICY_GENERATION" != "$ASTER_CREDENTIAL_GENERATION"
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
remove_checked_generation
export ASTER_CREDENTIAL_GENERATION="$ASTER_POLICY_GENERATION"
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_GENERATION_PARENT/generation-$ASTER_POLICY_GENERATION"
if ! activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"; then
  exit 1
fi
```

For the current generation, remove permission first. Then prove the exact
missing-policy failure before local cleanup. If a prior attempt already removed
the policy, use the same block with an empty `ASTER_POLICY_GENERATION` after you
check the retained evidence from that attempt.

```sh
test -z "$ASTER_POLICY_GENERATION" || \
  test "$ASTER_POLICY_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
if test -n "$ASTER_POLICY_GENERATION"; then
  chmod 0600 "$ASTER_CREDENTIAL_POLICY_FILE"
  rm -- "$ASTER_CREDENTIAL_POLICY_FILE"
  sync -f "$ASTER_CONTROL_DIR"
fi
test ! -e "$ASTER_CREDENTIAL_POLICY_FILE"
prove_missing_policy
remove_checked_generation
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" down
```

A failed preflight alone does not prove that permission was removed. The
evidence must show the missing-policy error or the Compose missing-source error.
If local deletion fails, do not retry this procedure. Keep the agent stopped,
keep the current permission state, and retain the partial directory for incident
handling. This procedure does not define a safe partial-deletion retry.
Do not remove `ASTER_STATE_DIR` unless a separate application-data removal
decision permits it.

Logical removal does not erase backups, snapshots, logs, swap,
storage-controller copies, or physical media. The site must report these
limits. A disconnected peer cannot apply a control that it did not receive.

The [lifecycle decision](../decisions/0048-compose-credential-lifecycle-procedures.md)
defines owners, required controls, evidence, and completion criteria. The
[local development record](2026-12-09-compose-credential-lifecycle-development.md)
is an example. It is not site acceptance.
