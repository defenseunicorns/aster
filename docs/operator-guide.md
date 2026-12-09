# Aster operator runbook

<!-- ASTER-BLOB-CAPABILITY:BEGIN -->
```json
{
  "schema": 1,
  "surface": "operator_guide",
  "local_publish_waits_for_peer": false,
  "rust_agent_asterctl_publish_read": "implemented",
  "blob_status_scope": "receiver_local_durable_state",
  "blob_status_reports_remote_delivery_peer_or_convergence": false,
  "cli_download_resume": "post_merge"
}
```
<!-- ASTER-BLOB-CAPABILITY:RENDERED -->
Local Blob publication commits without waiting for a peer. Rust, the native-gRPC agent, and asterctl implement bounded Blob publication and authenticated reads. blob-status reports receiver-local durable state, not remote delivery, peer status, or convergence. CLI download resume is post-merge work; an interrupted download restarts at byte zero.
<!-- ASTER-BLOB-CAPABILITY:END -->

Use this runbook to install and operate Aster without building software or
writing an application. Both packaged paths include `asterctl` for Event and
Blob operations.

For Blob operations, the machine-checked capability block above is
authoritative for publication, status, and download behavior. Node-to-node
profile 5 resumes from receiver checkpoints independently of the CLI output
path.

> [!IMPORTANT]
> Aster is an evaluation-stage reference implementation, not a
> production-authorized system. Follow site approval, credential custody,
> backup, and device-sanitization policy.

## 1. Before you start

### Choose a deployment

| Option | Use it when | What works |
| --- | --- | --- |
| Ubuntu 24.04 `.deb` | A human operator needs a local CLI | systemd service, health checks, `asterctl`, Event and Blob examples |
| Docker Compose | The site uses Docker and immutable file-backed credential generations | preflight, agent startup, verification, `asterctl`, Event and Blob examples |
| Source checkout | A developer needs to change or integrate Aster | Use the [quickstarts](quickstart/README.md), not this runbook |

Neither packaged path is a production release. Use a reviewed artifact for the
correct architecture and retain its checksum and source revision.

### Collect these inputs

- One mission bundle issued for this node.
- The approved topic and scope.
- For Debian, the retained install and load operation IDs.
- For each peer: carrier ID, reachable `IP:PORT`, and mission node ID.
- For Blob receipt: the exact approved `TOPIC@SCOPE` selector and depot limits.

Each node needs its own identity, bundle, state, and operation IDs.

### Understand the two credentials

| Credential | Purpose |
| --- | --- |
| Mission bundle | Establishes mission identity and authorizes peers, topics, scopes, and keys |
| Application token | Authorizes a local client to call the agent API |

The token does not grant mission membership. The mission bundle does not grant
local API access.

`aster-credential-admin install` and
`aster-compose-credential-admin create` install an existing bundle; they do
not issue one. Production authority-side issuance is not yet provided. See
[issue #96](https://github.com/defenseunicorns/aster/issues/96).

For a disposable two-node evaluation only, create both nodes in one run:

```sh
umask 077
aster playground-init --nodes 2 --root /tmp/aster-evaluation-mission
```

Each `node-N` directory contains `identity.key` and
`mission.unprotected-reference.bundle`. The generated mission authorizes only
`mesh.messages@demo/playground`; it does not authorize the Event and Blob
examples below. See the
[two-Raspberry-Pi lab](quickstart/two-raspberry-pi-ci-package-lab.md) for the
complete evaluation import procedure.

## 2. Debian package runbook

### Step 1: install the package

Verify the checksum against a separately reviewed value, then install:

```sh
sha256sum ./aster_VERSION_ARCH.deb
sudo apt install ./aster_VERSION_ARCH.deb curl openssl
```

The package leaves `aster-agent.service` stopped and disabled. Do not start it
until authentication and configuration are ready.

### Step 2: create the application token

```sh
umask 077
ASTER_TOKEN_STAGE="$(mktemp)"
openssl rand -hex 32 > "$ASTER_TOKEN_STAGE"
sudo install -o aster -g aster -m 0600 "$ASTER_TOKEN_STAGE" \
  /etc/aster/agent-credentials/client-token
rm -- "$ASTER_TOKEN_STAGE"
unset ASTER_TOKEN_STAGE
```

Always use `--token-file`. Do not put the token in command arguments, logs, or
tickets.

### Step 3: install the mission credential

Keep the service stopped:

```sh
sudo systemctl stop aster-agent.service
sudo systemctl show aster-agent.service \
  --property=ActiveState,SubState,MainPID,ControlPID
```

Continue only when the service is inactive and both process IDs are zero. On a
new host, initialize the systemd credential key once:

```sh
sudo systemd-creds setup
```

Do not replace an existing host key. Follow
[Install and hand off the reference](mvp/raspberry-pi-provider-v2-operations.md#operation-1-install-and-hand-off-the-reference)
using this node's bundle and retained operation IDs. Then confirm the reference
permissions without printing its contents:

```sh
sudo stat --format='%U:%G %a %n' \
  /etc/aster/agent-credentials/mission-reference
```

Expected owner and mode: `aster:aster 600`.

### Step 4: configure the node

Write `/etc/aster/agent.json` and replace the load-operation placeholder:

```json
{
  "schema_version": 1,
  "state": {"directory": "/var/lib/aster-agent"},
  "application": {"listen": "127.0.0.1:8181"},
  "health": {"listen": "127.0.0.1:8182"},
  "mesh": {
    "bind": "0.0.0.0:8183",
    "emission_policy": "normal",
    "sync_interval_ms": 500,
    "blob_interests": [],
    "peers": []
  },
  "credentials": {
    "client_token_file": "/etc/aster/agent-credentials/client-token",
    "mission_secret_ref_file": "/etc/aster/agent-credentials/mission-reference",
    "mission_load_id": "<LOAD_OPERATION_AS_64_HEX_CHARACTERS>"
  },
  "storage": {
    "max_items": 10000,
    "max_payload_bytes": 67108864,
    "blob_depot": {
      "max_bytes": 67108864,
      "max_chunks": 4096,
      "max_variants": 64
    },
    "operations": {
      "max_records": 1000000,
      "max_logical_bytes": 201326592,
      "emergency_reserve": 10000
    }
  }
}
```

The capacity values are evaluation defaults sized only for a small functional
check, not production sizing guidance. Before publishing or receiving a large
Blob, set `storage.blob_depot` from the retained-object inventory and ensure
the state filesystem has room for the object plus database, journal,
temporary, quota, and operational reserve. In particular, the 64-MiB example
cannot admit an 800-MiB or 1-GiB object.

Set permissions and validate:

```sh
sudo chown root:aster /etc/aster/agent.json
sudo chmod 0640 /etc/aster/agent.json
sudo -u aster /usr/bin/aster-agent \
  --check-config /etc/aster/agent.json
```

Exit status `0` with no output means static validation passed.

### Step 5: add peers and Blob interests

Each node independently names its peer:

```text
CARRIER_ID@IP:PORT=MISSION_NODE_ID_HEX64
```

Node A example:

```json
"peers": [
  "<NODE_B_CARRIER_ID>@192.0.2.20:8183=<NODE_B_MISSION_ID>"
]
```

Node B uses Node A's values. Replace the documentation IP with a reachable site
address and permit UDP 8183 through the site firewall. Keep application and
health ports on loopback.

To receive a Blob lane, add the exact authorized selector on the receiving
node:

```json
"blob_interests": [
  "imagery.maps@mission/team/alpha"
]
```

The selector requests data; it does not grant authorization. Empty interests
mean no Blob network receipt. Peer, interest, emission-policy, depot, and
mission changes require a restart.

With semantic v9 selected, the exact interest drives the bounded profile-5
streaming lane. The sync scheduler transfers when the configured destination is
available, and an interrupted attempt resumes from receiver-authoritative
durable progress.

### Step 6: start and verify

```sh
sudo systemctl start aster-agent.service
curl --fail --silent --output /dev/null http://127.0.0.1:8182/livez
curl --fail --silent --output /dev/null http://127.0.0.1:8182/readyz
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token status
```

`readyz` proves local readiness, not peer connectivity. Review identities,
emission mode, peer authorization, contact counters, storage use, and delivery
pressure. Enable boot start only after validation:

```sh
sudo systemctl enable aster-agent.service
```

### Step 7: test an Event

The bundle must authorize `chat.events@mission/team/alpha`.

Initialize a durable client journal once on receiving Node B:

```sh
sudo install -d -o aster -g aster -m 0700 /var/lib/aster-operator
sudo -u aster /usr/bin/asterctl publication-init \
  --journal /var/lib/aster-operator/reader.redb --client-id operator-reader
```

Keep this journal and identity across invocations. Subscription commands recover
the journal before mutation; a missing established journal fails closed.

Before publication, create the durable subscription on receiving Node B. Allow
at least one successful authenticated contact after creating it so the route is
available to Node A:

```sh
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  subscribe --scope mission/team/alpha \
  --journal /var/lib/aster-operator/reader.redb --client-id operator-reader \
  --operation-key operator-chat-reader-001 chat.events
```

Initialize the publication journal once on Node A, then keep it and the same
client identity across invocations. Initialization refuses an existing file:

```sh
sudo install -d -o aster -g aster -m 0700 /var/lib/aster-operator
sudo -u aster /usr/bin/asterctl publication-init \
  --journal /var/lib/aster-operator/events.redb --client-id operator-events
```

Publish on Node A:

```sh
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  publish \
  --journal /var/lib/aster-operator/events.redb --client-id operator-events \
  --topic chat.events \
  --scope mission/team/alpha \
  --priority routine \
  "Node A operator check"
```

Query locally on Node A, then on Node B after authenticated contact:

```sh
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  query --topic chat.events --scope mission/team/alpha
```

Seeing the Event on Node B proves that Node B stored it. A local publication or
contact counter alone does not.

For a 60-second Event, add:

```text
--ttl-ms 60000
```

The journal contains plaintext intents and retained results; protect it and do
not delete or reinitialize it to retry. After an uncertain outcome, use
`publication-recover` with the same `--journal` and `--client-id`, then
`publication-retry --sequence N` for the original pending sequence. Running
`publish` again creates a new intent. After saving a committed result in your
application, use `publication-ack --sequence N` with the same journal, identity,
and token options to reclaim capacity. See the
[CLI publication guide](../crates/asterctl/README.md#publish).

### Step 8: test a Blob

The bundle and receiving interest must authorize
`imagery.maps@mission/team/alpha`.

Stage the input for the `aster` service account:

```sh
sudo install -d -o aster -g aster -m 0700 /run/aster-operator
sudo install -o aster -g aster -m 0600 \
  /secure/input/map.bin /run/aster-operator/map.bin
```

Publish on Node A:

```sh
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token --json status

sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  --timeout 900 \
  blob-publish \
  --file /run/aster-operator/map.bin \
  --topic imagery.maps \
  --scope mission/team/alpha \
  --priority routine \
  --media-type application/octet-stream \
  --operation-key map-001 \
  --progress auto
```

Record the Publication ID, Blob ID, and operation key. The capacity output is
an observed preflight, not a reservation; retain filesystem/database/journal
and operational reserve beyond the logical object size. For a one-hour Blob,
add `--ttl-ms 3600000`.
Publication success means the Blob is durable on Node A; it does not wait for
Node B. Wait for a later eligible contact before reading on Node B.

On Node B, inspect or wait for that exact publication before reading:

```sh
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  --timeout 900 blob-status \
  --publication-id '<PUBLICATION_ID_FROM_NODE_A>' \
  --topic imagery.maps \
  --scope mission/team/alpha \
  --wait
```

This wait is receiver-local observation. It does not keep Node A's publication
RPC open and does not coordinate contact. `AVAILABLE` supplies the Blob ID that
Node B can read.

Read on Node B:

```sh
sudo install -d -o aster -g aster -m 0700 /run/aster-operator
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  --timeout 900 \
  blob-read \
  --id '<BLOB_ID_FROM_NODE_A>' \
  --topic imagery.maps \
  --scope mission/team/alpha \
  --output /run/aster-operator/received-map.bin
```

The output path must not already exist. Compare the files:

```sh
# Node A
sha256sum /run/aster-operator/map.bin

# Node B
sha256sum /run/aster-operator/received-map.bin
```

Matching hashes prove equality of those two files. Remove staging files under
site policy after moving required output into approved custody.

### Manage additional Event subscriptions

Use the receiving node journal initialized in Step 7. Keep the owning client ID
for later deletion; listing remains read-only.

```sh
sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  subscribe --scope mission/team/alpha \
  --journal /var/lib/aster-operator/reader.redb --client-id operator-reader \
  --operation-key operator-chat-reader-001 chat.events

sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token subscriptions

sudo -u aster /usr/bin/asterctl \
  --token-file /etc/aster/agent-credentials/client-token \
  unsubscribe '<SUBSCRIPTION_ID>' \
  --journal /var/lib/aster-operator/reader.redb --client-id operator-reader
```

Cross-node Event transfer requires a matching durable subscription on the
receiver before publication. The CLI manages subscriptions but does not poll or
acknowledge deliveries. An application client is required for the at-least-once
delivery workflow.

## 3. Docker Compose runbook

The canonical profile deploys one agent per Compose project. Do not scale it or
share state, credentials, or identity between projects.

### Step 1: verify and import the release

Follow [Download and verify a release bundle](release/docker-compose.md#download-and-verify-a-release-bundle).
That procedure selects `amd64` or `arm64`, verifies checksums and metadata,
loads both images, and produces these immutable values:

```sh
export ASTER_AGENT_IMAGE_DIGEST='sha256:<verified-agent-image-id>'
export ASTER_ADMIN_IMAGE_DIGEST='sha256:<verified-admin-image-id>'
export ASTER_ARTIFACT_DIR='/absolute/path/to/verified-compose-artifact'
export ASTER_COMPOSE_FILE="$ASTER_ARTIFACT_DIR/compose.yaml"
export ASTER_REMOTE_MESH_FILE="$ASTER_ARTIFACT_DIR/compose.remote-mesh.yaml"
```

These files and the `asterctl`-containing admin image come from the same
checksummed CI artifact. No source checkout or local image build is used below.

### Step 2: prepare one deployment

Run as the same non-root user that will operate Compose:

```sh
export ASTER_UID="$(id -u)" ASTER_GID="$(id -g)"
test "$ASTER_UID" -ne 0
test "$ASTER_GID" -ne 0
export COMPOSE_PROJECT_NAME=aster-site-a
export ASTER_DEPLOYMENT_ROOT="$(pwd -P)/$COMPOSE_PROJECT_NAME"
export ASTER_GENERATION_PARENT="$ASTER_DEPLOYMENT_ROOT/credential-generations"
export ASTER_CONTROL_DIR="$ASTER_DEPLOYMENT_ROOT/control"
export ASTER_CREDENTIAL_POLICY_FILE="$ASTER_CONTROL_DIR/aster-credential-policy.json"
export ASTER_STATE_DIR="$ASTER_DEPLOYMENT_ROOT/state"
export ASTER_TRANSFER_DIR="$ASTER_DEPLOYMENT_ROOT/transfer"
export ASTER_TOKEN_INPUT="$ASTER_DEPLOYMENT_ROOT/input/client-token"
export ASTER_BUNDLE_INPUT="$ASTER_DEPLOYMENT_ROOT/input/mission.astpb03"

install -d -m 0700 "$ASTER_DEPLOYMENT_ROOT" \
  "$ASTER_GENERATION_PARENT" "$ASTER_CONTROL_DIR" \
  "$ASTER_STATE_DIR" "$ASTER_TRANSFER_DIR" \
  "$ASTER_DEPLOYMENT_ROOT/input"
umask 077
cleanup_compose_inputs() {
  rm -f -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
}
trap cleanup_compose_inputs EXIT
test ! -e "$ASTER_TOKEN_INPUT"
test ! -L "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
test ! -L "$ASTER_BUNDLE_INPUT"
openssl rand -hex 32 > "$ASTER_TOKEN_INPUT"
install -m 0600 /protected/inbox/node.astpb03 "$ASTER_BUNDLE_INPUT"
```

Replace the bundle path with this node's authority-issued bundle.
Keep `$ASTER_TOKEN_INPUT` owner-only: the credential generator wraps a copy
for the agent, while the one-shot `asterctl` service mounts this plaintext
input as its only credential. Regenerate and retain the matching input when
rotating the API token.

Keep one Bash session for this runbook. Before Step 3, use the
[failure-handling block](release/docker-compose.md#custody-boundary). It defines
`activate_selected_generation` and stops the agent after a failed switch.

### Step 3: create a credential generation

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --user "$ASTER_UID:$ASTER_GID" \
  --mount "type=bind,src=$ASTER_GENERATION_PARENT,dst=/host/generations" \
  --mount "type=bind,src=$ASTER_TOKEN_INPUT,dst=/host/input/client-token,readonly" \
  --interactive "$ASTER_ADMIN_IMAGE_DIGEST" \
  /usr/local/bin/aster-compose-credential-admin create \
  --output-parent /host/generations \
  --token-file /host/input/client-token < "$ASTER_BUNDLE_INPUT"
```

Record the printed generation and select it:

```sh
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_GENERATION_PARENT/generation-<64-hex>"
test -d "$ASTER_CREDENTIAL_GENERATION_DIR"
chmod 0500 "$ASTER_CREDENTIAL_GENERATION_DIR"
jq . "$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
export ASTER_CREDENTIAL_GENERATION="$(
  jq -er '.generation' "$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
)"
rm -- "$ASTER_BUNDLE_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
```

Do not print the other generation files. This command installs an existing
bundle; it does not issue one. The explicit host-side mode enforcement is
idempotent and covers engines whose bind-mount layer does not preserve the
container's final directory-mode change.
After the site approves this generation, use the
[complete Compose procedure](release/docker-compose.md#permit-one-generation)
for the approval record and policy update. Do not continue without approval.

### Step 4: configure and start

Copy and edit the packaged schema-v2 example:

```sh
export ASTER_AGENT_CONFIG_FILE="$ASTER_DEPLOYMENT_ROOT/agent.json"
install -m 0644 "$ASTER_ARTIFACT_DIR/agent.example.json" \
  "$ASTER_AGENT_CONFIG_FILE"
sha256sum "$ASTER_AGENT_CONFIG_FILE"
export ASTER_AGENT_CONFIG_SHA256='<reviewed-64-lowercase-hex>'
```

Keep the container state and credential paths from the template unchanged.
Add only reviewed peers, Blob interests, and capacity values. Then run:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" config --format json \
  > /tmp/aster-compose.rendered.json
if ! activate_selected_generation -f "$ASTER_COMPOSE_FILE"; then
  exit 1
fi
docker compose -f "$ASTER_COMPOSE_FILE" ps
```

Proceed only when preflight passes, the agent is healthy, and the verifier
prints `VERIFY status=pass`.

### Step 5: run Event and Blob checks

The bundle must authorize `chat.events@mission/team/alpha` and
`imagery.maps@mission/team/alpha`. Work confined to one node needs no
subscription; for a transfer check, create the matching subscription on the receiving
node before publication and allow authenticated contact after creation. Publish
and query an Event. Initialize the journal once in the persistent transfer
bind mount, then retain it for later invocations:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl publication-init \
  --journal /transfer/operator-events.redb --client-id compose-operator-events
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl --json publish \
  --topic chat.events --scope mission/team/alpha --priority routine \
  --journal /transfer/operator-events.redb --client-id compose-operator-events \
  "Compose operator check"
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl --json query \
  --topic chat.events --scope mission/team/alpha
```

Keep the transfer directory and journal protected; the journal holds plaintext
Event intents and must survive the disposable CLI container. For later checks,
omit `publication-init`. Use the same journal and identity with
`publication-recover`, `publication-retry --sequence N`, and, after saving the
result, `publication-ack --sequence N`, as in Debian Step 7. Each journal retains
at most eight unacknowledged entries.

Stage a nonempty file, publish it, and record the returned Blob ID:

```sh
install -m 0600 /secure/input/map.bin "$ASTER_TRANSFER_DIR/map.bin"
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl \
  --json status
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl \
  --timeout 900 --json blob-publish --file /transfer/map.bin \
  --topic imagery.maps --scope mission/team/alpha --priority routine \
  --media-type application/octet-stream --operation-key compose-map-001 \
  --progress always
```

Run the same `status` preflight on the receiving node. After eligible contact,
wait there with `blob-status --publication-id '<PUBLICATION_ID>' --topic
imagery.maps --scope mission/team/alpha --wait`; this local wait does not
coordinate the publisher or select a carrier.

Read to a new output path and compare the files:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl \
  --timeout 900 --json blob-read --id '<BLOB_ID>' \
  --topic imagery.maps --scope mission/team/alpha \
  --output /transfer/received-map.bin
sha256sum "$ASTER_TRANSFER_DIR/map.bin" \
  "$ASTER_TRANSFER_DIR/received-map.bin"
```

Matching hashes prove byte equality. To check finite lifetime, publish another
Blob with a unique operation key and `--ttl-ms 60000`, read it before expiry,
then confirm a later read reports expiry rather than returning content.

### Step 6: verify durable data after agent replacement

```sh
if ! activate_selected_generation -f "$ASTER_COMPOSE_FILE"; then
  exit 1
fi
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl --json query \
  --topic chat.events --scope mission/team/alpha
docker compose -f "$ASTER_COMPOSE_FILE" run --rm asterctl \
  --timeout 900 blob-read --id '<BLOB_ID>' \
  --topic imagery.maps --scope mission/team/alpha \
  --output /transfer/received-map-after-replace.bin
sha256sum "$ASTER_TRANSFER_DIR/map.bin" \
  "$ASTER_TRANSFER_DIR/received-map-after-replace.bin"
```

The query and matching hashes demonstrate local durable recovery for those
objects; they do not prove peer transfer.

If Step 7 is not needed, remove the operator token now:

```sh
cleanup_compose_inputs
test ! -e "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
trap - EXIT
```

### Step 7: connect this Docker node to a test device

Keep the default deployment closed unless a remote peer is required. For a
reviewed ZeroTier test, edit both nodes before activating either change.
Configure reciprocal authenticated peers and the exact Blob interest. In the
Docker node's `agent.json`:

```json
"peers": [
  "<DEVICE_CARRIER_ID>@<DEVICE_ZEROTIER_IPV4>:8183=<DEVICE_MISSION_ID>"
],
"blob_interests": ["imagery.maps@mission/team/alpha"]
```

On the packaged test device:

```json
"peers": [
  "<DOCKER_CARRIER_ID>@<THIS_HOST_ZEROTIER_IPV4>:8183=<DOCKER_MISSION_ID>"
],
"blob_interests": ["imagery.maps@mission/team/alpha"]
```

Restart the packaged device after its configuration change and permit UDP 8183
in applicable host policy.

Review the final Docker configuration, then refresh its digest. Do not reuse
the digest from Step 4 after editing `agent.json`:

```sh
jq . "$ASTER_AGENT_CONFIG_FILE"
sha256sum "$ASTER_AGENT_CONFIG_FILE"
export ASTER_AGENT_CONFIG_SHA256='<reviewed-64-lowercase-hex>'
```

Bind the mesh port only to this host's ZeroTier IPv4. Render the remote-mesh
composition, run its preflight, and
force-recreate the Docker agent so the edited configuration is active. Keep
the override on every lifecycle command:

```sh
export ASTER_MESH_BIND_ADDRESS='<THIS_HOST_ZEROTIER_IPV4>'
export ASTER_MESH_PUBLISHED_PORT=8183
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  config --format json > /tmp/aster-compose.remote.rendered.json
if ! activate_selected_generation \
  -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE"; then
  exit 1
fi
```

Proceed only after preflight passes and verification prints
`VERIFY status=pass`. Create the matching receiver subscriptions before
publishing. For Docker-to-device checks, every Docker command keeps the remote
mesh override:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  run --rm asterctl --json publish \
  --topic chat.events --scope mission/team/alpha --priority routine \
  --journal /transfer/operator-events.redb --client-id compose-operator-events \
  "Docker to device check"
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  run --rm asterctl --timeout 900 --json blob-publish \
  --file /transfer/map.bin --topic imagery.maps \
  --scope mission/team/alpha --priority routine \
  --operation-key compose-peer-map-001
```

Use Debian Steps 7–8 on the device to query the Event and read the returned
Blob ID. For device-to-Docker checks, publish with the Debian commands, then
use the returned IDs with the same override on Docker:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  run --rm asterctl --json query \
  --topic chat.events --scope mission/team/alpha
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  run --rm asterctl --timeout 900 --json blob-status \
  --publication-id '<DEVICE_PUBLICATION_ID>' --topic imagery.maps \
  --scope mission/team/alpha --wait
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  run --rm asterctl --timeout 900 --json blob-read \
  --id '<DEVICE_BLOB_ID>' --topic imagery.maps \
  --scope mission/team/alpha --output /transfer/device-map.bin
```

Compare each received Blob with its source using `sha256sum`. A peer-side query
and matching Blob hashes—not contact counters alone—prove transfer.

After the last `asterctl` command, remove the operator token:

```sh
cleanup_compose_inputs
test ! -e "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
trap - EXIT
```

### Compose boundaries

- Application and health listeners are container-loopback-only.
- The default file publishes no host port; remote mesh exposure is opt-in.
- `asterctl` receives only the owner-only plaintext client token and
  `/transfer`, not the generation's protected token envelope, agent state, or
  mission provisioning credentials.
- Separate projects remain separate one-agent deployments.

### Rotate or stop

For rotation, stage the new approved inputs and keep cleanup active:

```sh
cleanup_compose_inputs() {
  rm -f -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
}
trap cleanup_compose_inputs EXIT
test ! -e "$ASTER_TOKEN_INPUT"
test ! -L "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
test ! -L "$ASTER_BUNDLE_INPUT"
openssl rand -hex 32 > "$ASTER_TOKEN_INPUT"
install -m 0600 /protected/inbox/new-node.astpb03 "$ASTER_BUNDLE_INPUT"
```

Replace the bundle path with the approved new bundle. Run the Step 3 creation
command. Select its new generation. Then remove both inputs and clear the
trap. Stop and check the current agent. Record approval and update the policy
with the complete Compose procedure. Then use the failure-safe switch below.
Do not use `docker compose restart`.

```sh
cleanup_compose_inputs
test ! -e "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
trap - EXIT
```

For the default closed profile:

```sh
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_GENERATION_PARENT/generation-<64-hex>"
export ASTER_CREDENTIAL_GENERATION="$(
  jq -er '.generation' "$ASTER_CREDENTIAL_GENERATION_DIR/manifest.json"
)"
test "$(basename "$ASTER_CREDENTIAL_GENERATION_DIR")" = \
  "generation-$ASTER_CREDENTIAL_GENERATION"
docker compose -f "$ASTER_COMPOSE_FILE" stop -t 40 aster-agent
ASTER_RUNNING_AGENT_IDS="$(
  docker compose -f "$ASTER_COMPOSE_FILE" ps --status running -q aster-agent
)"
test -z "$ASTER_RUNNING_AGENT_IDS"
# Complete the authorization checks and policy update in the Compose guide.
if ! activate_selected_generation -f "$ASTER_COMPOSE_FILE"; then
  exit 1
fi
```

Stop or remove this project's containers and network:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" stop -t 40 aster-agent
docker compose -f "$ASTER_COMPOSE_FILE" down
```

For remote-mesh rotation, stop and check the agent before the policy update and
switch:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  stop -t 40 aster-agent
ASTER_RUNNING_AGENT_IDS="$(
  docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
    ps --status running -q aster-agent
)"
test -z "$ASTER_RUNNING_AGENT_IDS"
# Complete the authorization checks and policy update in the Compose guide.
if ! activate_selected_generation \
  -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE"; then
  exit 1
fi
```

Stop or remove the remote-mesh deployment:

```sh
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  stop -t 40 aster-agent
docker compose -f "$ASTER_COMPOSE_FILE" -f "$ASTER_REMOTE_MESH_FILE" \
  down
```

`down` preserves host state and credential generations. Use the
[complete Compose procedure](release/docker-compose.md) for backup, restore,
retention, and authorized cleanup.

## 4. Routine operations

### Debian service

```sh
sudo systemctl status aster-agent.service
sudo systemctl restart aster-agent.service
sudo systemctl stop aster-agent.service
```

For token rotation and protected backup/recovery, follow the
[provider operations runbook](mvp/raspberry-pi-provider-v2-operations.md).
Configuration and mission changes require a restart.

### Check CLI syntax

```sh
asterctl --help
asterctl COMMAND --help
```

The Debian package also installs command-specific man pages, such as
`man asterctl-blob-publish`.

## 5. Troubleshooting

| Symptom | Action |
| --- | --- |
| Configuration validation fails | Correct the reported JSON, path, owner, mode, peer, interest, or capacity rule; do not loosen permissions |
| `/livez` fails | Inspect `systemctl status aster-agent.service` and sanitized logs |
| `/readyz` returns `503` | Wait for startup or correct credential/configuration failure; peer absence alone does not make an offline node unready |
| `asterctl` authentication fails | Confirm the configured token file, ownership, mode, and latest rotation |
| Publication result is unknown | Retry the identical request on the same node with the same operation key |
| Event is absent on Node B | Confirm Node B created the matching subscription before publication, then check readiness, reciprocal peers, mission authorization, UDP reachability, emission mode, expiry, and authenticated contact |
| Blob is absent on Node B | Also check the exact Blob interest and depot byte/chunk/variant capacity |
| `blob-read` rejects output | Use Linux and a new path in a current-user-owned directory that is not group/other-writable and supports named staging, atomic no-replace rename, and directory synchronization; if it reports post-publication sync failure, verify the destination before retrying |
| Compose preflight fails | Keep the agent stopped and correct the reported config, credential, ownership, or mount condition |
| Compose verifier rejects generation | Force-create the agent with the selected generation; do not restart it |
| Operation capacity is exhausted | Stop new publication and preserve state and operation keys; do not retry with new keys |

## 6. What checks prove

| Check | Proves | Does not prove |
| --- | --- | --- |
| Static config validation | Document and referenced files satisfy static rules | Credential loading or runtime readiness |
| `/readyz` succeeds | Local durable authority and API accept work | Peer connectivity or convergence |
| Commit succeeds | The local node committed the object | Another node received it |
| Authenticated contact increases | A mission-authenticated contact occurred | A specific Event or Blob transferred |
| Node B query finds an Event | Node B stored that Event | Every eligible node converged |
| Node B reads and hashes a Blob | Node B returned the requested complete Blob | Production performance or arbitrary-peer recovery |
| Compose verifier passes | Running agent uses the selected credential generation | Data transfer or host qualification |

Retain exact receipts, timestamps, artifact and configuration hashes, and the
devices involved when a result will be used as evaluation evidence.
