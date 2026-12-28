# Docker Compose BTLE

Use this guide to run a two-node BTLE evaluation with Docker Compose. This
profile is unqualified. Do not use it in production. Finish and remove the
evaluation before the six-hour roster expires.

The profile uses host networking and host BlueZ. It mounts the system D-Bus
socket, the roster, and the BTLE authority lock as read-only files. AppArmor
limits the agent. The profile does not add a broker or change the normal
Compose profile.

```mermaid
flowchart LR
    A["Node A<br/>Compose BTLE agent"] <-->|"Private Events over BTLE"| B["Node B<br/>Compose BTLE agent"]
    HA["Host BlueZ<br/>Host network<br/>AppArmor"] --- A
    HB["Host BlueZ<br/>Host network<br/>AppArmor"] --- B
```

Run the numbered steps in order. Keep one Bash shell open for node A and one
for node B. These shells hold verified values; they are not transcripts. Open
a third shell on the staging host for Step 3. A failed check is a stop
condition. Do not skip it.

## Requirements

| Requirement | Rule |
| --- | --- |
| Host | Native Linux Docker with rootful mode |
| Docker | Default local socket; no rootless mode or user namespace remapping |
| Bluetooth | BlueZ active; exactly one controller; controller powered on |
| Security | AppArmor active; use the supplied named profile |
| Input during adapter test | Wired input device |
| Nodes | Two authorized mission nodes in BTLE range |
| Event permission | Both nodes can use `mesh.messages@demo/playground` |
| Operator access | Valid application token for each node |
| Staging host | Clean host with the approved SSH path to both nodes |
| Roster custody | Named site owner, host encryption and key mechanism, protected swap, and approved SSH path |

Docker user namespace remapping changes the container user ID. The host BlueZ
policy then does not apply to the `aster` service user.

## Values to prepare

| Value | Node A | Node B |
| --- | --- | --- |
| Deployment root and Compose project name | Unique | Unique |
| State, config, and transfer paths | Unique | Unique |
| Node identity | Node A | Node B |
| BTLE peer | Node B | Node A |
| Deployment scope | Same new value | Same new value |
| Roster | Same new roster | Same new roster |
| Application token | Node A token | Node B token |
| Roster custody procedure | Same named site procedure | Same named site procedure |

Do not record the roster or an application token. Do not reuse a deployment
root, scope, roster, credential generation, or state directory.

## Normal path

Use this table as the operator path. Expand a command block only when you reach
its step.

| Step | Run on | Action | Ready result |
| --- | --- | --- | --- |
| 1 | Both nodes | Prepare normal Compose and host support | Host checks pass |
| 2 | Both nodes | Load the BTLE image | Image matches the manifest |
| 3 | Both nodes and staging host | Configure BTLE and install the roster | Both nodes have the same valid roster |
| 4 | Both nodes | Start the agents | Both agents report BTLE as available |
| 5 | Both nodes | Prove both Event directions | Both Events are acknowledged |
| 6 | One node at a time | Prove recovery | BTLE and Event transfer recover |
| 7 | Both nodes and staging host | Stop and remove | Checked evaluation data is absent |

### Step 1 — Prepare both nodes

Use two separate shell sessions. Run this procedure on node A and node B. Each
node needs a different `ASTER_DEPLOYMENT_ROOT`, state directory, config, node
identity, and transfer directory. Configure each node's BTLE peer as the other
node's mission node ID.

Both mission bundles must authorize the two nodes as peers and authorize
`mesh.messages@demo/playground`. Each node also needs a valid application token
for the `asterctl` commands below.

On each node, start at the first shell block in [Docker Compose container
delivery](docker-compose.md). Then complete **Download and verify a release
bundle**, **Prepare user-owned deployment paths**, **Create an immutable
generation**, **Permit one generation**, and [Configure and validate without a
daemon lifecycle
test](docker-compose.md#configure-and-validate-without-a-daemon-lifecycle-test).
Skip **Developer-only local image builds**. Keep the same shell and helper
functions. Keep the shell in `ASTER_ARTIFACT_DIR`. Stop before **Activate and
verify**. Do not start the normal agent.

Install the host files. If a file exists, require the same release file. Do not
replace a different file.

<details>
<summary>Install and check host support on both nodes</summary>

```sh
set -euo pipefail
if ! id -u aster >/dev/null 2>&1; then
  sudo adduser --system --group --home /var/lib/aster-agent \
    --no-create-home --disabled-login --disabled-password aster
fi
test "$(grep -c '^aster:' /etc/passwd)" -eq 1
test "$(grep -c '^aster:' /etc/group)" -eq 1
aster_passwd_entry="$(grep '^aster:' /etc/passwd)"
aster_group_entry="$(grep '^aster:' /etc/group)"
test -n "$aster_passwd_entry"
test -n "$aster_group_entry"
test "$(getent passwd aster)" = "$aster_passwd_entry"
test "$(getent group aster)" = "$aster_group_entry"
test "$(printf '%s\n' "$aster_passwd_entry" | cut -d: -f7)" = /usr/sbin/nologin
test "$(sudo passwd --status aster | awk '{ print $2 }')" = L
export ASTER_OPERATOR_UID="$(id -u)"
export ASTER_OPERATOR_GID="$(id -g)"
test "$ASTER_OPERATOR_UID" -ne 0
test "$ASTER_OPERATOR_GID" -ne 0
export ASTER_UID="$(id -u aster)"
export ASTER_GID="$(id -g aster)"
test -z "${DOCKER_HOST:-}"
test -z "${DOCKER_CONTEXT:-}"
test "$(docker context show)" = default
test "$(docker context inspect default \
  --format '{{(index .Endpoints "docker").Host}}')" = \
  unix:///var/run/docker.sock
test "$(docker info --format '{{.OSType}}')" = linux
docker_security_options="$(docker info --format '{{json .SecurityOptions}}')"
case "$docker_security_options" in
  *name=userns*|*name=rootless*) exit 1 ;;
esac
test "$ASTER_UID" -gt 0
test "$ASTER_UID" -lt 1000
test "$(getent passwd aster | cut -d: -f6)" = /var/lib/aster-agent
test "$(getent group aster | cut -d: -f3)" = "$ASTER_GID"
install_or_match() {
  source_file=$1
  target_file=$2
  if test -e "$target_file" || test -L "$target_file"; then
    sudo test -f "$target_file"
    sudo test ! -L "$target_file"
    test "$(sudo stat -c '%u:%g %a %h' "$target_file")" = '0:0 644 1'
    sudo cmp --silent "$source_file" "$target_file"
  else
    sudo install -o root -g root -m 0644 "$source_file" "$target_file"
  fi
}
install_or_match aster-bluez.conf \
  /usr/share/dbus-1/system.d/aster-bluez.conf
install_or_match aster-compose-btle.apparmor \
  /etc/apparmor.d/aster-compose-btle
install_or_match aster.tmpfiles /usr/lib/tmpfiles.d/aster.conf
sudo busctl call org.freedesktop.DBus /org/freedesktop/DBus \
  org.freedesktop.DBus ReloadConfig
if sudo -u aster busctl call org.bluez / \
  org.freedesktop.DBus.Peer Ping >/dev/null 2>&1; then
  exit 1
fi
sudo apparmor_parser -r -W /etc/apparmor.d/aster-compose-btle
sudo grep -Fxq 'aster-compose-btle (enforce)' \
  /sys/kernel/security/apparmor/profiles
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/aster.conf
test "$(sudo stat -c '%u:%g %a %h' \
  /run/aster-agent/btle-authority.lock)" = '0:0 440 1'
expected_lock_acl="$(printf \
  'user::r--\nuser:%s:r--\ngroup::---\nmask::r--\nother::---' "$ASTER_UID")"
test "$(sudo getfacl -cnp /run/aster-agent/btle-authority.lock)" = \
  "$expected_lock_acl"
systemctl is-active --quiet bluetooth.service
test "$(bluetoothctl list | grep -c '^Controller ')" -eq 1
bluetoothctl show | grep -F 'Powered: yes'
```

</details>

**Expected result:** Both hosts use the local Docker service. The normal
Compose files, paths, credential generation, policy, and config are ready, but
the normal agent is not running. BlueZ is active. Each host has one powered
controller. The named AppArmor profile and the authority lock are ready.

**Stop if:** A host check fails or an installed host file differs from the
release file.

These files can also support an Aster systemd deployment. This procedure does
not remove them. Use site package or configuration management to remove host
support only after it proves that no Aster deployment uses it.

### Step 2 — Load the BTLE image

Load and bind the BTLE image on each node:

```sh
docker image load --input \
  "aster-compose-agent-btle-$ASTER_RELEASE_ARCH.docker.tar" >/dev/null 2>&1
btle_agent_tag=$(jq -er '.images.btle_agent.transport_tag' release-manifest.json)
btle_agent_id=$(docker image inspect --format '{{.Id}}' "$btle_agent_tag")
btle_config_digest=$(jq -er '.images.btle_agent.config_digest' release-manifest.json)
btle_manifest_digest=$(jq -er '.images.btle_agent.manifest_digest' release-manifest.json)
case "$btle_agent_id" in
  "$btle_config_digest"|"$btle_manifest_digest") ;;
  *) exit 1 ;;
esac
export ASTER_AGENT_IMAGE_DIGEST="$btle_agent_id"
```

**Expected result:** The verified BTLE image ID is in
`ASTER_AGENT_IMAGE_DIGEST` on both nodes.

**Stop if:** The loaded image does not match the release manifest.

### Step 3 — Configure BTLE and install the roster

On each node, add this object to the schema 2 agent config. Use the other
node's mission node ID and the shared deployment scope ID.

```json
"btle": {
  "enabled": true,
  "peer": "PEER_MISSION_NODE_ID_HEX64",
  "deployment_scope_id": "DEPLOYMENT_SCOPE_ID_HEX64",
  "policy": "rostered",
  "emission_policy": "normal",
  "priority": 100,
  "credential": "aster-btle-roster"
}
```

On each node, set `mesh.bind` to `127.0.0.1:0` for this BTLE-only proof. Do not
configure an IP Event route to the BTLE peer. Check both conditions before you
recalculate `ASTER_AGENT_CONFIG_SHA256`:

```sh
jq -e '.mesh.bind == "127.0.0.1:0" and .mesh.peers == [] and .mesh.relay == null' \
  "$ASTER_AGENT_CONFIG_FILE" >/dev/null
export ASTER_AGENT_CONFIG_SHA256='<reviewed-64-lowercase-hex>'
test "$(sha256sum "$ASTER_AGENT_CONFIG_FILE" | cut -d' ' -f1)" = \
  "$ASTER_AGENT_CONFIG_SHA256"
```

Set `ASTER_AGENT_CONFIG_SHA256` from the protected review record. Do not print
the value.

<details>
<summary>Create, copy, and install the roster</summary>

On each node, prepare an owner-only transfer directory:

```sh
umask 077
install -d -m 0700 /tmp/aster-btle-roster
test -d /tmp/aster-btle-roster
test ! -L /tmp/aster-btle-roster
test "$(realpath -e -- /tmp/aster-btle-roster)" = /tmp/aster-btle-roster
test "$(stat -c '%u:%g %a' /tmp/aster-btle-roster)" = \
  "$(id -u):$(id -g) 700"
test ! -e /tmp/aster-btle-roster/roster.plain
test ! -L /tmp/aster-btle-roster/roster.plain
```

Roster protection is an external site prerequisite. This guide does not supply
host encryption or key management. Before any roster copy exists, the named
site custody owner must use an approved site procedure that checks both on the
staging host and both nodes. It must cover the temporary and final roster paths
and swap. It must exclude these paths from backups, snapshots, and removable
media. Use only the approved SSH path. Record the procedure, owner, mechanism
name, and pass or fail result in the protected site change record. Do not record
the roster. Stop if the procedure, owner, or mechanism is absent.

In the staging-host shell only, arm cleanup before you create the roster:

```sh
set -euo pipefail
cleanup_remote_rosters=0
cleanup_local_roster() {
  roster_dir=/tmp/aster-btle-roster
  roster_file="$roster_dir/roster.plain"
  if test -e "$roster_dir" || test -L "$roster_dir"; then
    test -d "$roster_dir" || return 1
    test ! -L "$roster_dir" || return 1
    test "$(realpath -e -- "$roster_dir")" = "$roster_dir" || return 1
    if test -e "$roster_file" || test -L "$roster_file"; then
      test -f "$roster_file" || return 1
      test ! -L "$roster_file" || return 1
      test "$(realpath -e -- "$roster_file")" = "$roster_file" || return 1
      rm -- "$roster_file" || return 1
    fi
    rmdir -- "$roster_dir" || return 1
  fi
}
cleanup_staging_roster() {
  cleanup_status=0
  if test "$cleanup_remote_rosters" -eq 1; then
    for target in "${ASTER_NODE_A_SSH:-}" "${ASTER_NODE_B_SSH:-}"; do
      if ! ssh "$target" '
        set -eu
        roster_dir=/tmp/aster-btle-roster
        roster_file=$roster_dir/roster.plain
        if test -e "$roster_dir" || test -L "$roster_dir"; then
          test -d "$roster_dir"
          test ! -L "$roster_dir"
          test "$(realpath -e -- "$roster_dir")" = "$roster_dir"
          if test -e "$roster_file" || test -L "$roster_file"; then
            test -f "$roster_file"
            test ! -L "$roster_file"
            test "$(realpath -e -- "$roster_file")" = "$roster_file"
            rm -- "$roster_file"
          fi
          rmdir -- "$roster_dir"
        fi
      '; then
        printf '%s\n' 'INCIDENT: remote roster cleanup failed' >&2
        cleanup_status=1
      fi
    done
  fi
  cleanup_local_roster || cleanup_status=1
  return "$cleanup_status"
}
trap cleanup_staging_roster EXIT
trap 'exit 1' HUP INT TERM
```

In that staging-host shell, open the [two-node roster
procedure](../quickstart/btle-linux-two-node.md#create-the-disposable-roster-credential).
Run only the code block that starts with `umask 077` and creates
`roster.plain`. Do not run later blocks in that section. Then check the source,
and copy it through the approved SSH path:

```sh
test -d /tmp/aster-btle-roster
test ! -L /tmp/aster-btle-roster
test "$(realpath -e -- /tmp/aster-btle-roster)" = /tmp/aster-btle-roster
test "$(stat -c '%u:%g %a' /tmp/aster-btle-roster)" = \
  "$(id -u):$(id -g) 700"
: "${ASTER_NODE_A_SSH:?set the SSH target for node A}"
: "${ASTER_NODE_B_SSH:?set the SSH target for node B}"
cleanup_remote_rosters=1
test -f /tmp/aster-btle-roster/roster.plain
test ! -L /tmp/aster-btle-roster/roster.plain
test "$(realpath -e -- /tmp/aster-btle-roster/roster.plain)" = \
  /tmp/aster-btle-roster/roster.plain
test "$(stat -c '%u:%g %a %h' \
  /tmp/aster-btle-roster/roster.plain)" = "$(id -u):$(id -g) 600 1"
scp -p /tmp/aster-btle-roster/roster.plain \
  "$ASTER_NODE_A_SSH:/tmp/aster-btle-roster/roster.plain"
scp -p /tmp/aster-btle-roster/roster.plain \
  "$ASTER_NODE_B_SSH:/tmp/aster-btle-roster/roster.plain"
ssh "$ASTER_NODE_A_SSH" \
  'cat -- /tmp/aster-btle-roster/roster.plain' \
  | cmp --silent /tmp/aster-btle-roster/roster.plain -
ssh "$ASTER_NODE_B_SSH" \
  'cat -- /tmp/aster-btle-roster/roster.plain' \
  | cmp --silent /tmp/aster-btle-roster/roster.plain -
```

On each node, check the received file. Then install it as a Compose secret:

```sh
export ASTER_BTLE_ROSTER_FILE="$ASTER_CONTROL_DIR/aster-btle-roster"
test -d /tmp/aster-btle-roster
test ! -L /tmp/aster-btle-roster
test "$(realpath -e -- /tmp/aster-btle-roster)" = /tmp/aster-btle-roster
cleanup_received_roster() {
  roster_dir=/tmp/aster-btle-roster
  roster_file="$roster_dir/roster.plain"
  test -d "$roster_dir" || return 1
  test ! -L "$roster_dir" || return 1
  test "$(realpath -e -- "$roster_dir")" = "$roster_dir" || return 1
  test -f "$roster_file" || return 1
  test ! -L "$roster_file" || return 1
  test "$(realpath -e -- "$roster_file")" = "$roster_file" || return 1
  rm -- "$roster_file" || return 1
  rmdir -- "$roster_dir" || return 1
}
trap cleanup_received_roster EXIT
trap 'exit 1' HUP INT TERM
test -f /tmp/aster-btle-roster/roster.plain
test ! -L /tmp/aster-btle-roster/roster.plain
test "$(realpath -e -- /tmp/aster-btle-roster/roster.plain)" = \
  /tmp/aster-btle-roster/roster.plain
test "$(stat -c '%u:%g %a %h' \
  /tmp/aster-btle-roster/roster.plain)" = "$(id -u):$(id -g) 600 1"
export ASTER_BTLE_ROSTER_NOT_AFTER="$(
  od --endian=big -An -tu8 -j25 -N8 \
    /tmp/aster-btle-roster/roster.plain | tr -d ' '
)"
test "$(date -u +%s)" -lt "$ASTER_BTLE_ROSTER_NOT_AFTER"
date -u --date="@$ASTER_BTLE_ROSTER_NOT_AFTER"
test ! -e "$ASTER_BTLE_ROSTER_FILE"
test ! -L "$ASTER_BTLE_ROSTER_FILE"
sudo install -o aster -g aster -m 0400 \
  /tmp/aster-btle-roster/roster.plain "$ASTER_BTLE_ROSTER_FILE"
cleanup_received_roster
trap - EXIT HUP INT TERM
```

Keep the staging shell open until both nodes install the roster. Then remove
all three transfer copies:

```sh
ssh "$ASTER_NODE_A_SSH" '
  set -eu
  test ! -e /tmp/aster-btle-roster/roster.plain
  test ! -L /tmp/aster-btle-roster/roster.plain
  test ! -d /tmp/aster-btle-roster
  test ! -L /tmp/aster-btle-roster
'
ssh "$ASTER_NODE_B_SSH" '
  set -eu
  test ! -e /tmp/aster-btle-roster/roster.plain
  test ! -L /tmp/aster-btle-roster/roster.plain
  test ! -d /tmp/aster-btle-roster
  test ! -L /tmp/aster-btle-roster
'
cleanup_remote_rosters=0
cleanup_staging_roster
trap - EXIT HUP INT TERM
```

If the staging-host shell is lost before this cleanup passes, do not resume the
transfer. Use **Staging-shell loss** in the Recovery section.

</details>

Record the printed expiry. Finish and remove the evaluation before it expires.
A new evaluation needs a new scope, roster, credential generation, and state.
Do not back up or restore this short-lived roster. If either node loses it,
use **Roster loss** in the Recovery section.

Use [Back up and recover](docker-compose.md#back-up-and-recover) for the normal
credential generation. Its encrypted backup, restore test, retention, and
failure rules apply. The BTLE roster is not part of that backup.

Use the fixed service identity:

<details>
<summary>Set and check the service identity on both nodes</summary>

```sh
validate_deployment_root() {
  case "$ASTER_DEPLOYMENT_ROOT" in /*) ;; *) return 1 ;; esac
  test "$ASTER_DEPLOYMENT_ROOT" != /
  test -d "$ASTER_DEPLOYMENT_ROOT"
  test ! -L "$ASTER_DEPLOYMENT_ROOT"
  test "$ASTER_DEPLOYMENT_ROOT" = "$(realpath -e -- "$ASTER_DEPLOYMENT_ROOT")"
  test "$ASTER_GENERATION_PARENT" = \
    "$ASTER_DEPLOYMENT_ROOT/credential-generations"
  test "$ASTER_CONTROL_DIR" = "$ASTER_DEPLOYMENT_ROOT/control"
  test "$ASTER_CREDENTIAL_POLICY_FILE" = \
    "$ASTER_CONTROL_DIR/aster-credential-policy.json"
  test "$ASTER_CREDENTIAL_GENERATION_DIR" = \
    "$ASTER_GENERATION_PARENT/generation-$ASTER_CREDENTIAL_GENERATION"
  test "$ASTER_STATE_DIR" = "$ASTER_DEPLOYMENT_ROOT/state"
  test "$ASTER_TRANSFER_DIR" = "$ASTER_DEPLOYMENT_ROOT/transfer"
  test "$ASTER_TOKEN_INPUT" = "$ASTER_DEPLOYMENT_ROOT/input/client-token"
  test "$ASTER_AGENT_CONFIG_FILE" = "$ASTER_DEPLOYMENT_ROOT/agent.json"
  test "$ASTER_BTLE_ROSTER_FILE" = "$ASTER_CONTROL_DIR/aster-btle-roster"
}
validate_deployment_root
sudo chown -R "$ASTER_UID:$ASTER_GID" "$ASTER_DEPLOYMENT_ROOT"
test -z "$(sudo find "$ASTER_DEPLOYMENT_ROOT" -xdev \
  \( ! -user "$ASTER_UID" -o ! -group "$ASTER_GID" \) -print -quit)"
```

</details>

**Expected result:** Both configs use only BTLE for the proof. Both nodes have
the same valid roster. The transfer copies are removed. The `aster` service
user owns each deployment root.

**Stop if:** The config has an IP route to the peer, a roster check fails, a
copy remains, or a custody check fails.

### Step 4 — Start both nodes

Run these helper definitions in each node's shell. The helper checks the latest
BTLE record since the current container process started. It also checks Docker
health for that process.

```sh
inspect_agent() {
  docker inspect --format \
    '{{.State.StartedAt}} {{.RestartCount}} {{.State.Status}} {{.State.Health.Status}}' \
    "$agent_container_id"
}

wait_for_btle() {
  local expected=$1 mark=${2:-} previous_start=${3:-}
  local process started_at restart_count state health record
  for _ in $(seq 1 45); do
    if process=$(inspect_agent) && \
      read -r started_at restart_count state health <<<"$process" && \
      test "$started_at" != "$previous_start" && \
      test "$state $health" = 'running healthy' && \
      record=$(docker logs --since "$started_at" --timestamps "$agent_container_id" 2>&1 | \
        awk -v mark="$mark" '$1 >= mark && $2 == "BTLE" && $3 ~ /^status=/ {
          sub(/^[^ ]+ /, "")
          record = $0
        } END {print record}') && \
      [[ $record == "$expected"?* ]] && \
      docker exec "$agent_container_id" /usr/local/bin/aster-compose-healthcheck && \
      test "$process" = "$(inspect_agent)"; then
      agent_process=$process
      return 0
    fi
    sleep 2
  done
  return 1
}
```

Start the agents:

<details>
<summary>Start and check the BTLE agent on both nodes</summary>

```sh
export ASTER_COMPOSE_FILE="$ASTER_ARTIFACT_DIR/compose.yaml"
export ASTER_BTLE_COMPOSE_FILE="$ASTER_ARTIFACT_DIR/compose.btle.yaml"
ASTER_ACTIVE_COMPOSE_FILES=(
  -f "$ASTER_COMPOSE_FILE"
  -f "$ASTER_BTLE_COMPOSE_FILE"
)
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" config --quiet
proof_passed=0
cleanup_node_proof() {
  cleanup_status=0
  if declare -F cleanup_operator_token >/dev/null; then
    cleanup_operator_token || cleanup_status=1
  fi
  if test "$proof_passed" -eq 0; then
    if ! stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"; then
      stop_after_failed_switch -f "$ASTER_COMPOSE_FILE" || cleanup_status=1
    fi
  fi
  return "$cleanup_status"
}
trap cleanup_node_proof EXIT
trap 'exit 1' HUP INT TERM
activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

Arm cleanup before the site restores the raw client token:

```sh
cleanup_operator_token() { sudo rm -f -- "$ASTER_TOKEN_INPUT"; }
```

Use the normal site mechanism to restore the raw client token at
`ASTER_TOKEN_INPUT` with owner `aster:aster`. Then check it:

```sh
sudo test -f "$ASTER_TOKEN_INPUT"
sudo test ! -L "$ASTER_TOKEN_INPUT"
case "$(sudo stat -c '%u:%g %a %h' "$ASTER_TOKEN_INPUT")" in
  "$ASTER_UID:$ASTER_GID 400 1"|"$ASTER_UID:$ASTER_GID 600 1") ;;
  *) exit 1 ;;
esac
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl status \
  >/dev/null
agent_container_id="$(
  docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" ps -q aster-agent
)"
test -n "$agent_container_id"
test "$(docker inspect --format '{{.AppArmorProfile}}' \
  "$agent_container_id")" = aster-compose-btle
wait_for_btle 'BTLE status=available support='
```

</details>

**Expected result:** Both agents are healthy. Both agents report BTLE as
available. The cleanup trap is active until the proof passes.

Record that the AppArmor profile check passed on both nodes. Do not record
container output.

**Stop if:** Activation, token validation, status, or BTLE availability fails.
The cleanup trap stops an unproven agent.

After any failed activation, proof, or recovery action, require cleanup on
both nodes. The failed shell runs its cleanup trap when it exits. In each node
shell that stays open, run:

```sh
cleanup_node_proof
trap - EXIT HUP INT TERM
test -z "$(
  docker compose -f "$ASTER_COMPOSE_FILE" \
    ps --status running -q aster-agent
)"
```

Do not continue until cleanup proves that both agents are stopped. If either
stop check fails, report an incident.

### Step 5 — Prove Event transfer

Prove both directions. Use a new message for each proof.

#### Direction A to B

<details>
<summary>Prove Event transfer from node A to node B</summary>

On node B, initialize one receiver journal and subscription:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-init --journal /transfer/btle-proof-receiver.redb \
  --client-id btle-proof-receiver >/dev/null
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  subscribe --journal /transfer/btle-proof-receiver.redb \
  --client-id btle-proof-receiver --scope demo/playground \
  --operation-key btle-proof-receiver/v1 mesh.messages >/dev/null
```

On node A, initialize one sender journal:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-init --journal /transfer/btle-proof.redb \
  --client-id btle-proof >/dev/null
```

For each proof, set a new message on both nodes. Publish on node A. Keep the
local sequence in the shell:

```sh
export PROOF_MESSAGE=btle-proof-initial
PROOF_SEQUENCE_A="$(
  docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
    --json publish --topic mesh.messages --scope demo/playground \
    --journal /transfer/btle-proof.redb --client-id btle-proof \
    "$PROOF_MESSAGE" 2>/dev/null | jq -er '.result.operationSequence'
)"
```

On node B, use the same `PROOF_MESSAGE` and wait up to three minutes:

```sh
export PROOF_MESSAGE=btle-proof-initial
for attempt in $(seq 1 90); do
  if docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
    query --topic mesh.messages --scope demo/playground \
    | grep -F -- "$PROOF_MESSAGE" >/dev/null; then
    break
  fi
  test "$attempt" -lt 90
  sleep 2
done
```

On node A, acknowledge the local sequence without printing it:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-ack --journal /transfer/btle-proof.redb \
  --client-id btle-proof --sequence "$PROOF_SEQUENCE_A" >/dev/null
unset PROOF_SEQUENCE_A
```

</details>

#### Direction B to A

<details>
<summary>Prove Event transfer from node B to node A</summary>

On node A, initialize a different receiver journal and subscription:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-init --journal /transfer/btle-proof-receiver-reverse.redb \
  --client-id btle-proof-receiver-reverse >/dev/null
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  subscribe --journal /transfer/btle-proof-receiver-reverse.redb \
  --client-id btle-proof-receiver-reverse --scope demo/playground \
  --operation-key btle-proof-receiver-reverse/v1 mesh.messages >/dev/null
```

On node B, initialize a different sender journal and publish:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-init --journal /transfer/btle-proof-reverse.redb \
  --client-id btle-proof-reverse >/dev/null
export PROOF_MESSAGE=btle-proof-b-to-a
PROOF_SEQUENCE_B="$(
  docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
    --json publish --topic mesh.messages --scope demo/playground \
    --journal /transfer/btle-proof-reverse.redb \
    --client-id btle-proof-reverse "$PROOF_MESSAGE" 2>/dev/null \
    | jq -er '.result.operationSequence'
)"
```

On node A, use the same `PROOF_MESSAGE` and wait up to three minutes:

```sh
export PROOF_MESSAGE=btle-proof-b-to-a
for attempt in $(seq 1 90); do
  if docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
    query --topic mesh.messages --scope demo/playground \
    | grep -F -- "$PROOF_MESSAGE" >/dev/null; then
    break
  fi
  test "$attempt" -lt 90
  sleep 2
done
```

On node B, acknowledge the local sequence without printing it:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-ack --journal /transfer/btle-proof-reverse.redb \
  --client-id btle-proof-reverse --sequence "$PROOF_SEQUENCE_B" >/dev/null
unset PROOF_SEQUENCE_B
```

</details>

**Expected result:** Each node receives one private Event from the other node.
Both sender journals record an acknowledgement.

**Stop if:** An Event does not arrive in three minutes or an acknowledgement
fails. On both nodes, use the failed-action cleanup and stopped-agent check
after Step 4.

### Step 6 — Prove recovery

Record one node as the recovery-test node. Run every recovery action in that
node's open shell, one action at a time. Use direction A to B for each Event
proof.

#### Adapter power cycle

This test disconnects every device on the adapter. Use wired input. Exit
Blueman Manager. If Blueman Applet is active, the block stops it and restores
it after the test. On one node, power-cycle the adapter:

<details>
<summary>Power-cycle one adapter and check recovery</summary>

```sh
blueman_applet_was_active=0
if systemctl --user is-active --quiet blueman-applet.service; then
  blueman_applet_was_active=1
fi
cleanup_adapter_test() {
  if ! sudo bluetoothctl power on >/dev/null 2>&1 || \
    ! bluetoothctl show | grep -F 'Powered: yes' >/dev/null; then
    printf '%s\n' 'INCIDENT: the Bluetooth adapter is not powered' >&2
  fi
  if test "$blueman_applet_was_active" -eq 1 && \
    { ! systemctl --user start blueman-applet.service || \
      ! systemctl --user is-active --quiet blueman-applet.service; }; then
    printf '%s\n' 'INCIDENT: Blueman Applet did not restart' >&2
  fi
  cleanup_node_proof
}
trap cleanup_adapter_test EXIT
trap 'exit 1' HUP INT TERM
if test "$blueman_applet_was_active" -eq 1; then
  systemctl --user stop blueman-applet.service
fi
! pgrep -f '^/usr/bin/python3 /usr/bin/blueman-applet( |$)' >/dev/null
! pgrep -f '^/usr/bin/python3 /usr/bin/blueman-manager( |$)' >/dev/null
mark=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
sudo bluetoothctl power off
bluetoothctl show | grep -F 'Powered: no' >/dev/null
wait_for_btle 'BTLE status=unavailable reason=ControllerUnpowered support=' "$mark"
powered_off_process=$agent_process
mark=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
sudo bluetoothctl power on
bluetoothctl show | grep -F 'Powered: yes' >/dev/null
wait_for_btle 'BTLE status=available support=' "$mark"
if test "$agent_process" != "$powered_off_process"; then
  read -r previous_started_at previous_restart_count _ <<<"$powered_off_process"
  read -r started_at restart_count _ <<<"$agent_process"
  test "$started_at" != "$previous_started_at"
  test "$restart_count" -gt "$previous_restart_count"
fi
if test "$blueman_applet_was_active" -eq 1; then
  systemctl --user start blueman-applet.service
  systemctl --user is-active --quiet blueman-applet.service
fi
trap cleanup_node_proof EXIT
```

</details>

The journal setup in **Step 5 — Prove Event transfer** runs once. For this
recovery proof, set `PROOF_MESSAGE=btle-proof-adapter` in both node shells.
Then repeat only publish, query, and acknowledge.

#### BlueZ restart

On one node only, restart BlueZ. Unconfirmed cleanup is terminal. Require
Compose to replace the agent process automatically. The new process must be
healthy and report BTLE as available.

```sh
previous_process=$(inspect_agent)
read -r previous_started_at previous_restart_count _ <<<"$previous_process"
sudo systemctl restart bluetooth.service
wait_for_btle 'BTLE status=available support=' '' "$previous_started_at"
read -r started_at restart_count _ <<<"$agent_process"
test "$restart_count" -gt "$previous_restart_count"
```

Set `PROOF_MESSAGE=btle-proof-bluez` in both node shells. Then repeat publish,
query, and acknowledge.

#### Agent restart

On one node only, restart the agent. Require the new process to be healthy
and report BTLE as available.

```sh
previous_process=$(inspect_agent)
read -r previous_started_at _ <<<"$previous_process"
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" restart aster-agent
wait_for_btle 'BTLE status=available support=' '' "$previous_started_at"
```

Set `PROOF_MESSAGE=btle-proof-agent` in both node shells. Then repeat publish,
query, and acknowledge.

#### Host restart

<details>
<summary>Restart one host and check recovery</summary>

Record the non-secret deployment values in the protected site change record.
Do not record the client token or roster. Get fresh recovery approval for the
exact generation. Confirm that its retention and mission authorization remain
valid. Stop if either check fails. Then restart one host:

```sh
sudo rm -f -- "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
trap - EXIT
trap 'cleanup_node_proof; exit 1' HUP INT TERM
if ! sudo reboot; then
  trap cleanup_node_proof EXIT
  trap 'exit 1' HUP INT TERM
  exit 1
fi
sleep 15
trap cleanup_node_proof EXIT
trap 'exit 1' HUP INT TERM
exit 1
```

Normal reboot ends the shell during the wait. If the shell remains, the
fallback exits and stops the unproven agent.

After reconnect, open a new Bash shell. Run the first shell block from
[Docker Compose container delivery](docker-compose.md) to restore
`activate_selected_generation`. Read back fresh recovery approval for the exact
generation. Confirm its retention and current mission authorization again.
Stop if either check fails. Then restore the exact recorded values:

```sh
export ASTER_ARTIFACT_DIR='<same absolute artifact directory>'
export ASTER_DEPLOYMENT_ROOT='<same absolute deployment root>'
export ASTER_AGENT_IMAGE_DIGEST='<same verified BTLE agent image ID>'
export ASTER_ADMIN_IMAGE_DIGEST='<same verified admin image ID>'
export ASTER_AGENT_CONFIG_SHA256='<same reviewed config hash>'
export ASTER_CREDENTIAL_GENERATION='<same generation ID>'
export ASTER_CREDENTIAL_GENERATION_DIR='<same generation directory>'
export COMPOSE_PROJECT_NAME='<same Compose project name>'
export ASTER_OPERATOR_UID="$(id -u)" ASTER_OPERATOR_GID="$(id -g)"
export ASTER_UID="$(id -u aster)" ASTER_GID="$(id -g aster)"
test -z "${DOCKER_HOST:-}"
test -z "${DOCKER_CONTEXT:-}"
test "$(docker context show)" = default
test "$(docker context inspect default \
  --format '{{(index .Endpoints "docker").Host}}')" = \
  unix:///var/run/docker.sock
test "$(docker info --format '{{.OSType}}')" = linux
docker_security_options="$(docker info --format '{{json .SecurityOptions}}')"
case "$docker_security_options" in
  *name=userns*|*name=rootless*) exit 1 ;;
esac
test "$(grep -c '^aster:' /etc/passwd)" -eq 1
test "$(grep -c '^aster:' /etc/group)" -eq 1
test "$ASTER_UID" -gt 0
test "$ASTER_UID" -lt 1000
test "$(getent passwd aster | cut -d: -f3)" = "$ASTER_UID"
test "$(getent passwd aster | cut -d: -f4)" = "$ASTER_GID"
test "$(getent passwd aster | cut -d: -f6)" = /var/lib/aster-agent
test "$(getent passwd aster | cut -d: -f7)" = /usr/sbin/nologin
test "$(getent group aster | cut -d: -f3)" = "$ASTER_GID"
test "$(sudo passwd --status aster | awk '{ print $2 }')" = L
export ASTER_GENERATION_PARENT="$ASTER_DEPLOYMENT_ROOT/credential-generations"
export ASTER_CONTROL_DIR="$ASTER_DEPLOYMENT_ROOT/control"
export ASTER_CREDENTIAL_POLICY_FILE="$ASTER_CONTROL_DIR/aster-credential-policy.json"
export ASTER_STATE_DIR="$ASTER_DEPLOYMENT_ROOT/state"
export ASTER_TRANSFER_DIR="$ASTER_DEPLOYMENT_ROOT/transfer"
export ASTER_TOKEN_INPUT="$ASTER_DEPLOYMENT_ROOT/input/client-token"
export ASTER_AGENT_CONFIG_FILE="$ASTER_DEPLOYMENT_ROOT/agent.json"
export ASTER_BTLE_ROSTER_FILE="$ASTER_CONTROL_DIR/aster-btle-roster"
export ASTER_COMPOSE_FILE="$ASTER_ARTIFACT_DIR/compose.yaml"
export ASTER_BTLE_COMPOSE_FILE="$ASTER_ARTIFACT_DIR/compose.btle.yaml"
ASTER_ACTIVE_COMPOSE_FILES=(
  -f "$ASTER_COMPOSE_FILE"
  -f "$ASTER_BTLE_COMPOSE_FILE"
)
validate_deployment_root() {
  case "$ASTER_DEPLOYMENT_ROOT" in /*) ;; *) return 1 ;; esac
  test "$ASTER_DEPLOYMENT_ROOT" != /
  test -d "$ASTER_DEPLOYMENT_ROOT"
  test ! -L "$ASTER_DEPLOYMENT_ROOT"
  test "$ASTER_DEPLOYMENT_ROOT" = "$(realpath -e -- "$ASTER_DEPLOYMENT_ROOT")"
  test "$ASTER_GENERATION_PARENT" = \
    "$ASTER_DEPLOYMENT_ROOT/credential-generations"
  test "$ASTER_CONTROL_DIR" = "$ASTER_DEPLOYMENT_ROOT/control"
  test "$ASTER_CREDENTIAL_POLICY_FILE" = \
    "$ASTER_CONTROL_DIR/aster-credential-policy.json"
  test "$ASTER_CREDENTIAL_GENERATION_DIR" = \
    "$ASTER_GENERATION_PARENT/generation-$ASTER_CREDENTIAL_GENERATION"
  test "$ASTER_STATE_DIR" = "$ASTER_DEPLOYMENT_ROOT/state"
  test "$ASTER_TRANSFER_DIR" = "$ASTER_DEPLOYMENT_ROOT/transfer"
  test "$ASTER_TOKEN_INPUT" = "$ASTER_DEPLOYMENT_ROOT/input/client-token"
  test "$ASTER_AGENT_CONFIG_FILE" = "$ASTER_DEPLOYMENT_ROOT/agent.json"
  test "$ASTER_BTLE_ROSTER_FILE" = "$ASTER_CONTROL_DIR/aster-btle-roster"
}
validate_deployment_root
systemctl is-active --quiet bluetooth.service
test "$(bluetoothctl list | grep -c '^Controller ')" -eq 1
bluetoothctl show | grep -F 'Powered: yes'
sudo cmp --silent "$ASTER_ARTIFACT_DIR/aster-bluez.conf" \
  /usr/share/dbus-1/system.d/aster-bluez.conf
sudo cmp --silent "$ASTER_ARTIFACT_DIR/aster-compose-btle.apparmor" \
  /etc/apparmor.d/aster-compose-btle
sudo cmp --silent "$ASTER_ARTIFACT_DIR/aster.tmpfiles" \
  /usr/lib/tmpfiles.d/aster.conf
test "$(sudo stat -c '%u:%g %a %h' \
  /run/aster-agent/btle-authority.lock)" = '0:0 440 1'
expected_lock_acl="$(printf \
  'user::r--\nuser:%s:r--\ngroup::---\nmask::r--\nother::---' "$ASTER_UID")"
test "$(sudo getfacl -cnp /run/aster-agent/btle-authority.lock)" = \
  "$expected_lock_acl"
sudo test -f "$ASTER_BTLE_ROSTER_FILE"
sudo test ! -L "$ASTER_BTLE_ROSTER_FILE"
test "$ASTER_BTLE_ROSTER_FILE" = \
  "$(sudo realpath -e -- "$ASTER_BTLE_ROSTER_FILE")"
test "$(sudo stat -c '%u:%g %a %h' "$ASTER_BTLE_ROSTER_FILE")" = \
  "$ASTER_UID:$ASTER_GID 400 1"
ASTER_BTLE_ROSTER_NOT_AFTER="$(
  sudo od --endian=big -An -tu8 -j25 -N8 \
    "$ASTER_BTLE_ROSTER_FILE" | tr -d ' '
)"
test "$(date -u +%s)" -lt "$ASTER_BTLE_ROSTER_NOT_AFTER"
sudo apparmor_parser -r -W /etc/apparmor.d/aster-compose-btle
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" config --quiet
proof_passed=0
cleanup_node_proof() {
  cleanup_status=0
  if declare -F cleanup_operator_token >/dev/null; then
    cleanup_operator_token || cleanup_status=1
  fi
  if test "$proof_passed" -eq 0; then
    if ! stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"; then
      stop_after_failed_switch -f "$ASTER_COMPOSE_FILE" || cleanup_status=1
    fi
  fi
  return "$cleanup_status"
}
trap cleanup_node_proof EXIT
trap 'exit 1' HUP INT TERM
activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

If a roster check fails, keep the agent stopped and use **Recovery — Roster
loss**.

Run the helper definitions from **Step 4 — Start both nodes** in this shell.
Require the current agent process to be healthy and report BTLE as available:

```sh
agent_container_id="$(
  docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" ps -q aster-agent
)"
test -n "$agent_container_id"
wait_for_btle 'BTLE status=available support='
```

Arm cleanup before the site restores the raw client token:

```sh
cleanup_operator_token() { sudo rm -f -- "$ASTER_TOKEN_INPUT"; }
```

Restore the raw client token at `ASTER_TOKEN_INPUT` through the site mechanism.
Then check it:

```sh
sudo test -f "$ASTER_TOKEN_INPUT"
sudo test ! -L "$ASTER_TOKEN_INPUT"
case "$(sudo stat -c '%u:%g %a %h' "$ASTER_TOKEN_INPUT")" in
  "$ASTER_UID:$ASTER_GID 400 1"|"$ASTER_UID:$ASTER_GID 600 1") ;;
  *) exit 1 ;;
esac
```

Set `PROOF_MESSAGE=btle-proof-host` in both node shells. Run only the publish,
query, and acknowledge blocks in **Step 5 — Prove Event transfer**. Do not run
`publication-init` or `subscribe` again. Then run this block on both nodes:

```sh
cleanup_operator_token
proof_passed=1
trap - EXIT HUP INT TERM
```

</details>

**Expected result:** The healthy agent reports `ControllerUnpowered` when the
controller is off. That process or its automatic replacement reports BTLE as
available after power returns.
A BlueZ restart causes automatic process replacement. BTLE becomes available
after each action. Event transfer succeeds after all recovery tests.

**Stop if:** The adapter test does not show unavailable and available. Stop if
the BlueZ test does not increase the container restart count. Stop if an agent
or host restart does not return BTLE to available. Also stop if Event transfer
or a host or roster check fails. On both nodes, use the failed-action cleanup
and stopped-agent check after Step 4.

### Step 7 — Stop and remove

Complete these actions on both nodes:

1. Check the final approvals and the mission result.
2. Stop the agents and remove the containers.
3. Return file custody to the operator.
4. Remove the active credential generation with the normal Compose guide.
5. Remove only the checked BTLE roster, journals, config, and state.

<details>
<summary>Stop and remove the evaluation</summary>

This evaluation uses one credential generation. Do not add a second generation
to it. Before any command below, read back the final approval for the current
generation, the mission revocation or rekey result, and the separate approval
to remove application state. Require evidence that both nodes received the
mission revocation or rekey. Local deletion is not mission revocation. If a
disconnected node did not receive the change, stop and keep the mission action
open. Stop if any check fails. Confirm that no retained generation exists:

```sh
test "$(sudo find "$ASTER_GENERATION_PARENT" -mindepth 1 -maxdepth 1 \
  -type d -name 'generation-*' -print)" = \
  "$ASTER_CREDENTIAL_GENERATION_DIR"
```

If the staging-host shell is not open, open a new shell there. Run this check
in the staging-host shell, the node A shell, and the node B shell. Confirm that
no transfer copy remains:

```sh
test ! -e /tmp/aster-btle-roster/roster.plain
test ! -L /tmp/aster-btle-roster/roster.plain
test ! -d /tmp/aster-btle-roster
test ! -L /tmp/aster-btle-roster
```

Then run on both nodes:

```sh
validate_deployment_root
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" down
```

Do not remove data on either node until this stop block passes on both nodes.
Then run on both nodes:

```sh
sudo rm -f -- "$ASTER_TOKEN_INPUT"
trap - EXIT HUP INT TERM
```

Restore operator custody after the containers stop:

```sh
validate_deployment_root
sudo chown -R "$ASTER_OPERATOR_UID:$ASTER_OPERATOR_GID" \
  "$ASTER_DEPLOYMENT_ROOT"
export ASTER_UID="$ASTER_OPERATOR_UID"
export ASTER_GID="$ASTER_OPERATOR_GID"
test -z "$(find "$ASTER_DEPLOYMENT_ROOT" -xdev \
  \( ! -user "$ASTER_UID" -o ! -group "$ASTER_GID" \) -print -quit)"
```

Complete the current-generation removal in [Stop, clean up, and
remove](docker-compose.md#stop-clean-up-and-remove). This removes permission,
proves the denied access, and removes the four generation files. Do not
continue until the checked generation is absent:

```sh
test ! -e "$ASTER_CREDENTIAL_GENERATION_DIR"
```

Then remove only the checked BTLE files and evaluation state:

```sh
test "$ASTER_BTLE_ROSTER_FILE" = "$ASTER_CONTROL_DIR/aster-btle-roster"
if test -e "$ASTER_BTLE_ROSTER_FILE" || test -L "$ASTER_BTLE_ROSTER_FILE"; then
  test -f "$ASTER_BTLE_ROSTER_FILE"
  test ! -L "$ASTER_BTLE_ROSTER_FILE"
  test "$ASTER_BTLE_ROSTER_FILE" = \
    "$(realpath -e -- "$ASTER_BTLE_ROSTER_FILE")"
  test "$(stat -c '%u:%g %a %h' "$ASTER_BTLE_ROSTER_FILE")" = \
    "$ASTER_UID:$ASTER_GID 400 1"
  sudo rm -- "$ASTER_BTLE_ROSTER_FILE"
fi
for journal in btle-proof.redb btle-proof-receiver.redb \
  btle-proof-reverse.redb btle-proof-receiver-reverse.redb; do
  path="$ASTER_TRANSFER_DIR/$journal"
  if test -e "$path"; then
    test "$path" = "$(realpath -e -- "$path")"
    test -f "$path"
    test ! -L "$path"
    sudo rm -- "$path"
  fi
done
test "$ASTER_STATE_DIR" = "$ASTER_DEPLOYMENT_ROOT/state"
test "$ASTER_STATE_DIR" = "$(realpath -e -- "$ASTER_STATE_DIR")"
test -d "$ASTER_STATE_DIR"
test ! -L "$ASTER_STATE_DIR"
sudo find "$ASTER_STATE_DIR" -xdev -depth -delete
test "$ASTER_AGENT_CONFIG_FILE" = "$ASTER_DEPLOYMENT_ROOT/agent.json"
test "$ASTER_AGENT_CONFIG_FILE" = "$(realpath -e -- "$ASTER_AGENT_CONFIG_FILE")"
test -f "$ASTER_AGENT_CONFIG_FILE"
test ! -L "$ASTER_AGENT_CONFIG_FILE"
sudo rm -- "$ASTER_AGENT_CONFIG_FILE"
for directory in "$ASTER_TRANSFER_DIR" "$ASTER_DEPLOYMENT_ROOT/input" \
  "$ASTER_CONTROL_DIR" "$ASTER_GENERATION_PARENT"; do
  test "$directory" = "$(realpath -e -- "$directory")"
  test -d "$directory"
  test ! -L "$directory"
  sudo rmdir -- "$directory"
done
sudo rmdir -- "$ASTER_DEPLOYMENT_ROOT"
test ! -e "$ASTER_BTLE_ROSTER_FILE"
test ! -e "$ASTER_STATE_DIR"
test ! -e "$ASTER_DEPLOYMENT_ROOT"
```

</details>

**Expected result:** Both agents and their containers are absent. The checked
credential generation, roster, journals, config, state, and deployment roots
are absent.

**Stop if:** An approval is missing, a retained generation exists, a path
check fails, or a file is not the expected file.

Do not reuse the roster or state path. Report any remaining logs, backups,
snapshots, swap, or media through the normal lifecycle process.

The evaluation removal keeps the shared host support files and the locked
`aster` account. Remove them only in a separate approved host change after it
proves that no Compose or systemd deployment uses them.

## Recovery

Use this section only when the normal path cannot continue.

### Staging-shell loss

Treat a lost staging-host shell as a failed roster transfer. Do not resume it.
Open a new staging-host shell and restore the two approved SSH target values.
Run only the cleanup-definition block in Step 3. Then run:

```sh
cleanup_remote_rosters=1
cleanup_staging_roster
trap - EXIT HUP INT TERM
```

Run the Step 7 transfer-copy check on the staging host and both nodes. Restore
any missing node shell as described in **Roster loss**. On both nodes, select
only the base Compose file with
`ASTER_ACTIVE_COMPOSE_FILES=(-f "$ASTER_COMPOSE_FILE")`. Complete Step 7 for
the incomplete evaluation after the required approvals. Start again at Step 1
with a new deployment root, project name, scope, roster, credential generation,
state, and config.

**Expected result:** No transfer copy or incomplete evaluation remains.

**Stop if:** Cleanup or any absence check fails. Report an incident.

### Node-shell loss

Treat a node-shell hard loss as a failed evaluation. This includes host power
loss and a shell that ends without running its traps. On both nodes, open a new
Bash shell. Run the first shell block from the normal Compose guide. Restore
the exact recorded non-secret values with the **Host restart** bootstrap, but
stop after `validate_deployment_root`. Then run:

```sh
ASTER_ACTIVE_COMPOSE_FILES=(-f "$ASTER_COMPOSE_FILE")
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
sudo rm -f -- "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
test -z "$(
  docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" \
    ps --status running -q aster-agent
)"
```

If roster transfer was in progress, complete **Staging-shell loss**. Then use
Step 7 on both nodes after the required approvals. Start again at Step 1 with
new values.

**Expected result:** Both agents stop, operator token files are absent, and the
failed evaluation is removed.

**Stop if:** Either agent still runs or any cleanup check fails. Report an
incident.

### Roster loss

Use the two recorded node shells. If a shell is not available, open a new Bash
shell. Run the first shell block from the normal Compose guide. Restore the
exact recorded non-secret values with the **Host restart** bootstrap. Stop that
bootstrap after `validate_deployment_root`. Skip its roster checks and agent
activation.

Do not restart an agent that lost its roster. On both nodes, stop the old agent
and confirm that it is stopped. Use the base Compose file because the BTLE
override requires the missing roster:

```sh
ASTER_ACTIVE_COMPOSE_FILES=(-f "$ASTER_COMPOSE_FILE")
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

Run **Stop and remove** for the old evaluation. The removal accepts an absent
roster. Then use **Step 1 — Prepare both nodes** through **Step 5 — Prove Event
transfer** with a new deployment root, project name, scope, roster, credential
generation, state, and config.

**Expected result:** Both old agents are stopped. The replacement evaluation
uses new values and passes the two-way Event proof.

**Stop if:** Either old agent still runs or the new evaluation reuses its
deployment root, project name, scope, roster, credential generation, state, or
config.

### Expiring roster

Do not replace a live roster file. Before expiry, prepare a new evaluation on
both nodes with these new values:

- deployment root and Compose project name;
- deployment scope and roster;
- credential generation and state directory;
- agent config and config hash.

<details>
<summary>Replace an expiring evaluation</summary>

Keep the two old node shells open and unchanged. Open two new node shells. Use
**Step 1 — Prepare both nodes** through **Step 3 — Configure BTLE and install
the roster** in the new shells. Use only new evaluation values there. Keep the
old evaluation running while you prepare the new evaluation.

If an old shell or a completed Step 3 shell is not available, open a new Bash
shell. Run the first shell block from the normal Compose guide. Restore the
exact recorded non-secret values with the **Host restart** bootstrap. Stop that
bootstrap after
`docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" config --quiet`. Do not
activate an agent.

If a new shell closes before Step 3 completes, do not resume that evaluation.
Restore its exact recorded non-secret values with the **Host restart**
bootstrap, but stop after `validate_deployment_root`. Select only the base
Compose file with `ASTER_ACTIVE_COMPOSE_FILES=(-f "$ASTER_COMPOSE_FILE")`.
Use Step 7 to remove the incomplete evaluation after the required approvals.
Start again with new values.

When both new nodes are ready, stop each old agent in its old or restored
shell:

```sh
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

In both new-node shells, start the new agents with **Step 4 — Start both
nodes**. Its cleanup trap stops a new agent if activation, token validation,
or proof fails.
Run **Step 5 — Prove Event transfer**.
If all proof commands pass, run this block in both new shells:

```sh
cleanup_operator_token
proof_passed=1
trap - EXIT HUP INT TERM
```

If activation, token validation, status, or proof fails, use the failed-action
cleanup on both new nodes. The site incident owner must record the retention
decision, approval, and retention end for the failed generation and state. If
retention is not approved, use Step 7 removal. Do not retry with its deployment
root, project name, scope, roster, credential generation, state, or config.

Only after a failed new switch and approved rollback may you reactivate the old
evaluation. If the new proof passed, do not reactivate it. For an approved
rollback, use the exact procedure in
[Rotate, roll back, and retain](docker-compose.md#rotate-roll-back-and-retain).
For each old generation, read back approval for the exact rollback action.
Require the authority to confirm that the generation is present, intact,
within retention, and not finally removed. Do not use roster validity as
rollback approval. Confirm current mission authorization and rekey status on
both nodes. Do not reactivate a revoked generation. Then check the old roster
expiry in each old shell:

```sh
validate_deployment_root
sudo test -f "$ASTER_BTLE_ROSTER_FILE"
sudo test ! -L "$ASTER_BTLE_ROSTER_FILE"
test "$ASTER_BTLE_ROSTER_FILE" = \
  "$(sudo realpath -e -- "$ASTER_BTLE_ROSTER_FILE")"
test "$(sudo stat -c '%u:%g %a %h' "$ASTER_BTLE_ROSTER_FILE")" = \
  "$ASTER_UID:$ASTER_GID 400 1"
old_roster_not_after="$(
  sudo od --endian=big -An -tu8 -j25 -N8 \
    "$ASTER_BTLE_ROSTER_FILE" | tr -d ' '
)"
test "$(date -u +%s)" -lt "$old_roster_not_after"
```

If both old rosters are valid, run this block in both old shells:

```sh
proof_passed=0
trap cleanup_node_proof EXIT
trap 'exit 1' HUP INT TERM
activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

On each old node, restore the raw client token and run the token check block in
**Host restart**. Set `PROOF_MESSAGE=btle-proof-rollback` in both old-node
shells. Run only the publish, query, and acknowledge blocks in **Step 5 — Prove
Event transfer**. Do not run `publication-init` or `subscribe` again. On each
old node, run
`cleanup_operator_token`, set `proof_passed=1`, and run
`trap - EXIT HUP INT TERM`. If the proof fails on one node, run
`cleanup_node_proof` and `trap - EXIT HUP INT TERM` on the other old node. If
either roster expired, keep both evaluations stopped.

After the new proof passes, remove the old evaluation with **Stop and remove**.
Do not reuse its roster, state, project name, or deployment scope.

</details>

**Expected result:** The new evaluation passes before the old evaluation is
removed. After a failed switch, the operator may restore the old evaluation
only while both old rosters and both rollback approvals are valid.

**Stop if:** A new proof fails and an old roster or rollback check fails. Keep
both evaluations stopped.
