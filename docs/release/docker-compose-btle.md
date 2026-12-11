# Docker Compose BTLE

This procedure adds the unqualified BTLE evaluation profile to the normal
Compose deployment. Use a native, rootful Linux Docker host with BlueZ and
AppArmor. The roster expires after six hours. Do not use this profile in
production.

Do not use Docker user namespace remapping. It changes the container user ID,
so the host BlueZ policy does not apply to the `aster` service user.

The profile adds one BTLE agent image, host networking, the read-only system
D-Bus socket, a read-only roster, a read-only authority lock, and host policy.
It does not change normal Compose or add a broker.

## Prepare both nodes

Use two separate shell sessions. Run this procedure on node A and node B. Each
node needs a different `ASTER_DEPLOYMENT_ROOT`, state directory, config, node
identity, and transfer directory. Configure each node's BTLE peer as the other
node's mission node ID.

Both mission bundles must authorize the two nodes as peers and authorize
`mesh.messages@demo/playground`. Each node also needs a valid application token
for the `asterctl` commands below.

On each node, complete [Configure and validate without a daemon lifecycle
test](docker-compose.md#configure-and-validate-without-a-daemon-lifecycle-test).
Stop before **Activate and verify**. Do not start the normal agent.

Install the host files. If a file exists, require the same release file. Do not
replace a different file.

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
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/aster.conf
test "$(sudo stat -c '%u:%g %a %h' \
  /run/aster-agent/btle-authority.lock)" = '0:0 440 1'
expected_lock_acl="$(printf \
  'user::r--\nuser:%s:r--\ngroup::---\nmask::r--\nother::---' "$ASTER_UID")"
test "$(sudo getfacl -cnp /run/aster-agent/btle-authority.lock)" = \
  "$expected_lock_acl"
systemctl is-active --quiet bluetooth.service
bluetoothctl show | grep -F 'Powered: yes'
```

These files can also support an Aster systemd deployment. This procedure does
not remove them. Use site package or configuration management to remove host
support only after it proves that no Aster deployment uses it.

## Load the BTLE image

Load and bind the BTLE image on each node:

```sh
docker image load --input \
  "aster-compose-agent-btle-$ASTER_RELEASE_ARCH.docker.tar"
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

## Configure BTLE

Add this object to the schema 2 agent config. Use the other node's mission node
ID and the shared deployment scope ID.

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

For a BTLE-only proof, set `mesh.bind` to `127.0.0.1:0`. Do not configure an IP
Event route to the BTLE peer. Check both conditions before you recalculate
`ASTER_AGENT_CONFIG_SHA256`:

```sh
jq -e '.mesh.bind == "127.0.0.1:0" and .mesh.peers == [] and .mesh.relay == null' \
  "$ASTER_AGENT_CONFIG_FILE" >/dev/null
```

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

On a clean staging host, open the [two-node roster
procedure](../quickstart/btle-linux-two-node.md#create-the-disposable-roster-credential).
Run only the code block that starts with `umask 077` and creates
`roster.plain`. Do not run later blocks in that section. Check the source, and
copy it through the approved SSH path:

```sh
set -euo pipefail
test -d /tmp/aster-btle-roster
test ! -L /tmp/aster-btle-roster
test "$(realpath -e -- /tmp/aster-btle-roster)" = /tmp/aster-btle-roster
test "$(stat -c '%u:%g %a' /tmp/aster-btle-roster)" = \
  "$(id -u):$(id -g) 700"
: "${ASTER_NODE_A_SSH:?set the SSH target for node A}"
: "${ASTER_NODE_B_SSH:?set the SSH target for node B}"
cleanup_remote_rosters=1
cleanup_staging_roster() {
  cleanup_status=0
  if test "$cleanup_remote_rosters" -eq 1; then
    for target in "$ASTER_NODE_A_SSH" "$ASTER_NODE_B_SSH"; do
      if ! ssh "$target" \
        'rm -f -- /tmp/aster-btle-roster/roster.plain && rmdir -- /tmp/aster-btle-roster'; then
        printf '%s\n' 'INCIDENT: remote roster cleanup failed' >&2
        cleanup_status=1
      fi
    done
  fi
  rm -f -- /tmp/aster-btle-roster/roster.plain || cleanup_status=1
  rmdir -- /tmp/aster-btle-roster || cleanup_status=1
  return "$cleanup_status"
}
trap cleanup_staging_roster EXIT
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
  rm -f -- /tmp/aster-btle-roster/roster.plain || return 1
  rmdir -- /tmp/aster-btle-roster || return 1
}
trap cleanup_received_roster EXIT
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
trap - EXIT
```

Keep the staging shell open until both nodes install the roster. Then remove
all three transfer copies:

```sh
cleanup_remote_rosters=0
cleanup_staging_roster
trap - EXIT
```

Record the printed expiry. Finish and remove the evaluation before it expires.
A new evaluation needs a new scope, roster, credential generation, and state.
Do not back up or restore this short-lived roster. If either node loses it,
use **Recover from roster loss**.

Use the fixed service identity:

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

## Start both nodes

Run this block in each node's shell:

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
    stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}" || \
      cleanup_status=1
  fi
  return "$cleanup_status"
}
if test "${ASTER_STOP_ON_PROOF_FAILURE:-0}" = 1; then
  trap cleanup_node_proof EXIT
fi
activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

Arm cleanup before the site restores the raw client token:

```sh
cleanup_operator_token() { sudo rm -f -- "$ASTER_TOKEN_INPUT"; }
if test "${ASTER_STOP_ON_PROOF_FAILURE:-0}" = 0; then
  trap cleanup_operator_token EXIT
fi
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
```

## Prove one Event

On node B, initialize one receiver journal and subscription:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-init --journal /transfer/btle-proof-receiver.redb \
  --client-id btle-proof-receiver
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  subscribe --journal /transfer/btle-proof-receiver.redb \
  --client-id btle-proof-receiver --scope demo/playground \
  --operation-key btle-proof-receiver/v1 mesh.messages
```

On node A, initialize one sender journal:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-init --journal /transfer/btle-proof.redb --client-id btle-proof
```

For each proof, set a new message on both nodes. Publish on node A and record
the printed sequence:

```sh
export PROOF_MESSAGE=btle-proof-initial
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publish --topic mesh.messages --scope demo/playground \
  --journal /transfer/btle-proof.redb --client-id btle-proof \
  "$PROOF_MESSAGE"
```

On node B, use the same `PROOF_MESSAGE` and wait up to three minutes:

```sh
for attempt in $(seq 1 90); do
  if docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
    query --topic mesh.messages --scope demo/playground \
    | grep -F -- "$PROOF_MESSAGE"; then
    break
  fi
  test "$attempt" -lt 90
  sleep 2
done
```

On node A, acknowledge the printed sequence:

```sh
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" run --rm asterctl \
  publication-ack --journal /transfer/btle-proof.redb \
  --client-id btle-proof --sequence PRINTED_SEQUENCE
```

## Prove recovery

Use a fresh log marker for each action:

```sh
wait_for_btle() {
  expected=$1
  since=$2
  for attempt in $(seq 1 45); do
    if docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" \
      logs --no-color --since "$since" aster-agent \
      | grep -F "BTLE status=$expected" >/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}
wait_for_btle_transition() {
  since=$1
  for attempt in $(seq 1 45); do
    if docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" \
      logs --no-color --since "$since" aster-agent | awk '
        /BTLE status=unavailable / { lost=1; next }
        lost && /BTLE status=available / { restored=1 }
        END { exit !(lost && restored) }
      '; then return 0; fi
    sleep 2
  done
  return 1
}
```

This test disconnects every device on the adapter. Use wired input. Exit
Blueman Manager. If Blueman Applet is active, the block stops it and restores
it after the test. On one node, power-cycle the adapter:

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
  cleanup_operator_token
}
trap cleanup_adapter_test EXIT
if test "$blueman_applet_was_active" -eq 1; then
  systemctl --user stop blueman-applet.service
fi
! pgrep -f '^/usr/bin/python3 /usr/bin/blueman-applet( |$)' >/dev/null
! pgrep -f '^/usr/bin/python3 /usr/bin/blueman-manager( |$)' >/dev/null
mark=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
sudo bluetoothctl power off
wait_for_btle unavailable "$mark"
mark=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
sudo bluetoothctl power on
wait_for_btle available "$mark"
bluetoothctl show | grep -F 'Powered: yes' >/dev/null
if test "$blueman_applet_was_active" -eq 1; then
  systemctl --user start blueman-applet.service
  systemctl --user is-active --quiet blueman-applet.service
fi
trap cleanup_operator_token EXIT
```

The journal setup in **Prove one Event** runs once. For this recovery proof,
repeat only publish, query, and acknowledge with
`PROOF_MESSAGE=btle-proof-adapter`.

Restart BlueZ and require loss followed by recovery:

```sh
mark=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
sudo systemctl restart bluetooth.service
wait_for_btle_transition "$mark"
```

Repeat publish, query, and acknowledge with
`PROOF_MESSAGE=btle-proof-bluez`.

Restart the agent:

```sh
mark=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" restart aster-agent
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" \
  up -d --wait --wait-timeout 60 aster-agent
wait_for_btle available "$mark"
```

Repeat publish, query, and acknowledge with
`PROOF_MESSAGE=btle-proof-agent`.

### Prove host restart recovery

Record the non-secret deployment values in the protected site change record.
Do not record the client token or roster. Restart one host:

```sh
sudo rm -f -- "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
trap - EXIT
sudo reboot
```

After reconnect, open a new Bash shell. Run the first shell block from
[Docker Compose container delivery](docker-compose.md) to restore
`activate_selected_generation`. Restore the exact recorded values:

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
    stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}" || \
      cleanup_status=1
  fi
  return "$cleanup_status"
}
trap cleanup_node_proof EXIT
mark=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

If a roster check fails, keep the agent stopped and use **Recover from roster
loss**.

Require BTLE availability:

```sh
wait_for_btle() {
  expected=$1
  since=$2
  for attempt in $(seq 1 45); do
    if docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" \
      logs --no-color --since "$since" aster-agent \
      | grep -F "BTLE status=$expected" >/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}
wait_for_btle available "$mark"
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

Set `PROOF_MESSAGE=btle-proof-host`. Run only the publish, query, and
acknowledge blocks in **Prove one Event**. Do not run `publication-init` or
`subscribe` again. Then run this block on both nodes:

```sh
cleanup_operator_token
proof_passed=1
trap - EXIT
```

## Recover from roster loss

Do not restart an agent that lost its roster. On both nodes, stop the old agent
and confirm that it is stopped. Use the base Compose file because the BTLE
override requires the missing roster:

```sh
ASTER_ACTIVE_COMPOSE_FILES=(-f "$ASTER_COMPOSE_FILE")
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

Run **Stop and remove the evaluation** for the old evaluation. The removal
accepts an absent roster. Then use **Prepare both nodes** through **Prove one
Event** with a new deployment root, project name, scope, roster, credential
generation, state, and config.

## Replace an expiring evaluation

Do not replace a live roster file. Before expiry, prepare a new evaluation on
both nodes with these new values:

- deployment root and Compose project name;
- deployment scope and roster;
- credential generation and state directory;
- agent config and config hash.

Use **Prepare both nodes** through **Configure BTLE** for the new evaluation.
Keep the old evaluation running and unchanged while you prepare the new one.
When both new nodes are ready, stop each old agent in its recorded shell:

```sh
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

In both new-node shells, enable failure cleanup:

```sh
export ASTER_STOP_ON_PROOF_FAILURE=1
```

Then start both new agents with **Start both nodes**. Its cleanup trap stops a new
agent if activation, token validation, or proof fails. Run **Prove one Event**.
If all proof commands pass, run this block in both new shells:

```sh
cleanup_operator_token
proof_passed=1
trap - EXIT
```

If activation, token validation, status, or proof fails, its shell stops that
node's new agent. Run
`cleanup_node_proof` and `trap - EXIT` in the other new-node shell. Then check
the old roster expiry in each old shell:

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
activate_selected_generation "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
```

On each old node, restore the raw client token and run the token check block in
**Prove host restart recovery**. Set `PROOF_MESSAGE=btle-proof-rollback`. Run
only the publish, query, and acknowledge blocks in **Prove one Event**. Do not
run `publication-init` or `subscribe` again. On each old node, run
`cleanup_operator_token`, set `proof_passed=1`, and run `trap - EXIT`. If the
proof fails on one node, run `cleanup_node_proof` and `trap - EXIT` on the
other old node. If either roster expired, keep both evaluations stopped.

After the new proof passes, remove the old evaluation with **Stop and remove
the evaluation**. Do not reuse its roster, state, project name, or deployment
scope.

## Stop and remove the evaluation

This evaluation uses one credential generation. Do not add a second generation
to it. Before any command below, read back the final approval for the current
generation, the mission revocation or rekey result, and the separate approval
to remove application state. Stop if any check fails. Confirm that no retained
generation exists:

```sh
test "$(sudo find "$ASTER_GENERATION_PARENT" -mindepth 1 -maxdepth 1 \
  -type d -name 'generation-*' -print)" = \
  "$ASTER_CREDENTIAL_GENERATION_DIR"
```

Then run on both nodes:

```sh
validate_deployment_root
stop_after_failed_switch "${ASTER_ACTIVE_COMPOSE_FILES[@]}"
docker compose "${ASTER_ACTIVE_COMPOSE_FILES[@]}" down
sudo rm -f -- "$ASTER_TOKEN_INPUT"
trap - EXIT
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
for journal in btle-proof.redb btle-proof-receiver.redb; do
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

Do not reuse the roster or state path. Report any remaining logs, backups,
snapshots, swap, or media through the normal lifecycle process.

The evaluation removal keeps the shared host support files and the locked
`aster` account. Remove them only in a separate approved host change after it
proves that no Compose or systemd deployment uses them.
