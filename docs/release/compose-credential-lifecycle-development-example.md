# Selected-site Compose credential lifecycle development annex

Clean Room — Privileged.

## Status

- Environment: local Ubuntu x86_64 with Docker Desktop and one disposable
  Linux Docker daemon
- Site owner: Andrii Sirak
- Aster operator: Andrii Sirak
- Lifecycle authority: Andrii Sirak
- Mission authority: Andrii Sirak
- Acceptance: the prior local run passed; changed procedure checks are pending;
  team acceptance is pending

This annex uses [Decision 0048](../decisions/0048-compose-credential-lifecycle-procedures.md).
It does not qualify Docker Desktop or prove production readiness.

This run did not use direct Docker Desktop bind mounts. It used a disposable
Linux Docker daemon with `overlay2`. The prior 17-check run passed against the
signed code source in the evidence. Changed procedure checks need a signed
procedure revision and a new result.

## Local environment

### Start the selected local daemon

Run this block on the local PC from the signed Aster checkout. The fixed label
guards later cleanup. The source mount is read-only.

```sh
set -euo pipefail
unset DOCKER_HOST
export ASTER_SOURCE_ROOT="$(pwd -P)"
export ASTER_SOURCE_REVISION="$(git rev-parse HEAD)"
export ASTER_SOURCE_SHORT="$(git rev-parse --short=7 HEAD)"
export ASTER_DIND_NAME=aster-issue55-local-dind
export ASTER_DIND_VOLUME=aster-issue55-local-dind-data
export ASTER_DIND_IMAGE='docker@sha256:637dfe00c0d4978768f4037864ecf8cb35f7a7ca6125f588fda21846f324141f'
test "$(git rev-parse --is-inside-work-tree)" = true
test "$(git rev-parse --show-toplevel)" = "$ASTER_SOURCE_ROOT"
test -f "$ASTER_SOURCE_ROOT/docker/compose-agent/compose.yaml"
test -z "$(git status --porcelain)"
git verify-commit "$ASTER_SOURCE_REVISION"
test "$(docker context show)" = desktop-linux
test -z "$(docker ps -a --filter "name=^/$ASTER_DIND_NAME$" -q)"
test -z "$(docker volume ls --filter "name=^$ASTER_DIND_VOLUME$" -q)"
cleanup_issue55_daemon() {
  if test -n "$(docker ps -a --filter "name=^/$ASTER_DIND_NAME$" -q)"; then
    test "$(docker inspect --format \
      '{{index .Config.Labels "dev.aster.issue55"}}' "$ASTER_DIND_NAME")" = \
      local-validation
    test "$(docker inspect --format '{{.Config.Image}}' "$ASTER_DIND_NAME")" = \
      "$ASTER_DIND_IMAGE"
    docker rm -f -- "$ASTER_DIND_NAME"
  fi
  if test -n "$(docker volume ls --filter "name=^$ASTER_DIND_VOLUME$" -q)"; then
    test "$(docker volume inspect --format \
      '{{index .Labels "dev.aster.issue55"}}' "$ASTER_DIND_VOLUME")" = \
      local-validation
    docker volume rm -- "$ASTER_DIND_VOLUME"
  fi
  test -z "$(docker ps -a --filter "name=^/$ASTER_DIND_NAME$" -q)"
  test -z "$(docker volume ls --filter "name=^$ASTER_DIND_VOLUME$" -q)"
}
trap cleanup_issue55_daemon EXIT
docker volume create \
  --label dev.aster.issue55=local-validation \
  "$ASTER_DIND_VOLUME"
docker run --detach --privileged \
  --name "$ASTER_DIND_NAME" \
  --label dev.aster.issue55=local-validation \
  --env DOCKER_TLS_CERTDIR= \
  --mount "type=bind,source=$ASTER_SOURCE_ROOT,target=/work/aster,readonly" \
  --mount "type=bind,source=/etc/ssl/certs/ca-certificates.crt,target=/etc/ssl/certs/ca-certificates.crt,readonly" \
  --mount "type=volume,source=$ASTER_DIND_VOLUME,target=/var/lib/docker" \
  "$ASTER_DIND_IMAGE" --storage-driver=overlay2
daemon_ready=false
for attempt in $(seq 1 60); do
  if docker exec "$ASTER_DIND_NAME" docker info >/dev/null 2>&1; then
    daemon_ready=true
    break
  fi
  sleep 1
done
test "$daemon_ready" = true
docker exec "$ASTER_DIND_NAME" apk add --no-cache \
  bash=5.3.9-r2 coreutils=9.11-r3 findutils=4.11.0-r2 \
  gnupg=2.5.22-r0 jq=1.8.2-r0 tar=1.35-r5
docker exec "$ASTER_DIND_NAME" sh -c '
  install -d -o 1000 -g 1000 -m 0700 /home/aster
  install -d -o 1000 -g 1000 -m 0700 /work/issue55
  chgrp 1000 /var/run/docker.sock
  chmod 0660 /var/run/docker.sock
'
docker exec --user 1000:1000 --workdir /work/aster \
  --env HOME=/home/aster \
  --env "ASTER_SOURCE_REVISION=$ASTER_SOURCE_REVISION" \
  --env "ASTER_SOURCE_SHORT=$ASTER_SOURCE_SHORT" \
  --interactive --tty "$ASTER_DIND_NAME" bash
cleanup_issue55_daemon
trap - EXIT
```

The last command opens the selected daemon shell. In that shell, run these
checks before the Compose guide:

```sh
set -euo pipefail
unset DOCKER_HOST
test "$(id -u):$(id -g)" = 1000:1000
test "$HOME" = /home/aster
test "$(stat -c '%u:%g %a' "$HOME")" = 1000:1000\ 700
test -S /var/run/docker.sock
test "$(docker info --format '{{.Driver}}')" = overlay2
docker compose version
export ASTER_DEPLOYMENT_ROOT="/work/issue55/aster-site-local-dind-$ASTER_SOURCE_SHORT"
export COMPOSE_PROJECT_NAME=aster-issue55-local-dind
test ! -e "$ASTER_DEPLOYMENT_ROOT"
docker build --pull=false --progress=plain \
  --secret id=aster_build_ca,src=/etc/ssl/certs/ca-certificates.crt \
  --file docker/compose-agent/Dockerfile.agent \
  --tag aster-compose-agent:local .
docker build --pull=false --progress=plain \
  --secret id=aster_build_ca,src=/etc/ssl/certs/ca-certificates.crt \
  --file docker/compose-agent/Dockerfile.admin \
  --tag aster-compose-admin:local .
export ASTER_AGENT_IMAGE_DIGEST="$(
  docker image inspect --format '{{.Id}}' aster-compose-agent:local
)"
export ASTER_ADMIN_IMAGE_DIGEST="$(
  docker image inspect --format '{{.Id}}' aster-compose-admin:local
)"
for image_digest in "$ASTER_AGENT_IMAGE_DIGEST" \
  "$ASTER_ADMIN_IMAGE_DIGEST"; do
  printf '%s\n' "$image_digest" | grep -Eq '^sha256:[0-9a-f]{64}$'
done
cd /work/aster/docker/compose-agent
test -f compose.yaml
```

Use the local storage block below instead of the generic path block. All inner
bind sources then exist in the same Linux mount namespace as the selected
daemon.

The local run uses an owner-only GPG home and delivery root under the disposable
deployment root. Both have mode `0700`. It sets the generation parent, token
input, and bundle input below that delivery root. Encrypted source, generation,
and backup files stay under the same root. During a change, the delivery root
can hold the active generation and one new or held generation. Other retained
generations stay encrypted. Docker Desktop cannot bind the host `/dev/shm`
path. Thus, this delivery path is not memory-backed.

Before each use, the operator decrypts only the required input or generation
into the delivery root. The operator removes both plaintext inputs after
generation creation. If the operator runs `asterctl`, the operator decrypts
the token only for that action and then removes it. After rotation, rollback,
recovery, or destruction, the operator removes each inactive plaintext
generation. The run removes the full delivery root and GPG home after the
final check. It does not claim `noswap`.

### Local storage flow

Use this block instead of **Prepare user-owned deployment paths** in the
Compose guide:

```sh
export ASTER_UID="$(id -u)" ASTER_GID="$(id -g)"
test "$ASTER_UID" -ne 0 && test "$ASTER_GID" -ne 0
: "${ASTER_DEPLOYMENT_ROOT:?set the selected local deployment root}"
export ASTER_CONTROL_DIR="$ASTER_DEPLOYMENT_ROOT/control"
export ASTER_CREDENTIAL_POLICY_FILE="$ASTER_CONTROL_DIR/aster-credential-policy.json"
export ASTER_STATE_DIR="$ASTER_DEPLOYMENT_ROOT/state"
export ASTER_TRANSFER_DIR="$ASTER_DEPLOYMENT_ROOT/transfer"
export ASTER_AGENT_CONFIG_FILE="$ASTER_DEPLOYMENT_ROOT/agent.json"
export ASTER_RUN_ID="local-$(date -u +%Y%m%dT%H%M%SZ)-$$"
export ASTER_DELIVERY_ROOT="$ASTER_DEPLOYMENT_ROOT/delivery"
export GNUPGHOME="$ASTER_DELIVERY_ROOT/gnupg"
export ASTER_GENERATION_PARENT="$ASTER_DELIVERY_ROOT/generations"
export ASTER_TOKEN_INPUT="$ASTER_DELIVERY_ROOT/input/client-token"
export ASTER_BUNDLE_INPUT="$ASTER_DELIVERY_ROOT/input/mission.astpb03"
export ASTER_BACKUP_WORK="$ASTER_DELIVERY_ROOT/backup-work"
export ASTER_ENCRYPTED_ROOT="$ASTER_DEPLOYMENT_ROOT/encrypted"
export ASTER_INPUT_SET='<unique-approved-input-set>'
export ASTER_ENCRYPTED_INPUT_DIR="$ASTER_ENCRYPTED_ROOT/inputs/$ASTER_INPUT_SET"
export ASTER_MISSION_AUTHORIZATION_FILE="$ASTER_CONTROL_DIR/aster-mission-authorization.md"
export ASTER_MISSION_DECISION=permit
export ASTER_MISSION_AUTHORITY='Andrii Sirak'
export ASTER_LIFECYCLE_AUTHORITY='Andrii Sirak'
export ASTER_GPG_ID="aster-issue55-$ASTER_RUN_ID"
export ASTER_GPG_PASSPHRASE_FILE="$ASTER_DELIVERY_ROOT/gpg-passphrase"
printf '%s\n' "$ASTER_INPUT_SET" | grep -Eq '^[A-Za-z0-9._-]+$'
case "$ASTER_INPUT_SET" in .|..|'') exit 1 ;; esac
printf '%s\n' "$ASTER_SOURCE_REVISION" | grep -Eq '^[0-9a-f]{40}$'
case "$ASTER_MISSION_AUTHORITY" in ''|*$'\n'*) exit 1 ;; esac
test ! -e "$ASTER_DELIVERY_ROOT"
install -d -m 0700 "$ASTER_DEPLOYMENT_ROOT" "$ASTER_CONTROL_DIR" \
  "$ASTER_STATE_DIR" "$ASTER_TRANSFER_DIR" "$ASTER_DELIVERY_ROOT"
test ! -e "$ASTER_ENCRYPTED_INPUT_DIR"
install -d -m 0700 "$GNUPGHOME" "$ASTER_GENERATION_PARENT" \
  "$ASTER_DELIVERY_ROOT/input" "$ASTER_BACKUP_WORK" \
  "$ASTER_ENCRYPTED_INPUT_DIR"
umask 077
dd if=/dev/urandom bs=32 count=1 status=none | \
  base64 > "$ASTER_GPG_PASSPHRASE_FILE"
gpg --batch --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --quick-generate-key "$ASTER_GPG_ID" rsa3072 encr 1d
export ASTER_GPG_FPR="$(
  gpg --batch --with-colons --list-secret-keys "$ASTER_GPG_ID" |
    awk -F: '$1 == "fpr" { print $10; exit }'
)"
test "${#ASTER_GPG_FPR}" -eq 40
case "$ASTER_GPG_FPR" in *[!0-9A-F]*) exit 1 ;; esac
test ! -e "$ASTER_MISSION_AUTHORIZATION_FILE"
install -m 0600 /dev/null "$ASTER_MISSION_AUTHORIZATION_FILE"
printf '%s\n' \
  'Action: use test mission bundle' \
  "Input set: $ASTER_INPUT_SET" \
  "Decision: $ASTER_MISSION_DECISION" \
  "Authority: $ASTER_MISSION_AUTHORITY" \
  'Peer delivery: none' \
  >> "$ASTER_MISSION_AUTHORIZATION_FILE"
sync -f "$ASTER_MISSION_AUTHORIZATION_FILE"
```

For this development run, use the public token from
`crates/aster-compose-credentials/tests/admin_generation.rs` and the public
`bindings/testdata/non-production-provisioning.bundle` fixture. Stage them with
this block. Do not use these public values outside a test.

```sh
cleanup_input_encryption() {
  rm -f -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
  rm -f -- "$ASTER_ENCRYPTED_INPUT_DIR/client-token.gpg" \
    "$ASTER_ENCRYPTED_INPUT_DIR/mission.astpb03.gpg"
}
trap cleanup_input_encryption EXIT
test ! -e "$ASTER_TOKEN_INPUT"
test ! -L "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
test ! -L "$ASTER_BUNDLE_INPUT"
test ! -e "$ASTER_ENCRYPTED_INPUT_DIR/client-token.gpg"
test ! -L "$ASTER_ENCRYPTED_INPUT_DIR/client-token.gpg"
test ! -e "$ASTER_ENCRYPTED_INPUT_DIR/mission.astpb03.gpg"
test ! -L "$ASTER_ENCRYPTED_INPUT_DIR/mission.astpb03.gpg"
printf '%s\n' 'compose-admin-token-canary-7f61b8' > "$ASTER_TOKEN_INPUT"
install -m 0600 \
  /work/aster/bindings/testdata/non-production-provisioning.bundle \
  "$ASTER_BUNDLE_INPUT"
chmod 0600 "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
test "$(stat -c '%u:%g %a' "$ASTER_TOKEN_INPUT")" = \
  "$ASTER_UID:$ASTER_GID 600"
test "$(stat -c '%u:%g %a' "$ASTER_BUNDLE_INPUT")" = \
  "$ASTER_UID:$ASTER_GID 600"
```

Encrypt each source file before the first plaintext copy is removed:

```sh
gpg --batch --yes --trust-model always --recipient "$ASTER_GPG_FPR" \
  --output "$ASTER_ENCRYPTED_INPUT_DIR/client-token.gpg" \
  --encrypt "$ASTER_TOKEN_INPUT"
gpg --batch --yes --trust-model always --recipient "$ASTER_GPG_FPR" \
  --output "$ASTER_ENCRYPTED_INPUT_DIR/mission.astpb03.gpg" \
  --encrypt "$ASTER_BUNDLE_INPUT"
test -s "$ASTER_ENCRYPTED_INPUT_DIR/client-token.gpg"
test -s "$ASTER_ENCRYPTED_INPUT_DIR/mission.astpb03.gpg"
rm -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
trap - EXIT
```

Decrypt only the files needed for the next action:

```sh
test -f "$ASTER_MISSION_AUTHORIZATION_FILE"
test ! -L "$ASTER_MISSION_AUTHORIZATION_FILE"
test "$ASTER_MISSION_DECISION" = permit
test -n "$ASTER_MISSION_AUTHORITY"
cleanup_failed_generation_inputs() {
  rm -f -- "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
}
trap cleanup_failed_generation_inputs EXIT
test ! -e "$ASTER_TOKEN_INPUT"
test ! -L "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_BUNDLE_INPUT"
test ! -L "$ASTER_BUNDLE_INPUT"
gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_TOKEN_INPUT" \
  --decrypt "$ASTER_ENCRYPTED_INPUT_DIR/client-token.gpg"
gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_BUNDLE_INPUT" \
  --decrypt "$ASTER_ENCRYPTED_INPUT_DIR/mission.astpb03.gpg"
chmod 0600 "$ASTER_TOKEN_INPUT" "$ASTER_BUNDLE_INPUT"
```

After the generic backup step, encrypt and test the backup:

```sh
export ASTER_ENCRYPTED_GENERATION_DIR="$ASTER_ENCRYPTED_ROOT/generations/$ASTER_CREDENTIAL_GENERATION"
test ! -e "$ASTER_ENCRYPTED_GENERATION_DIR"
install -d -m 0700 "$ASTER_ENCRYPTED_GENERATION_DIR"
cleanup_plaintext_backup() {
  rm -f -- "$ASTER_BACKUP_WORK/credential-generation.tar" \
    "$ASTER_BACKUP_WORK/SHA256SUMS"
  rm -f -- \
    "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg" \
    "$ASTER_ENCRYPTED_GENERATION_DIR/SHA256SUMS.gpg"
}
trap cleanup_plaintext_backup EXIT
gpg --batch --yes --trust-model always --recipient "$ASTER_GPG_FPR" \
  --output "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg" \
  --encrypt "$ASTER_BACKUP_WORK/credential-generation.tar"
gpg --batch --yes --trust-model always --recipient "$ASTER_GPG_FPR" \
  --output "$ASTER_ENCRYPTED_GENERATION_DIR/SHA256SUMS.gpg" \
  --encrypt "$ASTER_BACKUP_WORK/SHA256SUMS"
test -s "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg"
test -s "$ASTER_ENCRYPTED_GENERATION_DIR/SHA256SUMS.gpg"
rm -- "$ASTER_BACKUP_WORK/credential-generation.tar" \
  "$ASTER_BACKUP_WORK/SHA256SUMS"
gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_BACKUP_WORK/credential-generation.tar" \
  --decrypt "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg"
gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_BACKUP_WORK/SHA256SUMS" \
  --decrypt "$ASTER_ENCRYPTED_GENERATION_DIR/SHA256SUMS.gpg"
(cd "$ASTER_BACKUP_WORK" && sha256sum --check SHA256SUMS)
rm -- "$ASTER_BACKUP_WORK/credential-generation.tar" \
  "$ASTER_BACKUP_WORK/SHA256SUMS"
test ! -e "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -e "$ASTER_BACKUP_WORK/SHA256SUMS"
trap - EXIT
```

The local run then uses this order:

1. Encrypt the source token and bundle into `ASTER_ENCRYPTED_ROOT`. Remove the
   first plaintext copies.
2. Decrypt only the inputs needed to create and use the active generation.
3. Create plaintext backup archives only in `ASTER_BACKUP_WORK`. Encrypt each
   archive into `ASTER_ENCRYPTED_ROOT`. Check decryption and its hash. Then
   remove the plaintext archive.
4. Keep retained generations only as encrypted archives. During a change, keep
   only the active generation and one new or held plaintext generation.
5. For rollback or recovery, decrypt one archive into a new checked directory
   under `ASTER_GENERATION_PARENT`. Select that directory before the policy
   change, preflight, recreation, and live check.
6. Remove each inactive plaintext generation after use. Remove the delivery
   root after the last check.

Checks 13–15 are one test-only exception. They keep active A, original B, and
restored B in the disposable root so the run can test failed and final cleanup.
Do not use this three-copy state for normal operation.

For recovery or rollback, set `ASTER_ENCRYPTED_GENERATION_DIR` to the approved
generation path. Decrypt its archive and `SHA256SUMS` into `ASTER_BACKUP_WORK`.
Check the hash. Then use the restore steps in the Compose guide. That block
removes both plaintext backup files on success or failure.

For a restore test, keep the source generation and use a separate parent.
Do not run this block during storage setup. Run it at Check 9, after B is
selected and the accepted B backup exists:

```sh
export ASTER_ORIGINAL_GENERATION_PARENT="$ASTER_GENERATION_PARENT"
export ASTER_ORIGINAL_GENERATION_DIR="$ASTER_CREDENTIAL_GENERATION_DIR"
export ASTER_ORIGINAL_GENERATION="$ASTER_CREDENTIAL_GENERATION"
export ASTER_RECOVERY_PARENT="$ASTER_DELIVERY_ROOT/restore-test-generations"
export ASTER_APPROVED_RECOVERY_PARENT="$ASTER_RECOVERY_PARENT"
test ! -e "$ASTER_RECOVERY_PARENT"
install -d -m 0700 "$ASTER_RECOVERY_PARENT"
```

Select the restored directory only for the restore test. After its live check,
return to the original directory. Keep the restored directory through Check
15. Checks 13–15 test its retention and removal.

```sh
docker compose -f ./compose.yaml stop -t 40 aster-agent
ASTER_RUNNING_AGENT_IDS="$(
  docker compose -f ./compose.yaml ps --status running -q aster-agent
)"
test -z "$ASTER_RUNNING_AGENT_IDS"
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_ORIGINAL_GENERATION_DIR"
export ASTER_CREDENTIAL_GENERATION="$ASTER_ORIGINAL_GENERATION"
export ASTER_GENERATION_PARENT="$ASTER_ORIGINAL_GENERATION_PARENT"
unset ASTER_RECOVERY_PARENT
activate_selected_generation -f ./compose.yaml
test "$(dirname "$ASTER_RECOVERY_GENERATION_DIR")" = \
  "$ASTER_DELIVERY_ROOT/restore-test-generations"
```

For a real recovery after loss, do not set `ASTER_RECOVERY_PARENT`. The Compose
guide then uses `ASTER_GENERATION_PARENT`.

## Site choice

This site uses one protected policy record at
`$ASTER_DEPLOYMENT_ROOT/control/aster-credential-policy.json`. The control
directory has mode `0700`. The record has mode `0400`. Compose mounts it at
`/run/secrets/aster-credential-policy`.

This local run keeps its site authorization history at
`$ASTER_DEPLOYMENT_ROOT/control/aster-lifecycle-history.md`. The file is
owner-only. The lifecycle authority adds each decision before the related
action. The operator checks the full history before a policy update. The final
signed evidence retains the non-secret history. A real site can replace this
file with its protected change system and name that system in its annex.

Create the owner-only history before the first action. For each decision, the
lifecycle authority sets the six reviewed values and calls this shell function
before the operator acts:

```sh
export ASTER_LIFECYCLE_HISTORY="$ASTER_CONTROL_DIR/aster-lifecycle-history.md"
test ! -e "$ASTER_LIFECYCLE_HISTORY"
install -m 0600 /dev/null "$ASTER_LIFECYCLE_HISTORY"
record_lifecycle_decision() {
  : "${ASTER_HISTORY_ACTION:?set the reviewed action}"
  : "${ASTER_HISTORY_GENERATION:?set the reviewed generation}"
  : "${ASTER_HISTORY_DECISION:?set the reviewed decision}"
  : "${ASTER_HISTORY_RETENTION_END:?set the reviewed retention end}"
  : "${ASTER_HISTORY_AUTHORITY:?set the authority name}"
  test -f "$ASTER_LIFECYCLE_HISTORY"
  test ! -L "$ASTER_LIFECYCLE_HISTORY"
  test "$(stat -c '%u:%a' "$ASTER_LIFECYCLE_HISTORY")" = \
    "$ASTER_UID:600"
  printf '%s\n' "$ASTER_SOURCE_REVISION" | grep -Eq '^[0-9a-f]{40}$'
  case "$ASTER_HISTORY_AUTHORITY" in ''|*$'\n'*) return 1 ;; esac
  printf '%s\n' "$ASTER_HISTORY_GENERATION" | \
    grep -Eq '^[0-9a-f]{64}$'
  case "$ASTER_HISTORY_ACTION" in
    activate|rotate|recover|rollback|'remove permission') ;;
    *) return 1 ;;
  esac
  case "$ASTER_HISTORY_DECISION" in
    permit|reject|remove) ;;
    *) return 1 ;;
  esac
  if test "$ASTER_HISTORY_RETENTION_END" != none; then
    printf '%s\n' "$ASTER_HISTORY_RETENTION_END" | \
      grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
    date -u -d "$ASTER_HISTORY_RETENTION_END" +%s >/dev/null
  fi
  printf '%s\n' \
    "Action: $ASTER_HISTORY_ACTION" \
    "Generation: $ASTER_HISTORY_GENERATION" \
    "Decision: $ASTER_HISTORY_DECISION" \
    "Retention end: $ASTER_HISTORY_RETENTION_END" \
    "Authority: $ASTER_HISTORY_AUTHORITY" \
    "Source revision: $ASTER_SOURCE_REVISION" \
    >> "$ASTER_LIFECYCLE_HISTORY"
  sync -f "$ASTER_LIFECYCLE_HISTORY"
}

review_generation_history() {
  local generation="$1" reviewed
  mapfile -t reviewed < <(
    awk -v generation="$generation" '
      {
        slot = (NR - 1) % 6
        if (slot == 0) {
          if ($0 !~ /^Action: (activate|rotate|recover|rollback|remove permission)$/) {
            invalid = 1
          }
          entry_action = substr($0, 9)
        } else if (slot == 1) {
          entry_generation = substr($0, 13)
          if ($0 !~ /^Generation: [0-9a-f]+$/ || length(entry_generation) != 64) {
            invalid = 1
          }
        } else if (slot == 2) {
          entry_decision = substr($0, 11)
          if ($0 !~ /^Decision: (permit|reject|remove)$/) invalid = 1
        } else if (slot == 3) {
          entry_retention_end = substr($0, 16)
          if (entry_retention_end != "none" && entry_retention_end !~ \
              /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$/) {
            invalid = 1
          }
        } else if (slot == 4) {
          if ($0 !~ /^Authority: .+$/) invalid = 1
        } else {
          entry_source = substr($0, 18)
          if ($0 !~ /^Source revision: [0-9a-f]+$/ || length(entry_source) != 40) {
            invalid = 1
          }
          if (entry_generation == generation) {
            found = 1
            action = entry_action
            decision = entry_decision
            retention_end = entry_retention_end
            if (decision == "remove") remove_found = "true"
          }
        }
      }
      END {
        if (NR % 6 != 0 || !found || invalid) exit 1
        print action
        print decision
        print retention_end
        print remove_found == "true" ? "true" : "false"
      }
    ' "$ASTER_LIFECYCLE_HISTORY"
  )
  test "${#reviewed[@]}" -eq 4 || return 1
  export ASTER_AUTHORIZATION_GENERATION="$generation"
  export ASTER_AUTHORIZATION_ACTION="${reviewed[0]}"
  export ASTER_AUTHORIZATION_DECISION="${reviewed[1]}"
  export ASTER_AUTHORIZATION_RETENTION_END="${reviewed[2]}"
  export ASTER_AUTHORIZATION_REMOVE_FOUND="${reviewed[3]}"
}
```

The record is at most 4 KiB. It has this form:

```json
{"schema":"aster-compose-credential-policy/v1","generation":"<64-lowercase-hex>"}
```

It permits one credential generation. Compose preflight and agent startup
must reject any other generation. They compare it with the generation in the
validated activation file.

The site owner updates the policy by atomic rename through an approved site
action. Before the action, the lifecycle authority adds this short record to
the protected site history:

```text
Action: activate | rotate | recover | rollback | remove permission
Generation: <64-lowercase-hex>
Decision: permit | reject | remove
Retention end: <UTC time or none>
Authority: <name>
Source revision: <40-lowercase-hex>
```

The history record is the action authorization. The operator checks all
entries for the generation. Any `remove` decision is final for that
generation. A later permit is invalid. If no remove exists, only the latest
decision can authorize an action. Its action must match the requested action.
It must be `permit` and within its retention time. A signed repository commit
retains the redacted history and its source revision. It does not replace the
pre-action record. The current policy file is owner-only. This local procedure
does not resist a malicious site authority. Aster does not keep a second
lifecycle ledger.

Rollback requires a new site decision that permits the prior generation.
Destruction stops the agent before permission removal and local cleanup.
Mission revocation and rekey stay separate.

## Procedures

| Procedure | Site mechanism | Required result |
|---|---|---|
| Encrypt and decrypt | GPG storage, an owner-only GPG home, and a short-lived owner-only delivery path | Stored inputs, retained generations, and backups are encrypted. Plaintext delivery files are removed after use. |
| Activate and rotate | Current policy record and Compose preflight | Only the permitted generation starts and passes live verification. |
| Back up and recover | GPG, `tar`, `sha256sum`, retention record, and restore test | The exact credential generation is restored and checked before use. |
| Roll back | New approval and a new current policy record | The approved prior generation passes preflight and live verification. |
| Destroy | Stop the agent, remove permission, then clean up local copies | The removed generation cannot start through the supported path. |
| Protect the runtime | Controls and limits in the table below | Each required control passes. Each accepted gap stays explicit. |

Application-state disaster recovery is outside this annex. A copied Aster
state directory is not a supported recovery mechanism.

## Runtime controls

| Area | Status | Supplier | Local control or limit |
|---|---|---|---|
| Credential file checks | Required | Aster | Check fixed paths, ownership, file mode, links, and generation binding. |
| Inputs and active generation | Required | Site | Keep retained copies encrypted. Use an owner-only delivery path. Remove it after use. |
| Policy record and history | Required | Aster and site | Aster checks the record. The site protects its source and history. |
| Docker access | Accepted gap | Platform and site | The same local user controls Docker and the site records. |
| Memory and swap | Accepted gap | Platform | The test does not prove memory or swap clearing. |
| Filesystem and snapshots | Accepted gap | Platform and site | Backups use GPG. The test does not qualify host snapshots. |
| Storage copies and media | Accepted gap | Site | The test proves path removal only. It does not prove physical erasure. |
| Peer delivery | Not claimed | Aster and site | The test uses one node. |

## Local run

One person holds all local roles. This is an accepted development limit. It
does not prove separation of duties.

### Run map

Use the Compose guide in one Bash session. Use its
`activate_selected_generation` function for each switch. This function must
recreate both `preflight` and `aster-agent`.

For policy fault tests, replace the policy by same-directory rename. Keep the
old file only until the rename completes:

```sh
install_policy() {
  local policy_text="$1" policy_temp
  policy_temp="$(mktemp "$ASTER_CONTROL_DIR/.aster-credential-policy.XXXXXX")"
  printf '%s' "$policy_text" > "$policy_temp"
  chmod 0400 "$policy_temp"
  sync -f "$policy_temp"
  mv -fT -- "$policy_temp" "$ASTER_CREDENTIAL_POLICY_FILE"
  sync -f "$ASTER_CONTROL_DIR"
}
```

Prepare A and B in this order:

1. Run the local input encryption block.
2. Run the decryption block.
3. Run **Create an immutable generation** in the Compose guide. This creates A.
4. Record A with the block below.
5. Run the decryption block again.
6. Run the same guide section. This creates B.
7. Record B with the second block below.
8. Run **Configure and validate without a daemon lifecycle test** in the guide.

Record A as soon as the guide creates it:

```sh
export ASTER_CREDENTIAL_GENERATION_A="$ASTER_CREDENTIAL_GENERATION"
export ASTER_CREDENTIAL_GENERATION_A_DIR="$ASTER_CREDENTIAL_GENERATION_DIR"
export ASTER_ORIGINAL_GENERATION_PARENT="$ASTER_GENERATION_PARENT"
```

Create B with the guide. Then record B and the reviewed configuration digest:

```sh
export ASTER_CREDENTIAL_GENERATION_B="$ASTER_CREDENTIAL_GENERATION"
export ASTER_CREDENTIAL_GENERATION_B_DIR="$ASTER_CREDENTIAL_GENERATION_DIR"
export ASTER_GOOD_AGENT_CONFIG_SHA256="$ASTER_AGENT_CONFIG_SHA256"
test "$ASTER_CREDENTIAL_GENERATION_A" != "$ASTER_CREDENTIAL_GENERATION_B"
```

Define these session helpers. They use the guide commands and do not create a
new Aster tool:

```sh
stop_agent() {
  docker compose -f ./compose.yaml stop -t 40 aster-agent
  test -z "$(
    docker compose -f ./compose.yaml ps --status running -q aster-agent
  )"
}
select_a() {
  export ASTER_CREDENTIAL_GENERATION="$ASTER_CREDENTIAL_GENERATION_A"
  export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_CREDENTIAL_GENERATION_A_DIR"
  export ASTER_GENERATION_PARENT="$ASTER_ORIGINAL_GENERATION_PARENT"
  export ASTER_AGENT_CONFIG_SHA256="$ASTER_GOOD_AGENT_CONFIG_SHA256"
}
select_b() {
  export ASTER_CREDENTIAL_GENERATION="$ASTER_CREDENTIAL_GENERATION_B"
  export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_CREDENTIAL_GENERATION_B_DIR"
  export ASTER_GENERATION_PARENT="$ASTER_ORIGINAL_GENERATION_PARENT"
  export ASTER_AGENT_CONFIG_SHA256="$ASTER_GOOD_AGENT_CONFIG_SHA256"
}
permit_generation() {
  local action="$1" generation="$2"
  review_generation_history "$generation" || return 1
  test "$ASTER_AUTHORIZATION_ACTION" = "$action" || return 1
  test "$ASTER_AUTHORIZATION_GENERATION" = "$generation" || return 1
  test "$ASTER_AUTHORIZATION_DECISION" = permit || return 1
  test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false || return 1
  test "$ASTER_AUTHORIZATION_RETENTION_END" != none || return 1
  test "$(date -u -d "$ASTER_AUTHORIZATION_RETENTION_END" +%s)" \
    -ge "$(date -u +%s)" || return 1
  install_policy "$(
    printf '{"schema":"aster-compose-credential-policy/v1","generation":"%s"}' \
      "$generation"
  )"
}
start_a() {
  local action="$1"
  stop_agent
  select_a
  permit_generation "$action" "$ASTER_CREDENTIAL_GENERATION_A"
  activate_selected_generation -f ./compose.yaml
}
start_b() {
  local action="$1"
  stop_agent
  select_b
  permit_generation "$action" "$ASTER_CREDENTIAL_GENERATION_B"
  activate_selected_generation -f ./compose.yaml
}
```

Set one short retention limit for this disposable run. It must end after the
expected run time. All held generations and backups use this limit.

```sh
export ASTER_RUN_RETENTION_END="$(date -u -d '+4 hours' +%Y-%m-%dT%H:%M:%SZ)"
record_permit() {
  export ASTER_HISTORY_ACTION="$1"
  export ASTER_HISTORY_GENERATION="$2"
  export ASTER_HISTORY_DECISION=permit
  export ASTER_HISTORY_RETENTION_END="$ASTER_RUN_RETENTION_END"
  export ASTER_HISTORY_AUTHORITY="$ASTER_LIFECYCLE_AUTHORITY"
  record_lifecycle_decision
  review_generation_history "$2"
}
record_remove() {
  export ASTER_HISTORY_ACTION='remove permission'
  export ASTER_HISTORY_GENERATION="$1"
  export ASTER_HISTORY_DECISION=remove
  export ASTER_HISTORY_RETENTION_END=none
  export ASTER_HISTORY_AUTHORITY="$ASTER_LIFECYCLE_AUTHORITY"
  record_lifecycle_decision
  review_generation_history "$1"
  test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = true
}
```

Before each permit, the lifecycle authority calls
`record_lifecycle_decision`. The operator then calls
`review_generation_history` for that generation. The operator gives
`permit_generation` the requested action and generation. Only a matching
latest decision can update the policy.

Run Checks 1–12 in order. Run the reset command in the table before each
action. Checks 7–9 share the accepted B backup. Check 9 also creates the
restored B copy used by Checks 13–15. Run Checks 13–17 in order. Each starts
with the prior check result. A failed assertion stops the run.

Use this local shell helper for every expected command failure. It makes the
run continue only when the command rejects the test input:

```sh
expect_reject() {
  if "$@"; then
    printf '%s\n' 'ERROR: command accepted rejected input' >&2
    return 1
  fi
}
```

| Check | Reset before action | Action and pass result | Safe end state |
|---:|---|---|---|
| 1 | `stop_agent; select_a` | Run `record_permit activate "$ASTER_CREDENTIAL_GENERATION_A"; permit_generation activate "$ASTER_CREDENTIAL_GENERATION_A"; activate_selected_generation -f ./compose.yaml`. Preflight and live checks pass. | A is live. Policy permits A. |
| 2 | `start_a activate; select_b` | Run `expect_reject docker compose -f ./compose.yaml run --rm preflight`. It reports a policy mismatch. | A is live. Policy permits A. B is selected. |
| 3 | `stop_agent; select_a; permit_generation activate "$ASTER_CREDENTIAL_GENERATION_A"` | Run the Check 3 fault block. All eight faults fail with the required error. | No agent runs. A is selected. Policy A is valid. |
| 4 | `stop_agent; select_a; permit_generation activate "$ASTER_CREDENTIAL_GENERATION_A"` | Run the Check 4 fault block. All three starts fail. State does not change. | No agent runs. A is selected. Policy A is valid. |
| 5 | `start_a activate` | Run `stop_agent; select_b; record_permit rotate "$ASTER_CREDENTIAL_GENERATION_B"; permit_generation rotate "$ASTER_CREDENTIAL_GENERATION_B"; activate_selected_generation -f ./compose.yaml`. Live checks pass. | B is live. Policy permits B. |
| 6 | `start_a activate` | Run `stop_agent; select_b; permit_generation rotate "$ASTER_CREDENTIAL_GENERATION_B"; export ASTER_AGENT_CONFIG_SHA256="$(printf '%064d' 0)"`. Run `expect_reject activate_selected_generation -f ./compose.yaml`. Run `export ASTER_AGENT_CONFIG_SHA256="$ASTER_GOOD_AGENT_CONFIG_SHA256"`. | No agent runs. B is selected. Policy permits B. The valid digest is set. |
| 7 | `stop_agent; select_b` | Run the Check 7 fault block. Then create and test the encrypted B backup. | No agent runs. B is selected. The accepted B backup exists. |
| 8 | `stop_agent; select_b; permit_generation activate "$ASTER_CREDENTIAL_GENERATION_A"` | Run the reject, expired, current, wrong-action, and corrupt-copy blocks. Each gives its stated result. | No agent runs. Policy permits A. The accepted B backup exists. Fault files are absent. |
| 9 | `stop_agent; select_b; permit_generation recover "$ASTER_CREDENTIAL_GENERATION_B"` | Run the restore-test setup block and the Check 9 recovery input block. Run the guide restore block. It selects restored B. Run `activate_selected_generation -f ./compose.yaml`. Stop it, select original B, and run the switch again. | Original B is live. Policy permits B. Original and restored B remain. |
| 10 | `stop_agent; select_b; permit_generation activate "$ASTER_CREDENTIAL_GENERATION_A"` | Record an expired B permit. Run `expect_reject permit_generation recover "$ASTER_CREDENTIAL_GENERATION_B"`. | No agent runs. Policy permits A. |
| 11 | `stop_agent; select_b; record_permit rotate "$ASTER_CREDENTIAL_GENERATION_B"; permit_generation rotate "$ASTER_CREDENTIAL_GENERATION_B"; activate_selected_generation -f ./compose.yaml` | Run `stop_agent; select_a; record_permit rollback "$ASTER_CREDENTIAL_GENERATION_A"; permit_generation rollback "$ASTER_CREDENTIAL_GENERATION_A"; activate_selected_generation -f ./compose.yaml`. Live checks pass. | A is live. Policy permits A. |
| 12 | `start_b rotate` | Run `stop_agent; select_a; record_permit rollback "$ASTER_CREDENTIAL_GENERATION_A"; permit_generation rollback "$ASTER_CREDENTIAL_GENERATION_A"; export ASTER_AGENT_CONFIG_SHA256="$(printf '%064d' 0)"`. Run `expect_reject activate_selected_generation -f ./compose.yaml`. Run `export ASTER_AGENT_CONFIG_SHA256="$ASTER_GOOD_AGENT_CONFIG_SHA256"`. | No agent runs. A is selected. Policy permits A. The valid digest is set. |
| 13 | `start_a rollback` | Record the history hash and retained B paths before destruction. | A is live. B has no remove entry. B copies remain. |
| 14 | Keep Check 13 state. | Run the Check 14 failed-stop block. Stop fails. Permission removal and cleanup do not run. Report the incident to the site owner. | A is live. B has no remove entry. B copies remain. Work is stopped. |
| 15 | Keep Check 14 state. | Run `stop_agent`. Run `record_remove "$ASTER_CREDENTIAL_GENERATION_B"`. Record the history hash. Then run the Check 15 rejection and cleanup block. | A is live. Policy permits A. B is not permitted. B copies are absent. |
| 16 | Keep Check 15 state. | Run the Check 16 boundary record block. | No untested result is marked as passed. |
| 17 | Keep Check 16 state. | Run `stop_agent`. Run `record_remove "$ASTER_CREDENTIAL_GENERATION_A"`. Record the history hash. Run the guide destruction block, then the annex final cleanup block. | Test data, test keys, containers, and network are absent. |

For Check 15, remove only the known B files and empty directories:

```sh
test "$ASTER_ORIGINAL_GENERATION_PARENT" = "$ASTER_GENERATION_PARENT"
test "$ASTER_ORIGINAL_GENERATION" = "$ASTER_CREDENTIAL_GENERATION_B"
test "$ASTER_ORIGINAL_GENERATION_DIR" = \
  "$ASTER_ORIGINAL_GENERATION_PARENT/generation-$ASTER_CREDENTIAL_GENERATION_B"
test "$ASTER_RECOVERY_GENERATION_DIR" = \
  "$ASTER_DELIVERY_ROOT/restore-test-generations/generation-$ASTER_CREDENTIAL_GENERATION_B"
for dir in "$ASTER_ORIGINAL_GENERATION_DIR" \
  "$ASTER_RECOVERY_GENERATION_DIR"; do
  test -d "$dir"
  test ! -L "$dir"
  test "$(stat -c '%u:%g' "$dir")" = "$ASTER_UID:$ASTER_GID"
  chmod 0700 "$dir"
  rm -f -- \
    "$dir/aster-client-token" \
    "$dir/aster-mission-activation" \
    "$dir/aster-provisioning-bundle" \
    "$dir/manifest.json"
  rmdir -- "$dir"
done
rmdir -- "$ASTER_DELIVERY_ROOT/restore-test-generations"
test "$ASTER_ENCRYPTED_GENERATION_DIR" = \
  "$ASTER_ENCRYPTED_ROOT/generations/$ASTER_CREDENTIAL_GENERATION_B"
test -d "$ASTER_ENCRYPTED_GENERATION_DIR"
test ! -L "$ASTER_ENCRYPTED_GENERATION_DIR"
test "$(stat -c '%u:%g' "$ASTER_ENCRYPTED_GENERATION_DIR")" = \
  "$ASTER_UID:$ASTER_GID"
rm -f -- \
  "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg" \
  "$ASTER_ENCRYPTED_GENERATION_DIR/SHA256SUMS.gpg"
rmdir -- "$ASTER_ENCRYPTED_GENERATION_DIR"
```

Run each named fault block only at its table row. Keep the helper definitions
in the same Bash session. The Compose guide supplies normal commands. These
blocks supply the fault actions.

### Shared fault helpers

Run this setup block once after Check 2 and before Check 3. It selects A.
Keep its helper definitions for Check 4.

```sh
select_a
test "$ASTER_CREDENTIAL_GENERATION" = "$ASTER_CREDENTIAL_GENERATION_A"
run_preflight() {
  docker compose -f ./compose.yaml run --rm preflight
}

export ASTER_FAULT_LOG="$ASTER_CONTROL_DIR/issue55-fault-result.log"
export ASTER_POLICY_SOURCE_ERROR='bind source path does not exist|aster-credential-policy[^ ]*.*([Nn]o such file|not found)|([Nn]o such file|not found).*aster-credential-policy'
export ASTER_POLICY_MODE_ERROR='credential policy is (invalid|unavailable)|aster-credential-policy[^ ]*.*([Pp]ermission denied|[Oo]peration not permitted)|([Pp]ermission denied|[Oo]peration not permitted).*aster-credential-policy'
test ! -e "$ASTER_FAULT_LOG"
expect_reject_with() {
  local expected="$1" status
  shift
  if "$@" > "$ASTER_FAULT_LOG" 2>&1; then
    status=0
  else
    status=$?
  fi
  cat "$ASTER_FAULT_LOG" >&2
  case "$status" in
    0|125|126|127) return 1 ;;
  esac
  grep -Eq "$expected" "$ASTER_FAULT_LOG"
}

export ASTER_VALID_POLICY="$(
  printf '{"schema":"aster-compose-credential-policy/v1","generation":"%s"}' \
    "$ASTER_CREDENTIAL_GENERATION"
)"
export ASTER_OTHER_GENERATION="$ASTER_CREDENTIAL_GENERATION_B"
test "${#ASTER_OTHER_GENERATION}" -eq 64
case "$ASTER_OTHER_GENERATION" in *[!0-9a-f]*) exit 1 ;; esac
test "$ASTER_OTHER_GENERATION" != "$ASTER_CREDENTIAL_GENERATION"
```

### Check 3 fault commands

```sh
cleanup_check_3() {
  install_policy "$ASTER_VALID_POLICY"
  rm -f -- "$ASTER_CREDENTIAL_POLICY_FILE.absent" "$ASTER_FAULT_LOG"
}
trap cleanup_check_3 EXIT
mv -- "$ASTER_CREDENTIAL_POLICY_FILE" "$ASTER_CREDENTIAL_POLICY_FILE.absent"
expect_reject_with "$ASTER_POLICY_SOURCE_ERROR" run_preflight
mv -- "$ASTER_CREDENTIAL_POLICY_FILE.absent" "$ASTER_CREDENTIAL_POLICY_FILE"
chmod 0000 "$ASTER_CREDENTIAL_POLICY_FILE"
expect_reject_with "$ASTER_POLICY_MODE_ERROR" run_preflight
chmod 0400 "$ASTER_CREDENTIAL_POLICY_FILE"
for policy in \
  '{"schema":"wrong","generation":"'"$ASTER_CREDENTIAL_GENERATION"'"}' \
  '{"schema":"aster-compose-credential-policy/v1","extra":1,"generation":"'"$ASTER_CREDENTIAL_GENERATION"'"}' \
  '{"schema":"aster-compose-credential-policy/v1","generation":"'"$ASTER_CREDENTIAL_GENERATION"'","generation":"'"$ASTER_CREDENTIAL_GENERATION"'"}' \
  '{"schema":"aster-compose-credential-policy/v1","generation":"0000000000000000000000000000000000000000000000000000000000000000"}' \
  '{'; do
  install_policy "$policy"
  expect_reject_with 'credential policy is invalid' run_preflight
done
policy_temp="$(mktemp "$ASTER_CONTROL_DIR/.oversized-policy.XXXXXX")"
dd if=/dev/zero bs=4097 count=1 status=none | tr '\000' x > "$policy_temp"
chmod 0400 "$policy_temp"
mv -fT -- "$policy_temp" "$ASTER_CREDENTIAL_POLICY_FILE"
expect_reject_with 'credential policy is invalid' run_preflight
cleanup_check_3
trap - EXIT
```

### Check 4 fault commands

```sh

# Check 4: each direct start rejects and durable state stays unchanged.
state_fingerprint() {
  {
    find "$ASTER_STATE_DIR" \
      -printf '%P\t%y\t%U\t%G\t%m\t%s\t%l\n' | LC_ALL=C sort
    find "$ASTER_STATE_DIR" -type f -print0 | LC_ALL=C sort -z | \
      xargs -0 -r sha256sum
  } | sha256sum
}
export ASTER_DIRECT_START_CONTAINER="${COMPOSE_PROJECT_NAME}-issue55-direct-${ASTER_RUN_ID}"
test -z "$(
  docker ps -aq --filter "name=^/${ASTER_DIRECT_START_CONTAINER}$"
)"
cleanup_check_4() {
  docker rm -f "$ASTER_DIRECT_START_CONTAINER" >/dev/null 2>&1 || true
  install_policy "$ASTER_VALID_POLICY"
  rm -f -- "$ASTER_CREDENTIAL_POLICY_FILE.absent" "$ASTER_FAULT_LOG"
}
direct_start_must_reject() {
  local expected="$1" status
  if timeout --signal=TERM --kill-after=5s 15s \
    docker compose -f ./compose.yaml run \
      --name "$ASTER_DIRECT_START_CONTAINER" --no-deps aster-agent \
      > "$ASTER_FAULT_LOG" 2>&1; then
    status=0
  else
    status=$?
  fi
  docker rm -f "$ASTER_DIRECT_START_CONTAINER" >/dev/null 2>&1 || true
  cat "$ASTER_FAULT_LOG" >&2
  case "$status" in
    0|124|125|126|127|137) return 1 ;;
  esac
  grep -Eq "$expected" "$ASTER_FAULT_LOG"
}
trap cleanup_check_4 EXIT
export ASTER_STATE_BEFORE="$(state_fingerprint)"
mv -- "$ASTER_CREDENTIAL_POLICY_FILE" "$ASTER_CREDENTIAL_POLICY_FILE.absent"
direct_start_must_reject "$ASTER_POLICY_SOURCE_ERROR"
mv -- "$ASTER_CREDENTIAL_POLICY_FILE.absent" "$ASTER_CREDENTIAL_POLICY_FILE"
install_policy '{'
direct_start_must_reject 'agent credential validation failed'
install_policy "$(
  printf '{"schema":"aster-compose-credential-policy/v1","generation":"%s"}' \
    "$ASTER_OTHER_GENERATION"
)"
direct_start_must_reject 'agent credential validation failed'
cleanup_check_4
trap - EXIT
test "$(state_fingerprint)" = "$ASTER_STATE_BEFORE"
ASTER_RUNNING_AGENT_IDS="$(
  docker compose -f ./compose.yaml ps --status running -q aster-agent
)"
test -z "$ASTER_RUNNING_AGENT_IDS"
```

### Check 7 fault commands

```sh
export ASTER_ENCRYPTED_GENERATION_DIR="$ASTER_ENCRYPTED_ROOT/generations/$ASTER_CREDENTIAL_GENERATION_B"
cleanup_check_7() {
  rm -f -- "$ASTER_BACKUP_WORK/credential-generation.tar" \
    "$ASTER_BACKUP_WORK/SHA256SUMS"
  rm -f -- "$ASTER_BACKUP_WORK/rejected.gpg" \
    "$ASTER_BACKUP_WORK/partial.tar" "$ASTER_FAULT_LOG"
}
trap cleanup_check_7 EXIT
test ! -e "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -L "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -e "$ASTER_BACKUP_WORK/SHA256SUMS"
test ! -L "$ASTER_BACKUP_WORK/SHA256SUMS"
test ! -e "$ASTER_BACKUP_WORK/rejected.gpg"
test ! -L "$ASTER_BACKUP_WORK/rejected.gpg"
test ! -e "$ASTER_BACKUP_WORK/partial.tar"
test ! -L "$ASTER_BACKUP_WORK/partial.tar"
tar --acls --xattrs -cpf "$ASTER_BACKUP_WORK/credential-generation.tar" \
  -C "$ASTER_GENERATION_PARENT" \
  "$(basename "$ASTER_CREDENTIAL_GENERATION_DIR")"
(cd "$ASTER_BACKUP_WORK" && \
  sha256sum credential-generation.tar > SHA256SUMS)
expect_reject_with 'No public key' \
  gpg --batch --yes --trust-model always \
  --recipient 0000000000000000000000000000000000000001 \
  --output "$ASTER_BACKUP_WORK/rejected.gpg" \
  --encrypt "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -e "$ASTER_BACKUP_WORK/rejected.gpg"
cleanup_plaintext_backup
test ! -e "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -e "$ASTER_BACKUP_WORK/SHA256SUMS"
test ! -L "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -L "$ASTER_BACKUP_WORK/SHA256SUMS"
tar --acls --xattrs -cpf "$ASTER_BACKUP_WORK/credential-generation.tar" \
  -C "$ASTER_GENERATION_PARENT" \
  "$(basename "$ASTER_CREDENTIAL_GENERATION_DIR")"
(cd "$ASTER_BACKUP_WORK" && \
  sha256sum credential-generation.tar > SHA256SUMS)
head -c 64 "$ASTER_BACKUP_WORK/credential-generation.tar" \
  > "$ASTER_BACKUP_WORK/partial.tar"
expect_reject_with \
  'Unexpected EOF|This does not look like a tar archive' \
  tar -tf "$ASTER_BACKUP_WORK/partial.tar"
cleanup_check_7
test ! -e "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -e "$ASTER_BACKUP_WORK/SHA256SUMS"
test ! -e "$ASTER_BACKUP_WORK/partial.tar"
trap - EXIT
```

Now run the backup steps in the Compose guide and the local encryption and
decryption test above. Retain the accepted encrypted B backup for Check 8.

### Check 8 fault commands

Record and check the rejected B recovery:

```sh
export ASTER_LIFECYCLE_HISTORY="$ASTER_CONTROL_DIR/aster-lifecycle-history.md"
test -f "$ASTER_LIFECYCLE_HISTORY"
test "$(stat -c '%u' "$ASTER_LIFECYCLE_HISTORY")" = "$ASTER_UID"
case "$(stat -c '%a' "$ASTER_LIFECYCLE_HISTORY")" in
  400|600) ;;
  *) exit 1 ;;
esac
export ASTER_HISTORY_ACTION=recover
export ASTER_HISTORY_GENERATION="$ASTER_CREDENTIAL_GENERATION_B"
export ASTER_HISTORY_DECISION=reject
export ASTER_HISTORY_RETENTION_END=none
export ASTER_HISTORY_AUTHORITY="$ASTER_LIFECYCLE_AUTHORITY"
record_lifecycle_decision
review_generation_history "$ASTER_CREDENTIAL_GENERATION_B"
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
expect_reject test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
sha256sum "$ASTER_LIFECYCLE_HISTORY"
```

Record and check the expired B recovery:

```sh
export ASTER_HISTORY_DECISION=permit
export ASTER_HISTORY_RETENTION_END="$(
  date -u -d '-1 minute' +%Y-%m-%dT%H:%M:%SZ
)"
record_lifecycle_decision
review_generation_history "$ASTER_CREDENTIAL_GENERATION_B"
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
expect_reject test \
  "$(date -u -d "$ASTER_AUTHORIZATION_RETENTION_END" +%s)" \
  -ge "$(date -u +%s)"
sha256sum "$ASTER_LIFECYCLE_HISTORY"
```

Record and check the current B recovery:

```sh
record_permit recover "$ASTER_CREDENTIAL_GENERATION_B"
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
test "$ASTER_AUTHORIZATION_ACTION" = recover
test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
if test "$ASTER_AUTHORIZATION_RETENTION_END" != none; then
  test "$(date -u -d "$ASTER_AUTHORIZATION_RETENTION_END" +%s)" \
    -ge "$(date -u +%s)"
fi
ASTER_POLICY_BEFORE_WRONG_ACTION="$(
  sha256sum "$ASTER_CREDENTIAL_POLICY_FILE"
)"
expect_reject permit_generation rotate "$ASTER_CREDENTIAL_GENERATION_B"
test "$(sha256sum "$ASTER_CREDENTIAL_POLICY_FILE")" = \
  "$ASTER_POLICY_BEFORE_WRONG_ACTION"
unset ASTER_POLICY_BEFORE_WRONG_ACTION
sha256sum "$ASTER_LIFECYCLE_HISTORY"
```

Now test the corrupt encrypted copy:

```sh
cleanup_check_8() {
  rm -f -- "$ASTER_BACKUP_WORK/corrupt.gpg" \
    "$ASTER_BACKUP_WORK/corrupt.tar" "$ASTER_FAULT_LOG"
}
trap cleanup_check_8 EXIT
test ! -e "$ASTER_BACKUP_WORK/corrupt.gpg"
test ! -L "$ASTER_BACKUP_WORK/corrupt.gpg"
test ! -e "$ASTER_BACKUP_WORK/corrupt.tar"
test ! -L "$ASTER_BACKUP_WORK/corrupt.tar"
head -c 64 "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg" \
  > "$ASTER_BACKUP_WORK/corrupt.gpg"
if gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_BACKUP_WORK/corrupt.tar" \
  --decrypt "$ASTER_BACKUP_WORK/corrupt.gpg"; then
  test ! -s "$ASTER_BACKUP_WORK/corrupt.tar"
  expect_reject tar -tf "$ASTER_BACKUP_WORK/corrupt.tar"
elif test -s "$ASTER_BACKUP_WORK/corrupt.tar"; then
  echo "failed decrypt left partial plaintext" >&2
  exit 1
else
  test ! -s "$ASTER_BACKUP_WORK/corrupt.tar"
fi
cleanup_check_8
test ! -e "$ASTER_BACKUP_WORK/corrupt.gpg"
test ! -e "$ASTER_BACKUP_WORK/corrupt.tar"
trap - EXIT
```

### Check 9 recovery input commands

Decrypt the accepted B backup into the owner-only work directory. The guide
restore block removes both plaintext files on success or failure.

```sh
test ! -e "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -e "$ASTER_BACKUP_WORK/SHA256SUMS"
test ! -L "$ASTER_BACKUP_WORK/credential-generation.tar"
test ! -L "$ASTER_BACKUP_WORK/SHA256SUMS"
cleanup_plaintext_recovery_input() {
  rm -f -- "$ASTER_BACKUP_WORK/credential-generation.tar" \
    "$ASTER_BACKUP_WORK/SHA256SUMS"
}
trap cleanup_plaintext_recovery_input EXIT
gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_BACKUP_WORK/credential-generation.tar" \
  --decrypt "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg"
gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_BACKUP_WORK/SHA256SUMS" \
  --decrypt "$ASTER_ENCRYPTED_GENERATION_DIR/SHA256SUMS.gpg"
chmod 0600 "$ASTER_BACKUP_WORK/credential-generation.tar" \
  "$ASTER_BACKUP_WORK/SHA256SUMS"
(cd "$ASTER_BACKUP_WORK" && sha256sum --check SHA256SUMS)
```

Record these two paths in the evidence:

```sh
printf 'Recovery source: %s\nRecovery result: %s\n' \
  "$ASTER_ORIGINAL_GENERATION_DIR" "$ASTER_RECOVERY_GENERATION_DIR"
```

### Check 10 retention commands

```sh
export ASTER_HISTORY_ACTION=recover
export ASTER_HISTORY_GENERATION="$ASTER_CREDENTIAL_GENERATION_B"
export ASTER_HISTORY_DECISION=permit
export ASTER_HISTORY_RETENTION_END="$(
  date -u -d '-1 minute' +%Y-%m-%dT%H:%M:%SZ
)"
export ASTER_HISTORY_AUTHORITY="$ASTER_LIFECYCLE_AUTHORITY"
record_lifecycle_decision
expect_reject permit_generation recover "$ASTER_CREDENTIAL_GENERATION_B"
```

### Check 14 fault commands

```sh
export ASTER_HISTORY_BEFORE_FAILED_STOP="$(
  sha256sum "$ASTER_LIFECYCLE_HISTORY"
)"
export ASTER_CLEANUP_SENTINEL="$ASTER_DEPLOYMENT_ROOT/cleanup-must-not-run"
: > "$ASTER_CLEANUP_SENTINEL"
failed_stop() {
  if DOCKER_HOST=unix:///no-such-docker.sock docker compose \
    -f ./compose.yaml stop -t 40 aster-agent; then
    export ASTER_STOP_STATUS=0
  else
    export ASTER_STOP_STATUS=$?
  fi
  return "$ASTER_STOP_STATUS"
}
if failed_stop && rm -- "$ASTER_CLEANUP_SENTINEL"; then
  export ASTER_STOP_CLEANUP_STATUS=0
else
  export ASTER_STOP_CLEANUP_STATUS=$?
fi
test "$ASTER_STOP_STATUS" -ne 0
test "$ASTER_STOP_CLEANUP_STATUS" -ne 0
test -e "$ASTER_CLEANUP_SENTINEL"
test -n "$(
  docker compose -f ./compose.yaml ps --status running -q aster-agent
)"
test "$(sha256sum "$ASTER_LIFECYCLE_HISTORY")" = \
  "$ASTER_HISTORY_BEFORE_FAILED_STOP"
unset ASTER_HISTORY_BEFORE_FAILED_STOP
rm -- "$ASTER_CLEANUP_SENTINEL"
test ! -e "$ASTER_CLEANUP_SENTINEL"
```

### Check 15 rejection commands

```sh
record_permit recover "$ASTER_CREDENTIAL_GENERATION_B"
expect_reject permit_generation recover "$ASTER_CREDENTIAL_GENERATION_B"
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = true
select_b
expect_reject docker compose -f ./compose.yaml run --rm preflight
export ASTER_CREDENTIAL_GENERATION_DIR="$ASTER_RECOVERY_GENERATION_DIR"
export ASTER_RECOVERY_PARENT="$ASTER_APPROVED_RECOVERY_PARENT"
export ASTER_GENERATION_PARENT="$ASTER_RECOVERY_PARENT"
expect_reject docker compose -f ./compose.yaml run --rm preflight
start_a rollback
```

Checks 13 and 15 also require review of the full retained history. Retain the
reviewed history, its hash, and the authority decision. A shell assignment alone
does not prove either decision.

### Check 16 boundary record commands

Keep the local cleanup result separate from untested boundary results:

```sh
export ASTER_BOUNDARY_RESULT="$ASTER_CONTROL_DIR/issue55-boundary-results.txt"
printf '%s\n' \
  'Local B copies: removed' \
  'Active A copy: present until Check 17' \
  'Mission revocation or rekey: not run' \
  'Peer delivery: not run' \
  'Swap clearing: not tested' \
  'Snapshot cleanup: not tested' \
  'Physical erasure: not tested' \
  > "$ASTER_BOUNDARY_RESULT"
chmod 0600 "$ASTER_BOUNDARY_RESULT"
```

After the last retention and destruction check, remove the local encrypted
files and the full disposable deployment root. First retain the redacted
history and hashes in this evidence file. Do not retain secret files or raw
logs.

```sh
test "$ASTER_DEPLOYMENT_ROOT" = \
  "/work/issue55/aster-site-local-dind-$ASTER_SOURCE_SHORT"
test -d "$ASTER_DEPLOYMENT_ROOT"
test ! -L "$ASTER_DEPLOYMENT_ROOT"
test "$(stat -c '%u:%g' "$ASTER_DEPLOYMENT_ROOT")" = \
  "$ASTER_UID:$ASTER_GID"
test "$ASTER_ENCRYPTED_ROOT" = "$ASTER_DEPLOYMENT_ROOT/encrypted"
test "$ASTER_DELIVERY_ROOT" = "$ASTER_DEPLOYMENT_ROOT/delivery"
test "$ASTER_STATE_DIR" = "$ASTER_DEPLOYMENT_ROOT/state"
test "$ASTER_TRANSFER_DIR" = "$ASTER_DEPLOYMENT_ROOT/transfer"
test "$ASTER_CONTROL_DIR" = "$ASTER_DEPLOYMENT_ROOT/control"
for dir in "$ASTER_ENCRYPTED_ROOT" "$ASTER_DELIVERY_ROOT" \
  "$ASTER_TRANSFER_DIR" "$ASTER_CONTROL_DIR"; do
  test -d "$dir"
  test ! -L "$dir"
done
test ! -e "$ASTER_STATE_DIR"
docker compose -f ./compose.yaml down --remove-orphans
test -z "$(docker ps -a \
  --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" -q)"
test -z "$(docker network ls \
  --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" -q)"
test "$(dirname "$ASTER_ENCRYPTED_ROOT")" = "$ASTER_DEPLOYMENT_ROOT"
find "$ASTER_ENCRYPTED_ROOT" -maxdepth 3 -printf '%u:%g %m %p\n'
chmod -R u+rwX "$ASTER_ENCRYPTED_ROOT"
rm --one-file-system -r -- "$ASTER_ENCRYPTED_ROOT"
test ! -e "$ASTER_ENCRYPTED_ROOT"
test "$(dirname "$ASTER_DELIVERY_ROOT")" = "$ASTER_DEPLOYMENT_ROOT"
rm -f -- "$ASTER_TOKEN_INPUT"
test ! -e "$ASTER_TOKEN_INPUT"
chmod -R u+rwX "$ASTER_DELIVERY_ROOT"
rm --one-file-system -r -- "$ASTER_DELIVERY_ROOT"
test ! -e "$ASTER_DELIVERY_ROOT"
for dir in "$ASTER_TRANSFER_DIR" "$ASTER_CONTROL_DIR"; do
  test "$(dirname "$dir")" = "$ASTER_DEPLOYMENT_ROOT"
  find "$dir" -maxdepth 2 -printf '%u:%g %m %p\n'
  chmod -R u+rwX "$dir"
  rm --one-file-system -r -- "$dir"
  test ! -e "$dir"
done
test "$ASTER_AGENT_CONFIG_FILE" = "$ASTER_DEPLOYMENT_ROOT/agent.json"
test ! -L "$ASTER_AGENT_CONFIG_FILE"
rm -f -- "$ASTER_AGENT_CONFIG_FILE"
test ! -e "$ASTER_AGENT_CONFIG_FILE"
rmdir -- "$ASTER_DEPLOYMENT_ROOT"
test ! -e "$ASTER_DEPLOYMENT_ROOT"
```

Exit the disposable daemon shell. The host block checks the fixed label and
image digest, removes the exact container, and checks that it is absent. Its
exit trap does the same cleanup after a setup or run failure.

## Evidence

The selected local result is the
[development evidence](2026-12-09-compose-credential-lifecycle-development.md).

The repository retains the redacted annex and final evidence for the life of
Issue 55 and its decision. Raw logs and test keys stay in the disposable local
root and are removed after the run.
The evidence record contains the source revision, image IDs, policy record
hashes, public generation IDs, command results, injected failure results, and
cleanup results. It does not contain credentials or raw secret logs.

The site owner and Issue 55 assignee must accept the annex, limits, and final
evidence before Issue 55 closes.
