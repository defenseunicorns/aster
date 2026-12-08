# Selected-site Compose credential lifecycle development annex

Clean Room — Privileged.

## Status

- Environment: local Ubuntu x86_64 with Docker Desktop
- Site owner: Andrii Sirak
- Aster operator: Andrii Sirak
- Lifecycle authority: Andrii Sirak
- Mission authority: Andrii Sirak
- Acceptance: not accepted; the current repeat failed the required state-lock
  proof; team acceptance is pending

This annex uses [Decision 0048](../decisions/0048-compose-credential-lifecycle-procedures.md).
It does not qualify Docker Desktop or prove production readiness.

The current-source repeat passed Checks 1–4. Docker Desktop then failed
Aster's process-exclusive state-lock proof before Check 5. Do not select this
environment for acceptance until it passes the full run.

The local run uses an owner-only GPG home and delivery root under the disposable
deployment root. Both have mode `0700`. It sets the generation parent, token
input, and bundle input below that delivery root. Encrypted source, generation,
and backup files stay under the same root. During a change, the delivery root
can hold the active generation and one new or held generation. Other retained
generations stay encrypted. Docker Desktop cannot bind the host `/dev/shm`
path. Thus, this delivery path is not memory-backed.

Before each use, the operator decrypts only the required input or generation
into the delivery root. After rotation, rollback, recovery, or destruction,
the operator removes each inactive plaintext generation. After the last
`asterctl` action, the operator removes the plaintext token. The run removes
the full delivery root and GPG home after the final check. It does not claim
`noswap`.

### Local storage flow

After the operator prepares the generic paths, this annex changes the local
paths as follows:

```sh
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
export ASTER_GPG_ID="aster-issue55-$ASTER_RUN_ID"
export ASTER_GPG_PASSPHRASE_FILE="$ASTER_DELIVERY_ROOT/gpg-passphrase"
test ! -e "$ASTER_DELIVERY_ROOT"
install -d -m 0700 "$ASTER_DELIVERY_ROOT"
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
```

Place the newly issued test token and bundle at `ASTER_TOKEN_INPUT` and
`ASTER_BUNDLE_INPUT`. Run the input mode checks in the Compose guide. Do not
put either value in the repository or evidence.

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
```

Decrypt only the files needed for the next action:

```sh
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

For recovery or rollback, set `ASTER_ENCRYPTED_GENERATION_DIR` to the approved
generation path. Decrypt its archive and `SHA256SUMS` into `ASTER_BACKUP_WORK`.
Check the hash. Then use the restore steps in the Compose guide.

For a restore test, keep the source generation and use a separate parent:

```sh
export ASTER_ORIGINAL_GENERATION_PARENT="$ASTER_GENERATION_PARENT"
export ASTER_ORIGINAL_GENERATION_DIR="$ASTER_CREDENTIAL_GENERATION_DIR"
export ASTER_ORIGINAL_GENERATION="$ASTER_CREDENTIAL_GENERATION"
export ASTER_RECOVERY_PARENT="$ASTER_DELIVERY_ROOT/restore-test-generations"
test ! -e "$ASTER_RECOVERY_PARENT"
install -d -m 0700 "$ASTER_RECOVERY_PARENT"
```

Select the restored directory only for the restore test. After its live check,
return to the original directory:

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
chmod 0700 "$ASTER_RECOVERY_GENERATION_DIR"
rm --one-file-system -r -- "$ASTER_RECOVERY_GENERATION_DIR"
rmdir -- "$ASTER_DELIVERY_ROOT/restore-test-generations"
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
decision can authorize an action. It must be `permit` and within its retention
time. A signed repository commit retains the redacted history and its source
revision. It does not replace the pre-action record. The current policy file
is owner-only. This local procedure does not resist a malicious site
authority. Aster does not keep a second lifecycle ledger.

Rollback requires a new site decision that permits the prior generation.
Destruction removes permission before local cleanup. Mission revocation and
rekey stay separate.

## Procedures

| Procedure | Site mechanism | Required result |
|---|---|---|
| Encrypt and decrypt | GPG storage, an owner-only GPG home, and a short-lived owner-only delivery path | Stored inputs, retained generations, and backups are encrypted. Plaintext delivery files are removed after use. |
| Activate and rotate | Current policy record and Compose preflight | Only the permitted generation starts and passes live verification. |
| Back up and recover | GPG, `tar`, `sha256sum`, retention record, and restore test | The exact credential generation is restored and checked before use. |
| Roll back | New approval and a new current policy record | The approved prior generation passes preflight and live verification. |
| Destroy | Remove permission, stop the agent, then clean up local copies | The removed generation cannot start through the supported path. |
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
  mv -fT -- "$policy_temp" "$ASTER_CREDENTIAL_POLICY_FILE"
}
```

Run checks 1–12 as independent cases. Before each case, establish and record
its stated start state. Each case starts with no injected fault unless its
action adds one. Run checks 13–17 in order after checks 1–12 pass. Each of
these checks starts with the prior check's required result. A failed assertion
stops the case or sequence.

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

| Check | Start state | Action | Required assertion |
|---:|---|---|---|
| 1 | A is ready. No agent runs. No policy or backup exists. | Permit A. Select A. Run `activate_selected_generation -f ./compose.yaml`. | Preflight and live verification pass for A. |
| 2 | A is live. Policy permits A. B is ready. | Select B. Run preflight with `expect_reject`. | Preflight fails with `credential policy generation does not match`. A stays live. |
| 3 | No agent runs. A is selected. Policy A can be restored after each fault. | Test an absent file, mode `0000`, 4097-byte file, wrong schema, extra field, duplicate field, all-zero generation, and invalid JSON. Run preflight after each change. | Each run shows its required policy or source error. |
| 4 | No agent runs. A is selected. Policy A and a durable-state fingerprint are recorded. | For absent, invalid, and B policy records, run `direct_start_must_reject`. Hash the full state tree after the tests. | The absent source shows its source error. Invalid and B policy records show the fixed public agent credential error. Each start fails within 15 seconds. No agent runs. The state hash does not change. |
| 5 | A is live. Policy permits A. B is ready and authorized. | Stop A and verify the stop. Select and permit B. Run the switch function. | Live verification reports B. |
| 6 | A is live. Policy permits A. B is ready and authorized. | Stop A and verify the stop. Select and permit B. Set a wrong configuration digest and run the switch function. | B preflight fails. No agent runs. |
| 7 | No agent runs. B is selected and ready. No backup exists. | Create the backup. First use an unknown GPG recipient with the cleanup trap. Then truncate a test copy of the tar file. | Encryption fails. Plaintext work files are absent. `tar -tf` rejects the partial copy. |
| 8 | No agent runs. B is selected for the recovery test. Policy still permits A. An encrypted B backup exists. | Use reviewed site-history entries for a `reject` decision and an expired retention end. Then use a reviewed current permit and pass the full gate before decrypting a corrupt test copy. | The gate stops both negative history cases. The current permit passes. GPG rejects the corrupt copy. Retain the reviewed entries and results. |
| 9 | No agent runs. Policy permits B. An accepted encrypted B backup exists. The recovery parent is empty. | Decrypt the backup and checksum. Run `sha256sum --check`. Use the restore block in the Compose guide and select the restored B directory. | Member, type, owner, mode, generation, preflight, and live checks pass. |
| 10 | No agent runs. Policy permits A. A held B backup is past retention. | Check the UTC end time before a policy update. | The check stops. Policy stays on A. |
| 11 | B is live. Policy permits B. A is retained and authorized for rollback. | Stop B and verify the stop. Select and permit A. Run the switch function. | Live verification reports A. |
| 12 | B is live. Policy permits B. A is retained and authorized for rollback. | Stop B and verify the stop. Select and permit A. Set a wrong configuration digest and run the switch function. | The rollback fails and the agent stays stopped. |
| 13 | A is live. Policy permits A. The original B, restored B, and encrypted B backup remain. Checks 1–12 passed. | Add the terminal B remove decision to the protected site history. Record its hash for signed evidence. | The remove entry exists before B cleanup. |
| 14 | Check 13 passed. A is live. B copies remain. | Set `DOCKER_HOST=unix:///no-such-docker.sock` for the stop command and join cleanup with `&&`. | Stop fails, cleanup does not run, and the result is an incident. |
| 15 | Check 14 preserved the B copies. Policy permits A. | Review the retained B history and its terminal remove entry. Reject any later permit. Confirm that policy stays on A. Then run preflight with the original and restored B directories. Select and verify A again. Remove B and its backup. | The retained history and decision show the rejected permit. Policy stays on A. Both B preflight runs fail with a policy mismatch. A is selected and live. B copies are absent. |
| 16 | Check 15 removed the B copies. A is selected and live. | Record local copies, mission action, peer delivery, swap, snapshots, and physical erasure as separate results. | No untested result is marked as passed. |
| 17 | Check 16 is recorded. A is selected and live. Policy permits A. | Add terminal removal of A permission to the protected site history. Record its hash for signed evidence. Remove the policy source. Stop and verify A. Remove the delivery root, encrypted root, GPG home, and Compose project. | The remove entry exists before cleanup. Plaintext, test keys, local backups, containers, and the project network are absent. |

Run each numbered block only after you establish its start state. Keep the
helper definitions in the same Bash session. The Compose guide supplies normal
commands. These blocks supply additional fault actions.

### Shared fault helpers

Run this state-neutral block once before Checks 3 and 4:

```sh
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
export ASTER_OTHER_GENERATION='<B-64-lowercase-hex>'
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
cleanup_check_7() {
  cleanup_plaintext_backup
  rm -f -- "$ASTER_BACKUP_WORK/rejected.gpg" \
    "$ASTER_BACKUP_WORK/partial.tar" "$ASTER_FAULT_LOG"
}
trap cleanup_check_7 EXIT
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

### Check 8 fault commands

First, the lifecycle authority adds a `reject` entry for B. Review the full
history. Copy that entry into the authorization variables from the Compose
guide. Then run:

```sh
export ASTER_LIFECYCLE_HISTORY="$ASTER_CONTROL_DIR/aster-lifecycle-history.md"
test -f "$ASTER_LIFECYCLE_HISTORY"
test "$(stat -c '%u' "$ASTER_LIFECYCLE_HISTORY")" = "$ASTER_UID"
case "$(stat -c '%a' "$ASTER_LIFECYCLE_HISTORY")" in
  400|600) ;;
  *) exit 1 ;;
esac
: "${ASTER_AUTHORIZATION_GENERATION:?copy the reviewed generation}"
: "${ASTER_AUTHORIZATION_DECISION:?copy the reviewed decision}"
: "${ASTER_AUTHORIZATION_REMOVE_FOUND:?copy the full-history result}"
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
expect_reject test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
sha256sum "$ASTER_LIFECYCLE_HISTORY"
```

Next, the lifecycle authority adds a permit entry with an expired retention
end. Review the full history and replace the authorization variables. Then run:

```sh
: "${ASTER_AUTHORIZATION_RETENTION_END:?copy the reviewed retention end}"
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
expect_reject test \
  "$(date -u -d "$ASTER_AUTHORIZATION_RETENTION_END" +%s)" \
  -ge "$(date -u +%s)"
sha256sum "$ASTER_LIFECYCLE_HISTORY"
```

Finally, the lifecycle authority adds a current permit within retention. Review
the full history and replace the authorization variables. Pass the complete
gate and retain its history hash:

```sh
test "$ASTER_AUTHORIZATION_GENERATION" = "$ASTER_CREDENTIAL_GENERATION"
test "$ASTER_AUTHORIZATION_DECISION" = permit
test "$ASTER_AUTHORIZATION_REMOVE_FOUND" = false
if test "$ASTER_AUTHORIZATION_RETENTION_END" != none; then
  test "$(date -u -d "$ASTER_AUTHORIZATION_RETENTION_END" +%s)" \
    -ge "$(date -u +%s)"
fi
sha256sum "$ASTER_LIFECYCLE_HISTORY"
```

Now test the corrupt encrypted copy:

```sh
cleanup_check_8() {
  rm -f -- "$ASTER_BACKUP_WORK/corrupt.gpg" \
    "$ASTER_BACKUP_WORK/corrupt.tar" "$ASTER_FAULT_LOG"
}
trap cleanup_check_8 EXIT
head -c 64 "$ASTER_ENCRYPTED_GENERATION_DIR/credential-generation.tar.gpg" \
  > "$ASTER_BACKUP_WORK/corrupt.gpg"
expect_reject_with \
  '[Nn]o valid OpenPGP data|[Pp]remature EOF|[Ii]nvalid packet|[Dd]ecryption failed|[Uu]nknown system error' \
  gpg --batch --yes --pinentry-mode loopback \
  --passphrase-file "$ASTER_GPG_PASSPHRASE_FILE" \
  --output "$ASTER_BACKUP_WORK/corrupt.tar" \
  --decrypt "$ASTER_BACKUP_WORK/corrupt.gpg"
cleanup_check_8
test ! -e "$ASTER_BACKUP_WORK/corrupt.gpg"
test ! -e "$ASTER_BACKUP_WORK/corrupt.tar"
trap - EXIT
```

### Check 14 fault commands

```sh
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
rm -- "$ASTER_CLEANUP_SENTINEL"
test ! -e "$ASTER_CLEANUP_SENTINEL"
```

Checks 13 and 15 also require review of the full retained history. Retain the
reviewed history, its hash, and the authority decision. A shell assignment alone
does not prove either decision.

After the last retention and destruction check, remove the local encrypted
files and the delivery root:

```sh
test "$(dirname "$ASTER_ENCRYPTED_ROOT")" = "$ASTER_DEPLOYMENT_ROOT"
find "$ASTER_ENCRYPTED_ROOT" -maxdepth 3 -printf '%u:%g %m %p\n'
chmod -R u+rwX "$ASTER_ENCRYPTED_ROOT"
rm --one-file-system -r -- "$ASTER_ENCRYPTED_ROOT"
test ! -e "$ASTER_ENCRYPTED_ROOT"
test "$(dirname "$ASTER_DELIVERY_ROOT")" = "$ASTER_DEPLOYMENT_ROOT"
chmod -R u+rwX "$ASTER_DELIVERY_ROOT"
rm --one-file-system -r -- "$ASTER_DELIVERY_ROOT"
test ! -e "$ASTER_DELIVERY_ROOT"
```

## Evidence

The selected local result is the
[development evidence](evidence/2026-12-08-compose-credential-lifecycle-development.md).

The repository retains the redacted annex and final evidence for the life of
Issue 55 and its decision. Raw logs and test keys stay in the disposable local
root and are removed after the run.
The evidence record contains the source revision, image IDs, policy record
hashes, public generation IDs, command results, injected failure results, and
cleanup results. It does not contain credentials or raw secret logs.

The site owner and Issue 55 assignee must accept the annex, limits, and final
evidence before Issue 55 closes.
