# Aster containers

The images run the shared `aster-agent` with plain credential files. The base
image has no systemd provider. The admin image contains `asteradm` and `asterctl`.

The agent command is:

```sh
aster-agent --config /config/agent.json --mission-bundle /keys/mission.bundle \
  --state /data --identity-key-file /keys/identity.key --client-token-file /keys/api-token
```

## Prepare a node

Run these commands from the repository root. Use the same UID and GID for
initialization and runtime. The following commands assume published image
references in `ASTER_AGENT_IMAGE_DIGEST` and `ASTER_ADMIN_IMAGE_DIGEST`.

```sh
export ASTER_UID=$(id -u) ASTER_GID=$(id -g)
export ASTER_CONFIG_DIR="$PWD/local-node/config"
export ASTER_KEYS_DIR="$PWD/local-node/keys"
export ASTER_STATE_DIR="$PWD/local-node/data"
install -d -m 0700 "$ASTER_CONFIG_DIR" "$ASTER_KEYS_DIR" "$ASTER_STATE_DIR"
cp docker/compose-agent/agent.example.json "$ASTER_CONFIG_DIR/agent.json"
docker run --rm --user "$ASTER_UID:$ASTER_GID" \
  --mount "type=bind,src=$ASTER_KEYS_DIR,dst=/keys" \
  "$ASTER_ADMIN_IMAGE_DIGEST" /usr/local/bin/asteradm node init --state /keys
```

Run `node init` once. It creates `identity.key`, `identity.key.pub`, and
`api-token`. Startup does not run this command.

Supply a node bundle issued for this mission as `$ASTER_KEYS_DIR/mission.bundle`.
Use mode `0600` and the agent's UID for the bundle and token. Configure peers and
storage limits in `agent.json`. Keep the issuer root secret outside the agent.

## Start and restart

```sh
docker compose -f docker/compose-agent/compose.yaml up -d
docker compose -f docker/compose-agent/compose.yaml restart aster-agent
```

The service mounts configuration read-only, keys writable, and node data on a
separate persistent mount. Writable keys let Zeroize remove the selected
identity key. Zeroize retains its existing stopped-node recovery and terminal
state checks. It does not erase supplied bundles or backups. Remove those
copies separately when retiring a node.

The API and health listeners use loopback inside the container. An application
can share its network namespace. For mesh access from other hosts, add
`compose.remote-mesh.yaml` and set `ASTER_MESH_BIND_ADDRESS`.

Replace credential files while the agent is stopped, then start it again.
File mode does not reload the API token on SIGHUP.

## BTLE

Use the image built from `Dockerfile.agent-btle`. Set `ASTER_BTLE_ROSTER_FILE`
to a plain roster file owned by the runtime UID with mode `0600`. Add the
rostered `btle` policy to the configuration and use:

```sh
docker compose -f docker/compose-agent/compose.yaml \
  -f docker/compose-agent/compose.btle.yaml up -d
```

The override keeps host networking, the host D-Bus socket, and the BTLE authority
lock mount. Install the host BlueZ policy from `debian/aster-bluez.conf`, prepare
the lock with `debian/aster.tmpfiles`, and load `aster-compose-btle.apparmor`.
The runtime UID must have access under the host D-Bus policy. Do not combine
this override with published mesh ports.

## Build images

```sh
docker build --secret id=aster_build_ca,src=/etc/ssl/certs/ca-certificates.crt \
  -f docker/compose-agent/Dockerfile.agent -t aster-agent:local .
docker build --secret id=aster_build_ca,src=/etc/ssl/certs/ca-certificates.crt \
  -f docker/compose-agent/Dockerfile.admin -t aster-admin:local .
```

Use `Dockerfile.agent-btle` for Linux BTLE. Kubernetes images add the
`pod-secret-mounts` build feature. It accepts root-owned mode `0440` Secret files
whose non-root group matches the process group. Mount Secret entries with
`subPath` so the final path is a regular file.
