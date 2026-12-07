# Aster agent configuration schema v2

Schema v2 is accepted only by the Docker `aster-agent` binary built from
`aster-compose-credentials`. That binary has the dedicated Compose credential
provider statically selected and has no runtime provider selector or systemd
credential dependency. The Debian/package `aster-agent` retains schema v1 and
the statically selected systemd provider; it rejects schema v2.

The canonical example is
[`docker/compose-agent/agent.example.json`](../../docker/compose-agent/agent.example.json).
The deployment records the reviewed file digest in
`ASTER_AGENT_CONFIG_SHA256`. Both no-network preflight and runtime hash the
exact bytes they parse and reject a missing, malformed, or mismatched digest,
so replacing the selected file after plan validation cannot silently change
the activated configuration.
One schema-v2 configuration belongs to exactly one agent deployment, credential
generation, and user-owned state directory. Replicating one Compose service would clone that
ownership and is unsupported. Explicit peers may connect separately deployed
agents only through site-designed networking outside this bounded profile.
The top-level object rejects unknown fields and contains:

| Field | Required behavior |
| --- | --- |
| `schema_version` | Integer `2`. |
| `state.directory` | Fixed deployment value `/var/lib/aster` in the Compose profile. |
| `application.listen` | Loopback application endpoint; the example uses `127.0.0.1:8181`. |
| `health.listen` | Separate loopback lifecycle endpoint; the example uses `127.0.0.1:8182`. |
| `mesh` | Mesh bind address, bounded synchronization interval, emission policy, and explicit peers. |
| `credentials.client_token_file` | Exactly `/run/secrets/aster-client-token`. |
| `credentials.mission_activation_file` | Exactly `/run/secrets/aster-mission-activation`. |
| `storage` | Bounded item, payload, operation-record, logical-byte, reserve, and optional Blob-depot limits. |

Blob receive interests are a durable mission-local policy, loaded before mesh
startup. Use `GetBlobInterests` to read the complete list and `SetBlobInterests`
to replace it. An empty list receives no Blobs. The maximum is 256 unique exact
topic/scope pairs; descendant scopes are not implicit.

A successful replacement means the list is durably saved, active in the running
node, and removed receives have stopped, including their storage workers.
Unrelated transfers, serving, and stored data remain available. A dropped client
waiter does not undo an admitted update; read the list or retry the complete
replacement to resolve an uncertain result. The list survives restart.

These interests do not grant mission authorization or create application
subscriptions. State/Record startup interests and application subscriptions are
unchanged. `storage.blob_depot` remains optional with its existing defaults;
changing depot limits still requires restart. `mesh.blob_interests` and the
startup `--blob-interest` flag have been removed, with no migration or fallback.
The provisioning envelope path is fixed by the Compose provider at
`/run/secrets/aster-provisioning-bundle`; it is not configurable. All three
files must belong to one generated credential generation. The token,
activation, and envelope carry matching generation bindings and fail closed if
mixed.

Schema v2 changes only the credential composition needed for the container
profile. It does not make Compose a custody service, permit inline secrets,
enable file watching or live credential replacement, or alter mission/network
authorization. Rotation selects a complete new generation and uses `docker
compose up -d --force-recreate` followed by authenticated generation
verification. See the [operator procedure](../release/docker-compose.md).
