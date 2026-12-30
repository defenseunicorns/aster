# Aster agent Helm chart

This chart runs one agent. The application and health listeners stay on
loopback. It does not create a Service or gateway.

Before installation, prepare these objects in the release namespace:

| Object | Default name | Contents |
| --- | --- | --- |
| Secret | `aster-agent-credentials` | A plain node bundle under the `mission.bundle` key. |
| PersistentVolumeClaim | `aster-agent-state` | `keys/` for initialized keys and the API token, and `node/` for node data. |

Initialize the claim once with `asteradm node init --state /var/lib/aster/keys`,
with the claim mounted at `/var/lib/aster`. Use UID/GID `10001:10001` and mode
`0700` for the keys and node directories. The chart does not initialize keys.
Use one writer per claim. The agent needs write access to its keys for Zeroize.
Keep the issuer root secret outside the pod.

Set `image.reference` to a published image digest from the UDS image workflow.
That workflow enables `pod-secret-mounts`. The Secret mount uses root ownership,
mode `0440`, and group `10001`. Do not put credential contents in values files.

From the repository root:

```sh
helm template aster-agent deploy/helm/aster-agent --namespace aster -f node-values.yaml
helm upgrade --install aster-agent deploy/helm/aster-agent --namespace aster -f node-values.yaml
```

Set `credentialsSecret`, `stateClaim`, and `config` in the values file. For a
private registry, set `imagePullSecrets: [{name: aster-registry-pull}]`.

The chart passes configuration, bundle, data, identity, and token paths through
CLI arguments. To replace a bundle, use a new Secret name in a Helm upgrade.
The Deployment stops the old pod before it starts the new one. Secret subPath
mounts do not receive updates in a running pod. After configuration or token
changes, restart the pod.

Zeroize does not delete the Kubernetes Secret or external backups. Remove
those copies separately when retiring the node.
