# Aster agent Helm chart

This chart runs one Aster agent from the published AMD64/ARM64 image. It
does not create a Service or gateway. The application and health listeners
stay on loopback.

Before installation, create these objects in the release namespace:

| Object | Default name | Contents |
| --- | --- | --- |
| Immutable Secret | `aster-agent-credentials` | `aster-client-token`, `aster-mission-activation`, and `aster-provisioning-bundle` from one credential generation. |
| Immutable ConfigMap | `aster-agent-policy` | `aster-credential-policy`, which authorizes the generation. |
| PersistentVolumeClaim | `aster-agent-state` | A dedicated writable volume that supports pod group access. Use one writer per claim. |

See the [image guide](../../../docs/release/kubernetes-image.md#pod-inputs)
for the pod requirements and credential handling. The chart references these
objects by name; it does not create or remove them. Do not put credential
contents in a values file.

From the repository root, render the chart for review:

```sh
helm template aster-agent deploy/helm/aster-agent --namespace aster
```

Use a values file if you need different object names (`credentialsSecret`,
`policyConfigMap`, and `stateClaim`). If the registry requires authentication,
create a pull secret in the same namespace and set
`imagePullSecrets: [{name: aster-registry-pull}]`. Install with:

```sh
helm upgrade --install aster-agent deploy/helm/aster-agent --namespace aster
```

The chart renders `config` as JSON and sets its checksum on both the
preflight and agent containers. To rotate credentials, change the Secret and
policy ConfigMap names together in a Helm upgrade. The Deployment replaces
the old pod before it starts the new one.
