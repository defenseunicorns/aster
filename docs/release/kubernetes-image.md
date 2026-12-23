# Aster agent container image for Kubernetes

This image uses the same Aster credential generation format and startup
checks as the [Compose image](docker-compose.md#custody-boundary). Kubernetes
supplies the files. Aster still checks that the token, activation and
provisioning bundle match the authorized generation. The default Compose
build and Debian package do not change.

## Publish from GitHub Actions

The workflow, `publish-uds-agent-image` uses the GitHub Actions variable `ASTER_AGENT_UDS_IMAGE` to determine the registry host and the full path to publish the image to.
The format is as `registry-host/namespace/image` format, without a URL scheme, tag or digest.

These Actions secrets are used for that registry:

- `REGISTRY_USERNAME`: the registry account name.
- `REGISTRY_PASSWORD`: a token or password that can push and pull.

Run **Publish: UDS agent image** from the Actions tab on the approved release
ref. The Ubuntu runners supply the CA bundle. The workflow builds and checks
Linux AMD64 and ARM64 images by digest before it publishes the version tag from
`Cargo.toml`.

The digest that identifies the multi-platform index will exist in the job summary or in `uds-agent-image.json` inside the `uds-agent-image` artifact.

## Build locally

From the repository root, set `ASTER_BUILD_CA` to the build host's CA bundle.
Build for the architecture of the target cluster. This example builds for
Arm64 and loads the result into the local Docker image store.

```sh
docker buildx build --load --platform linux/arm64 \
  --secret "id=aster_build_ca,src=${ASTER_BUILD_CA:?set a CA bundle path}" \
  --build-arg ASTER_AGENT_FEATURES=pod-secret-mounts \
  --file docker/compose-agent/Dockerfile.agent \
  --tag aster-agent-uds:0.1.0-alpha.1 .
```

Use the GitHub workflow for release publication. Do not add configuration,
state or credential files to the image.

## Pod inputs

The [Helm chart](../../deploy/helm/aster-agent/README.md) sets up these
mounts and runs preflight. Supply the credential, policy, and state objects
in the release namespace.

- Use UID, GID and pod `fsGroup` **10001**. Run with a read-only root
  filesystem, no privilege escalation and all Linux capabilities dropped.
- Put the three files from one credential generation into one immutable
  Kubernetes Secret. Mount each file individually with `subPath` and
  `readOnly: true` at its path below. Use Secret mode `0440` (decimal 288).
  Kubernetes gives the files group 10001 through `fsGroup`. Mount the
  separate generation policy from an immutable ConfigMap with the same mode.
  Do not give the credential writer permission to change the policy if the
  site requires independent authorization.

  | Source | Container path |
  | --- | --- |
  | Credential Secret | `/run/secrets/aster-client-token` |
  | Credential Secret | `/run/secrets/aster-mission-activation` |
  | Credential Secret | `/run/secrets/aster-provisioning-bundle` |
  | Policy ConfigMap | `/run/secrets/aster-credential-policy` |

- Mount the [agent configuration example](../../docker/compose-agent/agent.example.json)
  or a site copy as `/etc/aster/agent.json`, also using a read-only
  `subPath` mount. Set `ASTER_AGENT_CONFIG_SHA256` to the lowercase
  SHA-256 of the exact mounted file.
- Mount a dedicated writable persistent volume at `/var/lib`, not at
  `/var/lib/aster`. The agent creates the `/var/lib/aster` state directory
  inside the volume with owner-only access. Mounting the volume at the state
  directory itself can leave that directory owned by root. Use one writer per
  volume. Mount a separate memory-backed `emptyDir` at `/tmp` for the
  agent's local control socket. Allow 40 seconds for shutdown.
- Run the image with `--config /etc/aster/agent.json`. The API and health
  listeners stay on loopback. For a Kubernetes readiness probe, use
  `exec` with `/usr/local/bin/aster-compose-healthcheck`. An optional
  preflight container can use the same image and mounts with
  `--check-config /etc/aster/agent.json` and no state volume.

Replace the pod to activate a new credential generation. Update both the
Secret reference and the policy reference. Do not try to rotate files in place.
Kubernetes Secrets are not necessarily encrypted at rest. Restrict access to
them and set the cluster's at-rest protection before using real credentials.
