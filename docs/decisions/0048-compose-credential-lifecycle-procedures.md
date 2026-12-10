# Decision 0048: Define Compose credential lifecycle procedures

Clean Room — Privileged

- Status: proposed
- Date: 2026-12-04
- Decision issue: [#55](https://github.com/defenseunicorns/aster/issues/55)

## Context

Compose does not supply all systemd credential protections. A site must supply
the missing controls and retain evidence for its claims.

## Decision

The [Compose procedure](../release/docker-compose.md) is the Aster command
source for credential creation, policy updates, generation switches, and local
credential removal. A selected site must name its owners, mechanisms, limits,
and evidence.

Aster checks one current-generation policy file at
`/run/secrets/aster-credential-policy`. Preflight and agent startup reject a
missing, invalid, or different generation before they read the token or bundle.
The site owns the policy source, its history, and rollback authorization.

A final removal decision blocks later use of that generation. The site must
check its full authorization history before it writes a new policy file. Aster
adds no command or component for this step.

```mermaid
flowchart LR
  A[Site approval] --> P[Current policy]
  P --> C[Preflight]
  C --> S[Switch generation]
  S --> V[Verify]
  V --> E[Retain evidence]
```

## Owners

| Owner | Duty |
|---|---|
| Site owner | Approve mechanisms, retention, gaps, and evidence. |
| Aster operator | Run the Compose procedure and record results. |
| Lifecycle authority | Approve activation, rotation, recovery, rollback, and local removal. |
| Mission authority | Approve mission use, revocation, and rekey. |

One person can hold more than one role in development. The evidence must say
when this occurs.

## Required procedures

| Procedure | Owner | Required control | Failure rule |
|---|---|---|---|
| Encrypt and decrypt | Site owner | Use protected storage and a named key mechanism. Remove plaintext after use. | Stop and protect or remove plaintext. |
| Activate | Lifecycle authority and operator | Approve the exact generation. Write the current policy. Run preflight, recreate, and verify. | Reject an unapproved or removed generation. Stop after a failed switch. |
| Rotate | Lifecycle authority and operator | Create and approve a new generation. Set retention for the old generation. Recreate and verify. | Keep the old generation until the new one passes. |
| Back up | Site owner and operator | Stop the agent. Copy one complete generation to encrypted storage. Set retention and test restore. | Reject a partial or unprotected copy. |
| Recover | Lifecycle authority and operator | Stop the agent. Check approval, retention, integrity, and prior removal history. Restore one complete generation. | Keep the agent stopped and keep the prior generation. |
| Roll back | Lifecycle authority and operator | Check approval, retention, integrity, and prior removal history. Select, preflight, recreate, and verify. | Reject an expired, removed, damaged, or unapproved generation. |
| Remove | Site owner, lifecycle authority, mission authority, and operator | Record final approval. Stop the agent. Preserve a different current policy, or remove the target policy and prove denial. Remove the approved local generation. | A failed stop blocks permission removal and cleanup. |
| Protect runtime data | Site owner | Name controls for host files, Docker access, memory, swap, snapshots, backups, storage copies, and media. | Record each gap. Do not claim physical erasure. |

The site must name an implemented mechanism for each row. A planned mechanism
does not satisfy Issue 55.

## Systemd comparison

| Systemd guarantee | Compose result |
|---|---|
| Stored-artifact encryption and startup decryption | Not supplied. The site supplies storage and keys. |
| Provisioning restart | Changed. Compose recreates the container. |
| Bearer-token hot reload | Not supplied. Compose recreates the container. |
| Dedicated backup and recovery commands | Not supplied. The site supplies protected storage and restore testing. |
| Final-removal history | Not supplied. Aster checks current policy. The site protects history. |
| Ownership and exact file modes | Retained. Aster checks them. |
| Read-only credential mounts | Retained. The host source can still change. |
| Memory filesystem, exact ACLs, and `noswap` | Not supplied. The site must supply or accept each gap. |

This comparison does not transfer systemd qualification to Compose.

## Runtime controls

| Area | Status | Supplier |
|---|---|---|
| Fixed paths, ownership, modes, links, and generation binding | Required | Aster |
| Inputs, retained generations, policy source, and change history | Required | Site |
| Docker access | Site decision | Platform and site |
| Memory, swap, exact ACLs, and memory filesystem | Accepted development gaps | Platform |
| Filesystem snapshots, storage copies, and media | Accepted development gaps | Platform and site |
| Peer delivery of lifecycle controls | Not claimed | Aster and site |

## Evidence

The selected-site record must contain:

- the signed source revision and image digests;
- the environment and named owners;
- the mechanism used for each procedure;
- success and failure results for activation, rotation, backup, recovery,
  rollback, and removal;
- final cleanup results and retention limits; and
- accepted gaps and untested limits.

Evidence must not contain credential data. A failed check stays open until a
successful retest is linked.

## Limits

- Local deletion does not revoke or rekey mission credentials.
- A disconnected peer cannot apply a control that it did not receive.
- Aster does not detect rollback of the site-owned policy source.
- Application-state disaster recovery is outside this decision.
- Logical deletion does not prove physical erasure.
- A read-only mount does not make its host source immutable.
- These procedures do not qualify a Docker host or prove production readiness.

## Completion

Issue 55 can close only after:

1. the policy check is merged;
2. one selected environment completes the required success and failure checks;
3. the evidence names the merged revision and tested image digests; and
4. the site owner and Issue 55 assignee accept the evidence.

The current [development record](../release/2026-12-09-compose-credential-lifecycle-development.md)
is pre-merge evidence. It does not close the issue. A relevant change makes
affected evidence pending again.
