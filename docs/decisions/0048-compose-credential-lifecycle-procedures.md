# Decision 0048: Define Compose credential lifecycle procedures

Clean Room — Privileged

- Status: proposed
- Date: 2026-12-04
- Decision issue: [#55](https://github.com/defenseunicorns/aster/issues/55)

## Context

The [Compose operator guide](../release/docker-compose.md) gives the Aster
commands for credential work. Compose does not supply all systemd credential
protections. A selected site must supply the missing mechanisms and retain
evidence for its claims.

Responsibility text is not enough. The site needs executable procedures,
owners, mechanisms, checks, and results.

## Decision

Issue 55 uses two layers:

1. This decision defines the Aster reference procedure. The Compose operator
   guide remains the command source.
2. A selected site supplies an annex. The annex names its environment, owners,
   mechanisms, accepted gaps, and evidence.

The site can keep the annex in this repository or link an external annex. This
decision does not select a new CLI, automation, or authorization ledger.

```mermaid
flowchart LR
  D[Decision] --> A[Site annex]
  A --> R[Lifecycle run]
  R --> E[Evidence]
  E --> V{All Issue 55 checks pass?}
  V -->|No| R
  V -->|Yes| T[Team acceptance]
```

Compose requires one protected current-generation policy record at the fixed
`/run/secrets/aster-credential-policy` mount. Preflight and agent startup fail
closed when the record is absent, invalid, or does not permit the selected
generation. Startup checks it before token or bundle loading and before Aster
opens listeners or changes durable state. The destruction procedure also
checks that the host source is absent. Another preflight failure does not prove
that permission was removed.

The site owns the record source, changes, history, write protection, and
rollback authorization. Aster will not add a lifecycle ledger or new lifecycle
tool for this decision.

The supported path checks the site's full authorization history before each
policy update. A remove decision is final. Aster enforces the current policy
record. The site enforces its history and retention rules.

Rollback needs a new site decision that permits the prior generation. To
destroy the permitted generation, the site removes the policy record before
local cleanup. A non-current generation is already not permitted. This check
does not replace mission revocation or rekey.

## Owners

| Owner | Duty |
|---|---|
| Site owner | Approve the annex, site mechanisms, retention, and evidence. |
| Aster operator | Run the Compose guide and record each result. |
| Lifecycle authority | Authorize the exact local activation, rotation, recovery, rollback, and destruction actions. |
| Mission authority | Record revocation, rekey, or confirmed no use. |

The site annex names the people or systems that hold these duties. A local site
decision cannot replace mission authorization.

## Reference procedure

For each row, the site annex names the executable site mechanism and evidence
location. The operator uses the Compose guide for Aster commands.

| Procedure | Owner and entry check | Required result | Failure rule and evidence |
|---|---|---|---|
| Encrypt and decrypt | Site owner. Storage, keys, and a plaintext path are ready. | Stored copies use the named encryption. Plaintext exists only during the action. It is then removed. | Stop. Protect or remove plaintext. Record each check and result. |
| Activate | Aster operator. The exact generation has permission and approval. | Preflight passes. Compose recreates the container. The live check names the generation. | Reject a destroyed or unapproved generation. Stop the agent after a failed switch. Record each result. |
| Rotate | Aster operator. The new generation has permission and approval. The old generation has a retention limit. | Create and start the new generation. Verify it. Keep the old one only within its limit. | Reject a destroyed or unapproved generation. Stop after a failed switch. Record the old, new, live, and final results. |
| Back up | Site owner protects the backup. Aster operator stops the agent and checks the stop. | Copy one full generation. Encrypt it. Set retention. Test that copy for restore. | Do not use a partial, open, or failed copy. Keep the agent stopped until the checks pass. Record each result. |
| Recover | Aster operator. The agent is stopped. The site approves the backup and generation. The copy is in retention and intact. | Restore one full generation. Run preflight and the live check. Keep the old generation until both pass. | Keep the agent stopped. Keep the old generation. Record the failed step, changed paths, cleanup, and next action. |
| Roll back | Aster operator. The exact generation is approved, in retention, present, and intact. | Select it. Run preflight. Recreate and verify the container. | Reject a destroyed, expired, revoked, unapproved, missing, or damaged generation. Stop after a failed switch. Record the result. |
| Destroy | Site owner controls cleanup. Lifecycle authority approves permission removal. Mission authority records its separate action. | Stop and check the agent. Remove permission. Then remove the approved local generation. Apply site rules to all other copies. | A failed stop blocks permission removal and cleanup. Do not use a destroyed or unapproved generation. Record local, mission, and peer results separately. |
| Protect the runtime | Site owner. The annex names the host. | Name each control, owner, and supplier. Cover files, inputs, Docker access, memory, swap, snapshots, backups, storage copies, and media. | Record each failed control and accepted gap. Do not claim physical erasure or an immutable host source. |

If a required stop fails, the operator stops further lifecycle work, records
the running state, treats the deployment as an incident, and notifies the site
owner.

## Selected-site annex

Before use, the site annex names:

- the exact signed source revision that it uses;
- the selected deployment environment and site owner;
- the executable mechanism and owner for each procedure;
- the supported host environment and runtime controls;
- the generation status and authorization mechanism;
- the peer delivery method and disconnected-peer limit;
- the evidence location and retention rule; and
- each accepted gap.

The annex must identify an implemented mechanism. A planned mechanism does not
satisfy Issue 55.

## Systemd guarantee comparison

`Retained` means that Compose keeps the named guarantee. `Changed` means that
Compose uses a different mechanism. `Not supplied` means that the
selected site must supply a mechanism when its annex declares that control
required. An accepted gap does not satisfy a control that the annex declares
required.

| Systemd guarantee | Compose result | Reason |
|---|---|---|
| Stored-artifact encryption and startup decryption | Not supplied | The site supplies protected storage, keys, and plaintext delivery. |
| Provisioning restart | Changed | Compose activates a generation by container recreation. |
| Bearer-token activation | Changed | Compose uses container recreation. It does not supply token hot reload. |
| Dedicated backup and recovery commands | Not supplied | The Compose guide gives steps, not dedicated commands. The site supplies protected storage, retention, and restore testing. |
| Destruction ledger or tombstone | Not supplied | Aster checks one current-generation policy record. The site keeps change history and controls rollback authorization. |
| Ownership and exact file permissions | Retained | Compose preflight checks the selected files. |
| Read-only credential mounts | Retained | Compose mounts the selected files read-only. The host source can still change. |
| Memory filesystem | Not supplied | Compose does not supply the systemd memory-filesystem guarantee. |
| Exact ACLs | Not supplied | Compose does not supply the systemd ACL guarantee. |
| `noswap` | Not supplied | Compose does not supply the systemd `noswap` guarantee. |

This comparison does not transfer systemd qualification to Compose.

## Required evidence

The selected site retains evidence for successful mechanism checks and for
these failure paths:

| Failure path | Required evidence |
|---|---|
| Activation | Requested generation, status and authorization checks, destroyed and unauthorized rejection results, observed generation, verification result, and stop result. |
| Rotation | Prior and new generations, failed step, observed generation, stop result, and final result. |
| Backup | Stop result, protected-storage and encryption checks, partial-copy result, and cleanup result. |
| Recovery | Backup identity, target status, authorization and retention checks, destroyed and unauthorized rejection results, restore result, live verification, failed step, changed paths, and final stopped result. |
| Destruction | Permission-removal result, stop result, failed step, local cleanup result, remaining copies, separate mission result, peer delivery result or limit, and accepted gaps. |
| Rollback | Target status and authorization checks, rejection or verification result, stop result, and final observed generation. |

Evidence contains no credential secret. A failed check stays open until the
site completes and links a successful retest.

## Limits

- Local deletion does not perform mission revocation or rekey.
- A disconnected peer cannot apply a control that it did not receive.
- Aster does not detect rollback of the site-owned policy source. The site
  authority is trusted to protect that source and its history.
- Application-state disaster recovery is outside this credential lifecycle
  decision.
- Logical deletion does not prove physical erasure.
- A read-only container mount does not make its host source immutable.
- These procedures do not qualify a Docker host or prove production readiness.

## Completion

Issue 55 can close only after the policy check is implemented, the
[selected-site run](../release/compose-credential-lifecycle-development-example.md)
passes, and the site owner and Issue 55 assignee accept the linked evidence.
A PR merge alone must not close Issue 55.

Pre-merge development evidence names the exact signed source revision that it
tested. Acceptance occurs only after merge. At acceptance, the annex or linked
evidence names the tested merged source revision and all tested image digests.
The Issue 55 assignee names the selected environment and site owner. The site
owner accepts the annex and evidence. The issue links the accepted annex and
evidence. The assignee checks that every Issue 55 item has linked evidence
before closing the issue.

If a relevant decision, procedure, selected-site annex, site mechanism,
provider, runtime, dependency, tested image or artifact, or Compose file
changes, each affected evidence item returns to pending until the site repeats
its check.
