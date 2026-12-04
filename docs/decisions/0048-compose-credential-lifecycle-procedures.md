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

The site annex stays outside this repository. This decision does not select a
new CLI, automation, or authorization ledger.

```mermaid
flowchart LR
  D[Merged decision] --> A[Selected-site annex]
  A --> P[Run procedures]
  P --> E[Retain evidence]
  E --> C{Every Issue 55 item complete?}
  C -->|No| P
  C -->|Yes| X[Close Issue 55]
```

## Owners

| Owner | Duty |
|---|---|
| Site owner | Approve the annex, site mechanisms, retention, and evidence. |
| Aster operator | Run the Compose guide and record each result. |
| Mission authority | Authorize use and record revocation, rekey, or confirmed no use. |

The site annex names the people or systems that hold these duties. A local site
decision cannot replace mission authorization.

## Reference procedure

For each row, the site annex names the executable site mechanism and evidence
location. The operator uses the Compose guide for Aster commands.

| Procedure | Owner and entry check | Required result | Failure rule and evidence |
|---|---|---|---|
| Encrypt and decrypt | Site owner. Protected storage, key management, and approved plaintext delivery are ready. | Inputs, generations, and backups use the named storage and key mechanisms. Plaintext is available only for the required action and is cleaned up. | Stop the action. Protect or clean up plaintext. Record the mechanism checks, delivery result, and cleanup result. |
| Activate | Aster operator. The site status check permits the exact generation. Mission authority authorizes it. | Preflight passes. The container is recreated. Live verification names the selected generation. | Reject a destroyed or unauthorized generation. Do not claim activation if preflight, recreation, or verification fails. If recreation starts and a later check fails, stop the agent. Record each check and result. |
| Rotate | Aster operator. The site status check permits the new generation. Mission authority authorizes it. The prior generation has an approved retention limit. | Create the new generation, recreate the container, and verify the live generation. Keep the prior generation only within its limit. | Reject a destroyed or unauthorized generation. If recreation starts and a later check fails, stop the agent. Do not use an unverified generation. Record the old, new, observed, and final results. |
| Back up | Site owner protects the backup. Aster operator stops the agent and verifies the stop. | Copy only the paths named by the guide. Encrypt the copy in protected storage. Set retention. Test that exact copy for restore. The backup is complete only after all results are recorded. | Do not use an incomplete, unprotected, or failed-test copy. Keep the agent stopped until copy integrity is known. Record protection, retention, integrity, restore-test, and cleanup results. |
| Recover | Aster operator. The agent is stopped. The site owner approves the backup for the environment. Mission authority authorizes the exact generation. The backup is within retention and intact. | Restore one complete generation and state copy. Run preflight, live verification, and the application recovery check. Keep the prior state until the check passes. | Keep the agent stopped. Preserve the prior state. Record the failed step, changed paths, cleanup result, and next action. |
| Roll back | Aster operator. Mission authority confirms that the exact generation is authorized, unexpired, present, and intact. | Select the generation, run preflight, recreate the container, and verify the live generation. | Reject a destroyed, expired, revoked, unauthorized, missing, or damaged generation. Stop the agent after a failed switch. Record the rejection or final observed generation. |
| Destroy | Site owner controls local cleanup. Mission authority controls revocation, rekey, or confirmed no use. The agent is stopped. | The site tracking mechanism marks the generation destroyed. The operator removes the approved local generation. The site handles backups, snapshots, storage copies, swap, and media under its named mechanisms. | Do not restore or activate a destroyed or unauthorized generation. Keep local cleanup, mission action, and peer delivery as separate results. Record incomplete work and accepted gaps. |
| Protect the runtime | Site owner. The annex names the supported host environment. | For each control, the annex names the mechanism and whether Aster, the platform, or the site supplies it. Controls cover host files, input material, Docker access, memory, swap, filesystems, snapshots, backups, storage copies, and media. | Record a failed control or an accepted gap. Do not claim that logical deletion is physical erasure. Do not claim that a read-only container mount makes its host source immutable. |

The site can use an existing change, authorization, or records system for
generation status. This decision does not define its schema. The supported
activation and recovery procedures must check that system and reject destroyed
or unauthorized generations.

If a required stop fails, the operator stops further lifecycle work, records
the running state, treats the deployment as an incident, and notifies the site
owner.

## Selected-site annex

Before use, the site annex names:

- the merged Decision 0048 revision that it uses;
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

`Retained` means that Compose supplies the named positive guarantee. `Changed`
means that Compose uses a different mechanism. `Not supplied` means that the
selected site must supply a required mechanism. An accepted gap does not
satisfy a required Issue 55 control.

| Systemd guarantee | Compose result | Reason |
|---|---|---|
| Stored-artifact encryption and startup decryption | Not supplied | The site supplies protected storage, keys, and plaintext delivery. |
| Provisioning restart | Changed | Compose activates a generation by container recreation. |
| Bearer-token activation | Changed | Compose uses container recreation. It does not supply token hot reload. |
| Dedicated backup and recovery commands | Not supplied | The Compose guide gives steps, not dedicated commands. The site supplies protected storage, retention, and restore testing. |
| Destruction ledger or tombstone | Not supplied | The site supplies status tracking and authorization checks for supported activation and recovery. |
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
| Recovery | Backup identity, target status, authorization and retention checks, destroyed and unauthorized rejection results, restore result, live verification, application check, failed step, changed paths, and final stopped result. |
| Destruction | Failed step, local cleanup result, remaining copies, separate mission result, peer delivery result or limit, and accepted gaps. |
| Rollback | Target status and authorization checks, rejection or verification result, stop result, and final observed generation. |

Evidence contains no credential secret. A failed check stays open until the
site completes and links a successful retest.

## Limits

- Local deletion does not perform mission revocation or rekey.
- A disconnected peer cannot apply a control that it did not receive.
- Logical deletion does not prove physical erasure.
- A read-only container mount does not make its host source immutable.
- These procedures do not qualify a Docker host or prove production readiness.

## Completion

This decision PR defines procedures. It does not supply the selected-site annex
or runtime evidence. It must not close Issue 55 when it merges.

After this decision merges, the Issue 55 assignee names the selected environment
and site owner. The site owner accepts the annex and evidence. The issue links
the accepted annex and evidence. The assignee checks that every Issue 55 item
has linked evidence before closing the issue.

If the merged decision changes, each affected evidence item returns to pending
until the site repeats its check.
