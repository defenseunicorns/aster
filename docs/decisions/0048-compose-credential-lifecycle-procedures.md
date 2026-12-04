# Decision 0048: Define Compose credential lifecycle procedures

Clean Room — Privileged

- Status: proposed
- Date: 2026-12-04
- Decision issue: [#55](https://github.com/defenseunicorns/aster/issues/55)

## Context

The [Compose operator guide](../release/docker-compose.md) gives the current
commands for credential work. It does not define all site approvals, owners,
records, or failure rules.

Issue 55 requires these procedures. It does not require a new tool.

## Decision

The current Compose guide remains the source for commands. This decision adds
the site contract for the full credential lifecycle. Each deployment uses one
lifecycle record and the site time source.

This decision does not select `asteradm`, another CLI, automation, or an
authorization ledger. It does not approve a host for production use.

## Roles and limits

| Role | Decision or duty |
|---|---|
| Mission authority | Authorize the exact generation before use. |
| Site authority | Approve state changes, deadlines, cleanup, and decommission. |
| Aster operator | Run the Compose guide and update the lifecycle record. |
| Host administrator | Define host controls and protect credentials, backups, copies, keys, and media. |

The site authority must approve the host profile before first use. The profile
names the host and actors. It records requirements for:

- storage, key custody, and plaintext delivery;
- backup protection and recovery;
- memory, swap, filesystems, snapshots, media, and Docker access; and
- trusted UTC.

For each control, the profile names Aster, the platform, or the site as its
source. Only the site authority can approve an exception. The exception must
name its scope, end time, replacement control, and control owner. It cannot
remove the rules for mission authorization, lifecycle status, stop, isolation,
or secrets in the lifecycle record.

These limits remain:

- a local stop or cleanup does not revoke remote mission access;
- the lifecycle record is not a tamper-resistant ledger;
- Aster does not supply or approve host custody controls.

## Lifecycle record

The site authority owns one record for each deployment. Named Aster operators
can update it. It contains no secret.

The record contains:

- deployment and generation identity;
- current status and rollback deadline;
- site and mission approval references;
- backup, recovery, cleanup, and decommission results;
- open work; and
- the evidence retention rule.

| Status | Meaning |
|---|---|
| Created | Complete, but not selected for use. |
| Active | Selected for the deployment. It can be running or stopped. |
| Retained | Replaced, but available for rollback until its deadline. |
| Expired | Past its rollback deadline. It cannot return to use. |
| Destroyed | Removed from use. It cannot return to use. |

```mermaid
flowchart LR
  C[Created] -->|Activate| A[Active]
  A -->|Rotate| R[Retained]
  R -->|Approved rollback| A
  R -->|Deadline passes| E[Expired]
  C -->|Destroy| D[Destroyed]
  R -->|Destroy| D
  E -->|Destroy| D
  A -->|Approved stop and destroy| D
```

For each action, record the owner, approvals, target, prior and final status,
action result, failure result, and open work.

## Common rules

There must be one `Active` generation at most. Current mission authorization is
required before use. A deadline decision requires current UTC from the approved
site time source.

On failure, keep all statuses and deadlines unchanged. Stop the agent if the
action can affect the selected generation. Block the failed target and
incomplete credential material from use. Record the observed state, stop
result, and next action.

If a required stop fails, the host administrator isolates the host from the
mission network. If the lifecycle record is missing, conflicts with the system,
or cannot be updated, block new action and use. Use can resume only after the
record and system agree and mission authorization is current.

## Procedures

### A. Prepare the site

**Owner:** Host administrator. **Approval:** Site authority.

**Entry:** The agent is stopped and no generation is active.

**Result:** The host profile and lifecycle record are approved. The site is
ready for Procedure B.

**Failure:** Do not create, restore, or use a generation.

### B. Create a generation

**Owner:** Aster operator. **Approval:** Site authority approves the inputs.

**Entry:** The host profile and lifecycle record are approved. The host profile
controls protect all inputs.

**Result:** The Compose guide creates one generation. Record it as `Created`.
Record a retention or cleanup result for remaining input material.

**Failure:** Do not use the generation. Apply the common failure rules.

### C. Put a generation into use

**Owner:** Aster operator. **Approval:** Site authority approves use changes.
Mission authority authorizes use. Site authority approves a planned stop. A
stop after mission denial, revocation, or action failure does not need prior
site approval.

| Action | Entry | Result |
|---|---|---|
| Activate | No `Active` generation. Target is `Created`. | Target is the only `Active` generation. |
| Start | Target is `Active` and stopped. | The agent is running. Target remains `Active`. |
| Stop | Target is `Active` and running. | The agent is stopped. Target remains `Active`. |
| Rotate | Old target is `Active`. New target is `Created`. | New target is `Active`. Old target is `Retained` with a deadline. |
| Roll back | Target is unexpired `Retained`. Another generation is `Active`. | Target is `Active`. Prior target is `Retained` with a new deadline, or Procedure E makes it `Destroyed`. |
| Activate retained | No `Active` generation. Target is unexpired `Retained`. | Target is the only `Active` generation. |

**Result:** The lifecycle record and the Compose deployment name the same active
generation.

**Failure:** Apply the common failure rules. If mission authorization is denied
or revoked, stop the agent and record the authorization and stop results.

### D. Back up or recover

**Owner:** Host administrator protects the backup. Aster operator records its
result. **Approval:** Site authority.

**Backup entry:** The lifecycle record names the `Active` generation.

**Backup result:** Status does not change. The backup is under host profile
controls and names the approved generation. If the agent was stopped, Procedure
C controls its return to use.

**Recovery entry:** The agent is stopped. The record names the generation as
`Active` or unexpired `Retained`. Mission authorization is current.

**Recovery result:** The named generation is restored. Its status and deadline
do not change. It stays stopped. Application-state recovery is outside this
decision. Procedure C controls its return to use.

**Failure:** A failed or incomplete backup cannot be used for recovery. A
failed recovery stays stopped. Apply the common failure rules.

### E. Retain, destroy, or decommission

**Owner:** Aster operator and host administrator. **Approval:** Site authority.

**Retention entry:** Target is `Retained` and current UTC is available.

**Retention result:** Record `Expired` when the deadline passes. If current UTC
is not available, block rollback and deadline changes.

**Destruction entry:** Target is `Created`, `Retained`, or `Expired`. An
`Active` target also requires an approved stop. Mission authority has recorded
a remote revocation or rekey result, or has confirmed that the target never had
access.

**Destruction result:** Record `Destroyed` only when the local generation is
absent and each remaining copy has a retention or cleanup result. If the target
was `Active`, record that no active generation remains. The remote result must
show that the old credential cannot give access. Later use requires a new
generation through Procedures B and C.

**Decommission entry:** The deployment is stopped. The lifecycle record names
each generation and copy.

**Decommission result:** The deployment is stopped. Every generation is
`Destroyed`. Application state and each named copy have a retention or cleanup
result. Retain the lifecycle record until its evidence retention end.

**Failure:** Apply the common failure rules. Do not claim completion while
cleanup is incomplete. Logical cleanup does not prove physical erasure.

## Consequences

- Issue 55 can close when the team accepts this procedure definition. This does
  not claim implementation.
- Implementation and evidence are separate follow-up work.
- Operator feedback will show if `asteradm`, another CLI, automation, or a
  stronger ledger is needed.
- The approved host exceptions and mission-authority limits remain explicit.
