# Compose credential lifecycle development evidence

Clean Room — Privileged.

## Result

Status: Not accepted for Issue 55 closure.

The prior run below recorded 17 passes. A current-source repeat found that
Docker Desktop did not supply Aster's required process-exclusive state lock.
The prior run is retained for audit, but it is not current acceptance evidence.

## Current-source repeat

| Item | Value |
|---|---|
| Date | 2026-12-08 |
| Signed source revision | `1bfc369a287e86a39482bb35825e283aca81a909` |
| Host | Ubuntu, Linux `7.0.0-44-generic`, x86_64, ext4 |
| Docker context | `desktop-linux` (Docker Desktop) |
| Docker | client 29.8.0, server 29.7.2 |
| Compose | 5.5.0 |
| Agent image | `sha256:e8a8c4e9013947761022a8ee0688047abcf8b7c79e3c5e62e2137cbbc5e9ce29` |
| Admin image | `sha256:71b6fa64d65b8a85fe23d11739b6a84c50b9c2e244165001d2b093c47b55de2a` |
| Result | Checks 1–4 passed. Check 5 did not start. |

The agent started and passed live verification in Check 1. Checks 2–4 passed.
The required restart for the Check 5 start state then failed with
`agent node bootstrap failed`. A local diagnostic build identified
`Store(ProcessExclusiveLockUnavailable)`. A Docker Desktop restart did not
change the result. The diagnostic source change and image were removed.

The final audit found no Issue 55 test container or network. The exact
disposable root and its test keys, inputs, generations, and state were removed.
The two images built from the signed source remain for review.

The cleanup audit also found four stopped containers from the prior run. This
conflicted with its cleanup claim. Those containers were removed. Run all 17
checks on a host that supplies the required lock before team acceptance.

The remaining sections record the prior run. They do not qualify Docker
Desktop, prove production readiness, close Issue 55, or replace the required
current-source run.

## Environment

| Item | Value |
|---|---|
| Date | 2026-12-08 |
| Signed source revision | `a6b9859d3c96459d3435a3585d7ac618902140c9` |
| Host | Ubuntu, Linux `7.0.0-44-generic`, x86_64 |
| Host filesystem | ext4 |
| Docker context | `desktop-linux` (Docker Desktop) |
| Docker | client 29.8.0, server 29.7.2 |
| Compose | 5.5.0 |
| Compose project | `aster-issue55-policy-final`; removed |
| Main deployment root | Exact absolute path not retained |
| Agent image | `sha256:2ab3067cdc6a407215d64e141e5d75700e331ae852c928aa77e7067bfb063188` |
| Admin image | `sha256:bba81b5e01faa28bbeab6ba319ffbba9ea31bf9aa0adc3a8af6870bc16a81710` |
| Agent configuration SHA-256 | `15f3f67379f19a95fd4d04487f505ce56b8490c75f6c1d892b4d586126a5387a` |
| Generation A | `d458ffc5aa8fdc9b15843aa20c0579eb8571acb4183b1c71c76ebaa754e62802` |
| Generation B | `863b4516487616d3391073bb9257ab2b461a8081e7184bf035451a0c6ce49a70` |
| GPG public fingerprint | `C7EE8B842231ABC5CE746A1E86658C98312384D8` |
| Encrypted backup SHA-256 | `ba1aae0deb08b973d5dacc2d214dfcd0a1b44a9dab97bbaf90cdc9fb5d1c5d9b` |

The local agent image used repository-built static binaries from the exact
code in the signed source revision. It is a local test image. It is not a
qualified release image.

One person held the site-owner, operator, lifecycle-authority, and
mission-authority roles. This is a development limit.

## Site authorization history

The local site used an owner-only history file. Each entry existed before its
related action. Every entry named Andrii Sirak as `Authority` and
`a6b9859d3c96459d3435a3585d7ac618902140c9` as `Source revision`. The final
signed evidence retains this redacted history.

| Order | Action | Generation | Decision | Retention end |
|---:|---|---|---|---|
| 1 | Activate | A | Permit | None |
| 2 | Rotate | B | Permit | None |
| 3 | Roll back | A | Permit | None |
| 4 | Rotate | B | Permit | None |
| 5 | Recover | B | Reject | None |
| 6 | Recover | B | Permit | None |
| 7 | Roll back | B | Permit | 2026-12-07T00:00:00Z |
| 8 | Rotate | B | Permit | None |
| 9 | Roll back | A | Permit | None |
| 10 | Rotate | B | Permit | None |
| 11 | Roll back | A | Permit | None |
| 12 | Remove permission | B | Remove | None |
| 13 | Remove permission | A | Remove | None |

The B-removal history SHA-256 was
`e815020a74e9fb022f6196ac742c45f0161bb617ca635302952615d059b6e7d4`.
It was recorded before B cleanup. The final history SHA-256 was
`588c26162dfbad960af0fea3eec44a9681910cd35c2ee843b1890170ca3de7d6`.
It includes terminal removal of A before final cleanup.

## Retention results

The local site used check-based retention limits. It kept the B copies and
encrypted backup through recovery and the stop-failure check. It removed them
after check 15. It kept A through check 17 and then removed it. `None` in the
authorization table means that the permit had no UTC expiry. It did not remove
these cleanup limits. Check 10 separately proved rejection after a UTC end
time.

## Lifecycle results

| Check | Result | Observation |
|---:|---|---|
| 1 | Pass | Policy A, preflight, agent health, and live verification accepted A. |
| 2 | Pass | Policy A rejected B with `credential policy generation does not match`. A stayed live and passed verification. |
| 3 | Pass | Missing and mode-`0000` sources failed in Docker. Oversized, wrong-schema, extra-field, duplicate-field, all-zero, and invalid JSON records failed with `credential policy is invalid`. |
| 4 | Pass | Direct agent starts rejected missing, invalid, and B policy records. No agent ran. The durable-state fingerprint did not change. |
| 5 | Pass | The operator stopped A and checked the stop. Policy B then started B and passed live verification. |
| 6 | Pass | The operator stopped A before the policy change. A wrong configuration digest blocked B preflight. No agent ran. |
| 7 | Pass | An unknown GPG recipient failed. Its cleanup removed plaintext work. `tar -tf` rejected an empty partial copy. The accepted B backup was encrypted. |
| 8 | Pass | GPG rejected a truncated encrypted copy. A reject decision and past retention both stopped the procedure before restore. |
| 9 | Pass | Decryption and `sha256sum --check` passed. Tar member, type, owner, mode, and generation checks passed. The restored B passed preflight and live verification. |
| 10 | Pass | A past retention time blocked B before a policy update. Policy stayed on A. |
| 11 | Pass | The operator stopped B. A new rollback permit, policy A, preflight, and live verification started A. |
| 12 | Pass | The operator stopped B before the policy change. A wrong configuration digest blocked A. No agent ran. |
| 13 | Pass | The protected history recorded terminal B removal before B cleanup. |
| 14 | Pass | An invalid Docker socket made the stop command fail. The recorded running state was A live. The result was an incident. The joined cleanup command did not run. Original B, restored B, and the encrypted backup remained. The operator and site owner were the same person, so the incident record directly notified the owner. |
| 15 | Pass | Full-history review found terminal B removal and rejected a new permit. Policy stayed on A. Original and restored B both failed with a policy mismatch. A passed verification. Then the operator removed all retained B copies. |
| 16 | Pass | The evidence records local copies, mission action, peer delivery, swap, snapshots, and physical erasure as separate results. |
| 17 | Pass after focused repeat | The main run recorded terminal A removal, stopped A, and completed cleanup. The focused repeat below retained the missing-policy rejection and repeated terminal removal, stop verification, and cleanup. |

## Focused destruction repeat

The main run did not retain a policy-record hash or the exact missing-policy
rejection. The operator repeated check 17 with new non-production test inputs.
The repeat used the same signed source revision and the same configuration.

| Item | Value |
|---|---|
| Generation | `a2c1068017089a7a2bdf081a7cb68fa1522ff8e9bdcc6e5054d5ae319ad4fe58` |
| Compose project | `aster-issue55-destroy-repeat` |
| Deployment root | `/home/andrii/Documents/Codex/2026-12-04/wh/issue55-destroy-repeat-a6b9859` |
| Image-build directory | `/tmp/aster-issue55-destroy-image.H0VPd4` |
| Agent image | `sha256:ecf09903d9cb3b1d54ff78b10541b4e431c352aacf1bcfeb6930a845e7ca372b` |
| Admin image | `sha256:c53053aa3f26b1ec9518f7fdbd02043a95e0ef77730e077e272375bb190939dd` |
| Policy record SHA-256 | `b7f60c473c50eb2a8c6354d75741fd574b791c085cadcf21316ed76e613dd137` |
| Terminal history SHA-256 | `379da8979f7aab5ac3e0a2a902b24d7cddc856b1745648d6693c24b14592933e` |

Preflight and live verification passed. The history then recorded terminal
removal. The operator removed the policy while the agent was live. Compose
rejected preflight with `bind source path does not exist` for the exact policy
path. The operator stopped the agent and checked the stop before cleanup.

The final audit found no repeat container or network. The repeat root, test
inputs, generation, state, policy, history, local images, and image-build
directory were absent.

## Cleanup

| Item | Result |
|---|---|
| Main deployment root | Reported absent; exact path not retained |
| Plaintext token and bundle inputs | Absent |
| Plaintext backup work | Absent |
| Original and restored B copies | Absent |
| Encrypted backup | Absent |
| Current policy | Absent |
| Test GPG home and private key | Absent |
| Compose containers | Absent after main and repeat audits |
| Compose network | Absent after main and repeat audits |
| Local scratch agent image | Absent after evidence review |
| Temporary image-build directory | Absent after evidence review |
| Focused-repeat deployment root | Exact path above was absent after repeat audit |
| Focused-repeat images and build directory | Exact targets above were absent after repeat audit |

The pre-existing agent image
`sha256:2ab9196e70b89bdd0e0c9176c628a648fc290756b398398eb6d098f25e0f9a30`
and admin image
`sha256:bba81b5e01faa28bbeab6ba319ffbba9ea31bf9aa0adc3a8af6870bc16a81710`
remain. They were not made for this run. The main run used the admin image.

## Limits

- No mission revocation or rekey action ran.
- No peer received a lifecycle control.
- No CM4 device was part of this run.
- Docker Desktop is not a qualified host.
- The run does not prove memory or swap clearing.
- The run does not qualify host snapshots or other storage copies.
- Cleanup proves path removal. It does not prove physical erasure.
- The exact main deployment-root path was not retained. The focused repeat
  supplies exact destruction cleanup targets.
- One person held all local roles. The run does not prove separation of duties.
- Team review and post-merge acceptance are pending.

No credential bytes, private key, plaintext backup, or raw secret log is
retained in this record.
