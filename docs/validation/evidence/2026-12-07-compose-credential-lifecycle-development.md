# Compose credential lifecycle development evidence

Clean Room — Privileged.

## Claim

Status: historical pre-policy failure.

This record covers one disposable local run on 2026-12-07. The
[post-policy run](2026-12-08-compose-credential-lifecycle-development-post-policy.md)
supersedes it. This record is not selected-site evidence. It does not qualify
Docker Desktop or close Issue 55.

## Environment

| Item | Value |
|---|---|
| Source revision | `6ffbf79f8893adc25d0ee20a2fb38e51b86f5a70` |
| Host | Ubuntu 26.04, kernel `7.0.0-44-generic`, x86_64 |
| Host filesystem | ext4 |
| Docker context | `desktop-linux` |
| Docker | client 29.8.0, server 29.7.2 |
| Compose | 5.5.0 |
| Compose project | `aster-issue55-dev` |
| Agent configuration SHA-256 | `15f3f67379f19a95fd4d04487f505ce56b8490c75f6c1d892b4d586126a5387a` |
| Disposable deployment root | `/home/andrii/Documents/Codex/2026-12-04/wh/issue55-dev-run-6ffbf79`; removed |
| Docker engine | 12 CPUs, 4,100,149,248 bytes, overlayfs |
| Host memory | 13,736,374,272 bytes |
| Host swap | 4,294,963,200 bytes; almost full during the run |
| Backup encryption | GnuPG 2.4.8 public-key encryption |

The three known CM4 names did not resolve. Their known ZeroTier addresses had
no route. Their known WLAN addresses timed out. No CM4 result was recorded.

## Image preparation

The checked-in Docker build stopped after systemd killed Docker Desktop for
low memory. The service result was `oom-kill`. The same build did not run
again.

One offline Rust build worker made the five required static binaries. The run
put them in two scratch images. The run checked the runtime user, entry point,
health check, and static linkage. The agent binary did not contain the blocked
`systemd` string after the required rewrite.

| Image | Immutable local ID | Root filesystem SHA-256 |
|---|---|---|
| Agent | `sha256:a67c56514acf07e1893b969a69692ee3eda694d878087a770fdf70ed274d4188` | `041734f7073032450328680360ffd04a7bf9e7752431e4f75297ced5bac8d351` |
| Admin | `sha256:609c1f5678f0195ca740a8ad608c8dc4140795b081f796adbae6247b106da341` | `3102f16ae17db2e3de0193b7f53039f5d51fd0f7651dcbfacf2cefcbd51434c0` |

These images were development inputs. Cleanup removed them.

## Lifecycle results

Overall result: `Fail`. The restored service did not start.

| Check | Result | Observation |
|---|---|---|
| Create generation A | Pass | Generation `d9fe18da10e26ea630f1c7ee50380db1d5cffcacca0fb09b3c8ad178e82d562e` had one mode `0500` directory and four mode `0400` files. |
| Activate generation A | Pass | Preflight passed. The agent became healthy. Live verification passed. |
| Create generation B | Pass | Generation `cc391be9d4e3a622dfa9454917f47597c30a49d648189ec005559172eead6ef6` was distinct from generation A. |
| Rotate A to B | Pass | Compose recreated the container. Live verification passed. |
| Technical rollback B to A | Pass | Compose recreated the container. Live verification passed. No authorization check existed. |
| Create application record | Pass | Event ID `KyjnkfBu0vYEb7tFGsVthwhHIMaCpHcVt/tz1CGhwHE=` was present before backup. |
| Encrypt backup | Pass | GPG key fingerprint was `D5C63BBD17AF558FF503AB4F499F6606517F15ED`. The key stayed outside the backup path. Plaintext archives were removed after encryption. |
| Backup retention | Pass | The encrypted backup stayed until the recovery checks ended. Final cleanup removed it. |
| Decrypt and check backup | Pass | Both archive hashes passed. |
| Start restored agent | Fail | Tar could not restore a Docker Desktop ownership extended attribute. Preflight passed, but the agent exited with `ERROR agent node bootstrap failed`. |
| Recover service from held copy | Pass | The held state and generation started. Live verification passed. The same Event ID was present. |
| Incident cleanup of local generation B | Pass | After recovery failed, the inactive directory was removed. A later mount attempt failed because the path was absent. |
| Lifecycle destruction procedure | Not run | Recovery failed, so the run did not continue to lifecycle destruction. |
| Track destroyed status | Not run | No generation status mechanism existed. |
| Enforce generation retention | Not run | No generation retention mechanism existed. |
| Revoke or rekey mission use | Not run | No mission action ran. |
| Deliver control to a peer | Not run | No disconnected peer received a control. |
| Remove snapshots, backups, and storage copies | Partial | Final cleanup removed the local encrypted test backup. No site-wide snapshot or other storage-copy check ran. |
| Final cleanup | Pass | The project, inputs, generations, state, keys, backups, logs, images, and test root were removed. |

The encrypted backup hashes were:

| File | SHA-256 |
|---|---|
| State archive | `dc3d26056674c8ce2c264ea4d04ac0ac93f686081daebee80447b82b9a912f66` |
| Generation archive | `042412f59a2fe6899ec5cb6775906027152fb94a0b10fed11a3f42960fa7b8f0` |
| Encrypted checksum file | `d7abde3849ae4b503d811167fc8a9fe964148cac3b24ee32ab2ec516aeb63988` |

The table records hashes of encrypted files. Cleanup removed those files.

## Cleanup results

| Item | Result | Absence check |
|---|---|---|
| Compose project | Pass | No project container or network remained. |
| Disposable root | Pass | The root path was absent. |
| Input credentials | Pass | The input paths were absent with the root. |
| Plaintext archives | Pass | No plaintext archive remained. |
| Active generation | Pass | Generation A was absent with the root. |
| Inactive generation | Pass | Generation B was absent after incident cleanup. |
| Live state | Pass | The state path was absent with the root. |
| Held state and generation | Pass | No held path remained. |
| Failed restored paths | Pass | No failed restore path remained. |
| One-off containers | Pass | No one-off container remained. |
| Test keys | Pass | The test GPG home was absent. |
| Encrypted backups | Pass | No encrypted backup remained. |
| Temporary logs | Pass | No raw runtime log remained. |
| Imported test images | Pass | Neither local image ID remained. |

## Required stop checks

| Required area | Result | Injected fault and observed stop |
|---|---|---|
| Reject an input with unsafe file mode | Pass | One credential file used mode `0644`. Preflight exited 1. The live container did not change. |
| Reject a rotation with the wrong digest | Pass | The configuration digest was wrong. Preflight exited 1. Generation A stayed live and verified. |
| Reject backup encryption with an unknown recipient | Pass | The encryption recipient did not exist. GPG exited 2 and made no ciphertext. |
| Reject a corrupt recovery archive | Pass | A truncated encrypted archive made GPG exit 2. The live container and application record did not change. |
| Reject activation of a destroyed generation | Not run | No generation status mechanism existed. Missing-file rejection did not supply this check. |
| Reject activation of an unauthorized generation | Not run | No authorization mechanism existed. |
| Reject recovery of a destroyed generation | Not run | No generation status mechanism existed. |
| Reject recovery of an unauthorized generation | Not run | No authorization mechanism existed. |
| Reject an unauthorized rollback | Not run | No rollback authorization mechanism existed. Technical rollback did not supply this check. |

## Open gaps

- Recovery from the encrypted backup failed on this Docker Desktop host.
- No status mechanism blocked a destroyed generation before path access.
- No authorization mechanism blocked an unauthorized generation.
- No rollback failure check could run without that mechanism.
- No mission revocation or rekey action ran.
- No disconnected peer received a control.
- No site snapshot, swap, other storage-copy, or media cleanup check ran.
- Cleanup was logical deletion. It was not physical erasure.

No credential bytes or raw runtime logs are retained in this record.
