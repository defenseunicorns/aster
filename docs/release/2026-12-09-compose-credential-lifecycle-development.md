# Selected-site Compose lifecycle development record

Clean Room — Privileged.

## Status

The named historical checks passed on their signed revisions. The current
procedure changed after those runs. Its affected checks are pending. Team
acceptance is pending. This record does not qualify the local PC, Docker, or
Aster for production.

## Selected environment and owners

| Item | Value |
|---|---|
| Environment | One local PC and one disposable Linux Docker daemon using `overlay2` |
| Site owner | Andrii Sirak |
| Aster operator | Andrii Sirak |
| Lifecycle authority | Andrii Sirak |
| Mission authority | Andrii Sirak for public test input only |
| Retention | Four hours for test generations and backups |

One person held all development roles. This is a recorded development limit.

## Site mechanisms

| Responsibility | Mechanism |
|---|---|
| Input protection | Owner-only files in a private work directory |
| Backup encryption | A disposable GPG key and encrypted backup directory |
| Authorization history | Manual review of a protected local change record with action, generation, decision, retention, and final removal |
| Current permission | The Aster current-generation policy file |
| Cleanup | Explicit plaintext, generation, policy, container, network, key, and volume checks |

This test used only the protected change record and manual review. It added no
Aster component or command.

## Tested sources

| Item | Value |
|---|---|
| Full lifecycle source | `baaeaab30ff9088ff1d95d95d0a23e5c1dd2abd0` |
| Procedure retest source | `5fa61f3cada8232e596c33724ba7aadabbf13b37` |
| Docker daemon image | `docker@sha256:637dfe00c0d4978768f4037864ecf8cb35f7a7ca6125f588fda21846f324141f` |
| Full-run agent image | `sha256:f8030ec7f00d5f5206cb1bb60cf24f2cb00accc142fa5dd7607868db5cb5bae3` |
| Full-run admin image | `sha256:7db0220477408afb649724612a3a23da3394a7b8cd2c5c0ad7bb6bb7defb2da5` |
| Retest agent image | `sha256:3ce25b565dad2d5e5422e4412209bf082c7b6f1d1b480ff20142421875ee5f84` |
| Retest admin image | `sha256:fbf48a53adcd10b68336ef7c5c54fefdc335073ab10f32b6c4ee060a5dbd46ce` |
| Configuration SHA-256 | `15f3f67379f19a95fd4d04487f505ce56b8490c75f6c1d892b4d586126a5387a` |
| Full-run generations | A `c45b0f070754eeb9a285f762ccdd16f4a7bf086cf70d40bce16550be11dea8b0`; B `4d3d8943d5bae734790e18f6e13af04f20a5a298a9b53808af56f4ad090cdf81` |
| Full-run final history SHA-256 | `4d8810469bd4bde05e410984ea77be65e2222eabad8d05cc45b734ce80e7cbca` |
| Retest generations | A `f60c019b82283299589c79d86cda1177dc8dd1a61caac75b73b319f29a801815`; B `2a7d4f4f243e8ca83d911d97c28628eaf3d80211a2af17b28df45931fe4d766d` |
| Retest history SHA-256 | `6a6a89e206ee6737be9b2005972fd60d64a5868731915cd6283fc35dd6f6e523` |

The source signatures passed local verification. The images were local test
images, not release images.

## Results

| Historical requirement | Result |
|---|---|
| Encrypt and remove plaintext inputs | Pass |
| Activate an approved generation | Pass |
| Reject a missing, invalid, different, or removed policy | Pass |
| Rotate and verify a new generation | Pass |
| Reject a failed switch and stop the agent | Pass |
| Create an encrypted backup and remove plaintext work | Pass |
| Reject partial, expired, corrupt, removed, and unapproved recovery inputs | Pass |
| Recover one complete approved generation | Pass |
| Roll back to one retained approved generation | Pass |
| Reject rollback with a wrong configuration digest | Pass; no agent ran |
| Block cleanup when agent stop fails | Pass |
| Remove permission before local generation cleanup | Pass |
| Remove all disposable local resources | Pass |

The run found one shell-procedure defect. An incomplete history could end the
strict shell instead of returning failure. Signed revision `5fa61f3` fixed the
procedure. Valid, incomplete, and malformed history checks then passed. All 32
shell blocks passed Bash syntax checks.

These results apply only to the named revisions and images. The current
procedure needs a new selected-site run before acceptance.

## Final state

The test plaintext, encrypted test copies, GPG home, credential generations,
policy file, containers, network, disposable daemon, and daemon volume were
absent after cleanup.

## Limits

| Item | Result |
|---|---|
| Mission use authorization | Tested as a separate permit |
| Mission revocation or rekey | Not tested |
| Peer delivery | Not tested |
| Swap clearing | Not claimed |
| Snapshot cleanup | Not claimed |
| Physical erasure | Not claimed |

The full lifecycle run and the procedure retest used different signed
revisions. After merge, one accepted run must name the merged revision and its
tested image digests before Issue 55 can close.

This record contains no credential bytes, private key, plaintext backup, or raw
secret log.
