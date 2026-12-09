# Compose credential lifecycle development evidence

Clean Room — Privileged.

## Result

All 17 checks passed locally on 2026-12-09 against the signed code source
below. The run used a four-hour retention limit. A separate action
authorization check also passed. Changes to the procedure after this run need
an exact revision retest. Team acceptance is pending.

The run used one local PC and one disposable Linux Docker daemon with
`overlay2`. It did not qualify Docker Desktop, the PC, or Aster for
production.

## Test source and records

| Item | Value |
|---|---|
| Signed Aster code source | `baaeaab30ff9088ff1d95d95d0a23e5c1dd2abd0` |
| Docker daemon image | `docker@sha256:637dfe00c0d4978768f4037864ecf8cb35f7a7ca6125f588fda21846f324141f` |
| Agent image | `sha256:f8030ec7f00d5f5206cb1bb60cf24f2cb00accc142fa5dd7607868db5cb5bae3` |
| Admin image | `sha256:7db0220477408afb649724612a3a23da3394a7b8cd2c5c0ad7bb6bb7defb2da5` |
| Configuration SHA-256 | `15f3f67379f19a95fd4d04487f505ce56b8490c75f6c1d892b4d586126a5387a` |
| Generation A | `c45b0f070754eeb9a285f762ccdd16f4a7bf086cf70d40bce16550be11dea8b0` |
| Generation B | `4d3d8943d5bae734790e18f6e13af04f20a5a298a9b53808af56f4ad090cdf81` |
| Retention end | `2026-12-09T16:23:11Z` |
| Test GPG fingerprint | `C309D8D53AC58AC0929EC80BE8F991EAA396E6FF` |
| B removal history SHA-256 | `daa055a8e0b61f1e1cdc34f30182cb91c9a45c7104bf27fb13f51b48e9dafb80` |
| Final history SHA-256 | `4d8810469bd4bde05e410984ea77be65e2222eabad8d05cc45b734ce80e7cbca` |

The source commit signature passed verification. The source mount was
read-only. The local images were not release images.

The mission authority permitted the public test input. No peer received a
lifecycle control. The lifecycle history did not replace the mission
decision.

## Redacted lifecycle history

The local authority was Andrii Sirak. All entries named the signed source
revision. `Run limit` means `2026-12-09T16:23:11Z`.

| Order | Action | Generation | Decision | Retention |
|---:|---|---|---|---|
| 1 | Activate | A | Permit | Run limit |
| 2 | Rotate | B | Permit | Run limit |
| 3 | Recover | B | Reject | None |
| 4 | Recover | B | Permit | Expired at check |
| 5 | Recover | B | Permit | Run limit |
| 6 | Recover | B | Permit | Expired at check |
| 7 | Rotate | B | Permit | Run limit |
| 8 | Roll back | A | Permit | Run limit |
| 9 | Roll back | A | Permit | Run limit |
| 10 | Remove permission | B | Remove | None |
| 11 | Recover | B | Permit; rejected after removal | Run limit |
| 12 | Remove permission | A | Remove | None |

## Backup identity

The accepted backup contained generation B. Its protected directory was:

`/work/issue55/aster-site-local-dind-baaeaab/encrypted/generations/4d3d8943d5bae734790e18f6e13af04f20a5a298a9b53808af56f4ad090cdf81`

It held `credential-generation.tar.gpg` and `SHA256SUMS.gpg`. Decryption and
the `SHA256SUMS` check passed before recovery. The directory was absent after
cleanup.

## Lifecycle results

| Check | Result | Observation |
|---:|---|---|
| 1 | Pass | A passed preflight, start, live, and status checks. |
| 2 | Pass | Policy A rejected B. A stayed live. |
| 3 | Pass | Eight missing or invalid policy cases failed. |
| 4 | Pass | Three direct starts failed. No agent ran. State did not change. |
| 5 | Pass | A stopped. B passed rotation and live checks. |
| 6 | Pass | A wrong configuration digest blocked B. No agent ran. |
| 7 | Pass | Two backup fault cases failed. The encrypted B backup passed. Plaintext work was removed. |
| 8 | Pass | Reject, expired, and corrupt recovery cases failed. A current permit passed. The action authorization check rejected a wrong action without policy change. |
| 9 | Pass | The restored B copy passed archive, ownership, mode, digest, preflight, and live checks. |
| 10 | Pass | An expired B permit stopped before policy change. |
| 11 | Pass | B stopped. A passed rollback and live checks. |
| 12 | Pass | A wrong configuration digest blocked rollback. No agent ran. |
| 13 | Pass | History recorded final B removal before cleanup. |
| 14 | Pass | A stop fault blocked cleanup. A and all B copies stayed present. The owner received the result. |
| 15 | Pass | Final B removal blocked a later permit. A stayed live. All B copies were then removed. |
| 16 | Pass | Tested and untested cleanup results stayed separate. |
| 17 | Pass | History recorded final A removal. Missing policy blocked preflight. A stopped. All local test resources were removed. |

The original B path was:

`/work/issue55/aster-site-local-dind-baaeaab/delivery/generations/generation-4d3d8943d5bae734790e18f6e13af04f20a5a298a9b53808af56f4ad090cdf81`

The restored B path was:

`/work/issue55/aster-site-local-dind-baaeaab/delivery/restore-test-generations/generation-4d3d8943d5bae734790e18f6e13af04f20a5a298a9b53808af56f4ad090cdf81`

Both paths were absent after cleanup.

## Action authorization result

The check used the requested action, generation, decision, retention, and full
removal history. It passed these cases:

- matching activation and recovery permits;
- rejected and expired recovery permits;
- a rotation request with only a recovery permit; and
- a recovery permit recorded after final removal.

The wrong-action failure did not change policy A. The check used retention end
`2026-12-09T19:21:26Z`. Its final redacted history SHA-256 was
`aadc150ea474aa645a1509c246b154c8a821d9a2ddbbaf1dffd5eb8defe3fd4a`.
The temporary policy and history were removed.

## Procedure retest status

Pending. The changed procedure needs a signed revision before the affected
checks can name and test that exact revision. This record will add those
results after the procedure commit.

## Boundaries

| Item | Result |
|---|---|
| Plaintext and encrypted test copies | Tested; absent |
| Test GPG key and home | Tested; absent |
| Compose containers and network | Tested; absent |
| Disposable daemon and data volume | Tested; absent |
| Mission use authorization | Tested; separate permit |
| Mission revocation or rekey | Not tested |
| Peer delivery | Not tested |
| Swap clearing | Not claimed |
| Snapshot cleanup | Not claimed |
| Physical erasure | Not claimed |

One person held all local roles. The daemon was privileged. The run used one
node. It did not use CM4 or BTLE devices.

This record contains no credential bytes, private key, plaintext backup, or
raw secret log.
