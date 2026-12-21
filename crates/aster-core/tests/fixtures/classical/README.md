# Classical profile test bundles

These fixed `ASTRPB04` bundles contain non-production keys. Do not use them for a deployed mission.

The fixtures use scope `test/classical-profile` and topic `events`.

| File | Serial | Policy generation | Access |
| --- | --- | --- | --- |
| `member-1.bundle` | 1 | 7 | Route and content, epoch 1 |
| `member-2.bundle` | 2 | 7 | Route and content, epoch 1 |
| `relay.bundle` | 3 | 7 | Route only, epoch 1 |
| `control-authority.bundle` | 4 | 7 | Route, content, and control signing, epoch 1 |
| `two-epochs.bundle` | 5 | 7 | Route and content, epochs 1 and 2 |
| `generation-8.bundle` | 2 | 8 | Route and content, epoch 1 |

All fixtures share a mission and policy authority. The generation-8 bundle uses the same node principal as member-2.

The bundles came from revision `fdaad17fb73081972b911ece97778e2d6ec0a3cf` with a non-production root seed of `[0x41; 32]`. Node identity seeds came from the system random source. Keep these bytes fixed to check bundle loading independently of issuance.

Core tests use these bundles for decoding, Event and control operations, and sessions. Node tests use them for Iroh sessions. Compose tests check rejection of this bundle format. The classical decoder fuzz target uses the member bundles as valid inputs.
