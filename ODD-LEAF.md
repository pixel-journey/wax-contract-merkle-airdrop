# An odd last leaf is its own sibling

`buildMerkleTree` pairs a leftover leaf with itself. A tree of three leaves therefore puts leaf 2 into its own proof.

| Leaves | Proof of the last leaf | First sibling |
| --- | --- | --- |
| 3 | length `2` | the leaf itself |

That is not a fourth claimant. It is the padding the builder invented. A reader who counts proof entries as other accounts will count the same leaf twice.

The claim bitmap is the other width trap. `bitmapSlot(63)` is chunk `0` and mask `2^63`, which is `9223372036854775808`. A positive `int64` stops at `9223372036854775807`. Stored as `uint64` the bit is set. Printed as a signed 64-bit integer it looks negative. The mask is not a negative claim.

This file does not submit a claim.
