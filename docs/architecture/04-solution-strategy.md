# Solution strategy

## Design notes

### Why not a fully federated package set?

The federated pattern's real payload is the platform-interface seam, and this
package has it. `SignKeypairPlatform` is a `PlatformInterface`, and an
out-of-tree implementation can register itself by assigning `.instance`.
Splitting into five separately versioned pub packages buys publishing overhead
and cross-package version skew that this package does not need yet. If a third
party ever needs to ship a Windows/Linux backend, the seam is already there.

### DER vs IEEE P1363

Getting this conversion wrong is silent *and intermittent*. The signature is
valid ECDSA, and the failure surfaces as an unexplained signature rejection,
roughly 1 time in 256. See [Verification](./10-quality-requirements.md#der--ieee-p1363-in-all-three-languages)
for how all three implementations are pinned to shared known-answer vectors.

The Swift implementation lives in its own `EcdsaSignatureCodec` type, free of
any Flutter or Security-framework import, precisely so it can be tested
without a simulator.
