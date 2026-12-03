# Introduction and goals

`flutter_sign_keypair` signs with ECDSA P-256 (ES256) for device-bound
authentication. The private key stays in the platform's secure element where
there is one. Elsewhere a pure-Dart software signer says so.

## Quality goals

| Priority | Goal                                                           | Where it is explained                                                     |
| -------- | -------------------------------------------------------------- | ------------------------------------------------------------------------- |
| 1        | The private key is never extractable on Android, iOS and macOS | [How it works](../guide/how-it-works.md#what-never-leaves-the-device)     |
| 2        | The reported backing is never stronger than the real one       | [Keys and backing](../guide/keys.md)                                      |
| 3        | Enrolment is all or nothing: both keys, or neither             | [How it works](../guide/how-it-works.md#enrolment-both-keys-or-neither)   |
| 4        | The software fallback is loud, never silent                    | [Platform notes](../guide/platforms.md#the-fallback-is-deliberately-loud) |

## Stakeholders

| Who                         | What they need                                                    |
| --------------------------- | ----------------------------------------------------------------- |
| Developers of a Flutter app | One API on every target, and an honest `isHardwareBacked`         |
| The app's backend           | A compact JWS it can verify with the public key sent at enrolment |
| The person using the app    | A biometric or passcode prompt only for sensitive operations      |

## Why this exists

A device-bound authentication scheme typically needs to sign requests with a
key that is provably tied to one device. The common naive approach is to
generate an EC key pair in pure Dart, or any other in-process crypto library.
The key is then stored in secure storage. That approach has two weaknesses this package
exists to remove:

### 1. The key stops being extractable

A pure-Dart signer has to pull the raw private scalar out of storage and into
the Dart heap on every signature. The heap is the only place a pure-Dart crypto
library can compute with it. For a device-bound credential that is the wrong
posture. Anything that can read the process sees the credential: a debugger, a
heap dump, a memory-disclosure bug. With this package there is nothing to read.
On Android the keystore hands back an opaque handle whose `getEncoded()` is
`null`. On both platforms the secure element computes the signature.

This is proven, not asserted — see [Verification](./10-quality-requirements.md).

### 2. Signing can be expensive on the wrong thread

A request-signing key may have to sign on every authenticated call, including
from background timers and polling loops. A pure-Dart ECDSA implementation then
adds real CPU cost on the UI isolate, on every one of those calls. Moving
signing into the platform's own keystore lets the secure element (or, on a real
TEE/StrongBox device, dedicated silicon) do that work instead. This package
does not ship a benchmark claiming a specific speedup. The actual number
depends heavily on the device and the build mode. It also depends on whether
the platform is real hardware or an emulator with a software keymaster. Still,
moving the arithmetic off pure Dart and onto the platform is the right
direction on any device where it matters.

### Existing devices

A hardware key **cannot be imported** — it must be generated inside the
element, which means a new public key, which means re-enrolment. This package
therefore does not and cannot silently upgrade an already-enrolled device.
[`MIGRATION.md`](https://github.com/vaam-apps/flutter-sign-keypair/blob/main/MIGRATION.md) sets out the constraint and the shapes a
migration can take. This package implements no migration policy, because the
right one depends on your backend's authentication model.

## Origin

This package is a fork of
[`webank_secure_signer`](https://github.com/ADORSYS-GIS/webank-mobile/tree/master/packages/webank_secure_signer)
from [ADORSYS-GIS/webank-mobile](https://github.com/ADORSYS-GIS/webank-mobile),
licensed MIT. It has been renamed and its documentation rewritten to describe
the package on its own terms, independent of the original application it was
built for. Fixes do not flow automatically in either direction between the two
projects.
