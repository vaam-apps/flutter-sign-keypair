# Introduction and goals

## Why this exists

A device-bound authentication scheme typically needs to sign requests with a
key that is provably tied to one device. The common naive approach — generate
an EC key pair in pure Dart (or any other in-process crypto library) and store
it in secure storage — has two weaknesses this package exists to remove:

### 1. The key stops being extractable

A pure-Dart signer has to pull the raw private scalar out of storage and into
the Dart heap on every signature, because that is the only place a pure-Dart
crypto library can compute with it. For a device-bound credential that is the
wrong posture: anything that can read the process — a debugger, a heap dump, a
memory-disclosure bug — sees the credential. With this package there is
nothing to read: the keystore hands back an opaque handle whose
`getEncoded()` is `null` on Android, and the signature is computed by the
secure element on both platforms.

This is proven, not asserted — see [Verification](./10-quality-requirements.md).

### 2. Signing can be expensive on the wrong thread

If a request-signing key is asked to sign on every authenticated call,
including from background timers and polling loops, a pure-Dart ECDSA
implementation adds real CPU cost on the UI isolate, on every one of those
calls. Moving signing into the platform's own keystore lets the secure element
(or, on a real TEE/StrongBox device, dedicated silicon) do that work instead.
This package does not ship a benchmark claiming a specific speedup — the
actual number depends heavily on the device, the build mode, and whether the
platform is running on real hardware or an emulator with a software
keymaster — but moving the arithmetic off pure Dart and onto the platform is
the right direction on any device where it matters.

### Existing devices

A hardware key **cannot be imported** — it must be generated inside the
element, which means a new public key, which means re-enrolment. This package
therefore does not and cannot silently upgrade an already-enrolled device.
[`MIGRATION.md`](https://github.com/vaam-apps/flutter-sign-keypair/blob/main/MIGRATION.md) sets out the constraint and the shapes a
migration can take; no migration policy is implemented here, because the right
one depends on your backend's authentication model.

## Origin

This package is a fork of
[`webank_secure_signer`](https://github.com/ADORSYS-GIS/webank-mobile/tree/master/packages/webank_secure_signer)
from [ADORSYS-GIS/webank-mobile](https://github.com/ADORSYS-GIS/webank-mobile),
licensed MIT. It has been renamed and its documentation rewritten to describe
the package on its own terms, independent of the original application it was
built for. Fixes do not flow automatically in either direction between the two
projects.
