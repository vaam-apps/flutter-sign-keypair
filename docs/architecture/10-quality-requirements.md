# Quality requirements

## Verification

### Signature correctness

`test/jws_compatibility_test.dart` signs payloads with this package and with
an independent reference JWS implementation (`test/support/reference_jws_signer.dart`).
It then verifies **both against the same public key** and asserts
byte-identical output, which is stronger than "both verify". Several representative payload
shapes are covered, including accented French text, to exercise UTF-8 and
JSON-encoding edge cases.

On device, `example/integration_test/secure_signer_test.dart` verifies a real
keystore signature against the JWK the plugin reported. It also checks the
negative case, and that `generateKey()` and `capabilities()` never disagree
about hardware backing.

### Hardware backing

Claims are checked, not assumed:

- The Android instrumented test suite asserts `PrivateKey.getEncoded() == null`
  (non-extractability — true on every Android device, including an emulator).
  **Where the device has a real secure element**, it also asserts that
  `KeyInfo.securityLevel` is `TRUSTED_ENVIRONMENT`, `STRONGBOX` or
  `UNKNOWN_SECURE`. On an emulator that assertion is *skipped*, not passed —
  an emulator ships a software keymaster and cannot prove hardware residency.
- The Dart integration test asserts `generateKey()` and `capabilities()` agree
  about hardware backing, so the plugin cannot over-promise.
- `MethodChannelSignKeypair` maps an unrecognised native backing tag to
  `software`, never optimistically to hardware.

### DER → IEEE P1363, in all three languages

Every platform ECDSA API emits ASN.1 DER; JWS ES256 requires IEEE P1363
(`r‖s`, 32 bytes each). The conversion exists three times — Dart, Kotlin,
Swift — and **each has its own isolated unit tests**. The *same* known-answer
vectors drive all three, which cross-validates the implementations against one
another.

The vectors are genuine P-256 signatures produced by `openssl dgst -sha256
-sign`, selected to hit the shapes that occur only ~1 time in 256. Each
expected value was computed independently, re-encoded to DER, and confirmed
with `openssl dgst -sha256 -verify` against the real public key. So the
expectations are anchored to a third-party implementation rather than to our
own output. Known answers, not round-trips: a round-trip can be
self-consistently wrong (an encoder and decoder sharing a padding bug cancel
out).

Covered in each language:

- a short `r`, a short `s`, and both components short;
- a high-bit component carrying DER's `0x00` sign byte;
- the `r=1, s=2` extreme, and a zero component;
- long-form lengths;
- an always-64-bytes property check;
- several malformed inputs that must fail cleanly rather than read out of
  bounds: empty, truncated, wrong tag, overrunning length, zero-length INTEGER,
  trailing bytes.

### The wire contract

Strings cross the method channel because that is all a channel can carry.
Each language maps wire↔enum in exactly one place (`models.dart`, `Wire.kt`,
`Wire.swift`) and compares on enums everywhere else. Dispatch is an exhaustive
`when`/`switch` with no `else`/`default`, so **adding a member is a compile
error in all three languages**.

An unrecognised wire value is handled deliberately, not incidentally:

| Unknown value | Result                                                  | Why                                                                                        |
| ------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| backing tag   | `KeyBacking.software`                                   | Fail-safe. Under-reporting strength is harmless; over-reporting is a false security claim. |
| error code    | `SignerErrorCode.unknown`, raw string kept on `rawCode` | Diagnosable rather than flattened into a generic failure.                                  |
| method name   | `notImplemented()`                                      | What Flutter expects, and it lets a newer Dart side probe this build.                      |

The same vectors are asserted in all three suites (`wire_contract_test.dart`,
`WireContractTest.kt`, `WireContractTests.swift`), which is what stops the
three mappings drifting apart.

### Running the tests

```bash
# Dart unit tests (no device) — correctness, ASN.1, wire contract.
flutter test
flutter analyze

# Swift codec tests — pure SwiftPM, no simulator, no Flutter, ~1 second.
cd darwin_tests && swift test

# Kotlin JVM unit tests (DER -> P1363, BigInteger -> coordinate).
cd example/android && ./gradlew :flutter_sign_keypair:testDebugUnitTest

# Swift Flutter-surface tests (method dispatch, argument validation).
# Needs a simulator. If the build fails on a missing `listener.dart`, a previous
# `flutter test integration_test` left a temp entrypoint in Generated.xcconfig —
# run `flutter build ios --simulator --debug --config-only` first.
cd example/ios && xcodebuild test -workspace Runner.xcworkspace -scheme Runner \
  -destination 'platform=iOS Simulator,id=<sim-id>' -only-testing:RunnerTests

# Kotlin instrumented tests (real AndroidKeyStore). Needs a booted device.
cd example/android && ./gradlew :flutter_sign_keypair:connectedDebugAndroidTest

# On-device integration test.
cd example
flutter drive --driver=test_driver/integration_test.dart \
  --target=integration_test/secure_signer_test.dart --profile -d <android-device>
# iOS: profile mode is unsupported on the simulator, so this is debug-only:
flutter test integration_test/secure_signer_test.dart -d <ios-simulator>
```
