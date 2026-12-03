# Usage

```dart
final signer = SignKeypair();

// Once, at enrolment. Both keys or neither — if the user-present key cannot be
// created, the ambient one is rolled back rather than leaving the device
// half-enrolled.
final keys = await signer.generateDeviceKeys();
await registerDeviceWithBackend(
  ambient: keys.ambient.publicKey.toJson(),          // {kty, crv, x, y}
  userPresent: keys.userPresent.publicKey.toJson(),
);

if (!keys.isHardwareBacked) {
  logger.warning('a device key is software-backed');
}

// On every authenticated request — the ambient key, which never prompts.
final jws = await signer.signCompactJws(payload: <String, dynamic>{
  'timestamp_ms': DateTime.now().millisecondsSinceEpoch,
  'device_id': deviceId,
  'method': 'POST',
  'path': '/v1/payments/transfer',
});

// For a sensitive operation — device management, a security-relevant change, a
// high-value transfer. This one raises a biometric / passcode prompt every
// time, so pass your own localized reason string.
final sensitive = await signer.signCompactJws(
  keyId: SignKeypair.defaultUserPresentKeyId,
  reason: 'Confirm this transfer',
  payload: <String, dynamic>{...},
);
```

`SecureSignerException.code` distinguishes the three ways a user-present
signature fails, and they need different handling:

- `userAuthenticationCancelled` is a person changing their mind (do nothing).
- `userAuthenticationRequired` is a device with no screen lock (send them to
  Settings).
- `keyInvalidated` means a biometric was re-enrolled. Generate a fresh
  user-present key and register its thumbprint.

None of the three is a reason to log the user out or to re-run the enrolment
ceremony.

The API is shaped around one specific job rather than a general-purpose
crypto surface. The job: build a JSON payload, wrap it in a fixed
`{"alg":"ES256","typ":"JWT"}` header, sign, emit compact JWS. If you need a raw
signature over your own signing input instead, use `signRaw`.

## The default biometric prompt copy is French — override it

The native Android prompt's default title (`"Authentification requise"`) and
cancel button (`"Annuler"`) are French strings, carried over from this
package's origin. They are used **only** when a `sign()` call for a
user-present key omits `reason`. Every call site should pass its own localized
`reason`. Both the Android `BiometricPrompt` and the iOS/macOS
`LAContext.localizedReason` show it in their place. Treat seeing the default
string in production as a bug: a call that forgot to localize its prompt.

## Signatures are not stable

The Dart fallback uses RFC 6979 deterministic `k`; AndroidKeyStore and the
Secure Enclave use a random `k`. Both are valid ES256. Signing the same
payload twice will usually give two different signatures — never treat a
signature as a cache key or an idempotency token.
