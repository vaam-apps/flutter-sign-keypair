# flutter_sign_keypair

Hardware-backed ECDSA P-256 (ES256) signing for device-bound authentication.

The private key is generated **inside** AndroidKeyStore or the Apple Secure
Enclave and never leaves it. Signing happens in the secure element; the raw
private scalar never enters Dart or app memory. It is for Flutter apps whose
backend must know that a request came from one device.

## Install

The package is not published to pub.dev, so depend on it from Git and pin a
tag:

```yaml
dependencies:
  flutter_sign_keypair:
    git:
      url: https://github.com/vaam-apps/flutter-sign-keypair.git
      ref: vX.Y.Z
```

## Use it

```dart
final signer = SignKeypair();

// Once, at enrolment: an ambient key and a user-present key, or neither.
final keys = await signer.generateDeviceKeys();

// On every authenticated request: the ambient key, which never prompts.
final jws = await signer.signCompactJws(payload: <String, dynamic>{
  'timestamp_ms': DateTime.now().millisecondsSinceEpoch,
  'path': '/v1/me',
});
```

## How it works

- [Architecture](docs/architecture/README.md): the arc42 of the plugin.
- [Getting started](docs/guide/getting-started.md) and
  [how it works](docs/guide/how-it-works.md).
- [Keys and backing](docs/guide/keys.md), [usage notes](docs/guide/usage.md)
  and [platform notes](docs/guide/platforms.md).
- [Migrating existing devices](MIGRATION.md): a hardware key cannot be imported.

The same pages are published as a site at
[vaam-apps.github.io/flutter-sign-keypair](https://vaam-apps.github.io/flutter-sign-keypair/).

## Contributing · Security · License

[Testing and proof](docs/guide/testing.md) · [License](LICENSE)
