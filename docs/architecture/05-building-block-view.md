# Building block view

[How it works](../guide/how-it-works.md#the-layers) draws the layers. The code
behind them:

| Block                  | Path                                                       | What it does                                                  |
| ---------------------- | ---------------------------------------------------------- | ------------------------------------------------------------- |
| App-facing API         | `lib/flutter_sign_keypair.dart`                            | `SignKeypair`, which picks the backend for the current target |
| Backend contract       | `lib/src/platform_interface.dart`                          | `SignKeypairPlatform`, a `PlatformInterface`                  |
| Method channel backend | `lib/src/method_channel_signer.dart`                       | Android, iOS and macOS                                        |
| Software signer        | `lib/src/software_signer.dart`                             | Pure Dart, for web, Windows and Linux                         |
| Models and ASN.1       | `lib/src/models.dart`, `lib/src/asn1.dart`                 | The wire vocabulary, and DER to IEEE P1363                    |
| Android plugin         | `android/src/main/kotlin/com/vaam/flutter_sign_keypair/`   | `FlutterSignKeypairPlugin`, `SecureKeyStore`, `Wire`          |
| iOS and macOS plugin   | `ios/flutter_sign_keypair/`, `macos/flutter_sign_keypair/` | One Swift source, shared by iOS and macOS                     |
