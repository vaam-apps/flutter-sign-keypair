# Context and scope

The plugin runs inside one Flutter app. It talks to the platform's key store,
and the app sends what it signs to the app's own backend.

```mermaid
flowchart LR
  dev["App developer<br/>[Person]<br/>Enrols the device, signs requests"]
  app["Flutter app<br/>[Software system]<br/>Dart, with the Kotlin and Swift plugin"]
  ks["Platform key store<br/>[External system]<br/>AndroidKeyStore, Secure Enclave, keychain"]
  be["The app's backend<br/>[External system]<br/>Holds the public keys, verifies signatures"]
  dev -->|Calls generateDeviceKeys and signCompactJws| app
  app -->|Creates keys, asks for signatures| ks
  app -->|Sends public keys at enrolment, then signed requests| be
```

## What crosses each boundary

| Boundary                    | What crosses it                                                                     | Source                                                                |
| --------------------------- | ----------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Dart to the platform        | The method channel `com.vaam/flutter_sign_keypair`                                  | [How it works](../guide/how-it-works.md#the-layers)                   |
| The plugin to the key store | A signing request; a signature and the public half come back, never the private key | [How it works](../guide/how-it-works.md#what-never-leaves-the-device) |
| App to its backend          | The public key as a JWK at enrolment, then a compact JWS on each request            | [Verifying signatures](../guide/verifying.md)                         |

## Out of scope

Key attestation, importing a key into hardware, other curves, and exporting a
private key. See [not supported](../guide/platforms.md#not-supported).
