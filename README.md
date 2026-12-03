# flutter_sign_keypair

Hardware-backed ECDSA P-256 (ES256) signing for device-bound authentication.

The private key is generated **inside** AndroidKeyStore or the Apple Secure
Enclave and never leaves it. Signing happens in the secure element; the raw
private scalar never enters Dart or app memory.

---

