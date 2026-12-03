# Migrating existing devices to hardware-backed keys

## The constraint that forces the decision

A hardware-backed key cannot be imported. It must be **generated inside** the
secure element — that is the entire security property. AndroidKeyStore and the
Apple Secure Enclave both refuse to ingest an existing private scalar. They are
right to: a key that could be imported was, by definition, extractable at some
point.

So there is no "upgrade the storage of the existing key" path. Concretely:

```text
generate inside the element  →  new private key  →  new public key
                                                 →  the backend's registered key is stale
                                                 →  re-enrolment
```

Some devices already hold a key generated outside a secure element. For
example, the key was adopted via `SoftwareSecureSigner.importKey`, or a
predecessor of this package generated it. Such a device has a public key
registered with your backend. To move that device to a hardware-backed key, you
generate a new key pair and re-register the new public key. There is no way to
move the existing key into hardware in place.

## Why that is not a decision this package makes for you

Re-enrolment is application-specific. It depends on how your backend
authenticates devices. It may need a second factor, a fresh device-binding
ceremony, or nothing more than a silent key rotation. Whatever it needs, it is
**not something this package can do invisibly**. The moment a device's public
key changes, the previous key can no longer authenticate as that device. That
lasts until the new key is registered.

For a security-sensitive credential, treat this deliberately rather than
automatically. A migration path that runs on every device at once turns a
gradual risk into a synchronised one. The gradual risk: some devices are on a
weaker key. The synchronised risk: every device re-enrols at the same time, and
anything that goes wrong in the ceremony goes wrong for everyone at once.

## What this package gives you to build a migration on

- `generateKey(requireHardware: true)` — fails loudly rather than silently
  returning a software key. You can tell whether a given device is even capable
  of the upgrade before you start a ceremony.
- `SecureKey.backing` / `isHardwareBacked` — honest reporting, so you can
  instrument what fraction of your fleet is already hardware-backed before
  deciding whether a migration is worth forcing.
- `SoftwareSecureSigner.importKey` — adopts an existing raw scalar into the
  **software** signer, reporting `KeyBacking.software` truthfully. This is a
  migration-*compatibility* path onto this package's API, not a hardware
  path. A device that already holds a key moves onto this package without
  changing that key or re-enrolling. It cannot and does not put that key into
  a secure element.

Common shapes a caller might build on top of this, roughly in order of how
disruptive they are to a user:

1. **New installs only.** New enrolments get a hardware key; existing devices
   keep whatever they have until they re-enrol for an unrelated reason (new
   device, reinstall, key rotation). No forced ceremony, but the fleet only
   improves as fast as devices turn over.
2. **Offer, don't force.** Surface `isHardwareBacked` in a settings screen and
   let the user trigger re-enrolment when it suits them.
3. **Gate a new capability on hardware backing.** A newly introduced
   high-risk operation can require `isHardwareBacked`. That gives users a
   concrete reason to re-enrol at a moment of their choosing rather than on a
   forced schedule.
4. **Migrate on next launch.** The most complete outcome and the most
   disruptive one: every existing device hits a re-enrolment ceremony at
   once. If you choose this, budget for three things: a resumable ceremony, a
   way to halt the rollout, and a tested rollback. A device interrupted
   mid-migration must still be able to authenticate with its old key until the
   new one is confirmed registered. So the ceremony must be resumable.

Which of these is right depends entirely on your backend's authentication
model and your users' tolerance for a re-enrolment prompt. This package
deliberately does not pick one for you.
