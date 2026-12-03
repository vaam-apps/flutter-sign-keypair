# Keys and backing

## The two-key model, and why the split exists

`generateDeviceKeys()` creates two keys, not one:

- **`KeyProtection.ambient`** — no user-presence binding. Never prompts.
  Meant to be signed with on every request, including from a background
  interceptor or a polling timer. There, the app has no opportunity to show a
  prompt at all.
- **`KeyProtection.userPresent`** — bound to a live biometric or the device
  credential. Prompts on every use. Meant for the operations that justify
  interrupting the user: a high-value transfer, a security-sensitive change.
  Use it anywhere you want cryptographic proof a human was present, not just
  that the app was running.

The reason for two keys instead of one is not that biometrics are hard to
wire up. It is that a single key cannot correctly serve both populations of
request. Requiring user presence on every signature would mean prompting on
every background poll, in a context where no UI is available to show a
prompt. Not requiring it at all has the opposite problem. A compromised or
automated process in the app can then sign a sensitive operation exactly as
easily as a routine one.

A backend may want to require the stronger key for a sensitive endpoint. Then
that key has to actually mean something, and that is what the split buys.
In-process code can still *use* the ambient key: a secure element signs
whatever it is asked to. But that code cannot produce a signature from the
user-present key without a human actually authenticating.

`generateDeviceKeys()` creates both as one unit. If the user-present key cannot
be created, it rolls the ambient key back. The causes: no biometric enrolled,
no screen lock, or a keymaster that refuses the spec. So a device is never left
holding a key your backend has never seen. A *pre-existing* ambient key is
never rolled back this way. Deleting a device's already-registered identity
because a later upgrade failed would turn a failed enrolment into a lockout.

One flag stops a re-enrolled biometric from silently inheriting the old key's
authority: `setInvalidatedByBiometricEnrollment` on Android,
`.biometryCurrentSet` on iOS/macOS. The **user-present key alone** carries it. Losing that flag would mean anyone who can add a new fingerprint to
the device automatically gains the authority the user-present key represents.
Carrying it only on that key also means a fresh biometric enrolment
invalidates only the prompting key, not the whole device. The ambient key is
untouched. So the device can still authenticate itself while the user-present
key is regenerated and re-registered.

For the user-present key, both platforms also accept the device credential
(passcode / screen lock) alongside biometrics. A meaningful share of real
hardware has no working biometric sensor. That does not weaken the
biometric-invalidation property. Both platforms require the *existing*
credential before they will accept a newly enrolled biometric. So an attacker
who can add a fingerprint already holds what the device-credential branch
would have asked for anyway.

## Key backing, and why unknown maps down to `software`

`KeyBacking` is ordered by decreasing assurance:

1. `strongBox` and `secureEnclave` and `trustedExecutionEnvironment`: all
   non-extractable, hardware-isolated.
2. `keychain`: OS-protected but not secure-element-held, so in principle
   exportable.
3. `software`: the scalar is reachable from process memory.

A backing tag crosses the method channel and is parsed back into this enum.
Every place that happens, an unrecognised tag becomes `KeyBacking.software`
rather than throwing or guessing something stronger. That direction is deliberate and
load-bearing: **under-reporting strength is safe, over-reporting is a false
security claim.** A newer native build may report a backing level this
Dart side has never heard of. Falling back to `software` then means a caller
that checks `isHardwareBacked` gets a conservative answer instead of a wrong
one.

`KeyProtection` (the ambient/user-present tag) has the opposite rule on
purpose: an unrecognised protection tag has **no safe default** and fails to
parse. Guessing `ambient` for a caller that asked for the prompting key would
hand back a key that signs silently. Guessing `userPresent` would make a
background signer start prompting on every poll. Neither wrong guess is safe,
so there is no default. A mismatched Dart/native pairing fails loudly at the
call instead of producing a key with the wrong policy baked in.
