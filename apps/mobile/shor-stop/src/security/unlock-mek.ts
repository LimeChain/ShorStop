// Bridge between the user's PIN entry on a screen and a usable MekHandle.
//
// The app is mid-migration between two PIN systems:
//   - Legacy (src/hooks/use-pin.ts): SHA-256(salt || pin), stored under
//     STORAGE_KEYS.PIN_HASH / PIN_SALT. The lock overlay still verifies
//     against this.
//   - New (src/security/mek.ts): PBKDF2-SHA256(pin, salt, 600k), stored
//     under STORAGE_KEYS.PIN_VERIFIER, and a MEK wrapped under
//     PBKDF2-derived KEK at STORAGE_KEYS.MEK_PIN_WRAPPED.
//
// The first PQ-account creation triggers the new system's bootstrap:
// we verify the user's PIN against the legacy verifier (which they
// definitely have, since they unlocked the app to get here), then
// provision a fresh MEK protected by that same PIN. From that point
// on, the new system can verify and unwrap on its own.

import { verifyPin as legacyVerifyPin } from '@/hooks/use-pin';
import {
  isMekProvisioned,
  MekHandle,
  provisionMekWithPin,
  unwrapMekWithPin,
  verifyPin as newVerifyPin,
} from '@/security/mek';
import { SecureString } from '@/security/secure-string';

export class InvalidPinError extends Error {
  constructor() {
    super('Invalid PIN');
    this.name = 'InvalidPinError';
  }
}

export async function unlockMekWithPinString(pinString: string): Promise<MekHandle> {
  const pin = SecureString.fromUtf8(pinString);
  try {
    if (!(await isMekProvisioned())) {
      // First use of the new MEK system. The PIN entered here must
      // match the legacy verifier — otherwise we'd be silently
      // accepting a wrong PIN and trapping the user with an
      // unrecoverable MEK on the next unlock.
      const legacyOk = await legacyVerifyPin(pinString);
      if (!legacyOk) {
        throw new InvalidPinError();
      }
      await provisionMekWithPin(pin);
    } else {
      const ok = await newVerifyPin(pin);
      if (!ok) {
        throw new InvalidPinError();
      }
    }
    return await unwrapMekWithPin(pin);
  } finally {
    pin.clear();
  }
}
