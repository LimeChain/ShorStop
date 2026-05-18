// Bridge between the user's PIN entry on a screen and a usable MekHandle.
// Verifies the PIN against the PBKDF2 verifier and unwraps the MEK; the
// SecureString wrapper is the only form in which the PIN crosses this
// module.

import {
  isMekProvisioned,
  MekHandle,
  unwrapMekWithPin,
  verifyPin,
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
      throw new Error('MEK is not provisioned; complete onboarding first');
    }
    if (!(await verifyPin(pin))) {
      throw new InvalidPinError();
    }
    return await unwrapMekWithPin(pin);
  } finally {
    pin.clear();
  }
}

// Verify a PIN string without unwrapping the MEK. Used by the unlock
// overlay and by sensitive-action prompts whose intent does not require
// access to encrypted material.
export async function verifyPinString(pinString: string): Promise<boolean> {
  const pin = SecureString.fromUtf8(pinString);
  try {
    return await verifyPin(pin);
  } finally {
    pin.clear();
  }
}
