// Master Encryption Key (MEK) lifecycle. Two unlock paths.
//
// PIN path (always available):
//   KEK = PBKDF2-SHA256(PIN, salt, 600 000)
//   wrapped MEK = AES-256-GCM(KEK, mek, AAD)
// stored under MEK_PIN_WRAPPED. A separate PIN-verifier blob (different
// salt) rejects wrong PINs without triggering a GCM auth-tag failure
// on the MEK — that would look identical to data corruption.
//
// Biometric path (opt-in, falls back to PIN if unavailable):
//   The MEK is stored as raw hex in SecureStore with
//   `requireAuthentication: true`. iOS gates the keychain item with
//   `kSecAccessControlBiometryCurrentSet`; Android gates the Keystore
//   item with `setUserAuthenticationRequired(true)`. Both are hardware-
//   backed at the OS level (SE on iOS, StrongBox/TEE on Android when
//   available). No custom native module required — the OS does the
//   wrapping internally.
//
// Successful unwrap (either path) yields a `MekHandle`. Callers
// `borrow()` the raw bytes for one synchronous operation, then call
// `clear()`. The handle owns its buffer and zeroes it on clear.

import * as LocalAuthentication from 'expo-local-authentication';
import * as SecureStore from 'expo-secure-store';

import { STORAGE_KEYS } from '@/constants/storage-keys';

import {
  AES_KEY_LENGTH,
  aesGcmDecrypt,
  aesGcmEncrypt,
  bytesToHex,
  constantTimeEqual,
  hexToBytes,
  pbkdf2Sha256,
  randomBytes,
} from './crypto-primitives';
import { SecureString } from './secure-string';

const SCHEME_VERSION = 1;
const PBKDF2_ITERATIONS = 600_000;
const PBKDF2_SALT_LENGTH = 16;
const PIN_HASH_LENGTH = 32;

const PIN_WRAP_AAD = utf8(`shorstop|v${SCHEME_VERSION}|mek-pin-wrap`);

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

interface PinWrappedMekBlob {
  v: number;
  iter: number;
  salt: string;
  nonce: string;
  ct: string;
}

interface PinVerifierBlob {
  v: number;
  iter: number;
  salt: string;
  hash: string;
}

const SECURE_STORE_BASE = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
} as const;

// Biometric-gated storage. WHEN_PASSCODE_SET_THIS_DEVICE_ONLY is the
// strictest accessibility class compatible with requireAuthentication
// — items become unrecoverable if the user removes their device
// passcode, which is the same posture as a hardware-backed key.
const BIO_SECURE_STORE_BASE = {
  keychainAccessible: SecureStore.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
  requireAuthentication: true,
} as const;

const DEFAULT_BIOMETRIC_PROMPT = 'Unlock ShorStop';

export class MekHandle {
  private bytes: Uint8Array | null;

  constructor(bytes: Uint8Array) {
    if (bytes.length !== AES_KEY_LENGTH) {
      throw new Error('MEK must be 32 bytes');
    }
    this.bytes = bytes;
  }

  borrow<T>(fn: (key: Uint8Array) => T): T {
    if (!this.bytes) throw new Error('MEK handle has been cleared');
    return fn(this.bytes);
  }

  get isCleared(): boolean {
    return this.bytes === null;
  }

  clear(): void {
    if (this.bytes) {
      this.bytes.fill(0);
      this.bytes = null;
    }
  }
}

export async function isMekProvisioned(): Promise<boolean> {
  const wrapped = await SecureStore.getItemAsync(STORAGE_KEYS.MEK_PIN_WRAPPED);
  return wrapped !== null;
}

// Provision a brand new MEK and protect it with `pin`. Throws if a MEK is
// already provisioned; callers wanting to change the PIN must use
// `rewrapMekWithNewPin`.
export async function provisionMekWithPin(pin: SecureString): Promise<void> {
  if (await isMekProvisioned()) {
    throw new Error('MEK already provisioned');
  }
  const mek = randomBytes(AES_KEY_LENGTH);
  try {
    await writePinWrappedBlob(mek, pin);
    await writePinVerifierBlob(pin);
    await clearPinAttempts();
  } finally {
    mek.fill(0);
  }
}

async function writePinWrappedBlob(mek: Uint8Array, pin: SecureString): Promise<void> {
  const salt = randomBytes(PBKDF2_SALT_LENGTH);
  const kek = pin.borrowBytes(bytes =>
    pbkdf2Sha256(bytes, salt, PBKDF2_ITERATIONS, AES_KEY_LENGTH),
  );
  try {
    const { nonce, ciphertext } = aesGcmEncrypt(kek, mek, PIN_WRAP_AAD);
    const blob: PinWrappedMekBlob = {
      v: SCHEME_VERSION,
      iter: PBKDF2_ITERATIONS,
      salt: bytesToHex(salt),
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ciphertext),
    };
    await SecureStore.setItemAsync(
      STORAGE_KEYS.MEK_PIN_WRAPPED,
      JSON.stringify(blob),
      SECURE_STORE_BASE,
    );
  } finally {
    kek.fill(0);
  }
}

async function writePinVerifierBlob(pin: SecureString): Promise<void> {
  const salt = randomBytes(PBKDF2_SALT_LENGTH);
  const hash = pin.borrowBytes(bytes =>
    pbkdf2Sha256(bytes, salt, PBKDF2_ITERATIONS, PIN_HASH_LENGTH),
  );
  try {
    const blob: PinVerifierBlob = {
      v: SCHEME_VERSION,
      iter: PBKDF2_ITERATIONS,
      salt: bytesToHex(salt),
      hash: bytesToHex(hash),
    };
    await SecureStore.setItemAsync(
      STORAGE_KEYS.PIN_VERIFIER,
      JSON.stringify(blob),
      SECURE_STORE_BASE,
    );
  } finally {
    hash.fill(0);
  }
}

async function getPinAttempts(): Promise<number> {
  const raw = await SecureStore.getItemAsync(STORAGE_KEYS.PIN_ATTEMPTS);
  if (!raw) return 0;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

async function setPinAttempts(n: number): Promise<void> {
  await SecureStore.setItemAsync(STORAGE_KEYS.PIN_ATTEMPTS, String(n), SECURE_STORE_BASE);
}

async function clearPinAttempts(): Promise<void> {
  await SecureStore.deleteItemAsync(STORAGE_KEYS.PIN_ATTEMPTS);
}

// Returns true only if the PIN matches and the stored verifier is well-formed.
// Always uses a constant-time compare; on any error returns false without
// leaking which stage failed.
//
// Failed attempts are counted and persisted in SecureStore (PIN_ATTEMPTS).
// A successful verify clears the counter.
//
// NOTE: The counter is currently kept for upgradeability -
// there is currently no throttle, no lockout, no hard wipe.
export async function verifyPin(pin: SecureString): Promise<boolean> {
  const priorFailures = await getPinAttempts();

  const raw = await SecureStore.getItemAsync(STORAGE_KEYS.PIN_VERIFIER);
  let ok = false;
  if (raw) {
    let blob: PinVerifierBlob | null = null;
    try {
      blob = JSON.parse(raw) as PinVerifierBlob;
    } catch {
      blob = null;
    }
    if (blob && blob.v === SCHEME_VERSION) {
      const salt = hexToBytes(blob.salt);
      const expected = hexToBytes(blob.hash);
      const candidate = pin.borrowBytes(bytes =>
        pbkdf2Sha256(bytes, salt, blob!.iter, expected.length),
      );
      ok = constantTimeEqual(candidate, expected);
      candidate.fill(0);
      expected.fill(0);
    }
  }

  if (ok) {
    await clearPinAttempts();
  } else {
    await setPinAttempts(priorFailures + 1);
  }
  return ok;
}

export async function unwrapMekWithPin(pin: SecureString): Promise<MekHandle> {
  const raw = await SecureStore.getItemAsync(STORAGE_KEYS.MEK_PIN_WRAPPED);
  if (!raw) throw new Error('No MEK provisioned');
  const blob = JSON.parse(raw) as PinWrappedMekBlob;
  if (blob.v !== SCHEME_VERSION) {
    throw new Error(`Unsupported PIN-wrap version ${blob.v}`);
  }
  const salt = hexToBytes(blob.salt);
  const nonce = hexToBytes(blob.nonce);
  const ciphertext = hexToBytes(blob.ct);
  const kek = pin.borrowBytes(bytes => pbkdf2Sha256(bytes, salt, blob.iter, AES_KEY_LENGTH));
  try {
    const mek = aesGcmDecrypt(kek, nonce, ciphertext, PIN_WRAP_AAD);
    return new MekHandle(mek);
  } finally {
    kek.fill(0);
  }
}

// Change the PIN: validate old PIN, unwrap MEK, re-wrap with new PIN.
export async function rewrapMekWithNewPin(
  currentPin: SecureString,
  newPin: SecureString,
): Promise<void> {
  if (!(await verifyPin(currentPin))) {
    throw new Error('Current PIN is incorrect');
  }
  const handle = await unwrapMekWithPin(currentPin);
  try {
    const transient = handle.borrow(bytes => new Uint8Array(bytes));
    try {
      await SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_PIN_WRAPPED);
      await SecureStore.deleteItemAsync(STORAGE_KEYS.PIN_VERIFIER);
      await writePinWrappedBlob(transient, newPin);
      await writePinVerifierBlob(newPin);
      await clearPinAttempts();
    } finally {
      transient.fill(0);
    }
  } finally {
    handle.clear();
  }
}

// --- Biometric path ----------------------------------------------------

// Checks the non-secret sentinel set by `enableBiometricUnlock`. Reading
// MEK_BIO_WRAPPED directly would trigger a biometric prompt, so we keep
// a plain "is enabled" flag alongside it.
export async function isBiometricUnlockEnabled(): Promise<boolean> {
  const flag = await SecureStore.getItemAsync(STORAGE_KEYS.MEK_BIO_ENABLED);
  return flag === '1';
}

// Capability check: does the device have a working biometric + passcode
// configuration? Use this before offering the enable toggle in the UI.
export async function canUseBiometricUnlock(): Promise<boolean> {
  return SecureStore.canUseBiometricAuthentication();
}

// Enable biometric unlock for the currently-unlocked MEK. The caller
// must already hold a fresh `MekHandle` (typically from a PIN unlock
// earlier in the same session).
//
// We surface an explicit `LocalAuthentication.authenticateAsync` here
// before the SecureStore write. The keychain item itself is access-
// controlled with `requireAuthentication: true`, but write-time prompt
// behavior is platform/version-specific (notably absent on iOS
// Simulator), so we don't rely on it for user confirmation.
// `disableDeviceFallback: true` blocks the device-passcode shortcut —
// enabling biometric must prove biometric, not just possession of the
// passcode.
export async function enableBiometricUnlock(
  mek: MekHandle,
  promptMessage: string = DEFAULT_BIOMETRIC_PROMPT,
): Promise<void> {
  if (!(await canUseBiometricUnlock())) {
    throw new Error('Biometric authentication is not available on this device');
  }
  const authResult = await LocalAuthentication.authenticateAsync({
    promptMessage,
    cancelLabel: 'Cancel',
    disableDeviceFallback: true,
  });
  if (!authResult.success) {
    throw new Error('Biometric authentication was cancelled');
  }
  const hex = mek.borrow(bytes => bytesToHex(bytes));
  await SecureStore.setItemAsync(STORAGE_KEYS.MEK_BIO_WRAPPED, hex, {
    ...BIO_SECURE_STORE_BASE,
    authenticationPrompt: promptMessage,
  });
  try {
    await SecureStore.setItemAsync(STORAGE_KEYS.MEK_BIO_ENABLED, '1', SECURE_STORE_BASE);
  } catch (err) {
    // Roll back the gated MEK blob so we don't leave an orphan that
    // subsequent enable calls would silently overwrite. Deletion errors
    // here are unrecoverable but non-leaking — the blob is still
    // hardware-gated.
    await SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_BIO_WRAPPED).catch(() => {});
    throw err;
  }
}

// Disable biometric unlock. Deletes the gated MEK blob (no prompt
// needed for a delete) and clears the sentinel. The PIN-wrapped MEK
// is untouched; the user can still unlock with their PIN.
export async function disableBiometricUnlock(): Promise<void> {
  await Promise.all([
    SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_BIO_WRAPPED),
    SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_BIO_ENABLED),
  ]);
}

// Unwrap the MEK via the biometric-gated SecureStore entry.
//
// The keychain/keystore item is access-controlled with
// `requireAuthentication: true`, so the SecureStore read itself fires
// the OS biometric prompt — on physical devices and on simulators that
// have biometrics enrolled (iOS Simulator → Features → Face ID →
// Enrolled, then Match/No Match on each attempt; Android emulator
// equivalent via the extended controls).
//
// Returns null if biometric unlock has never been enabled, or if the
// user cancelled / biometric failed.
export async function unwrapMekWithBiometrics(
  promptMessage: string = DEFAULT_BIOMETRIC_PROMPT,
): Promise<MekHandle | null> {
  if (!(await isBiometricUnlockEnabled())) {
    return null;
  }
  const hex = await SecureStore.getItemAsync(STORAGE_KEYS.MEK_BIO_WRAPPED, {
    ...BIO_SECURE_STORE_BASE,
    authenticationPrompt: promptMessage,
  });
  if (!hex) {
    // Sentinel said enabled but the gated blob is missing. Reset the
    // flag so a subsequent capability check reflects reality.
    await SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_BIO_ENABLED);
    return null;
  }
  const bytes = hexToBytes(hex);
  if (bytes.length !== AES_KEY_LENGTH) {
    bytes.fill(0);
    throw new Error(`Unwrapped MEK has wrong length: ${bytes.length}`);
  }
  return new MekHandle(bytes);
}

// --- Erase -------------------------------------------------------------

// Wipe all MEK-related material. Used by "erase all data" flows. Does
// not touch the mnemonic blob — call `wipeMnemonic` separately.
export async function eraseMekProvisioning(): Promise<void> {
  await Promise.all([
    SecureStore.deleteItemAsync(STORAGE_KEYS.PIN_VERIFIER),
    SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_PIN_WRAPPED),
    SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_BIO_WRAPPED),
    SecureStore.deleteItemAsync(STORAGE_KEYS.MEK_BIO_ENABLED),
    SecureStore.deleteItemAsync(STORAGE_KEYS.PIN_ATTEMPTS),
  ]);
}
