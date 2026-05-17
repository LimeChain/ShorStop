// ML-DSA-65 keypair generation, AES-256-GCM-wrapped storage, and detached
// signing. Wraps pq-code-package/mldsa-native via a thin Expo Module.
//
// Threat model:
//   - The plaintext PQ secret key never crosses the JSI boundary. Native
//     code (Swift on iOS, Kotlin on Android) generates it, wraps it under
//     the MEK using AES-256-GCM, and returns the wrapped blob.
//   - JS owns persistence: the wrapped blob is stored via expo-secure-store
//     under whatever alias the caller chooses.
//   - The MEK (32 bytes) does cross the boundary on every call, but only
//     for the duration of the native call. It already lives in JS heap as
//     a MekHandle.borrow(), so this is no new exposure.
//   - Signatures are over the message bytes alone — no FIPS 204 context
//     string. If the wallet ever needs domain separation (per-chain
//     signing, replay protection between protocols), that goes into the
//     message bytes, not the context field.

import { requireNativeModule } from 'expo-modules-core';

const native = requireNativeModule('PqMldsa');

// ML-DSA-65 sizes (FIPS 204), mirrored from the native side.
const PUBLIC_KEY_BYTES = 1952;

export interface PqKeypair {
  // 1952-byte ML-DSA-65 public key.
  publicKey: Uint8Array;
  // 12-byte AES-GCM nonce || ciphertext || 16-byte GCM tag. Total 4060
  // bytes. Treat as opaque — useful only when paired with the MEK that
  // generated it.
  wrappedPrivateKey: Uint8Array;
}

// Generate a new ML-DSA-65 keypair. The secret key is wrapped under the
// MEK before crossing back to JS; caller persists the wrapped blob via
// expo-secure-store.
//
// The native side returns a single concatenated buffer
// (pk || wrapped_sk) rather than a dict, because the Expo Modules SDK's
// path for marshaling [String: Data] dictionaries appears to hang
// silently. Single Data is the simplest known-working shape.
export async function generateKeypair(mek: Uint8Array): Promise<PqKeypair> {
  const combined = await native.generateKeypair(toData(mek));
  const bytes = new Uint8Array(combined);
  return {
    publicKey: bytes.slice(0, PUBLIC_KEY_BYTES),
    wrappedPrivateKey: bytes.slice(PUBLIC_KEY_BYTES),
  };
}

// Sign `message` under the wrapped private key. Returns a 3309-byte
// ML-DSA-65 signature. The native side unwraps, signs, and zeroes the
// plaintext key in a single call.
export async function sign(
  wrappedPrivateKey: Uint8Array,
  message: Uint8Array,
  mek: Uint8Array,
): Promise<Uint8Array> {
  const sig = await native.sign(toData(wrappedPrivateKey), toData(message), toData(mek));
  return new Uint8Array(sig);
}

// Verify a signature. No secret material involved; safe to call from
// anywhere.
export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  return native.verify(toData(publicKey), toData(message), toData(signature));
}

// Expo Modules in TS bridge Uint8Array to platform-native byte buffers
// (Data on iOS, ByteArray on Android). We always pass through a fresh
// Uint8Array view to avoid the byteOffset>0 trap (Hermes #615).
function toData(input: Uint8Array): Uint8Array {
  if (input.byteOffset === 0 && input.byteLength === input.buffer.byteLength) {
    return input;
  }
  return new Uint8Array(input);
}
