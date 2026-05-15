// Thin, typed wrappers around react-native-quick-crypto. Centralised so the
// rest of the app talks to one well-audited surface and the underlying library
// can be swapped without touching consumers.

import { Buffer } from '@craftzdog/react-native-buffer';
import {
  createCipheriv,
  createDecipheriv,
  pbkdf2Sync,
  randomBytes as quickRandomBytes,
} from 'react-native-quick-crypto';

const HEX_ALPHABET = '0123456789abcdef';
const AES_GCM_TAG_LENGTH = 16;
export const AES_GCM_NONCE_LENGTH = 12;
export const AES_KEY_LENGTH = 32;

export function randomBytes(length: number): Uint8Array {
  const out = quickRandomBytes(length);
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    out += HEX_ALPHABET[b >>> 4] + HEX_ALPHABET[b & 0x0f];
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error('hex string must have even length');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = parseHexNibble(hex.charCodeAt(i * 2));
    const lo = parseHexNibble(hex.charCodeAt(i * 2 + 1));
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function parseHexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  throw new Error('invalid hex character');
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function pbkdf2Sha256(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  keyLength: number,
): Uint8Array {
  const derived = pbkdf2Sync(password, salt, iterations, keyLength, 'sha256');
  return new Uint8Array(derived.buffer, derived.byteOffset, derived.byteLength);
}

export interface AesGcmCiphertext {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

// Encrypt with AES-256-GCM. The returned `ciphertext` has the 16-byte auth
// tag appended. AAD binds the blob to a purpose so a swap between PIN-wrap,
// biometric-wrap, and mnemonic-blob storage cannot succeed.
export function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): AesGcmCiphertext {
  if (key.length !== AES_KEY_LENGTH) {
    throw new Error('AES-256-GCM requires a 32-byte key');
  }
  const nonce = randomBytes(AES_GCM_NONCE_LENGTH);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  // setAAD / setAuthTag in react-native-quick-crypto take @craftzdog/
  // react-native-buffer's Buffer (the RN-compatible polyfill). Buffer.from
  // on a Uint8Array shares the underlying ArrayBuffer — no copy.
  cipher.setAAD(Buffer.from(aad));
  const head = cipher.update(plaintext);
  const tail = cipher.final();
  const tag = cipher.getAuthTag();
  const out = new Uint8Array(head.length + tail.length + tag.length);
  out.set(head, 0);
  out.set(tail, head.length);
  out.set(tag, head.length + tail.length);
  return { nonce, ciphertext: out };
}

export function aesGcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (key.length !== AES_KEY_LENGTH) {
    throw new Error('AES-256-GCM requires a 32-byte key');
  }
  if (ciphertextWithTag.length < AES_GCM_TAG_LENGTH) {
    throw new Error('ciphertext too short to contain GCM tag');
  }
  const tagStart = ciphertextWithTag.length - AES_GCM_TAG_LENGTH;
  const ciphertext = ciphertextWithTag.subarray(0, tagStart);
  const tag = ciphertextWithTag.subarray(tagStart);
  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(tag));
  const head = decipher.update(ciphertext);
  const tail = decipher.final();
  const out = new Uint8Array(head.length + tail.length);
  out.set(head, 0);
  out.set(tail, head.length);
  return out;
}
