// BIP-39 → SLIP-10 Ed25519 → Solana base58 address derivation.
//
// Used for importing legacy accounts: the user supplies a mnemonic and
// one or more Solana addresses they own; we scan indices 0..N and
// match each typed address against the address we derive at that
// index. The matched index becomes the LegacyAccount.derivationPath
// (which the ZK prover also consumes).
//
// All cryptography is pure JS via @noble/* + @scure/bip39 — no native
// dependencies, no Buffer polyfills, no patched packages.

import { ed25519 } from '@noble/curves/ed25519.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { mnemonicToSeed } from '@scure/bip39';
import bs58 from 'bs58';

import { MAX_DERIVATION_SCAN_INDEX } from '@/constants/storage-keys';

const SLIP10_CURVE = new TextEncoder().encode('ed25519 seed');
const HARDENED_OFFSET = 0x80000000;

// Standard Solana derivation path: `m/44'/501'/{index}'/0'`. All four
// segments are hardened, which is required for Ed25519 SLIP-10 (the
// scheme has no public-derivation pathway).
export function solanaDerivationPath(index: number): string {
  return `m/44'/501'/${index}'/0'`;
}

// The Plonky3 BIP-39 → Solana AIR bakes the derivation path indices
// into its preprocessed columns (see SOLANA_PATH_INDICES in
// libs/mopro/plonky3-adapter/src/hmac_air/slip10_hmac.rs). The
// account-index segment is pinned to 0; a different value would
// produce a different preprocessed commitment and fail verification.
// Until the circuit is refactored to take the index as a public/witness
// input, the migrate flow can only prove accounts at this index.
export const PROVABLE_SOLANA_DERIVATION_INDEX = 0;

// Inverse of `solanaDerivationPath`. Returns null for any path that
// doesn't match the standard Solana shape — including non-Solana
// chains or paths with unhardened/missing segments.
const SOLANA_PATH_PATTERN = /^m\/44'\/501'\/(\d+)'\/0'$/;
export function parseSolanaDerivationIndex(path: string): number | null {
  const match = SOLANA_PATH_PATTERN.exec(path);
  if (!match) return null;
  const index = Number.parseInt(match[1]!, 10);
  return Number.isFinite(index) && index >= 0 ? index : null;
}

interface Slip10Node {
  key: Uint8Array;
  chainCode: Uint8Array;
}

function slip10Master(seed: Uint8Array): Slip10Node {
  const I = hmac(sha512, SLIP10_CURVE, seed);
  return { key: I.slice(0, 32), chainCode: I.slice(32, 64) };
}

function slip10ChildHardened(parent: Slip10Node, index: number): Slip10Node {
  // Data = 0x00 || ser32(privkey) || ser32(index | 0x80000000)
  const data = new Uint8Array(1 + 32 + 4);
  data[0] = 0x00;
  data.set(parent.key, 1);
  const childIndex = (index >>> 0) | HARDENED_OFFSET;
  // ser32: big-endian
  data[33] = (childIndex >>> 24) & 0xff;
  data[34] = (childIndex >>> 16) & 0xff;
  data[35] = (childIndex >>> 8) & 0xff;
  data[36] = childIndex & 0xff;

  const I = hmac(sha512, parent.chainCode, data);
  return { key: I.slice(0, 32), chainCode: I.slice(32, 64) };
}

function parseHardenedPath(path: string): number[] {
  if (!path.startsWith('m/')) {
    throw new Error(`derivation path must start with m/: got ${path}`);
  }
  const segments = path.substring(2).split('/');
  return segments.map(segment => {
    if (!segment.endsWith("'")) {
      throw new Error(
        `Ed25519 SLIP-10 requires all path segments to be hardened: got ${segment}`,
      );
    }
    const n = Number.parseInt(segment.slice(0, -1), 10);
    if (!Number.isFinite(n) || n < 0 || n >= HARDENED_OFFSET) {
      throw new Error(`invalid path segment: ${segment}`);
    }
    return n;
  });
}

function derivePrivateKey(seed: Uint8Array, path: string): Uint8Array {
  const indices = parseHardenedPath(path);
  let node = slip10Master(seed);
  for (const index of indices) {
    node = slip10ChildHardened(node, index);
  }
  return node.key;
}

// Public Solana address as base58. The 32-byte Ed25519 public key IS the
// Solana address — Solana doesn't hash or re-encode public keys before
// using them as wallet addresses.
export function solanaAddress(seed: Uint8Array, index: number): string {
  const privateKey = derivePrivateKey(seed, solanaDerivationPath(index));
  const publicKey = ed25519.getPublicKey(privateKey);
  return bs58.encode(publicKey);
}

// Scan a window of derivation indices and return the index whose
// derived address equals `targetAddress`, or null if no match in range.
// Bounded by MAX_DERIVATION_SCAN_INDEX so a typo doesn't hang the UI.
export async function findSolanaDerivationIndex(
  mnemonic: string,
  targetAddress: string,
  scanLimit: number = MAX_DERIVATION_SCAN_INDEX,
): Promise<number | null> {
  const seed = await mnemonicToSeed(mnemonic);
  for (let index = 0; index <= scanLimit; index++) {
    if (solanaAddress(seed, index) === targetAddress) {
      return index;
    }
  }
  return null;
}

// A base58 Solana address is exactly 32 bytes when decoded. base58
// encodings of 32 bytes are 43–44 characters; we accept any length the
// decoder produces and check the byte length afterwards so a typo
// pasted with a leading/trailing character fails the right way.
export function isWellFormedSolanaAddress(input: string): boolean {
  try {
    return bs58.decode(input.trim()).length === 32;
  } catch {
    return false;
  }
}
