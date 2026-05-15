// Mnemonic vault: encrypts the user's BIP-39 mnemonic under the MEK and
// stores the resulting blob in SecureStore. The mnemonic enters as a
// SecureString and exits as a SecureString — never as a plain JS string.

import * as SecureStore from 'expo-secure-store';

import { STORAGE_KEYS } from '@/constants/storage-keys';

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  bytesToHex,
  hexToBytes,
} from './crypto-primitives';
import { MekHandle } from './mek';
import { SecureString } from './secure-string';

const SCHEME_VERSION = 1;
const MNEMONIC_AAD = new TextEncoder().encode(`shorstop|v${SCHEME_VERSION}|mnemonic`);

interface MnemonicBlob {
  v: number;
  nonce: string;
  ct: string;
}

const SECURE_STORE_OPTS = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
} as const;

export async function storeMnemonic(mnemonic: SecureString, mek: MekHandle): Promise<void> {
  const { nonce, ciphertext } = mek.borrow(key =>
    mnemonic.borrowBytes(bytes => aesGcmEncrypt(key, bytes, MNEMONIC_AAD)),
  );
  const blob: MnemonicBlob = {
    v: SCHEME_VERSION,
    nonce: bytesToHex(nonce),
    ct: bytesToHex(ciphertext),
  };
  await SecureStore.setItemAsync(
    STORAGE_KEYS.MNEMONIC_BLOB,
    JSON.stringify(blob),
    SECURE_STORE_OPTS,
  );
}

export async function hasStoredMnemonic(): Promise<boolean> {
  const raw = await SecureStore.getItemAsync(STORAGE_KEYS.MNEMONIC_BLOB);
  return raw !== null;
}

// Decrypt the stored mnemonic. Caller owns the returned SecureString and must
// call `clear()` once done. Returns null if no mnemonic is stored.
export async function loadMnemonic(mek: MekHandle): Promise<SecureString | null> {
  const raw = await SecureStore.getItemAsync(STORAGE_KEYS.MNEMONIC_BLOB);
  if (!raw) return null;
  const blob = JSON.parse(raw) as MnemonicBlob;
  if (blob.v !== SCHEME_VERSION) {
    throw new Error(`Unsupported mnemonic blob version ${blob.v}`);
  }
  const nonce = hexToBytes(blob.nonce);
  const ciphertext = hexToBytes(blob.ct);
  const plaintext = mek.borrow(key => aesGcmDecrypt(key, nonce, ciphertext, MNEMONIC_AAD));
  return SecureString.fromBytes(plaintext, true);
}

export async function wipeMnemonic(): Promise<void> {
  await SecureStore.deleteItemAsync(STORAGE_KEYS.MNEMONIC_BLOB);
}
