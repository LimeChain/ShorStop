import * as Crypto from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';

import { STORAGE_KEYS } from '@/constants/storage-keys';
import { useStorageState } from './use-storage-state';

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function generateSalt(): string {
  return bytesToHex(Crypto.getRandomBytes(32));
}

async function hashPin(pin: string, salt: string): Promise<string> {
  return Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, `${salt}:${pin}`);
}

export async function hasStoredPin(): Promise<boolean> {
  const [hash, salt] = await Promise.all([
    SecureStore.getItemAsync(STORAGE_KEYS.PIN_HASH),
    SecureStore.getItemAsync(STORAGE_KEYS.PIN_SALT),
  ]);
  return !!hash && !!salt;
}

export async function verifyPin(pin: string): Promise<boolean> {
  const [hash, salt] = await Promise.all([
    SecureStore.getItemAsync(STORAGE_KEYS.PIN_HASH),
    SecureStore.getItemAsync(STORAGE_KEYS.PIN_SALT),
  ]);
  if (!hash || !salt) return false;
  const candidate = await hashPin(pin, salt);
  return candidate === hash;
}

export async function createPin(newPin: string): Promise<void> {
  if (await hasStoredPin()) {
    throw new Error('PIN already set; use changePin instead');
  }
  const salt = generateSalt();
  const hash = await hashPin(newPin, salt);
  await SecureStore.setItemAsync(STORAGE_KEYS.PIN_HASH, hash);
  await SecureStore.setItemAsync(STORAGE_KEYS.PIN_SALT, salt);
}

export async function changePin(currentPin: string, newPin: string): Promise<void> {
  if (!(await verifyPin(currentPin))) {
    throw new Error('Invalid PIN');
  }
  const salt = generateSalt();
  const hash = await hashPin(newPin, salt);
  await SecureStore.setItemAsync(STORAGE_KEYS.PIN_HASH, hash);
  await SecureStore.setItemAsync(STORAGE_KEYS.PIN_SALT, salt);
}

export async function clearPin(currentPin: string): Promise<void> {
  if (!(await verifyPin(currentPin))) {
    throw new Error('Invalid PIN');
  }
  await SecureStore.deleteItemAsync(STORAGE_KEYS.PIN_HASH);
  await SecureStore.deleteItemAsync(STORAGE_KEYS.PIN_SALT);
}

export function useHasPin() {
  const [[isLoading, hash]] = useStorageState(STORAGE_KEYS.PIN_HASH);
  return { hasPin: !!hash, isLoading };
}
