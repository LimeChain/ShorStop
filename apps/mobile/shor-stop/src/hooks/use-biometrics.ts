import * as LocalAuthentication from 'expo-local-authentication';
import * as Linking from 'expo-linking';
import * as SecureStore from 'expo-secure-store';
import { useEffect, useState } from 'react';

import { STORAGE_KEYS } from '@/constants/storage-keys';
import { verifyPin } from './use-pin';
import { useStorageState } from './use-storage-state';

export interface BiometricCapability {
  hasHardware: boolean;
  isEnrolled: boolean;
}

export function useBiometricCapability() {
  const [capability, setCapability] = useState<BiometricCapability | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const [hasHardware, isEnrolled] = await Promise.all([
        LocalAuthentication.hasHardwareAsync(),
        LocalAuthentication.isEnrolledAsync(),
      ]);
      if (!cancelled) {
        setCapability({ hasHardware, isEnrolled });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  return capability;
}

export async function authenticateBiometric(promptMessage: string): Promise<boolean> {
  const result = await LocalAuthentication.authenticateAsync({
    promptMessage,
    fallbackLabel: 'Use PIN',
    cancelLabel: 'Cancel',
  });
  return result.success;
}

export async function enableBiometric(currentPin: string): Promise<void> {
  if (!(await verifyPin(currentPin))) {
    throw new Error('Invalid PIN');
  }
  await SecureStore.setItemAsync(STORAGE_KEYS.BIOMETRIC_ENABLED, 'true');
}

export async function disableBiometric(currentPin: string): Promise<void> {
  if (!(await verifyPin(currentPin))) {
    throw new Error('Invalid PIN');
  }
  await SecureStore.deleteItemAsync(STORAGE_KEYS.BIOMETRIC_ENABLED);
}

export function useBiometricEnabled() {
  const [[isLoading, value]] = useStorageState(STORAGE_KEYS.BIOMETRIC_ENABLED);
  return { enabled: value === 'true', isLoading };
}

export function openSystemSettings() {
  return Linking.openSettings();
}
