import * as LocalAuthentication from 'expo-local-authentication';
import * as Linking from 'expo-linking';
import { useEffect, useState } from 'react';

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

export function openSystemSettings() {
  return Linking.openSettings();
}
