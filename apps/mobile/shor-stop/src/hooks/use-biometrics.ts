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

// `disableDeviceFallback: true` and no fallbackLabel — biometric only.
// The OS prompt's secondary button (which would otherwise read "Use
// Passcode" and unlock with the device passcode) is suppressed; the
// AuthView surfaces its own "Use PIN" affordance that switches to the
// in-app PIN keypad, NOT the device passcode.
export async function authenticateBiometric(promptMessage: string): Promise<boolean> {
  const result = await LocalAuthentication.authenticateAsync({
    promptMessage,
    cancelLabel: 'Cancel',
    disableDeviceFallback: true,
  });
  return result.success;
}

// Programmatically dismiss any in-flight biometric prompt. Android-only
// per expo-local-authentication; iOS has no public API to cancel an
// `evaluatePolicy` call, so we swallow the UnavailabilityError. On iOS
// the user dismisses the prompt with its own Cancel button.
export async function cancelBiometric(): Promise<void> {
  try {
    await LocalAuthentication.cancelAuthenticate();
  } catch {
    // iOS or older Android without cancelAuthenticate — best-effort.
  }
}

export function openSystemSettings() {
  return Linking.openSettings();
}
