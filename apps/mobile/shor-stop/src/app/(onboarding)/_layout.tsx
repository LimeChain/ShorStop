import { Stack } from 'expo-router';
import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';

import { BackButton } from '@/components/ui/back-button';
import { SecureString } from '@/security/secure-string';

// The chosen PIN is held as a SecureString from the moment the user
// finishes typing it in `enter-pin`. Calling setPin with a fresh value
// zeros the previous one; calling setPin(null) zeros and drops the
// current one. The layout's useEffect cleanup also zeros on unmount.
//
// The transient JS-string state inside `enter-pin` and `confirm-pin`
// still survives in V8/Hermes heap until GC — best-effort. Eliminating
// that fully requires a custom keypad that pushes bytes directly into
// a SecureString buffer; out of scope here.
interface OnboardingState {
  pin: SecureString | null;
  setPin: (pin: SecureString | null) => void;
}

const OnboardingContext = createContext<OnboardingState | null>(null);

export function useOnboarding() {
  const context = useContext(OnboardingContext);
  if (!context) {
    throw new Error('useOnboarding must be used inside (onboarding) layout');
  }
  return context;
}

export default function OnboardingLayout() {
  const [pin, setPin] = useState<SecureString | null>(null);
  // Mirror in a ref so unmount-cleanup can zero the SecureString
  // synchronously without depending on React running an updater after
  // the component is unmounting.
  const pinRef = useRef<SecureString | null>(null);
  pinRef.current = pin;

  const setPinCallback = useCallback((pin: SecureString | null) => {
    const previous = pinRef.current;
    if (previous && previous !== pin) {
      previous.clear();
    }
    pinRef.current = pin;
    setPin(pin);
  }, []);

  useEffect(() => {
    return () => {
      const previous = pinRef.current;
      if (previous) {
        previous.clear();
        pinRef.current = null;
      }
    };
  }, []);

  return (
    <OnboardingContext.Provider value={{ pin, setPin: setPinCallback }}>
      <Stack
        initialRouteName="enter-pin"
        screenOptions={{
          headerShadowVisible: false,
          headerTitle: '',
          headerBackVisible: false,
          headerLeft: ({ canGoBack }) => (canGoBack ? <BackButton /> : null),
        }}
      >
        <Stack.Screen name="enter-pin" />
        <Stack.Screen name="confirm-pin" />
        <Stack.Screen name="biometric" />
      </Stack>
    </OnboardingContext.Provider>
  );
}
