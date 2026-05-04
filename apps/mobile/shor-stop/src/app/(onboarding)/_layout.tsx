import { Stack } from 'expo-router';
import { createContext, useContext, useState } from 'react';

import { BackButton } from '@/components/ui/back-button';

interface OnboardingState {
  pin: string;
  setPin: (pin: string) => void;
}

const OnboardingContext = createContext<OnboardingState | null>(null);

export function useOnboarding() {
  const ctx = useContext(OnboardingContext);
  if (!ctx) {
    throw new Error('useOnboarding must be used inside (onboarding) layout');
  }
  return ctx;
}

export default function OnboardingLayout() {
  const [pin, setPin] = useState('');

  return (
    <OnboardingContext.Provider value={{ pin, setPin }}>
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
