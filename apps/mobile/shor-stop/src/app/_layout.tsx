import { Colors, Fonts } from '@/constants/theme';
import { AuthGateProvider, useAuthGate } from '@/context/auth-gate';
import { AuthPromptHost } from '@/components/auth-prompt-host';
import { UnlockOverlay } from '@/components/unlock-overlay';
import { type Theme, ThemeProvider } from '@react-navigation/native';
import { Stack } from 'expo-router';
import React from 'react';
import { useColorScheme } from 'react-native';
import { BackButton } from '../components/ui/back-button';
import { SplashScreenController } from './splash';

const navFonts: Theme['fonts'] = {
  regular: { fontFamily: Fonts.sans, fontWeight: '400' },
  medium: { fontFamily: Fonts.sans, fontWeight: '500' },
  bold: { fontFamily: Fonts.sans, fontWeight: '700' },
  heavy: { fontFamily: Fonts.sans, fontWeight: '900' },
};

const navDarkTheme: Theme = {
  dark: true,
  fonts: navFonts,
  colors: {
    primary: Colors.dark.primary,
    background: Colors.dark.background,
    card: Colors.dark.background,
    text: Colors.dark.text,
    border: Colors.dark.border,
    notification: Colors.dark.error,
  },
};

const navLightTheme: Theme = {
  dark: false,
  fonts: navFonts,
  colors: {
    primary: Colors.light.primary,
    background: Colors.light.background,
    card: Colors.light.background,
    text: Colors.light.text,
    border: Colors.light.border,
    notification: Colors.light.error,
  },
};

export default function Root() {
  const colorScheme = useColorScheme();
  return (
    <ThemeProvider value={colorScheme === 'dark' ? navDarkTheme : navLightTheme}>
      <AuthGateProvider>
        <SplashScreenController />
        <RootNavigator />
        <UnlockOverlay />
        <AuthPromptHost />
      </AuthGateProvider>
    </ThemeProvider>
  );
}

function RootNavigator() {
  const { phase, hasEverUnlocked } = useAuthGate();

  // Hold the native splash up while the gate is figuring out where to
  // route. SplashScreenController hides it the moment we return real
  // content from this branch.
  if (phase === 'hydrating') return null;

  return (
    <Stack
      screenOptions={{
        headerShadowVisible: false,
        headerBackVisible: false,
        headerLeft: ({ canGoBack }) => (canGoBack ? <BackButton /> : null),
      }}
    >
      <Stack.Protected guard={phase === 'needsOnboarding'}>
        <Stack.Screen name="index" options={{ headerShown: false }} />
        <Stack.Screen name="(onboarding)" options={{ headerShown: false }} />
      </Stack.Protected>
      <Stack.Protected guard={hasEverUnlocked}>
        <Stack.Screen name="(app)" options={{ headerShown: false }} />
      </Stack.Protected>
    </Stack>
  );
}
