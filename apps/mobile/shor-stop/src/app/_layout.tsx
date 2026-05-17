import { Colors, Fonts } from '@/constants/theme';
import { SessionProvider, useSession } from '@/context/auth-context';
import { LockProvider, useLock } from '@/context/lock-context';
import { LockOverlay } from '@/components/lock-overlay';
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
      <SessionProvider>
        <LockProvider>
          <SplashScreenController />
          <RootNavigator />
          <LockOverlay />
        </LockProvider>
      </SessionProvider>
    </ThemeProvider>
  );
}

function RootNavigator() {
  const { session, isLoading: sessionLoading } = useSession();
  const { isLoading: lockLoading } = useLock();

  // Hold the route tree until both auth and lock state are known so we
  // never mount the welcome screen (or any wrong-branch screen) during
  // hydration. Splash stays up alongside this, so the user sees nothing
  // flicker; both come down together once state is final.
  if (sessionLoading || lockLoading) return null;

  return (
    <Stack
      screenOptions={{
        headerShadowVisible: false,
        headerBackVisible: false,
        headerLeft: ({ canGoBack }) => (canGoBack ? <BackButton /> : null),
      }}
    >
      <Stack.Protected guard={!!session}>
        <Stack.Screen name="(app)" options={{ headerShown: false }} />
      </Stack.Protected>
      <Stack.Protected guard={!session}>
        <Stack.Screen name="index" options={{ headerShown: false }} />
        <Stack.Screen name="sign-in" />
        <Stack.Screen name="log-in" />
        <Stack.Screen name="(onboarding)" options={{ headerShown: false }} />
      </Stack.Protected>
    </Stack>
  );
}
