import { Stack } from 'expo-router';
import { useColorScheme } from 'react-native';

import { BackButton } from '@/components/ui/back-button';
import { Colors, Fonts } from '@/constants/theme';

export default function AccountsLayout() {
  const scheme = useColorScheme();
  const c = scheme === 'dark' ? Colors.dark : Colors.light;

  return (
    <Stack
      screenOptions={{
        headerStyle: { backgroundColor: c.background },
        headerShadowVisible: false,
        headerBackVisible: false,
        headerTitleStyle: {
          fontFamily: Fonts.display,
          fontSize: 16,
          fontWeight: '700',
          color: c.primary,
        },
        headerLeft: ({ canGoBack }) => (canGoBack ? <BackButton /> : null),
      }}
    >
      <Stack.Screen name="index" options={{ headerTitle: 'ACCOUNTS' }} />
      <Stack.Screen name="[id]" options={{ headerTitle: 'ACCOUNT' }} />
      <Stack.Screen name="generate" options={{ headerShown: false }} />
      <Stack.Screen name="import" options={{ headerShown: false }} />
    </Stack>
  );
}
