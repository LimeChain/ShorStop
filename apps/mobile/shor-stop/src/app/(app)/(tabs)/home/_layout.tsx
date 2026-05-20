import { Stack } from 'expo-router';
import { useColorScheme } from 'react-native';

import { BackButton } from '@/components/ui/back-button';
import { Colors, Fonts } from '@/constants/theme';

export default function HomeLayout() {
  const scheme = useColorScheme();
  const c = scheme === 'dark' ? Colors.dark : Colors.light;

  return (
    <Stack
      screenOptions={{
        headerStyle: { backgroundColor: c.background },
        contentStyle: { backgroundColor: c.background },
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
      <Stack.Screen name="index" options={{ headerTitle: 'HOME', headerShown: false }} />
      <Stack.Screen name="settings" options={{ headerTitle: 'SETTINGS' }} />
    </Stack>
  );
}
