import { Stack } from 'expo-router';
import { useColorScheme } from 'react-native';

import { BackButton } from '@/components/ui/back-button';
import { Colors, Fonts } from '@/constants/theme';
import { MigrationProvider } from '@/context/migration-context';

export default function MigrateLayout() {
  const scheme = useColorScheme();
  const c = scheme === 'dark' ? Colors.dark : Colors.light;

  return (
    <MigrationProvider>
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
        <Stack.Screen name="index" options={{ headerTitle: 'SHOR STOP' }} />
        <Stack.Screen name="proving" options={{ headerTitle: 'SHOR STOP', headerLeft: () => null }} />
        <Stack.Screen name="ready" options={{ headerShown: false }} />
        <Stack.Screen name="execute" options={{ headerShown: false }} />
      </Stack>
    </MigrationProvider>
  );
}
