import { Stack } from 'expo-router';
import { createContext, useCallback, useContext, useState } from 'react';
import { useColorScheme } from 'react-native';

import { BackButton } from '@/components/ui/back-button';
import { Colors, Fonts } from '@/constants/theme';

// Step state for the create-PQ-account flow. The algorithm itself is
// fixed (ML-DSA-65) for the PoC — see project_pq_signature_scope.md.
// We only persist the just-generated public key across navigation in
// case the user backs into the flow.
interface GenerateState {
  publicKey: string | null;
  setPublicKey: (pk: string) => void;
  clear: () => void;
}

const GenerateContext = createContext<GenerateState | null>(null);

export function useGenerate() {
  const ctx = useContext(GenerateContext);
  if (!ctx) throw new Error('useGenerate must be used inside generate layout');
  return ctx;
}

export default function GenerateLayout() {
  const scheme = useColorScheme();
  const c = scheme === 'dark' ? Colors.dark : Colors.light;
  const [publicKey, setPublicKey] = useState<string | null>(null);

  const clear = useCallback(() => {
    setPublicKey(null);
  }, []);

  return (
    <GenerateContext.Provider value={{ publicKey, setPublicKey, clear }}>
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
      </Stack>
    </GenerateContext.Provider>
  );
}
