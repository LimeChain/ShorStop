import * as Crypto from 'expo-crypto';
import { createContext, use, useCallback, useMemo, type PropsWithChildren } from 'react';

import { STORAGE_KEYS } from '@/constants/storage-keys';
import { useStorageState } from '@/hooks/use-storage-state';

interface AuthContextValue {
  signIn: () => void;
  signOut: () => void;
  session: string | null;
  isLoading: boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function useSession() {
  const value = use(AuthContext);
  if (!value) {
    throw new Error('useSession must be wrapped in a <SessionProvider />');
  }
  return value;
}

export function SessionProvider({ children }: PropsWithChildren) {
  const [[isLoading, session], setSession] = useStorageState(STORAGE_KEYS.SESSION);

  const signIn = useCallback(() => {
    setSession(Crypto.randomUUID());
  }, [setSession]);

  const signOut = useCallback(() => {
    setSession(null);
  }, [setSession]);

  const value = useMemo<AuthContextValue>(
    () => ({ signIn, signOut, session, isLoading }),
    [signIn, signOut, session, isLoading],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
