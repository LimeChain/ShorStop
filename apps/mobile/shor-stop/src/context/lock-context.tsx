import { createContext, useCallback, useContext, useEffect, useMemo, useState, type PropsWithChildren } from 'react';
import { AppState } from 'react-native';

import { hasStoredPin } from '@/hooks/use-pin';

interface LockContextValue {
  isLocked: boolean;
  unlock: () => void;
}

const LockContext = createContext<LockContextValue | null>(null);

export function useLock() {
  const ctx = useContext(LockContext);
  if (!ctx) throw new Error('useLock must be used inside <LockProvider />');
  return ctx;
}

export function LockProvider({ children }: PropsWithChildren) {
  const [isLocked, setIsLocked] = useState(false);

  useEffect(() => {
    let cancelled = false;
    hasStoredPin().then(has => {
      if (!cancelled && has) setIsLocked(true);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const sub = AppState.addEventListener('change', next => {
      if (next === 'background') {
        hasStoredPin().then(has => { if (has) setIsLocked(true); });
      }
    });
    return () => sub.remove();
  }, []);

  const unlock = useCallback(() => setIsLocked(false), []);

  const value = useMemo<LockContextValue>(() => ({ isLocked, unlock }), [isLocked, unlock]);

  return <LockContext.Provider value={value}>{children}</LockContext.Provider>;
}
