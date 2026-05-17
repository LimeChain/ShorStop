import { createContext, useCallback, useContext, useEffect, useMemo, useState, type PropsWithChildren } from 'react';
import { AppState } from 'react-native';

import { hasStoredPin } from '@/hooks/use-pin';

interface LockContextValue {
  isLoading: boolean;
  isLocked: boolean;
  unlock: () => void;
}

interface LockState {
  isLoading: boolean;
  isLocked: boolean;
}

const LockContext = createContext<LockContextValue | null>(null);

export function useLock() {
  const ctx = useContext(LockContext);
  if (!ctx) throw new Error('useLock must be used inside <LockProvider />');
  return ctx;
}

export function LockProvider({ children }: PropsWithChildren) {
  const [state, setState] = useState<LockState>({ isLoading: true, isLocked: false });

  useEffect(() => {
    let cancelled = false;
    hasStoredPin().then(has => {
      if (!cancelled) setState({ isLoading: false, isLocked: has });
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const sub = AppState.addEventListener('change', next => {
      if (next === 'background') {
        hasStoredPin().then(has => {
          if (has) setState(prev => ({ ...prev, isLocked: true }));
        });
      }
    });
    return () => sub.remove();
  }, []);

  const unlock = useCallback(() => {
    setState(prev => ({ ...prev, isLocked: false }));
  }, []);

  const value = useMemo<LockContextValue>(
    () => ({ isLoading: state.isLoading, isLocked: state.isLocked, unlock }),
    [state.isLoading, state.isLocked, unlock],
  );

  return <LockContext.Provider value={value}>{children}</LockContext.Provider>;
}
