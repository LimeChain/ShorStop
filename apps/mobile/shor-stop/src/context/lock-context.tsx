import { createContext, useCallback, useContext, useEffect, useRef, useState, type PropsWithChildren } from 'react';
import { AppState } from 'react-native';

import { hasStoredPin } from '@/hooks/use-pin';

interface LockContextValue {
  isLocked: boolean;
  unlock: () => void;
}

const LockContext = createContext<LockContextValue>({ isLocked: false, unlock: () => {} });

export function useLock() {
  return useContext(LockContext);
}

export function LockProvider({ children }: PropsWithChildren) {
  const [isLocked, setIsLocked] = useState(false);
  const appStateRef = useRef(AppState.currentState);

  useEffect(() => {
    hasStoredPin().then(has => { if (has) setIsLocked(true); });
  }, []);

  useEffect(() => {
    const sub = AppState.addEventListener('change', next => {
      if (next === 'background') {
        hasStoredPin().then(has => { if (has) setIsLocked(true); });
      }
      appStateRef.current = next;
    });
    return () => sub.remove();
  }, []);

  const unlock = useCallback(() => setIsLocked(false), []);

  return (
    <LockContext.Provider value={{ isLocked, unlock }}>
      {children}
    </LockContext.Provider>
  );
}
