import { createContext, use, useEffect, useState, type PropsWithChildren } from 'react';
import { uniffiInitAsync } from 'mopro-ffi';

// Kicked off at module-load so init runs in parallel with the splash screen
// and the rest of the JS bundle eval. By the time any consumer reads the
// context, this promise is usually already resolved.
const initPromise = uniffiInitAsync();

type MoproState = {
  ready: boolean;
  error: Error | null;
};

const MoproContext = createContext<MoproState>({ ready: false, error: null });

export function useMopro() {
  return use(MoproContext);
}

export function MoproProvider({ children }: PropsWithChildren) {
  const [state, setState] = useState<MoproState>({ ready: false, error: null });

  useEffect(() => {
    let cancelled = false;
    initPromise
      .then(() => {
        if (!cancelled) setState({ ready: true, error: null });
      })
      .catch((e: unknown) => {
        if (!cancelled) {
          const err = e instanceof Error ? e : new Error(String(e));
          setState({ ready: false, error: err });
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return <MoproContext value={state}>{children}</MoproContext>;
}
