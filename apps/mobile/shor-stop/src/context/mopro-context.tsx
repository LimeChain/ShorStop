import { createContext, use, useEffect, useRef, useState, type PropsWithChildren } from 'react';
import { uniffiInitAsync } from 'mopro-ffi';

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
  // Survives StrictMode's double-mount so we don't fire uniffiInitAsync
  // twice on the same provider instance.
  const initPromiseRef = useRef<Promise<void> | null>(null);

  useEffect(() => {
    if (initPromiseRef.current === null) {
      initPromiseRef.current = uniffiInitAsync();
    }
    let cancelled = false;
    initPromiseRef.current
      .then(() => {
        if (!cancelled) setState({ ready: true, error: null });
      })
      .catch((e: unknown) => {
        if (cancelled) return;
        const err = e instanceof Error ? e : new Error(String(e));
        setState({ ready: false, error: err });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return <MoproContext value={state}>{children}</MoproContext>;
}
