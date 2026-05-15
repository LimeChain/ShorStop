import { createContext, useCallback, useContext, useMemo, type PropsWithChildren } from 'react';

import { STORAGE_KEYS } from '@/constants/storage-keys';
import type { Algorithm, Chain, SourceAlgorithm } from '@/constants/types';
import { DUMMY_HISTORY } from '@/data/dummy';
import { useStorageState } from '@/hooks/use-storage-state';

export type HistoryEvent =
  | {
      id: string;
      timestamp: number;
      type: 'account_created';
      publicKey: string;
      // PQ accounts log 'ml-dsa'; legacy imports log the source curve.
      algorithm: Algorithm | SourceAlgorithm;
      chain: Chain;
    }
  | {
      id: string;
      timestamp: number;
      type: 'proof_generated';
      proofId: string;
      rootHash: string;
      target: string;
      algorithm: Algorithm;
      chain: Chain;
    }
  | {
      id: string;
      timestamp: number;
      type: 'migration_executed';
      txHash: string;
      proofId: string;
      chain: Chain;
    };

interface HistoryContextValue {
  events: HistoryEvent[];
  addEvent: (event: HistoryEvent) => void;
  isLoading: boolean;
}

const HistoryContext = createContext<HistoryContextValue | null>(null);

export function useHistory() {
  const ctx = useContext(HistoryContext);
  if (!ctx) throw new Error('useHistory must be used inside <HistoryProvider />');
  return ctx;
}

export function HistoryProvider({ children }: PropsWithChildren) {
  const [[isLoading, raw], setRaw] = useStorageState(STORAGE_KEYS.HISTORY);

  const events = useMemo<HistoryEvent[]>(() => {
    if (!isLoading && raw === null) return DUMMY_HISTORY;
    if (!raw) return [];
    try {
      return JSON.parse(raw) as HistoryEvent[];
    } catch {
      return [];
    }
  }, [isLoading, raw]);

  const addEvent = useCallback(
    (event: HistoryEvent) => {
      const current = raw ? (JSON.parse(raw) as HistoryEvent[]) : [];
      setRaw(JSON.stringify([event, ...current]));
    },
    [raw, setRaw],
  );

  const value = useMemo<HistoryContextValue>(
    () => ({ events, addEvent, isLoading }),
    [events, addEvent, isLoading],
  );

  return <HistoryContext.Provider value={value}>{children}</HistoryContext.Provider>;
}
