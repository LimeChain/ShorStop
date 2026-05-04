import { createContext, useCallback, useContext, useMemo, type PropsWithChildren } from 'react';

import { STORAGE_KEYS } from '@/constants/storage-keys';
import type { Algorithm, Chain, ProofStatus, SourceAlgorithm } from '@/constants/types';
import { DUMMY_PROOFS } from '@/data/dummy';
import { useStorageState } from '@/hooks/use-storage-state';

export interface StoredProof {
  id: string;
  rootHash: string;
  generatedAt: number;
  target: string;
  feeEstimate: string;
  algorithm: Algorithm;
  chain: Chain;
  sourceAlgorithm: SourceAlgorithm;
  pqPublicKey: string;
  legacyAddress: string;
  status: ProofStatus;
}

interface ProofsContextValue {
  proofs: StoredProof[];
  addProof: (proof: StoredProof) => void;
  updateProofStatus: (id: string, status: ProofStatus) => void;
  isLoading: boolean;
}

const ProofsContext = createContext<ProofsContextValue | null>(null);

export function useProofs() {
  const ctx = useContext(ProofsContext);
  if (!ctx) throw new Error('useProofs must be used inside <ProofsProvider />');
  return ctx;
}

export function ProofsProvider({ children }: PropsWithChildren) {
  const [[isLoading, raw], setRaw] = useStorageState(STORAGE_KEYS.PROOFS);

  const proofs = useMemo<StoredProof[]>(() => {
    if (!isLoading && raw === null) return __DEV__ ? DUMMY_PROOFS : [];
    if (!raw) return [];
    try {
      return JSON.parse(raw) as StoredProof[];
    } catch {
      return [];
    }
  }, [isLoading, raw]);

  const addProof = useCallback(
    (proof: StoredProof) => {
      const current = raw ? (JSON.parse(raw) as StoredProof[]) : [];
      setRaw(JSON.stringify([proof, ...current]));
    },
    [raw, setRaw],
  );

  const updateProofStatus = useCallback(
    (id: string, status: ProofStatus) => {
      const current = raw ? (JSON.parse(raw) as StoredProof[]) : (__DEV__ ? DUMMY_PROOFS : []);
      const next = current.map(p => (p.id === id ? { ...p, status } : p));
      setRaw(JSON.stringify(next));
    },
    [raw, setRaw],
  );

  const value = useMemo<ProofsContextValue>(
    () => ({ proofs, addProof, updateProofStatus, isLoading }),
    [proofs, addProof, updateProofStatus, isLoading],
  );

  return <ProofsContext.Provider value={value}>{children}</ProofsContext.Provider>;
}
