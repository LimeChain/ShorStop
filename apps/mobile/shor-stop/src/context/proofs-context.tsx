import { createContext, useCallback, useContext, useMemo, useRef, type PropsWithChildren } from 'react';

import { STORAGE_KEYS } from '@/constants/storage-keys';
import type { Algorithm, Chain, ProofStatus, SourceAlgorithm } from '@/constants/types';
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

function parseProofs(raw: string | null): StoredProof[] {
  if (!raw) return [];
  try {
    return JSON.parse(raw) as StoredProof[];
  } catch {
    return [];
  }
}

export function ProofsProvider({ children }: PropsWithChildren) {
  const [[isLoading, raw], setRaw] = useStorageState(STORAGE_KEYS.PROOFS);

  const proofs = useMemo<StoredProof[]>(() => parseProofs(raw), [raw]);

  // Keeps writers reading the latest persisted list without re-binding on
  // every change. Without it, two writes scheduled in the same tick would
  // both close over the same stale `raw` and the second would clobber the
  // first.
  const proofsRef = useRef<StoredProof[]>(proofs);
  proofsRef.current = proofs;

  const addProof = useCallback(
    (proof: StoredProof) => {
      setRaw(JSON.stringify([proof, ...proofsRef.current]));
    },
    [setRaw],
  );

  const updateProofStatus = useCallback(
    (id: string, status: ProofStatus) => {
      const next = proofsRef.current.map(p => (p.id === id ? { ...p, status } : p));
      setRaw(JSON.stringify(next));
    },
    [setRaw],
  );

  const value = useMemo<ProofsContextValue>(
    () => ({ proofs, addProof, updateProofStatus, isLoading }),
    [proofs, addProof, updateProofStatus, isLoading],
  );

  return <ProofsContext.Provider value={value}>{children}</ProofsContext.Provider>;
}
