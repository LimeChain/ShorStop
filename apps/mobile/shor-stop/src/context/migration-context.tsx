import { createContext, useCallback, useContext, useState, type PropsWithChildren } from 'react';

export interface ProofResult {
  id: string;
  rootHash: string;
  generatedAt: number;
  target: string;
  feeEstimate: string;
}

interface MigrationState {
  seedPhrase: string;
  setSeedPhrase: (v: string) => void;
  selectedAccountKey: string | null;
  setSelectedAccountKey: (key: string | null) => void;
  derivationIndex: number;
  setDerivationIndex: (idx: number) => void;
  proof: ProofResult | null;
  setProof: (p: ProofResult) => void;
  reset: () => void;
}

const MigrationContext = createContext<MigrationState | null>(null);

export function useMigration() {
  const ctx = useContext(MigrationContext);
  if (!ctx) throw new Error('useMigration must be used inside MigrationProvider');
  return ctx;
}

export function MigrationProvider({ children }: PropsWithChildren) {
  const [seedPhrase, setSeedPhrase] = useState('');
  const [selectedAccountKey, setSelectedAccountKey] = useState<string | null>(null);
  const [derivationIndex, setDerivationIndex] = useState(0);
  const [proof, setProof] = useState<ProofResult | null>(null);

  const reset = useCallback(() => {
    setSeedPhrase('');
    setSelectedAccountKey(null);
    setDerivationIndex(0);
    setProof(null);
  }, []);

  return (
    <MigrationContext.Provider
      value={{
        seedPhrase,
        setSeedPhrase,
        selectedAccountKey,
        setSelectedAccountKey,
        derivationIndex,
        setDerivationIndex,
        proof,
        setProof,
        reset,
      }}
    >
      {children}
    </MigrationContext.Provider>
  );
}
