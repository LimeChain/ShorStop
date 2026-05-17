import { createContext, useCallback, useContext, useState, type PropsWithChildren } from 'react';

export interface ProofResult {
  id: string;
  rootHash: string;
  generatedAt: number;
  target: string;
  feeEstimate: string;
}

// Migration flow state. The mnemonic is no longer held here — it lives
// in the wallet vault, encrypted under the MEK, and is loaded
// transiently inside the proving screen behind a PIN prompt. The
// derivation index is no longer a free user input either; it's pinned
// by whichever imported legacy account the user selects (those records
// already carry the `derivationPath` discovered at import time).
interface MigrationState {
  selectedLegacyAccountId: string | null;
  setSelectedLegacyAccountId: (id: string | null) => void;
  selectedPqAccountId: string | null;
  setSelectedPqAccountId: (id: string | null) => void;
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
  const [selectedLegacyAccountId, setSelectedLegacyAccountId] = useState<string | null>(null);
  const [selectedPqAccountId, setSelectedPqAccountId] = useState<string | null>(null);
  const [proof, setProof] = useState<ProofResult | null>(null);

  const reset = useCallback(() => {
    setSelectedLegacyAccountId(null);
    setSelectedPqAccountId(null);
    setProof(null);
  }, []);

  return (
    <MigrationContext.Provider
      value={{
        selectedLegacyAccountId,
        setSelectedLegacyAccountId,
        selectedPqAccountId,
        setSelectedPqAccountId,
        proof,
        setProof,
        reset,
      }}
    >
      {children}
    </MigrationContext.Provider>
  );
}
