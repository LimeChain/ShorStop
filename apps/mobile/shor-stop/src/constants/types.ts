export type ButtonVariant = 'primary' | 'secondary' | 'outline';
export type HapticLevel = 'light' | 'medium' | 'heavy';
export type ButtonSize = 'small' | 'medium' | 'big';

export type Algorithm = 'ml-dsa';
export type Chain = 'solana' | 'ethereum';
export type SourceAlgorithm = 'ecdsa' | 'ed25519';

export type ProofStatus = 'ready' | 'used' | 'outdated';
export type HistoryEventType = 'account_created' | 'proof_generated' | 'migration_executed';

export function chainToSourceAlgorithm(chain: Chain): SourceAlgorithm {
  return chain === 'solana' ? 'ed25519' : 'ecdsa';
}
