import type { Account } from '@/context/accounts-context';
import type { HistoryEvent } from '@/context/history-context';
import type { StoredProof } from '@/context/proofs-context';

export const DUMMY_ACCOUNTS: Account[] = [
  {
    publicKey: 'pqpub1zq2x9a8f4c9b2e1d7a6f5c4b3a2918076543210fedcba9876543210ab12',
    label: 'Primary Vault',
    createdAt: Date.now() - 2 * 24 * 60 * 60 * 1000,
    algorithm: 'fn-dsa',
    chain: 'solana',
  },
  {
    publicKey: 'pqpub1ml2x0b7g3d8e1f2a9c4b5d6e7f80918273645500aabbccddeeff001122',
    label: 'Cold Storage',
    createdAt: Date.now() - 7 * 24 * 60 * 60 * 1000,
    algorithm: 'ml-dsa',
    chain: 'solana',
  },
];

export const DUMMY_PROOFS: StoredProof[] = [
  {
    id: '8f3a2b1c4d5e6f7a',
    rootHash: '0x8fB3c9E2a1...4bDf7e9A2c',
    generatedAt: Date.now() - 2 * 60 * 1000,
    target: 'Solana Mainnet',
    feeEstimate: '0.000005 SOL',
    algorithm: 'ml-dsa',
    chain: 'solana',
    sourceAlgorithm: 'ecdsa',
    pqPublicKey: 'pqpub1zq2x9a8f4c9b2e1d7a6f5c4b3a2918076543210fedcba9876543210ab12',
    legacyAddress: '0x71C849f2b3c4d5e6...49c12',
    status: 'ready',
  },
  {
    id: 'c749e1b2d3f4a5e6',
    rootHash: '0xC749E1b2d3...91D2f8a1b',
    generatedAt: Date.now() - 15 * 60 * 1000,
    target: 'Solana Mainnet',
    feeEstimate: '0.000005 SOL',
    algorithm: 'fn-dsa',
    chain: 'solana',
    sourceAlgorithm: 'ed25519',
    pqPublicKey: 'pqpub1ml2x0b7g3d8e1f2a9c4b5d6e7f80918273645500aabbccddeeff001122',
    legacyAddress: '0x4A919ee84f5b6c7d...ee84f',
    status: 'ready',
  },
  {
    id: '9920b1c3e5f7a891',
    rootHash: '0x992B4c00f1...9A2c44001',
    generatedAt: Date.now() - 60 * 60 * 1000,
    target: 'Solana Mainnet',
    feeEstimate: '0.000005 SOL',
    algorithm: 'ml-dsa',
    chain: 'solana',
    sourceAlgorithm: 'ecdsa',
    pqPublicKey: 'pqpub1ml9x2b0c1d3e5f7a891b2c3d4e5f60a1b2c3d4e5f6a7b8c9d0e1f2c44d1',
    legacyAddress: '0x992C4400d1e2f3a4...c44d1',
    status: 'used',
  },
  {
    id: '1a2b3c4d5e6f7890',
    rootHash: '0x1A2B3C4D5E...6F789000ab',
    generatedAt: Date.now() - 3 * 24 * 60 * 60 * 1000,
    target: 'Solana Mainnet',
    feeEstimate: '0.000005 SOL',
    algorithm: 'fn-dsa',
    chain: 'solana',
    sourceAlgorithm: 'ecdsa',
    pqPublicKey: 'pqpub1fn1a2b3c4d5e6f7890a1b2c3d4e5f6789001122334455667788990aabb',
    legacyAddress: '0x1A2Bcc4500e1f2a3...7890ab',
    status: 'outdated',
  },
];

const now = Date.now();
const daysAgo = (d: number) => now - d * 24 * 60 * 60 * 1000;
const hoursAgo = (h: number) => now - h * 60 * 60 * 1000;
const minsAgo = (m: number) => now - m * 60 * 1000;

export const DUMMY_HISTORY: HistoryEvent[] = [
  // TODAY — proof generated ~2 min ago
  {
    id: '8f3a2b1c4d5e6f7a_evt',
    timestamp: minsAgo(2),
    type: 'proof_generated',
    proofId: '8f3a2b1c4d5e6f7a',
    rootHash: '0x8fB3c9E2a1...4bDf7e9A2c',
    target: 'Solana Mainnet',
    algorithm: 'ml-dsa',
    chain: 'solana',
  },
  // TODAY — proof generated ~15 min ago
  {
    id: 'c749e1b2d3f4a5e6_evt',
    timestamp: minsAgo(15),
    type: 'proof_generated',
    proofId: 'c749e1b2d3f4a5e6',
    rootHash: '0xC749E1b2d3...91D2f8a1b',
    target: 'Solana Mainnet',
    algorithm: 'fn-dsa',
    chain: 'solana',
  },
  // TODAY — migration executed ~1 hour ago (used the 9920... proof)
  {
    id: '9920b1c3e5f7a891_migration',
    timestamp: hoursAgo(1),
    type: 'migration_executed',
    txHash: 'a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456',
    proofId: '9920b1c3e5f7a891',
    chain: 'solana',
  },
  // TODAY — proof generated ~1.5 hours ago (now used/submitted)
  {
    id: '9920b1c3e5f7a891_evt',
    timestamp: hoursAgo(2),
    type: 'proof_generated',
    proofId: '9920b1c3e5f7a891',
    rootHash: '0x992B4c00f1...9A2c44001',
    target: 'Solana Mainnet',
    algorithm: 'ml-dsa',
    chain: 'solana',
  },
  // 2 DAYS AGO — account created
  {
    id: 'account_primary_evt',
    timestamp: daysAgo(2),
    type: 'account_created',
    publicKey: 'pqpub1zq2x9a8f4c9b2e1d7a6f5c4b3a2918076543210fedcba9876543210ab12',
    algorithm: 'fn-dsa',
    chain: 'solana',
  },
  // 3 DAYS AGO — proof generated (now outdated)
  {
    id: '1a2b3c4d5e6f7890_evt',
    timestamp: daysAgo(3),
    type: 'proof_generated',
    proofId: '1a2b3c4d5e6f7890',
    rootHash: '0x1A2B3C4D5E...6F789000ab',
    target: 'Solana Mainnet',
    algorithm: 'fn-dsa',
    chain: 'solana',
  },
  // 7 DAYS AGO — account created
  {
    id: 'account_cold_evt',
    timestamp: daysAgo(7),
    type: 'account_created',
    publicKey: 'pqpub1ml2x0b7g3d8e1f2a9c4b5d6e7f80918273645500aabbccddeeff001122',
    algorithm: 'ml-dsa',
    chain: 'solana',
  },
];

export interface DerivedAccount {
  index: number;
  address: string;
  balance: string;
}

export const DUMMY_DERIVED_ACCOUNTS: DerivedAccount[] = [
  { index: 0, address: '7xKXtgVZ...4mPjqR', balance: '1.234 SOL' },
  { index: 1, address: '9mNKwqBF...8cRsYT', balance: '0.000 SOL' },
  { index: 2, address: '3pQwXzHL...2vHnJK', balance: '0.000 SOL' },
  { index: 3, address: '5tYeMpCN...6kLfWD', balance: '0.000 SOL' },
];

export const HOME_STATS = {
  threatLevel: 'ALPHA_ZERO',
  uptime: '99.998%',
  lastSync: 'T-02:14:00',
};

export type LogLevel = 'info' | 'success' | 'warning' | 'error';

export interface LogEntry {
  timestamp: string;
  message: string;
  level: LogLevel;
}

export const FORGE_LOG_SEQUENCE: LogEntry[] = [
  { timestamp: '00:00', message: 'Initializes Forge sequence... OK', level: 'info' },
  { timestamp: '00:01', message: 'Validating core parameters... OK', level: 'info' },
  { timestamp: '00:02', message: 'Establishing secure enclave... OK', level: 'info' },
  { timestamp: '00:03', message: 'Generating primary keyset (Layer 1/3)', level: 'info' },
  { timestamp: '00:06', message: 'Keyset verified against signature.', level: 'success' },
  { timestamp: '00:07', message: 'Commencing proof-of-work algorithm', level: 'info' },
  {
    timestamp: '00:09',
    message: 'WRN: Thermal variance detected. Compensating.',
    level: 'warning',
  },
  { timestamp: '00:11', message: '↳ Iteration 405929... 45% complete', level: 'info' },
  { timestamp: '00:14', message: '↳ Iteration 592810... 58% complete', level: 'info' },
  { timestamp: '00:17', message: '↳ Iteration 650021... 72% complete', level: 'info' },
  { timestamp: '00:20', message: '↳ Iteration 742309... 85% complete', level: 'info' },
  { timestamp: '00:23', message: 'Finalizing witness generation...', level: 'info' },
  { timestamp: '00:26', message: 'Proof Generated Successfully.', level: 'success' },
];

export const ENTROPY_LOG_SEQUENCE: string[] = [
  '0x8F3A2B... [SYS_RND_SRC_1]',
  '0xC749E1... [HW_TMP_SENS]',
  '0x1A9B4F... [NET_JITTER]',
  '0xE2D8C3... [USER_INT_DEL]',
  '> Aggregating seed pool...',
  '> Mixing entropy sources...',
  '> Finalizing key material...',
];
