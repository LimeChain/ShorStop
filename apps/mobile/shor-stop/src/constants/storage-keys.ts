export const STORAGE_KEYS = {
  ACCOUNTS: 'accounts',
  PROOFS: 'proofs',
  HISTORY: 'history',

  PIN_VERIFIER: 'pin-verifier-v1',
  // Persisted PIN-attempt counter. Cleared on successful verify, on
  // fresh MEK provisioning, and on full erase. Drives exponential
  // throttling in `verifyPin`.
  PIN_ATTEMPTS: 'pin-attempts-v1',
  MEK_PIN_WRAPPED: 'mek-pin-wrapped-v1',
  // The MEK stored as raw hex under expo-secure-store's built-in biometric
  // gate (requireAuthentication=true). The OS keychain/keystore wraps the
  // value with a hardware-backed key; the biometric prompt is what unlocks
  // the key. No custom native module required.
  MEK_BIO_WRAPPED: 'mek-bio-wrapped-v1',
  // Non-secret sentinel so the UI can ask "is biometric unlock enabled?"
  // without triggering a biometric prompt (reading MEK_BIO_WRAPPED would).
  MEK_BIO_ENABLED: 'mek-bio-enabled-v1',
  MNEMONIC_BLOB: 'mnemonic-blob-v1',
} as const;

// Per-account wrapped PQ private-key blobs. Each account record in
// AccountsContext owns a key `${PQ_WRAPPED_SK_PREFIX}${account.id}`
// in SecureStore, holding the AES-256-GCM ciphertext of the secret
// key under the MEK. The metadata index lives at STORAGE_KEYS.ACCOUNTS;
// the blobs live under this prefix.
//
// SecureStore's key validator only accepts [A-Za-z0-9._-]; we use `_`
// as the namespace separator rather than `:` for that reason. Account
// IDs are UUIDs (which contain `-`, also allowed).
export const PQ_WRAPPED_SK_PREFIX = 'pq_wrapped_sk_';

// Upper bound of the derivation-index scan when importing legacy
// accounts. The user types an address, the app derives at indices
// 0..MAX_DERIVATION_SCAN_INDEX (inclusive) and matches; if no match
// is found the import fails and the user is offered a wider-scan
// retry. 19 catches every wallet I've seen in the wild while keeping
// scans well under a second; bump if needed.
export const MAX_DERIVATION_SCAN_INDEX = 19;
