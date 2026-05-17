import * as Crypto from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useReducer,
  useRef,
  type PropsWithChildren,
} from 'react';

import { PQ_WRAPPED_SK_PREFIX, STORAGE_KEYS } from '@/constants/storage-keys';
import type { Algorithm, Chain, SourceAlgorithm } from '@/constants/types';
import { generateKeypair as pqGenerateKeypair } from '../../modules/pq-mldsa/src';

import type { MekHandle } from '@/security/mek';

// Accounts come in two shapes:
//   - Post-quantum: we generated the keypair locally; the secret key is
//     persisted as an AES-256-GCM blob under `wrappedSkRef`. Signing
//     requires the MEK.
//   - Mnemonic-derived (legacy): the keypair is reproducible from the
//     user's BIP-39 mnemonic + a derivation path. We do not store any
//     secret material for these; the public key and derivation
//     metadata are enough to identify and display the account, and
//     signing (when needed) re-derives from the mnemonic on demand.
//
// The two shapes share an id, public key, chain, and a discriminator
// on `algorithm`. Consumers narrow via `algorithm`.
interface AccountCommon {
  id: string;
  publicKey: string; // hex
  label?: string;
  createdAt: number;
  chain: Chain;
}

export interface PqAccount extends AccountCommon {
  algorithm: Algorithm; // 'ml-dsa'
  // SecureStore key under which the wrapped secret key is stored.
  // Convention: `${PQ_WRAPPED_SK_PREFIX}${id}`.
  wrappedSkRef: string;
}

export interface LegacyAccount extends AccountCommon {
  algorithm: SourceAlgorithm; // 'ecdsa' | 'ed25519'
  derivationPath: string;
}

export type Account = PqAccount | LegacyAccount;

export function isPqAccount(account: Account): account is PqAccount {
  return account.algorithm === 'ml-dsa';
}

export interface CreatePqAccountInput {
  label?: string;
  chain: Chain;
}

export interface AddLegacyAccountInput {
  publicKey: string;
  derivationPath: string;
  algorithm: SourceAlgorithm;
  chain: Chain;
  label?: string;
}

interface AccountsContextValue {
  accounts: Account[];
  isLoading: boolean;
  createPqAccount: (input: CreatePqAccountInput, mek: MekHandle) => Promise<PqAccount>;
  addLegacyAccount: (input: AddLegacyAccountInput) => Promise<LegacyAccount>;
  removeAccount: (id: string) => Promise<void>;
}

const AccountsContext = createContext<AccountsContextValue | null>(null);

export function useAccounts() {
  const ctx = useContext(AccountsContext);
  if (!ctx) {
    throw new Error('useAccounts must be used inside <AccountsProvider />');
  }
  return ctx;
}

type State = { isLoading: boolean; accounts: Account[] };
type Action =
  | { type: 'hydrated'; accounts: Account[] }
  | { type: 'added'; account: Account }
  | { type: 'removed'; id: string };

function reducer(state: State, action: Action): State {
  switch (action.type) {
    case 'hydrated':
      return { isLoading: false, accounts: action.accounts };
    case 'added':
      return { ...state, accounts: [...state.accounts, action.account] };
    case 'removed':
      return { ...state, accounts: state.accounts.filter(a => a.id !== action.id) };
  }
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

async function loadIndex(): Promise<Account[]> {
  const raw = await SecureStore.getItemAsync(STORAGE_KEYS.ACCOUNTS);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as Account[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function writeIndex(accounts: Account[]): Promise<void> {
  await SecureStore.setItemAsync(STORAGE_KEYS.ACCOUNTS, JSON.stringify(accounts));
}

// Reconciliation policy: PQ accounts whose wrapped-sk blob has gone
// missing are unrecoverable (no way to sign) and get pruned. Legacy
// accounts have no per-account secret to verify; they always survive
// since the secret is in the mnemonic, which is owned by a separate
// vault. We cannot scan the inverse direction (orphan blobs in
// SecureStore with no metadata) because expo-secure-store exposes no
// enumerate API; the only realistic source of orphans is a crash
// between blob-write and metadata-write, in which case the orphan is
// keyed by a random UUID that nothing will ever look up.
async function reconcile(accounts: Account[]): Promise<Account[]> {
  const survivors: Account[] = [];
  for (const account of accounts) {
    if (isPqAccount(account)) {
      const blob = await SecureStore.getItemAsync(account.wrappedSkRef);
      if (blob === null) {
        // eslint-disable-next-line no-console
        console.warn(
          `[accounts] dropping PQ account ${account.id} — wrapped sk blob missing`,
        );
        continue;
      }
    }
    survivors.push(account);
  }
  if (survivors.length !== accounts.length) {
    await writeIndex(survivors);
  }
  return survivors;
}

export function AccountsProvider({ children }: PropsWithChildren) {
  const [state, dispatch] = useReducer(reducer, { isLoading: true, accounts: [] });

  // Keeps writers reading the latest accounts list without re-binding on
  // every change. Without it, concurrent writes in the same tick close
  // over a stale snapshot and clobber each other.
  const accountsRef = useRef<Account[]>(state.accounts);
  accountsRef.current = state.accounts;

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const initial = await loadIndex();
      const reconciled = await reconcile(initial);
      if (!cancelled) {
        dispatch({ type: 'hydrated', accounts: reconciled });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const createPqAccount = useCallback(
    async (input: CreatePqAccountInput, mek: MekHandle): Promise<PqAccount> => {
      const id = Crypto.randomUUID();
      const wrappedSkRef = `${PQ_WRAPPED_SK_PREFIX}${id}`;

      const { publicKey, wrappedPrivateKey } = await mek.borrow(async key =>
        pqGenerateKeypair(key),
      );

      // Order is load-bearing: persist the wrapped blob first. If the
      // process dies between this write and the metadata write the
      // blob is an unreachable orphan (no metadata references it),
      // which is strictly safer than the inverse — metadata pointing
      // at a non-existent blob would surface as a broken account in
      // the UI.
      await SecureStore.setItemAsync(wrappedSkRef, bytesToHex(wrappedPrivateKey));

      const account: PqAccount = {
        id,
        publicKey: bytesToHex(publicKey),
        label: input.label,
        createdAt: Date.now(),
        algorithm: 'ml-dsa',
        chain: input.chain,
        wrappedSkRef,
      };

      const next = [...accountsRef.current, account];
      await writeIndex(next);
      dispatch({ type: 'added', account });
      return account;
    },
    [],
  );

  const addLegacyAccount = useCallback(
    async (input: AddLegacyAccountInput): Promise<LegacyAccount> => {
      const account: LegacyAccount = {
        id: Crypto.randomUUID(),
        publicKey: input.publicKey,
        label: input.label,
        createdAt: Date.now(),
        algorithm: input.algorithm,
        chain: input.chain,
        derivationPath: input.derivationPath,
      };
      const next = [...accountsRef.current, account];
      await writeIndex(next);
      dispatch({ type: 'added', account });
      return account;
    },
    [],
  );

  const removeAccount = useCallback(
    async (id: string): Promise<void> => {
      const target = accountsRef.current.find(a => a.id === id);
      if (!target) return;
      // Mirror creation order in reverse for PQ accounts: drop
      // metadata first so the account stops appearing in the UI,
      // then delete the now-orphaned blob.
      const next = accountsRef.current.filter(a => a.id !== id);
      await writeIndex(next);
      if (isPqAccount(target)) {
        await SecureStore.deleteItemAsync(target.wrappedSkRef);
      }
      dispatch({ type: 'removed', id });
    },
    [],
  );

  const value = useMemo<AccountsContextValue>(
    () => ({
      accounts: state.accounts,
      isLoading: state.isLoading,
      createPqAccount,
      addLegacyAccount,
      removeAccount,
    }),
    [state.accounts, state.isLoading, createPqAccount, addLegacyAccount, removeAccount],
  );

  return <AccountsContext.Provider value={value}>{children}</AccountsContext.Provider>;
}
