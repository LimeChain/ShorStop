import { createContext, useCallback, useContext, useMemo, type PropsWithChildren } from 'react';

import { STORAGE_KEYS } from '@/constants/storage-keys';
import type { Algorithm, Chain } from '@/constants/types';
import { useStorageState } from '@/hooks/use-storage-state';

export interface Account {
  publicKey: string;
  label?: string;
  createdAt: number;
  algorithm: Algorithm;
  chain: Chain;
}

interface AccountsContextValue {
  accounts: Account[];
  addAccount: (account: Account) => void;
  removeAccount: (publicKey: string) => void;
  isLoading: boolean;
}

const AccountsContext = createContext<AccountsContextValue | null>(null);

export function useAccounts() {
  const ctx = useContext(AccountsContext);
  if (!ctx) {
    throw new Error('useAccounts must be used inside <AccountsProvider />');
  }
  return ctx;
}

export function AccountsProvider({ children }: PropsWithChildren) {
  const [[isLoading, accountsRaw], setAccountsRaw] = useStorageState(STORAGE_KEYS.ACCOUNTS);

  const accounts = useMemo<Account[]>(() => {
    if (!accountsRaw) return [];
    try {
      return JSON.parse(accountsRaw) as Account[];
    } catch {
      return [];
    }
  }, [accountsRaw]);

  const addAccount = useCallback(
    (account: Account) => {
      const next = [...accounts, account];
      setAccountsRaw(JSON.stringify(next));
    },
    [accounts, setAccountsRaw],
  );

  const removeAccount = useCallback(
    (publicKey: string) => {
      const next = accounts.filter(a => a.publicKey !== publicKey);
      setAccountsRaw(JSON.stringify(next));
    },
    [accounts, setAccountsRaw],
  );

  const value = useMemo<AccountsContextValue>(
    () => ({ accounts, addAccount, removeAccount, isLoading }),
    [accounts, addAccount, removeAccount, isLoading],
  );

  return <AccountsContext.Provider value={value}>{children}</AccountsContext.Provider>;
}
