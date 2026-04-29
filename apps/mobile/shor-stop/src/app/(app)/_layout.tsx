import { Slot } from 'expo-router';

import { AccountsProvider } from '@/context/accounts-context';
import { HistoryProvider } from '@/context/history-context';
import { ProofsProvider } from '@/context/proofs-context';

export default function AppLayout() {
  return (
    <AccountsProvider>
      <ProofsProvider>
        <HistoryProvider>
          <Slot />
        </HistoryProvider>
      </ProofsProvider>
    </AccountsProvider>
  );
}
