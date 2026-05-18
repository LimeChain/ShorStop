import { Slot } from 'expo-router';

import { AccountsProvider } from '@/context/accounts-context';
import { HistoryProvider } from '@/context/history-context';
import { MoproProvider } from '@/context/mopro-context';
import { ProofsProvider } from '@/context/proofs-context';

export default function AppLayout() {
  return (
    <MoproProvider>
      <AccountsProvider>
        <ProofsProvider>
          <HistoryProvider>
            <Slot />
          </HistoryProvider>
        </ProofsProvider>
      </AccountsProvider>
    </MoproProvider>
  );
}
