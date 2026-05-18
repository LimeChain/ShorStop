// Higher-level wrapper around the biometric-unlock primitives in mek.ts.
// Adds two things mek.ts doesn't:
//
//   1. A subscriber notification so the auth gate's `bioPref` state stays
//      in sync with the on-disk sentinel without polling.
//
//   2. A capability-token discipline on the mutations: both enable and
//      disable take a `MekHandle`, which only mek.ts's unwrap functions
//      can produce. The handle isn't strictly needed for delete, but
//      requiring it makes "called without authentication" a compile
//      error rather than a code-review catch.

import {
  disableBiometricUnlock,
  enableBiometricUnlock,
  isBiometricUnlockEnabled,
  MekHandle,
} from './mek';

type Listener = (enabled: boolean) => void;
const listeners = new Set<Listener>();

function notify(enabled: boolean): void {
  for (const cb of listeners) cb(enabled);
}

export const getBiometricPref = isBiometricUnlockEnabled;

export function subscribeBiometricPref(cb: Listener): () => void {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

export async function enableBiometric(
  mek: MekHandle,
  promptMessage?: string,
): Promise<void> {
  await enableBiometricUnlock(mek, promptMessage);
  notify(true);
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export async function disableBiometric(_mek: MekHandle): Promise<void> {
  await disableBiometricUnlock();
  notify(false);
}
