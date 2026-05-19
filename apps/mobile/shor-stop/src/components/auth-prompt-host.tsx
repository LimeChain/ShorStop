// Full-screen prompt for sensitive actions. Rendered inside a <Modal>
// so it sits above the route stack — a plain absolute-positioned View
// disappears beneath react-native-screens's native screen containers on
// iOS. The calling screen stays mounted *underneath* the Modal, so its
// state and any in-flight native work (e.g. a running ZK proof) survive
// across the prompt.
//
// The host watches `pendingAuth` on the gate. When a request appears
// it renders the auth UI; on success it resolves the request with a
// fresh MekHandle (if the intent asked for one) or just `{ ok: true }`.
// On cancel it resolves with `{ ok: false }`. A re-lock while the
// prompt is up also resolves with `{ ok: false }` — that path lives in
// the gate, not here.

import { useCallback, useEffect, useRef } from 'react';
import { Modal, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { useAuthGate, useAuthGateInternal } from '@/context/auth-gate';
import { authenticateBiometric, useBiometricCapability } from '@/hooks/use-biometrics';
import { MekHandle, unwrapMekWithBiometrics } from '@/security/mek';
import { unlockMekWithPinString, verifyPinString } from '@/security/unlock-mek';
import { AuthView } from './auth-view';

const BIO_PROMPT_DEFAULT = 'Authenticate to continue';

export function AuthPromptHost() {
  const { bioPref } = useAuthGate();
  const { pendingAuth, resolvePendingAuth } = useAuthGateInternal();
  const capability = useBiometricCapability();
  const mekRef = useRef<MekHandle | null>(null);

  const visible = pendingAuth !== null;
  const intent = pendingAuth?.intent;
  const bioOffered = visible && bioPref && !!capability?.hasHardware && !!capability?.isEnrolled;

  const clearStoredMek = useCallback(() => {
    if (mekRef.current) {
      mekRef.current.clear();
      mekRef.current = null;
    }
  }, []);

  // Defensive cleanup: if the prompt unmounts with a captured MekHandle
  // still in the ref (shouldn't happen on the happy path), zero it.
  useEffect(() => {
    return () => {
      const mek = mekRef.current;
      if (mek) {
        mek.clear();
        mekRef.current = null;
      }
    };
  }, []);

  const handlePinSubmit = useCallback(
    async (pin: string): Promise<boolean> => {
      if (!intent) return false;
      try {
        if (intent.needsMek) {
          const mek = await unlockMekWithPinString(pin);
          mekRef.current = mek;
          return true;
        }
        return await verifyPinString(pin);
      } catch {
        return false;
      }
    },
    [intent],
  );

  const handleBioTrigger = useCallback(async (): Promise<boolean> => {
    if (!intent) return false;
    try {
      if (intent.needsMek) {
        const mek = await unwrapMekWithBiometrics(intent.reason);
        if (!mek) return false;
        mekRef.current = mek;
        return true;
      }
      return await authenticateBiometric(intent.reason || BIO_PROMPT_DEFAULT);
    } catch {
      return false;
    }
  }, [intent]);

  const handleAccepted = useCallback(() => {
    if (!intent) return;
    if (intent.needsMek) {
      const mek = mekRef.current;
      mekRef.current = null;
      if (!mek) {
        // Shouldn't happen: needsMek=true but no handle captured. Treat
        // as failure so the caller doesn't see a phantom success.
        resolvePendingAuth({ ok: false });
        return;
      }
      // resolvePendingAuth returns false if the gate already cancelled
      // the prompt (e.g. a re-lock fired between PIN verify and this
      // resolve). In that case we own the MekHandle and nobody is
      // listening — clear it ourselves so the 32-byte plaintext key
      // doesn't sit in the heap until GC.
      const delivered = resolvePendingAuth({ ok: true, mek });
      if (!delivered) {
        mek.clear();
      }
    } else {
      resolvePendingAuth({ ok: true });
    }
  }, [intent, resolvePendingAuth]);

  const handleCancel = useCallback(() => {
    clearStoredMek();
    resolvePendingAuth({ ok: false });
  }, [resolvePendingAuth, clearStoredMek]);

  // Android hardware back routes through Modal's onRequestClose. Treat
  // it as Cancel for cancellable prompts; no-op otherwise.
  const handleRequestClose = useCallback(() => {
    if (intent?.cancellable) {
      handleCancel();
    }
  }, [intent?.cancellable, handleCancel]);

  return (
    <Modal
      visible={visible}
      animationType="fade"
      statusBarTranslucent
      onRequestClose={handleRequestClose}
    >
      <View style={styles.fill}>
        {intent && (
          <AuthView
            title="VERIFY"
            reason={intent.reason}
            bioOffered={bioOffered}
            cancellable={intent.cancellable}
            onPinSubmit={handlePinSubmit}
            onBioTrigger={handleBioTrigger}
            onAccepted={handleAccepted}
            onCancel={handleCancel}
          />
        )}
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create(theme => ({
  fill: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
}));
