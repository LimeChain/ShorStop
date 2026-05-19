// Full-screen, non-cancellable unlock UI. Rendered inside a <Modal> so
// it sits above the route stack on both iOS and Android — a plain
// absolute-positioned View would render beneath react-native-screens's
// native screen containers on iOS.

import { useCallback } from 'react';
import { Modal, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { useAuthGate, useAuthGateInternal } from '@/context/auth-gate';
import { authenticateBiometric, useBiometricCapability } from '@/hooks/use-biometrics';
import { verifyPinString } from '@/security/unlock-mek';
import { AuthView } from './auth-view';

const BIO_PROMPT = 'Unlock Shor Stop';

export function UnlockOverlay() {
  const { phase, bioPref } = useAuthGate();
  const { unlock } = useAuthGateInternal();
  const capability = useBiometricCapability();

  const visible = phase === 'locked';
  const bioOffered = visible && bioPref && !!capability?.hasHardware && !!capability?.isEnrolled;

  const handlePinSubmit = useCallback(async (pin: string) => {
    return verifyPinString(pin);
  }, []);

  const handleBioTrigger = useCallback(async () => {
    return authenticateBiometric(BIO_PROMPT);
  }, []);

  // Android's hardware back triggers onRequestClose. The unlock screen
  // is not dismissible, so we no-op.
  const handleRequestClose = useCallback(() => {}, []);

  return (
    <Modal
      visible={visible}
      animationType="fade"
      statusBarTranslucent
      onRequestClose={handleRequestClose}
    >
      <View style={styles.fill}>
        <AuthView
          title="UNLOCK"
          bioOffered={bioOffered}
          cancellable={false}
          onPinSubmit={handlePinSubmit}
          onBioTrigger={handleBioTrigger}
          onAccepted={unlock}
        />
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
