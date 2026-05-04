import { useCallback, useEffect, useRef, useState } from 'react';
import { Modal, Text } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import { useSession } from '@/context/auth-context';
import { useLock } from '@/context/lock-context';
import { authenticateBiometric, useBiometricCapability } from '@/hooks/use-biometrics';
import { verifyPin } from '@/hooks/use-pin';

export function LockOverlay() {
  const { isLocked, unlock } = useLock();
  const { session } = useSession();
  const capability = useBiometricCapability();

  const [pin, setPin] = useState('');
  const [error, setError] = useState('');
  const biometricTriggered = useRef(false);

  const visible = isLocked && !!session;

  // Reset state whenever the overlay becomes visible again.
  useEffect(() => {
    if (!visible) {
      setPin('');
      setError('');
      biometricTriggered.current = false;
    }
  }, [visible]);

  // Auto-trigger biometric once per appearance.
  useEffect(() => {
    if (!visible || !capability || biometricTriggered.current) return;
    if (capability.hasHardware && capability.isEnrolled) {
      biometricTriggered.current = true;
      authenticateBiometric('Unlock Shor Stop').then(success => {
        if (success) unlock();
      });
    }
  }, [visible, capability, unlock]);

  // Verify PIN when full length is entered.
  useEffect(() => {
    if (pin.length !== 6) return;
    verifyPin(pin).then(valid => {
      if (valid) {
        unlock();
      } else {
        setError('Incorrect PIN.');
        setPin('');
      }
    });
  }, [pin, unlock]);

  const handleBiometric = useCallback(() => {
    authenticateBiometric('Unlock Shor Stop').then(success => {
      if (success) unlock();
    });
  }, [unlock]);

  if (!visible) return null;

  return (
    <Modal visible animationType="fade" statusBarTranslucent>
      <Auth
        title="UNLOCK"
        pin={pin}
        onPinChange={p => { setPin(p); if (error) setError(''); }}
        pinLength={6}
        message={error ? <Text style={styles.error}>{error}</Text> : undefined}
        onBiometric={
          capability?.hasHardware && capability.isEnrolled ? handleBiometric : undefined
        }
      />
    </Modal>
  );
}

const styles = StyleSheet.create(theme => ({
  error: {
    fontSize: 13,
    color: theme.colors.error,
    textAlign: 'center',
  },
}));
