import { useCallback, useEffect, useRef, useState } from 'react';
import { Modal, Text } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import { PIN_LENGTH } from '@/constants/pin';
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
    if (!capability.hasHardware || !capability.isEnrolled) return;
    biometricTriggered.current = true;
    let cancelled = false;
    authenticateBiometric('Unlock Shor Stop').then(success => {
      if (!cancelled && success) unlock();
    });
    return () => {
      cancelled = true;
    };
  }, [visible, capability, unlock]);

  // Verify PIN when full length is entered.
  useEffect(() => {
    if (pin.length !== PIN_LENGTH) return;
    let cancelled = false;
    verifyPin(pin).then(valid => {
      if (cancelled) return;
      if (valid) {
        unlock();
      } else {
        setError('Incorrect PIN.');
        setPin('');
      }
    });
    return () => {
      cancelled = true;
    };
  }, [pin, unlock]);

  const handleBiometric = useCallback(() => {
    authenticateBiometric('Unlock Shor Stop').then(success => {
      if (success) unlock();
    });
  }, [unlock]);

  const handlePinChange = useCallback((next: string) => {
    setPin(next);
    setError(prev => (prev ? '' : prev));
  }, []);

  if (!visible) return null;

  return (
    <Modal visible animationType="fade" statusBarTranslucent>
      <Auth
        title="UNLOCK"
        pin={pin}
        onPinChange={handlePinChange}
        pinLength={PIN_LENGTH}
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
