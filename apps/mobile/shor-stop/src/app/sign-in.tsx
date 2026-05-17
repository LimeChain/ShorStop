import { router } from 'expo-router';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Text } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import { PIN_LENGTH } from '@/constants/pin';
import { useSession } from '@/context/auth-context';
import { useLock } from '@/context/lock-context';
import { authenticateBiometric, useBiometricCapability } from '@/hooks/use-biometrics';
import { verifyPin } from '@/hooks/use-pin';

export default function SignIn() {
  const { signIn } = useSession();
  const { unlock } = useLock();
  const capability = useBiometricCapability();

  const [pin, setPin] = useState('');
  const [error, setError] = useState('');
  const biometricTriggered = useRef(false);

  const handleSuccess = useCallback(() => {
    signIn();
    unlock();
    router.replace('/home');
  }, [signIn, unlock]);

  // Auto-trigger biometric once on mount.
  useEffect(() => {
    if (!capability || biometricTriggered.current) return;
    if (capability.hasHardware && capability.isEnrolled) {
      biometricTriggered.current = true;
      authenticateBiometric('Welcome back').then(success => {
        if (success) handleSuccess();
      });
    }
  }, [capability, handleSuccess]);

  // Verify PIN when full length is entered.
  useEffect(() => {
    if (pin.length !== PIN_LENGTH) return;
    verifyPin(pin).then(valid => {
      if (valid) {
        handleSuccess();
      } else {
        setError('Incorrect PIN.');
        setPin('');
      }
    });
  }, [pin, handleSuccess]);

  const handleBiometric = useCallback(() => {
    authenticateBiometric('Welcome back').then(success => {
      if (success) handleSuccess();
    });
  }, [handleSuccess]);

  return (
    <Auth
      title="WELCOME BACK"
      pin={pin}
      onPinChange={p => { setPin(p); if (error) setError(''); }}
      pinLength={PIN_LENGTH}
      message={error ? <Text style={styles.error}>{error}</Text> : undefined}
      onBiometric={
        capability?.hasHardware && capability.isEnrolled ? handleBiometric : undefined
      }
    />
  );
}

const styles = StyleSheet.create(theme => ({
  error: {
    fontSize: 13,
    color: theme.colors.error,
    textAlign: 'center',
  },
}));
