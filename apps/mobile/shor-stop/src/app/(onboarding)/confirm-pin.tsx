import { router } from 'expo-router';
import { SymbolView } from 'expo-symbols';
import { useEffect, useState } from 'react';
import { Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import { PIN_LENGTH } from '@/constants/pin';
import { isMekProvisioned, provisionMekWithPin } from '@/security/mek';
import { SecureString } from '@/security/secure-string';
import { useOnboarding } from './_layout';

export default function ConfirmPin() {
  const { pin: onboardingPin } = useOnboarding();
  const [pin, setPin] = useState('');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (pin.length !== PIN_LENGTH) return;
    if (!onboardingPin) {
      // Direct nav to /confirm-pin without going through enter-pin.
      // Bounce the user back so they choose first.
      router.replace('/enter-pin');
      return;
    }
    // Compare the typed PIN against the previously chosen one using
    // SecureString's constant-time equality. The typed wrapper is
    // cleared immediately after the comparison; onboardingPin survives
    // so the biometric step can still consume it.
    const typedPin = SecureString.fromUtf8(pin);
    const matches = typedPin.equals(onboardingPin);
    if (!matches) {
      typedPin.clear();
      setError("PINs don't match. Try again.");
      setPin('');
      return;
    }
    (async () => {
      try {
        if (!(await isMekProvisioned())) {
          await provisionMekWithPin(typedPin);
        }
        router.replace('/biometric');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Provisioning failed.');
        setPin('');
      } finally {
        typedPin.clear();
      }
    })();
  }, [pin, onboardingPin]);

  return (
    <Auth
      title="Confirm PIN"
      pin={pin}
      onPinChange={setPin}
      pinLength={PIN_LENGTH}
      message={error && <ErrorChip text={error} />}
    />
  );
}

function ErrorChip({ text }: { text: string }) {
  return (
    <View style={styles.chip}>
      <SymbolView
        name="xmark.shield.fill"
        tintColor={styles.iconColor.color}
        size={14}
        resizeMode="scaleAspectFit"
      />
      <Text style={styles.text}>{text}</Text>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  chip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
    paddingHorizontal: theme.spacing.md,
    paddingVertical: theme.spacing.sm,
    borderRadius: theme.radius.full,
    borderWidth: 1,
    backgroundColor: theme.colors.errorMuted,
    borderColor: theme.colors.errorGlow,
  },
  text: {
    ...theme.fonts.label,
    color: theme.colors.error,
  },
  iconColor: {
    color: theme.colors.error,
  },
}));
