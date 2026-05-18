import { useCallback, type ReactNode } from 'react';
import { Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { PIN_LENGTH } from '@/constants/pin';
import { Spacing } from '@/constants/theme';
import { PinInput } from './pin-input';
import { PinKeyboard } from './pin-keyboard';

interface AuthProps {
  title: string;
  pin: string;
  onPinChange: (pin: string) => void;
  pinLength?: number;
  message?: ReactNode;
  onBiometric?: () => void;
}

export default function Auth({
  title,
  pin,
  onPinChange,
  pinLength = PIN_LENGTH,
  message,
  onBiometric,
}: AuthProps) {
  const insets = useSafeAreaInsets();

  const handleDigit = useCallback(
    (digit: string) => {
      if (pin.length >= pinLength) return;
      onPinChange(pin + digit);
    },
    [pin, pinLength, onPinChange],
  );

  const handleDelete = useCallback(() => {
    onPinChange(pin.slice(0, -1));
  }, [pin, onPinChange]);

  return (
    <View
      style={[
        styles.container,
        {
          paddingTop: insets.top + Spacing.lg,
          paddingBottom: insets.bottom + Spacing.lg,
        },
      ]}
    >
      <View style={styles.top}>
        <Text style={styles.title}>{title}</Text>
        <PinInput length={pinLength} value={pin}>
          {message}
        </PinInput>
      </View>

      <PinKeyboard onDigit={handleDigit} onDelete={handleDelete} onBiometric={onBiometric} />
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flex: 1,
    paddingHorizontal: theme.spacing.xl,
    justifyContent: 'space-between',
    backgroundColor: theme.colors.background,
  },
  top: {
    gap: theme.spacing.xl,
    alignItems: 'center',
  },
  title: {
    ...theme.fonts.title,
    color: theme.colors.text,
    textAlign: 'center',
  },
}));
