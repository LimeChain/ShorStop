import { useCallback } from 'react';
import { Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Typography } from '../../constants/theme';
import { IconButton } from './button';
import { Icon } from './icon';

interface PinKeyboardProps {
  onDigit: (digit: string) => void;
  onDelete: () => void;
  onBiometric?: () => void;
}

const DIGIT_ROWS = [
  ['1', '2', '3'],
  ['4', '5', '6'],
  ['7', '8', '9'],
] as const;

const ICON_SIZE = 28;

export function PinKeyboard({ onDigit, onDelete, onBiometric }: PinKeyboardProps) {
  return (
    <View style={styles.keyboard}>
      {DIGIT_ROWS.map((rowDigits, i) => (
        <View key={i} style={styles.row}>
          {rowDigits.map(d => (
            <DigitKey key={d} digit={d} onPress={onDigit} />
          ))}
        </View>
      ))}
      <View style={styles.row}>
        {onBiometric ? (
          <IconButton
            variant="secondary"
            haptic="medium"
            icon={<Icon name="finger-print" size={ICON_SIZE} color={styles.iconColor.color} />}
            onPress={onBiometric}
          />
        ) : (
          <View style={styles.spacer} />
        )}
        <DigitKey digit="0" onPress={onDigit} />
        <IconButton
          variant="secondary"
          haptic="light"
          icon={<Icon name="backspace" size={ICON_SIZE} color={styles.iconColor.color} />}
          onPress={onDelete}
        />
      </View>
    </View>
  );
}

function DigitKey({ digit, onPress }: { digit: string; onPress: (d: string) => void }) {
  const handlePress = useCallback(() => onPress(digit), [digit, onPress]);
  return (
    <IconButton
      variant="secondary"
      haptic="light"
      icon={<Text style={styles.digitText}>{digit}</Text>}
      onPress={handlePress}
    />
  );
}

const styles = StyleSheet.create(theme => ({
  keyboard: {
    gap: theme.spacing.lg,
  },
  row: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  digitText: {
    fontFamily: Typography.display.fontFamily,
    fontSize: 28,
    fontWeight: '600',
    lineHeight: 36,
    width: 36,
    textAlign: 'center',
    color: theme.colors.text,
  },
  iconColor: {
    color: theme.colors.text,
  },
  spacer: {
    width: 64,
    height: 64,
  },
}));
