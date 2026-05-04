import { type ReactNode } from 'react';
import { View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

interface PinInputProps {
  length?: number;
  value: string;
  children?: ReactNode;
}

const DEFAULT_LENGTH = 6;

export function PinInput({ length = DEFAULT_LENGTH, value, children }: PinInputProps) {
  return (
    <View style={styles.tray}>
      <View style={styles.dotsRow}>
        {Array.from({ length }).map((_, i) => (
          <View key={i} style={i < value.length ? styles.dotFilled : styles.dotEmpty} />
        ))}
      </View>
      {children}
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  tray: {
    borderRadius: theme.radius.lg,
    paddingHorizontal: theme.spacing.lg,
    paddingVertical: theme.spacing.lg,
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: 'center',
    gap: theme.spacing.md,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
  dotsRow: {
    flexDirection: 'row',
    gap: theme.spacing.md,
    alignItems: 'center',
    paddingVertical: theme.spacing.sm,
  },
  dotFilled: {
    width: 14,
    height: 14,
    borderRadius: '100%',
    borderWidth: 1.5,
    backgroundColor: theme.colors.text,
    borderColor: theme.colors.text,
    shadowColor: theme.colors.text,
    shadowOffset: { width: 0, height: 0 },
    shadowOpacity: 0.4,
    shadowRadius: 6,
    elevation: 4,
  },
  dotEmpty: {
    width: 14,
    height: 14,
    borderRadius: '100%',
    borderWidth: 1.5,
    backgroundColor: 'transparent',
    borderColor: theme.colors.textSecondary,
  },
}));
