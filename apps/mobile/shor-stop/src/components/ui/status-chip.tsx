import { type ReactNode } from 'react';
import { Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

type ChipVariant = 'primary' | 'success' | 'error' | 'neutral';

interface StatusChipProps {
  label: string;
  variant?: ChipVariant;
  icon?: ReactNode;
}

export function StatusChip({ label, variant = 'neutral', icon }: StatusChipProps) {
  styles.useVariants({ variant });
  return (
    <View style={styles.chip}>
      {icon}
      <Text style={styles.label}>{label}</Text>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  chip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
    paddingHorizontal: theme.spacing.sm,
    paddingVertical: 5,
    borderRadius: theme.radius.full,
    borderWidth: 1,
    alignSelf: 'flex-start',
    variants: {
      variant: {
        primary: {
          backgroundColor: theme.colors.primaryGlowSoft,
          borderColor: theme.colors.primary,
        },
        success: {
          backgroundColor: theme.colors.successMuted,
          borderColor: theme.colors.successBorder,
        },
        error: {
          backgroundColor: theme.colors.errorMuted,
          borderColor: theme.colors.error,
        },
        neutral: {
          backgroundColor: theme.colors.glassFill,
          borderColor: theme.colors.glassBorder,
        },
      },
    },
  },
  label: {
    ...theme.fonts.label,
    variants: {
      variant: {
        primary: { color: theme.colors.primary },
        success: { color: theme.colors.success },
        error: { color: theme.colors.error },
        neutral: { color: theme.colors.textSecondary },
      },
    },
  },
}));
