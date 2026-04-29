import { Pressable, Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Icon } from './icon';

interface AlgorithmCardProps {
  title: string;
  subtitle: string;
  description: string;
  selected: boolean;
  disabled?: boolean;
  onSelect: () => void;
}

export function AlgorithmCard({
  title,
  subtitle,
  description,
  selected,
  disabled = false,
  onSelect,
}: AlgorithmCardProps) {
  styles.useVariants({ selected });

  return (
    <Pressable
      onPress={disabled ? undefined : onSelect}
      style={({ pressed }) => [
        styles.card,
        pressed && !disabled && styles.pressed,
        disabled && styles.disabledCard,
      ]}
      accessibilityRole="radio"
      accessibilityState={{ selected, disabled }}
    >
      <View style={styles.header}>
        <Text style={styles.title}>{title}</Text>
        {selected && <Icon name="checkmark-circle" size={20} color={styles.checkColor.color} />}
      </View>
      <Text style={styles.subtitle}>{subtitle}</Text>
      <Text style={styles.description}>{description}</Text>
    </Pressable>
  );
}

const styles = StyleSheet.create(theme => ({
  card: {
    flex: 1,
    padding: theme.spacing.md,
    borderRadius: theme.radius.lg,
    borderWidth: 1,
    gap: theme.spacing.xs,
    variants: {
      selected: {
        true: {
          borderColor: theme.colors.primary,
          backgroundColor: theme.colors.primaryGlowSoft,
        },
        false: {
          borderColor: theme.colors.glassBorder,
          backgroundColor: theme.colors.glassFill,
        },
      },
    },
  },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  title: {
    ...theme.fonts.display,
    fontSize: 18,
    variants: {
      selected: {
        true: { color: theme.colors.primary },
        false: { color: theme.colors.textSecondary },
      },
    },
  },
  subtitle: {
    ...theme.fonts.label,
    variants: {
      selected: {
        true: { color: theme.colors.text },
        false: { color: theme.colors.textSecondary },
      },
    },
  },
  description: {
    ...theme.fonts.bodySmall,
    variants: {
      selected: {
        true: { color: theme.colors.text },
        false: { color: theme.colors.textSecondary },
      },
    },
  },
  checkColor: {
    color: theme.colors.primary,
  },
  pressed: {
    opacity: 0.8,
  },
  disabledCard: {
    opacity: 0.5,
  },
}));
