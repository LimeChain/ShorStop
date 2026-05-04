import { Pressable, ScrollView, Text } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

interface FilterOption<T extends string> {
  value: T;
  label: string;
}

interface FilterBarProps<T extends string> {
  options: FilterOption<T>[];
  value: T;
  onChange: (value: T) => void;
}

export function FilterBar<T extends string>({ options, value, onChange }: FilterBarProps<T>) {
  return (
    <ScrollView
      horizontal
      showsHorizontalScrollIndicator={false}
      contentContainerStyle={styles.container}
    >
      {options.map(opt => (
        <FilterPill
          key={opt.value}
          label={opt.label}
          selected={opt.value === value}
          onPress={() => onChange(opt.value)}
        />
      ))}
    </ScrollView>
  );
}

interface FilterPillProps {
  label: string;
  selected: boolean;
  onPress: () => void;
}

function FilterPill({ label, selected, onPress }: FilterPillProps) {
  pillStyles.useVariants({ selected });
  return (
    <Pressable
      onPress={onPress}
      style={({ pressed }) => [pillStyles.pill, pressed && pillStyles.pressed]}
      accessibilityRole="radio"
      accessibilityState={{ selected }}
    >
      <Text style={pillStyles.label}>{label}</Text>
    </Pressable>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flexDirection: 'row',
    gap: theme.spacing.sm,
    paddingVertical: theme.spacing.xs,
  },
}));

const pillStyles = StyleSheet.create(theme => ({
  pill: {
    paddingHorizontal: theme.spacing.md,
    paddingVertical: theme.spacing.sm,
    borderRadius: theme.radius.full,
    borderWidth: 1,
    variants: {
      selected: {
        true: {
          backgroundColor: theme.colors.primary,
          borderColor: theme.colors.primary,
        },
        false: {
          backgroundColor: theme.colors.glassFill,
          borderColor: theme.colors.glassBorder,
        },
      },
    },
  },
  label: {
    ...theme.fonts.label,
    variants: {
      selected: {
        true: { color: theme.colors.onPrimary },
        false: { color: theme.colors.textSecondary },
      },
    },
  },
  pressed: { opacity: 0.8 },
}));
