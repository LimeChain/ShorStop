import { type ReactNode, useCallback } from 'react';
import { Pressable, Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

interface Option<T extends string> {
  value: T;
  label: string;
  icon?: ReactNode;
  disabled?: boolean;
}

interface SegmentedControlProps<T extends string> {
  options: Option<T>[];
  value: T;
  onChange: (value: T) => void;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
}: SegmentedControlProps<T>) {
  return (
    <View style={styles.container}>
      {options.map(opt => (
        <Segment
          key={opt.value}
          option={opt}
          selected={opt.value === value}
          onPress={opt.disabled ? undefined : onChange}
        />
      ))}
    </View>
  );
}

interface SegmentProps<T extends string> {
  option: Option<T>;
  selected: boolean;
  onPress: ((value: T) => void) | undefined;
}

function Segment<T extends string>({ option, selected, onPress }: SegmentProps<T>) {
  const disabled = option.disabled ?? false;
  const state = disabled ? 'disabled' : selected ? 'selected' : 'unselected';
  segmentStyles.useVariants({ state });

  const handlePress = useCallback(
    () => onPress?.(option.value),
    [option.value, onPress],
  );

  return (
    <Pressable
      onPress={handlePress}
      disabled={disabled}
      style={({ pressed }) => [segmentStyles.segment, pressed && !disabled && segmentStyles.pressed]}
    >
      {option.icon}
      <Text style={segmentStyles.label}>{option.label}</Text>
    </Pressable>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flexDirection: 'row',
    gap: theme.spacing.sm,
  },
}));

const segmentStyles = StyleSheet.create(theme => ({
  segment: {
    flex: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.xs,
    paddingVertical: theme.spacing.sm,
    paddingHorizontal: theme.spacing.sm,
    borderRadius: theme.radius.md,
    borderWidth: 1,
    variants: {
      state: {
        selected: {
          borderColor: theme.colors.primary,
          backgroundColor: theme.colors.primaryGlowSoft,
        },
        unselected: {
          borderColor: theme.colors.glassBorder,
          backgroundColor: theme.colors.glassFill,
        },
        disabled: {
          borderColor: theme.colors.glassBorder,
          backgroundColor: theme.colors.glassFill,
          opacity: 0.4,
        },
      },
    },
  },
  label: {
    ...theme.fonts.label,
    variants: {
      state: {
        selected: { color: theme.colors.primary },
        unselected: { color: theme.colors.textSecondary },
        disabled: { color: theme.colors.textSecondary },
      },
    },
  },
  pressed: {
    opacity: 0.75,
  },
}));
