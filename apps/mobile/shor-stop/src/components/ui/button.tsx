import * as Haptics from 'expo-haptics';
import { useCallback, type ReactNode } from 'react';
import { Pressable, Text, type GestureResponderEvent, type PressableProps } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import type { ButtonSize, ButtonVariant, HapticLevel } from '@/constants/types';
import { Spacing, Typography } from '@/constants/theme';

interface ButtonProps extends Omit<PressableProps, 'style' | 'children'> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  label: string;
  leftIcon?: ReactNode;
  rightIcon?: ReactNode;
  haptic?: HapticLevel;
}

interface IconButtonProps extends Omit<PressableProps, 'style' | 'children'> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon: ReactNode;
  haptic?: HapticLevel;
}

export default function Button({
  label,
  variant = 'primary',
  size = 'medium',
  disabled,
  onPress,
  leftIcon,
  rightIcon,
  haptic,
  ...rest
}: ButtonProps) {
  styles.useVariants({ colorVariant: variant, isIcon: false, size });

  const handlePress = useCallback(
    (event: GestureResponderEvent) => {
      if (haptic) {
        Haptics.impactAsync(IMPACT_STYLE[haptic]);
      }
      onPress?.(event);
    },
    [haptic, onPress],
  );

  return (
    <Pressable
      accessibilityRole="button"
      disabled={disabled}
      onPress={handlePress}
      style={({ pressed }) => [
        styles.container,
        pressed && styles.pressed,
        disabled && styles.disabled,
      ]}
      {...rest}
    >
      {leftIcon}
      <Text style={styles.label}>{label}</Text>
      {rightIcon}
    </Pressable>
  );
}

export function IconButton({
  icon,
  variant = 'primary',
  size = 'medium',
  disabled,
  onPress,
  haptic,
  ...rest
}: IconButtonProps) {
  styles.useVariants({ colorVariant: variant, isIcon: true, size });

  const handlePress = useCallback(
    (event: GestureResponderEvent) => {
      if (haptic) {
        Haptics.impactAsync(IMPACT_STYLE[haptic]);
      }
      onPress?.(event);
    },
    [haptic, onPress],
  );

  return (
    <Pressable
      accessibilityRole="button"
      disabled={disabled}
      onPress={handlePress}
      style={({ pressed }) => [
        styles.container,
        pressed && styles.pressed,
        disabled && styles.disabled,
      ]}
      {...rest}
    >
      {icon}
    </Pressable>
  );
}

const IMPACT_STYLE: Record<HapticLevel, Haptics.ImpactFeedbackStyle> = {
  light: Haptics.ImpactFeedbackStyle.Light,
  medium: Haptics.ImpactFeedbackStyle.Medium,
  heavy: Haptics.ImpactFeedbackStyle.Heavy,
};

const styles = StyleSheet.create(theme => ({
  container: {
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: 'center',
    justifyContent: 'center',
    variants: {
      colorVariant: {
        primary: {
          backgroundColor: theme.colors.primary,
          borderColor: theme.colors.primary,
        },
        secondary: {
          backgroundColor: theme.colors.glassFill,
          borderColor: theme.colors.glassBorder,
        },
        outline: {
          backgroundColor: 'transparent',
          borderWidth: 1,
          borderColor: theme.colors.border,
        },
      },
      isIcon: {
        true: {
          aspectRatio: 1,
          alignSelf: 'center',
          borderRadius: '100%',
        },
        false: {
          flexDirection: 'row',
          gap: Spacing.sm,
          borderRadius: theme.radius.md,
        },
      },
      size: {
        small: { minHeight: 36, padding: theme.spacing.sm },
        medium: { minHeight: 48, padding: theme.spacing.md },
        big: { minHeight: 56, padding: theme.spacing.lg },
      },
    },
  },
  label: {
    ...Typography.button,
    variants: {
      colorVariant: {
        primary: { color: theme.colors.onPrimary },
        secondary: { color: theme.colors.text },
        outline: { color: theme.colors.text },
      },
      size: {
        small: { fontSize: 13 },
        medium: { fontSize: 14 },
        big: { fontSize: 16 },
      },
    },
  },
  pressed: { opacity: 0.85 },
  disabled: { opacity: 0.4 },
}));
