import { type ReactNode } from 'react';
import { Modal, Pressable, Text, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import Button from './button';

interface DialogProps {
  visible: boolean;
  title: string;
  message?: ReactNode;

  confirmLabel: string;
  onConfirm: () => void;

  // Omit to render a single-button (info) dialog.
  cancelLabel?: string;
  onCancel?: () => void;

  // Backdrop / hardware-back handler. Defaults to onCancel when present,
  // otherwise onConfirm, so the modal is always escapable.
  onDismiss?: () => void;

  destructive?: boolean;
  loading?: boolean;
}

export function Dialog({
  visible,
  title,
  message,
  confirmLabel,
  onConfirm,
  cancelLabel = 'Cancel',
  onCancel,
  onDismiss,
  destructive = false,
  loading = false,
}: DialogProps) {
  styles.useVariants({ tone: destructive ? 'destructive' : 'neutral' });

  const handleDismiss = loading ? undefined : (onDismiss ?? onCancel ?? onConfirm);

  return (
    <Modal
      visible={visible}
      transparent
      animationType="fade"
      statusBarTranslucent
      onRequestClose={handleDismiss}
    >
      <Pressable style={styles.backdrop} onPress={handleDismiss}>
        {/* Swallow taps so they don't bubble to the backdrop. */}
        <Pressable onPress={undefined} style={styles.card}>
          <Text style={styles.title}>{title}</Text>
          {typeof message === 'string' ? (
            <Text style={styles.message}>{message}</Text>
          ) : (
            message
          )}
          <View style={styles.actions}>
            {onCancel && (
              <View style={styles.actionSlot}>
                <Button
                  label={cancelLabel}
                  variant="outline"
                  size="medium"
                  disabled={loading}
                  onPress={onCancel}
                />
              </View>
            )}
            <View style={styles.actionSlot}>
              <Button
                label={loading ? `${confirmLabel}...` : confirmLabel}
                variant="primary"
                size="medium"
                disabled={loading}
                onPress={onConfirm}
                haptic={destructive ? 'heavy' : 'medium'}
              />
            </View>
          </View>
        </Pressable>
      </Pressable>
    </Modal>
  );
}

const styles = StyleSheet.create(theme => ({
  backdrop: {
    flex: 1,
    backgroundColor: 'rgba(0, 0, 0, 0.55)',
    alignItems: 'center',
    justifyContent: 'center',
    padding: theme.spacing.lg,
  },
  card: {
    width: '100%',
    maxWidth: 360,
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    padding: theme.spacing.lg,
    gap: theme.spacing.md,
    variants: {
      tone: {
        neutral: {},
        destructive: { borderColor: theme.colors.error },
      },
    },
  },
  title: {
    ...theme.fonts.subtitle,
    fontWeight: '700',
    fontSize: 18,
    variants: {
      tone: {
        neutral: { color: theme.colors.text },
        destructive: { color: theme.colors.error },
      },
    },
  },
  message: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
  },
  actions: {
    flexDirection: 'row',
    gap: theme.spacing.sm,
    marginTop: theme.spacing.sm,
  },
  actionSlot: { flex: 1 },
}));
