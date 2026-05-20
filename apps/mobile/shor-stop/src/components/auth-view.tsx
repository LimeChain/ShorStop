// Unified authentication surface. Used by both the unlock overlay (no
// cancel) and the sensitive-action prompt (with cancel). The component
// is presentational — all auth work (PIN verify, biometric unwrap) is
// handled by the caller's onPinSubmit / onBioTrigger callbacks.
//
// Two submodes when biometrics are offered:
//   bio  - title at top, CTA at bottom, "Use PIN" link below. The OS
//          biometric prompt is auto-fired once on mount; the CTA hides
//          while the prompt is on-screen so the layout doesn't compete
//          with the system dialog (which sits in the center on iOS and
//          as a bottom sheet on Android). No in-app hero icon — both
//          OS prompts already render their own.
//   pin  - the existing PIN keypad with optional "Try biometrics" link
//          in place of the bottom-left key.
//
// When biometrics are not offered, the view starts in pin submode and
// never shows the bio affordances.

import * as Haptics from 'expo-haptics';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { PIN_LENGTH } from '@/constants/pin';
import { Spacing } from '@/constants/theme';
import { cancelBiometric } from '@/hooks/use-biometrics';
import Auth from './ui/auth';
import Button from './ui/button';
import { Icon } from './ui/icon';

interface AuthViewProps {
  title: string;
  reason?: string;
  bioOffered: boolean;
  cancellable: boolean;
  // Verify or consume a PIN. Resolve true on accept, false on reject.
  // The caller is responsible for clearing any SecureString wrappers.
  onPinSubmit: (pin: string) => Promise<boolean>;
  // Trigger an OS biometric prompt. Resolve true on accept, false otherwise.
  onBioTrigger: () => Promise<boolean>;
  // Called when authentication succeeded by either path.
  onAccepted: () => void;
  // Called when the user cancels. Only invoked when `cancellable` is true.
  onCancel?: () => void;
}

type Submode = 'bio' | 'pin';

export function AuthView({
  title,
  reason,
  bioOffered,
  cancellable,
  onPinSubmit,
  onBioTrigger,
  onAccepted,
  onCancel,
}: AuthViewProps) {
  const insets = useSafeAreaInsets();
  const [submode, setSubmode] = useState<Submode>(bioOffered ? 'bio' : 'pin');
  const [pin, setPin] = useState('');
  const [error, setError] = useState('');
  // True while the OS biometric dialog is on-screen. Drives CTA
  // visibility so the in-app "Authenticate" button doesn't sit behind
  // (or compete with) the system prompt.
  const [bioPromptActive, setBioPromptActive] = useState(false);
  const bioAutoFired = useRef(false);
  const verifying = useRef(false);

  // Auto-fire the biometric prompt once when we enter bio submode. The
  // ref guard means a re-render (or returning to bio from pin) doesn't
  // re-prompt; the user can re-trigger explicitly via the CTA.
  useEffect(() => {
    if (submode !== 'bio' || !bioOffered || bioAutoFired.current) return;
    bioAutoFired.current = true;
    let cancelledLocal = false;
    setBioPromptActive(true);
    onBioTrigger().then(success => {
      if (cancelledLocal) return;
      setBioPromptActive(false);
      if (success) onAccepted();
    });
    return () => {
      cancelledLocal = true;
    };
  }, [submode, bioOffered, onBioTrigger, onAccepted]);

  // Verify the PIN when the user finishes typing. The `verifying` ref
  // prevents double-submission if the user mashes the last digit while
  // a verify is already in flight.
  useEffect(() => {
    if (pin.length !== PIN_LENGTH || verifying.current) return;
    verifying.current = true;
    let cancelledLocal = false;
    onPinSubmit(pin).then(ok => {
      verifying.current = false;
      if (cancelledLocal) return;
      if (ok) {
        onAccepted();
      } else {
        setError('Incorrect PIN.');
        setPin('');
      }
    });
    return () => {
      cancelledLocal = true;
    };
  }, [pin, onPinSubmit, onAccepted]);

  const handlePinChange = useCallback((next: string) => {
    setPin(next);
    setError(prev => (prev ? '' : prev));
  }, []);

  const handleBioRetry = useCallback(() => {
    setBioPromptActive(true);
    onBioTrigger().then(success => {
      setBioPromptActive(false);
      if (success) onAccepted();
    });
  }, [onBioTrigger, onAccepted]);

  const handleSwitchToPin = useCallback(() => {
    Haptics.selectionAsync();
    // Dismiss any live OS prompt before swapping submodes. On iOS this
    // is a no-op (no public cancel API), so the user may need to tap
    // the system Cancel button — but on Android the BiometricPrompt
    // dismisses immediately.
    cancelBiometric();
    setBioPromptActive(false);
    setSubmode('pin');
  }, []);

  const handleSwitchToBio = useCallback(() => {
    Haptics.selectionAsync();
    setSubmode('bio');
    bioAutoFired.current = false;
  }, []);

  const handleCancel = useCallback(() => {
    onCancel?.();
  }, [onCancel]);

  if (submode === 'bio') {
    return (
      <View
        style={[
          styles.bioContainer,
          { paddingTop: insets.top + Spacing.xxl, paddingBottom: insets.bottom + Spacing.lg },
        ]}
      >
        {cancellable ? <CancelHeader onCancel={handleCancel} /> : null}
        <View style={styles.bioBody}>
          <Text style={styles.bioTitle}>{title}</Text>
          {reason ? <Text style={styles.bioSubtitle}>{reason}</Text> : null}
        </View>
        <View style={styles.bioBottom}>
          {bioPromptActive ? null : (
            <Button label="Authenticate" haptic="medium" onPress={handleBioRetry} />
          )}
          <Pressable onPress={handleSwitchToPin}>
            <Text style={styles.link}>Use PIN</Text>
          </Pressable>
        </View>
      </View>
    );
  }

  return (
    <View style={styles.pinWrapper}>
      {cancellable ? <CancelHeader onCancel={handleCancel} /> : null}
      <Auth
        title={title}
        pin={pin}
        onPinChange={handlePinChange}
        pinLength={PIN_LENGTH}
        message={
          error ? (
            <Text style={styles.error}>{error}</Text>
          ) : reason ? (
            <Text style={styles.reason}>{reason}</Text>
          ) : undefined
        }
        onBiometric={bioOffered ? handleSwitchToBio : undefined}
      />
    </View>
  );
}

function CancelHeader({ onCancel }: { onCancel: () => void }) {
  return (
    <Pressable
      onPress={onCancel}
      accessibilityRole="button"
      accessibilityLabel="Cancel"
      style={styles.cancelHeader}
      hitSlop={12}
    >
      <Icon name="close" size={22} color={styles.cancelIcon.color} />
    </Pressable>
  );
}

const styles = StyleSheet.create(theme => ({
  bioContainer: {
    flex: 1,
    paddingHorizontal: theme.spacing.margin,
    backgroundColor: theme.colors.background,
    gap: theme.spacing.xl,
  },
  pinWrapper: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
  bioBody: {
    alignItems: 'center',
    gap: theme.spacing.md,
  },
  bioBottom: {
    marginTop: 'auto',
    gap: theme.spacing.md,
  },
  bioTitle: {
    ...theme.fonts.title,
    color: theme.colors.primary,
    textAlign: 'center',
    textTransform: 'uppercase',
  },
  bioSubtitle: {
    ...theme.fonts.subtitle,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  link: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
    textAlign: 'center',
    paddingVertical: theme.spacing.sm,
  },
  error: {
    fontSize: 13,
    color: theme.colors.error,
    textAlign: 'center',
  },
  reason: {
    fontSize: 13,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  cancelHeader: {
    position: 'absolute',
    top: 12,
    right: 12,
    zIndex: 1,
    padding: 8,
  },
  cancelIcon: { color: theme.colors.text },
}));

export type { AuthViewProps };
