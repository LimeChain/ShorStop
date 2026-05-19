import Button from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Spacing } from '@/constants/theme';
import { useAuthGateInternal } from '@/context/auth-gate';
import { openSystemSettings } from '@/hooks/use-biometrics';
import { enableBiometric } from '@/security/biometric-pref';
import { unwrapMekWithPin } from '@/security/mek';
import * as LocalAuthentication from 'expo-local-authentication';
import { router } from 'expo-router';
import { SymbolView } from 'expo-symbols';
import { useCallback, useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';
import { useOnboarding } from './_layout';

type DialogKind = 'none' | 'noHardware' | 'notEnrolled' | 'authFailed';

export default function Biometric() {
  const insets = useSafeAreaInsets();
  const { pin: onboardingPin, setPin: setOnboardingPin } = useOnboarding();
  const { onOnboardingComplete } = useAuthGateInternal();
  const [dialog, setDialog] = useState<DialogKind>('none');

  const completeOnboarding = useCallback(() => {
    // Zero and drop the onboarding-context PIN before transitioning
    // out — the onboarding layout unmount-cleanup would also do it,
    // but doing it here makes the lifetime explicit at the point of
    // consumption.
    setOnboardingPin(null);
    onOnboardingComplete();
    router.replace('/home');
  }, [setOnboardingPin, onOnboardingComplete]);

  const closeDialog = useCallback(() => setDialog('none'), []);

  const handleProceed = useCallback(async () => {
    if (!onboardingPin) {
      // Shouldn't happen — the only way into this screen is via
      // confirm-pin, which sets the onboarding PIN. If we're here
      // without one, kick the user back to start so they re-enter.
      router.replace('/enter-pin');
      return;
    }

    // Re-check fresh — user may have just returned from Settings after enrolling.
    const [hasHardware, isEnrolled] = await Promise.all([
      LocalAuthentication.hasHardwareAsync(),
      LocalAuthentication.isEnrolledAsync(),
    ]);

    if (!hasHardware) {
      setDialog('noHardware');
      return;
    }
    if (!isEnrolled) {
      setDialog('notEnrolled');
      return;
    }

    // `enableBiometric` now surfaces an explicit `authenticateAsync`
    // prompt before writing the biometric-gated SecureStore entry
    // (see `mek.ts:enableBiometricUnlock`). The user confirms with
    // Face ID / Touch ID; on cancel or failure the SecureStore write
    // is skipped and we show the authFailed dialog.
    let mek;
    try {
      mek = await unwrapMekWithPin(onboardingPin);
    } catch {
      setDialog('authFailed');
      return;
    }
    try {
      await enableBiometric(mek, 'Confirm biometric authentication for Shor Stop');
      completeOnboarding();
    } catch {
      setDialog('authFailed');
    } finally {
      mek.clear();
    }
  }, [onboardingPin, completeOnboarding]);

  const handleSkip = useCallback(() => {
    completeOnboarding();
  }, [completeOnboarding]);

  const handleOpenSettings = useCallback(() => {
    setDialog('none');
    openSystemSettings();
  }, []);

  const handleDialogProceed = useCallback(() => {
    setDialog('none');
    completeOnboarding();
  }, [completeOnboarding]);

  return (
    <View
      style={[
        styles.container,
        {
          paddingTop: insets.top + Spacing.xxl,
          paddingBottom: insets.bottom + Spacing.lg,
        },
      ]}
    >
      <View style={styles.hero}>
        <SymbolView
          name="touchid"
          tintColor={styles.heroIcon.color}
          size={120}
          resizeMode="scaleAspectFit"
        />
      </View>

      <View style={styles.body}>
        <Text style={styles.title}>Biometric login</Text>
        <Text style={styles.subtitle}>
          Enable biometric access for secure and easy immediate login.
        </Text>
      </View>

      <View style={styles.bottom}>
        <Button
          label="Proceed"
          haptic="medium"
          onPress={handleProceed}
          rightIcon={
            <SymbolView
              name="arrow.right"
              tintColor={styles.proceedIcon.color}
              size={18}
              resizeMode="scaleAspectFit"
            />
          }
        />

        <Pressable onPress={handleSkip}>
          <Text style={styles.skip}>Skip for now</Text>
        </Pressable>
      </View>

      <Dialog
        visible={dialog === 'noHardware'}
        title="Biometrics not available"
        message="This device does not support biometric authentication."
        confirmLabel="OK"
        onConfirm={handleDialogProceed}
      />

      <Dialog
        visible={dialog === 'notEnrolled'}
        title="Biometrics not set up"
        message="Set up Face ID or Touch ID in Settings to enable biometric login."
        confirmLabel="Open Settings"
        onConfirm={handleOpenSettings}
        cancelLabel="Skip"
        onCancel={handleDialogProceed}
      />

      <Dialog
        visible={dialog === 'authFailed'}
        title="Authentication failed"
        message="You can enable biometrics later in app settings."
        confirmLabel="Try again"
        onConfirm={closeDialog}
        cancelLabel="Skip"
        onCancel={handleDialogProceed}
      />
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flex: 1,
    paddingHorizontal: theme.spacing.margin,
    backgroundColor: theme.colors.background,
    gap: theme.spacing.xl,
  },
  hero: {
    alignItems: 'center',
    justifyContent: 'center',
    paddingVertical: theme.spacing.xl,
  },
  heroIcon: {
    color: theme.colors.primary,
  },
  body: {
    alignItems: 'center',
    gap: theme.spacing.md,
  },
  title: {
    ...theme.fonts.title,
    color: theme.colors.primary,
    textAlign: 'center',
    textTransform: 'uppercase',
  },
  subtitle: {
    ...theme.fonts.subtitle,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  bottom: {
    marginTop: 'auto',
    gap: theme.spacing.md,
  },
  proceedIcon: {
    color: theme.colors.onPrimary,
  },
  skip: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
    textAlign: 'center',
    paddingVertical: theme.spacing.sm,
  },
}));
