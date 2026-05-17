import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import { useCallback, useEffect, useState } from 'react';
import { ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { Spinner } from '@/components/ui/spinner';
import { PIN_LENGTH } from '@/constants/pin';
import { useAccounts } from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import { InvalidPinError, unlockMekWithPinString } from '@/security/unlock-mek';
import { useGenerate } from './_layout';

// Screen phases. The user steps through them linearly: idle → unlocking
// → generating → complete. The `unlocking` phase shows the PIN entry
// because the MEK must be unwrapped before native keygen runs.
type Phase =
  | { kind: 'idle' }
  | { kind: 'unlocking'; pin: string; error?: string; busy: boolean }
  | { kind: 'generating' }
  | { kind: 'complete' };

export default function GenerateScreen() {
  const { publicKey, setPublicKey, clear } = useGenerate();
  const { createPqAccount } = useAccounts();
  const { addEvent } = useHistory();
  const insets = useSafeAreaInsets();
  const [phase, setPhase] = useState<Phase>({ kind: 'idle' });

  const beginUnlock = useCallback(() => {
    setPhase({ kind: 'unlocking', pin: '', busy: false });
  }, []);

  const onPinChange = useCallback((next: string) => {
    setPhase(p =>
      p.kind === 'unlocking' && !p.busy ? { ...p, pin: next, error: undefined } : p,
    );
  }, []);

  // When the PIN reaches full length, attempt unlock and keygen
  // sequentially. The MekHandle is cleared as soon as native keygen
  // returns; it never escapes this scope.
  useEffect(() => {
    if (phase.kind !== 'unlocking' || phase.pin.length !== PIN_LENGTH || phase.busy) {
      return;
    }
    // Flip the busy flag and run to completion. The previous pattern
    // used a cleanup-driven cancellation flag, but the busy-flip itself
    // changes `phase`, which fires the effect cleanup and tripped the
    // cancellation — killing the async work mid-await on every call.
    // The MEK is still cleared in `finally` if the component unmounts
    // mid-flight; trailing setPhase calls on an unmounted component
    // are no-ops in React 18+.
    setPhase(p => (p.kind === 'unlocking' ? { ...p, busy: true } : p));
    (async () => {
      try {
        const mek = await unlockMekWithPinString(phase.pin);
        setPhase({ kind: 'generating' });
        try {
          const account = await createPqAccount({ chain: 'solana' }, mek);
          addEvent({
            id: Crypto.randomUUID(),
            timestamp: Date.now(),
            type: 'account_created',
            publicKey: account.publicKey,
            algorithm: account.algorithm,
            chain: account.chain,
          });
          setPublicKey(account.publicKey);
          setPhase({ kind: 'complete' });
        } finally {
          mek.clear();
        }
      } catch (err) {
        if (err instanceof InvalidPinError) {
          setPhase({ kind: 'unlocking', pin: '', error: 'Incorrect PIN.', busy: false });
        } else {
          const message = err instanceof Error ? err.message : 'Key generation failed.';
          setPhase({ kind: 'unlocking', pin: '', error: message, busy: false });
        }
      }
    })();
  }, [phase, createPqAccount, addEvent, setPublicKey]);

  const handleDone = useCallback(() => {
    clear();
    router.replace('/accounts');
  }, [clear]);

  if (phase.kind === 'unlocking') {
    return (
      <Auth
        title="ENTER PIN"
        pin={phase.pin}
        onPinChange={onPinChange}
        pinLength={PIN_LENGTH}
        message={
          phase.error ? <Text style={styles.error}>{phase.error}</Text> : (
            <Text style={styles.unlockHint}>
              Your PIN unlocks the master key that encrypts this account.
            </Text>
          )
        }
      />
    );
  }

  return (
    <ScrollView
      style={styles.scroll}
      contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}
    >
      <Text style={styles.pageTitle}>Generate Identity</Text>
      <Text style={styles.pageSubtitle}>
        Initialize a post-quantum cryptographic keypair. The private key is wrapped under
        your master key and never leaves the device.
      </Text>

      <View style={styles.section}>
        <SectionLabel text="ALGORITHM" />
        <Card style={styles.algorithmRow}>
          <Icon name="shield-checkmark" size={20} color={styles.algorithmIconColor.color} />
          <View style={styles.algorithmContent}>
            <Text style={styles.algorithmTitle}>ML-DSA-65</Text>
            <Text style={styles.algorithmSubtitle}>Dilithium · FIPS 204 · NIST Level 3</Text>
          </View>
        </Card>
      </View>

      {phase.kind === 'idle' && (
        <View style={styles.tray}>
          <Button
            label="GENERATE KEY MATERIAL"
            variant="primary"
            size="big"
            onPress={beginUnlock}
            haptic="heavy"
          />
        </View>
      )}

      {phase.kind === 'generating' && <Spinner />}

      {phase.kind === 'complete' && publicKey && (
        <>
          <View style={styles.section}>
            <SectionLabel text="PUBLIC KEY" />
            <Card style={styles.publicKeyCard}>
              <Text style={styles.publicKeyText} selectable numberOfLines={6}>
                {publicKey}
              </Text>
              <CopyButton value={publicKey} />
            </Card>
          </View>

          <Card style={styles.successCard}>
            <Icon name="checkmark-circle" size={24} color={styles.successIconColor.color} />
            <View style={styles.successText}>
              <Text style={styles.successTitle}>Account Created</Text>
              <Text style={styles.successBody}>
                Your PQ account has been saved. The private key is sealed under your
                master key in secure storage.
              </Text>
            </View>
          </Card>

          <View style={styles.tray}>
            <Button
              label="DONE"
              variant="primary"
              size="big"
              onPress={handleDone}
              haptic="medium"
            />
          </View>
        </>
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create(theme => ({
  scroll: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
  content: {
    padding: theme.spacing.md,
    gap: theme.spacing.lg,
  },
  pageTitle: {
    ...theme.fonts.display,
    fontSize: 28,
    color: theme.colors.text,
  },
  pageSubtitle: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    marginTop: -theme.spacing.sm,
  },
  section: { gap: theme.spacing.sm },
  algorithmRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
  },
  algorithmIconColor: { color: theme.colors.primary },
  algorithmContent: { flex: 1, gap: 2 },
  algorithmTitle: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  algorithmSubtitle: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
  publicKeyCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.sm,
  },
  publicKeyText: {
    ...theme.fonts.mono,
    fontSize: 11,
    color: theme.colors.text,
    flex: 1,
  },
  successCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.md,
  },
  successIconColor: { color: theme.colors.success },
  successText: { flex: 1, gap: theme.spacing.xs },
  successTitle: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  successBody: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
  },
  error: {
    fontSize: 13,
    color: theme.colors.error,
    textAlign: 'center',
  },
  unlockHint: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
}));
