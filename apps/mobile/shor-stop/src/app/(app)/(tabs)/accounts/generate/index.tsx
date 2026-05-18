import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import { useCallback, useState } from 'react';
import { ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { Spinner } from '@/components/ui/spinner';
import { useAccounts } from '@/context/accounts-context';
import { useAuthGate } from '@/context/auth-gate';
import { useHistory } from '@/context/history-context';
import { useGenerate } from './_layout';

type Phase = 'idle' | 'generating' | 'complete' | 'error';

export default function GenerateScreen() {
  const { publicKey, setPublicKey, clear } = useGenerate();
  const { createPqAccount } = useAccounts();
  const { addEvent } = useHistory();
  const { requireAuth } = useAuthGate();
  const insets = useSafeAreaInsets();
  const [phase, setPhase] = useState<Phase>('idle');
  const [errorMsg, setErrorMsg] = useState('');

  const handleGenerate = useCallback(async () => {
    const result = await requireAuth({
      reason: 'Authenticate to generate a new account',
      needsMek: true,
      cancellable: true,
    });
    if (!result.ok) return;
    setPhase('generating');
    try {
      const account = await createPqAccount({ chain: 'solana' }, result.mek);
      addEvent({
        id: Crypto.randomUUID(),
        timestamp: Date.now(),
        type: 'account_created',
        publicKey: account.publicKey,
        algorithm: account.algorithm,
        chain: account.chain,
      });
      setPublicKey(account.publicKey);
      setPhase('complete');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Key generation failed.');
      setPhase('error');
    } finally {
      result.mek.clear();
    }
  }, [requireAuth, createPqAccount, addEvent, setPublicKey]);

  const handleDone = useCallback(() => {
    clear();
    router.replace('/accounts');
  }, [clear]);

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

      {phase === 'idle' && (
        <View style={styles.tray}>
          <Button
            label="GENERATE KEY MATERIAL"
            variant="primary"
            size="big"
            onPress={handleGenerate}
            haptic="heavy"
          />
        </View>
      )}

      {phase === 'generating' && <Spinner />}

      {phase === 'error' && (
        <Card style={styles.errorCard}>
          <Icon name="close-circle" size={20} color={styles.errorIconColor.color} />
          <Text style={styles.errorBody}>{errorMsg}</Text>
        </Card>
      )}

      {phase === 'complete' && publicKey && (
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
  errorCard: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
  },
  errorIconColor: { color: theme.colors.error },
  errorBody: {
    ...theme.fonts.bodySmall,
    color: theme.colors.error,
    flex: 1,
  },
}));
