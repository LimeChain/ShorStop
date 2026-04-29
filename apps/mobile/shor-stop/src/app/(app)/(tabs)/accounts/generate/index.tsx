import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import { useCallback, useState } from 'react';
import { ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { AlgorithmCard } from '@/components/ui/algorithm-card';
import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { Spinner } from '@/components/ui/spinner';
import { useAccounts } from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import { useGenerate } from './_layout';

type GenerationPhase = 'idle' | 'generating' | 'complete';

async function generatePublicKey(): Promise<string> {
  const bytes = await Crypto.getRandomBytesAsync(32);
  return (
    'pqpub1' +
    Array.from(bytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('')
  );
}

async function generateEventId(): Promise<string> {
  const bytes = await Crypto.getRandomBytesAsync(8);
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export default function GenerateScreen() {
  const { algorithm, setAlgorithm, publicKey, setPublicKey, clear } = useGenerate();
  const { addAccount } = useAccounts();
  const { addEvent } = useHistory();
  const insets = useSafeAreaInsets();
  const [phase, setPhase] = useState<GenerationPhase>('idle');

  const handleGenerate = useCallback(async () => {
    setPhase('generating');
    await new Promise(resolve => setTimeout(resolve, 800));
    const pk = await generatePublicKey();
    const eventId = await generateEventId();
    const now = Date.now();

    addAccount({ publicKey: pk, algorithm, chain: 'solana', createdAt: now });
    addEvent({
      id: eventId,
      timestamp: now,
      type: 'account_created',
      publicKey: pk,
      algorithm,
      chain: 'solana',
    });

    setPublicKey(pk);
    setPhase('complete');
  }, [algorithm, addAccount, addEvent, setPublicKey]);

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
        Initialize a post-quantum cryptographic keypair for node authentication.
      </Text>

      <View style={styles.section}>
        <SectionLabel text="ALGORITHM SELECTION" />
        <View style={styles.algorithmRow}>
          <AlgorithmCard
            title="FN-DSA"
            subtitle="FALCON Level 5."
            description="Recommended for general signing."
            selected={algorithm === 'fn-dsa'}
            disabled={phase !== 'idle'}
            onSelect={() => setAlgorithm('fn-dsa')}
          />
          <AlgorithmCard
            title="ML-DSA"
            subtitle="Dilithium Level 5."
            description="High security margin."
            selected={algorithm === 'ml-dsa'}
            disabled={phase !== 'idle'}
            onSelect={() => setAlgorithm('ml-dsa')}
          />
        </View>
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

      {phase === 'complete' && publicKey && (
        <>
          <View style={styles.section}>
            <SectionLabel text="GENERATED MATERIAL" />
            <Text style={styles.keyLabel}>Public Key (Distributable)</Text>
            <Card style={styles.publicKeyCard}>
              <Text style={styles.publicKeyText} selectable>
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
                Your PQ account has been saved. Manage it from the Accounts tab.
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
    gap: theme.spacing.sm,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
  keyLabel: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
  },
  publicKeyCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.sm,
  },
  publicKeyText: {
    ...theme.fonts.mono,
    fontSize: 12,
    color: theme.colors.text,
    flex: 1,
  },
  successCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.md,
  },
  successIconColor: { color: theme.colors.success },
  successText: {
    flex: 1,
    gap: theme.spacing.xs,
  },
  successTitle: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  successBody: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
  },
}));
