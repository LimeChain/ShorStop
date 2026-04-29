import { router, useLocalSearchParams } from 'expo-router';
import { ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { StatusChip } from '@/components/ui/status-chip';
import type { ProofStatus } from '@/constants/types';
import { useProofs } from '@/context/proofs-context';

const STATUS_CHIP_VARIANT: Record<ProofStatus, 'primary' | 'success' | 'neutral'> = {
  ready: 'primary',
  used: 'success',
  outdated: 'neutral',
};

export default function ProofDetailScreen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const { proofs } = useProofs();
  const insets = useSafeAreaInsets();
  const proof = proofs.find(p => p.id === id);

  if (!proof) {
    return (
      <View style={styles.centered}>
        <Icon name="warning" size={40} color={styles.errorColor.color} />
        <Text style={styles.notFoundText}>Proof not found.</Text>
      </View>
    );
  }

  return (
    <ScrollView
      style={styles.scroll}
      contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}
    >
      <View style={styles.idRow}>
        <Text style={styles.idText} selectable numberOfLines={2}>
          {proof.rootHash}
        </Text>
        <CopyButton value={proof.rootHash} />
      </View>

      <StatusChip
        label={proof.status.toUpperCase()}
        variant={STATUS_CHIP_VARIANT[proof.status]}
      />

      <Card style={styles.section}>
        <SectionLabel text="ORIGINAL ACCOUNT" />
        <View style={styles.valueRow}>
          <Text style={styles.monoValue} selectable numberOfLines={1}>
            {proof.legacyAddress}
          </Text>
          <CopyButton value={proof.legacyAddress} />
        </View>
      </Card>

      <Card style={styles.section}>
        <SectionLabel text="PQ PUBLIC KEY" />
        <View style={styles.valueRow}>
          <Text style={styles.monoValue} selectable numberOfLines={2}>
            {proof.pqPublicKey}
          </Text>
          <CopyButton value={proof.pqPublicKey} />
        </View>
      </Card>

      <View style={styles.twoCol}>
        <Card style={styles.statCard}>
          <SectionLabel text="ALGORITHM" />
          <Text style={styles.statValue}>{proof.algorithm.toUpperCase()}</Text>
        </Card>
        <Card style={styles.statCard}>
          <SectionLabel text="NETWORK" />
          <Text style={styles.statValue}>{proof.chain.toUpperCase()}</Text>
        </Card>
      </View>

      <View style={styles.twoCol}>
        <Card style={styles.statCard}>
          <SectionLabel text="TARGET" />
          <Text style={styles.statValue}>{proof.target}</Text>
        </Card>
        <Card style={styles.statCard}>
          <SectionLabel text="FEE EST." />
          <Text style={styles.statValue}>{proof.feeEstimate}</Text>
        </Card>
      </View>

      {proof.status === 'ready' && (
        <View style={styles.tray}>
          <Button
            label="EXECUTE MIGRATION"
            variant="primary"
            size="big"
            onPress={() => router.push(`/migrate/execute?proofId=${proof.id}`)}
            haptic="heavy"
            leftIcon={<Icon name="rocket" size={18} color={styles.executeIconColor.color} />}
          />
        </View>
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
    gap: theme.spacing.md,
  },
  centered: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.md,
    backgroundColor: theme.colors.background,
  },
  notFoundText: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
  },
  errorColor: {
    color: theme.colors.error,
  },
  idRow: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.sm,
  },
  idText: {
    ...theme.fonts.mono,
    fontSize: 13,
    color: theme.colors.text,
    flex: 1,
  },
  section: {
    gap: theme.spacing.sm,
  },
  valueRow: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.sm,
  },
  monoValue: {
    ...theme.fonts.mono,
    fontSize: 12,
    color: theme.colors.text,
    flex: 1,
  },
  twoCol: {
    flexDirection: 'row',
    gap: theme.spacing.sm,
  },
  statCard: {
    flex: 1,
    gap: theme.spacing.xs,
  },
  statValue: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
  executeIconColor: {
    color: theme.colors.onPrimary,
  },
}));
