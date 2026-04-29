import { router, useLocalSearchParams } from 'expo-router';
import { ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { CopyButton } from '@/components/ui/copy-button';
import { ExternalLink } from '@/components/external-link';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { StatusChip } from '@/components/ui/status-chip';
import { useHistory } from '@/context/history-context';

const SOLANA_EXPLORER = 'https://explorer.solana.com/tx/';

export default function HistoryEventScreen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const { events } = useHistory();
  const insets = useSafeAreaInsets();
  const event = events.find(e => e.id === id);

  if (!event) {
    return (
      <View style={styles.centered}>
        <Icon name="warning" size={40} color={styles.errorColor.color} />
        <Text style={styles.notFoundText}>Event not found.</Text>
      </View>
    );
  }

  const formattedDate = new Date(event.timestamp).toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });

  return (
    <ScrollView
      style={styles.scroll}
      contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}
    >
      <Text style={styles.timestamp}>{formattedDate}</Text>

      {event.type === 'account_created' && (
        <AccountCreatedDetail publicKey={event.publicKey} algorithm={event.algorithm} chain={event.chain} />
      )}
      {event.type === 'proof_generated' && (
        <ProofGeneratedDetail
          proofId={event.proofId}
          rootHash={event.rootHash}
          target={event.target}
          algorithm={event.algorithm}
          chain={event.chain}
        />
      )}
      {event.type === 'migration_executed' && (
        <MigrationExecutedDetail txHash={event.txHash} proofId={event.proofId} chain={event.chain} />
      )}
    </ScrollView>
  );
}

function AccountCreatedDetail({
  publicKey,
  algorithm,
  chain,
}: {
  publicKey: string;
  algorithm: string;
  chain: string;
}) {
  return (
    <>
      <View style={styles.iconBadge}>
        <Icon name="finger-print" size={40} color={styles.badgeIconColor.color} />
      </View>
      <Text style={styles.eventTitle}>PQ Account Created</Text>

      <Card style={styles.section}>
        <SectionLabel text="PUBLIC KEY" />
        <View style={styles.valueRow}>
          <Text style={styles.monoValue} selectable numberOfLines={3}>
            {publicKey}
          </Text>
          <CopyButton value={publicKey} />
        </View>
      </Card>

      <View style={styles.twoCol}>
        <Card style={styles.statCard}>
          <SectionLabel text="ALGORITHM" />
          <Text style={styles.statValue}>{algorithm.toUpperCase()}</Text>
        </Card>
        <Card style={styles.statCard}>
          <SectionLabel text="NETWORK" />
          <Text style={styles.statValue}>{chain.toUpperCase()}</Text>
        </Card>
      </View>

      <StatusChip label="INITIALIZED" variant="success" />
    </>
  );
}

function ProofGeneratedDetail({
  proofId,
  rootHash,
  target,
  algorithm,
  chain,
}: {
  proofId: string;
  rootHash: string;
  target: string;
  algorithm: string;
  chain: string;
}) {
  return (
    <>
      <View style={styles.iconBadge}>
        <Icon name="document-lock-outline" size={40} color={styles.badgeIconColor.color} />
      </View>
      <Text style={styles.eventTitle}>Cryptographic Proof Generated</Text>

      <Card style={styles.section}>
        <SectionLabel text="ROOT HASH" />
        <View style={styles.valueRow}>
          <Text style={styles.monoValue} selectable>{rootHash}</Text>
          <CopyButton value={rootHash} />
        </View>
      </Card>

      <View style={styles.twoCol}>
        <Card style={styles.statCard}>
          <SectionLabel text="ALGORITHM" />
          <Text style={styles.statValue}>{algorithm.toUpperCase()}</Text>
        </Card>
        <Card style={styles.statCard}>
          <SectionLabel text="TARGET" />
          <Text style={styles.statValue}>{target}</Text>
        </Card>
      </View>

      <StatusChip label="PROOF READY" variant="primary" />

      <View style={styles.tray}>
        <Button
          label="VIEW PROOF"
          variant="outline"
          size="medium"
          onPress={() => router.push(`/proofs/${proofId}`)}
          haptic="light"
        />
      </View>
    </>
  );
}

function MigrationExecutedDetail({
  txHash,
  proofId,
  chain,
}: {
  txHash: string;
  proofId: string;
  chain: string;
}) {
  return (
    <>
      <View style={styles.iconBadge}>
        <Icon name="swap-horizontal" size={40} color={styles.badgeIconColor.color} />
      </View>
      <Text style={styles.eventTitle}>Migration Executed</Text>

      <Card style={styles.section}>
        <SectionLabel text="TRANSACTION HASH" />
        <View style={styles.valueRow}>
          <Text style={styles.monoValue} selectable numberOfLines={3}>
            {txHash}
          </Text>
          <CopyButton value={txHash} />
        </View>
      </Card>

      <View style={styles.twoCol}>
        <Card style={styles.statCard}>
          <SectionLabel text="NETWORK" />
          <Text style={styles.statValue}>{chain.toUpperCase()}</Text>
        </Card>
        <Card style={styles.statCard}>
          <SectionLabel text="STATUS" />
          <StatusChip label="SUCCESS" variant="success" />
        </Card>
      </View>

      <ExternalLink href={`${SOLANA_EXPLORER}${txHash}`}>
        <View style={styles.explorerRow}>
          <Icon name="open-outline" size={14} color={styles.explorerIconColor.color} />
          <Text style={styles.explorerText}>View on Solana Explorer</Text>
        </View>
      </ExternalLink>

      <View style={styles.tray}>
        <Button
          label="VIEW PROOF"
          variant="outline"
          size="medium"
          onPress={() => router.push(`/proofs/${proofId}`)}
          haptic="light"
        />
      </View>
    </>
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
    alignItems: 'flex-start',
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
  errorColor: { color: theme.colors.error },
  timestamp: {
    ...theme.fonts.mono,
    fontSize: 12,
    color: theme.colors.textSecondary,
    alignSelf: 'flex-start',
  },
  iconBadge: {
    width: 72,
    height: 72,
    borderRadius: 36,
    backgroundColor: theme.colors.glassFill,
    borderWidth: 1,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
    alignSelf: 'flex-start',
  },
  badgeIconColor: { color: theme.colors.primary },
  eventTitle: {
    ...theme.fonts.display,
    fontSize: 22,
    color: theme.colors.text,
  },
  section: {
    gap: theme.spacing.sm,
    width: '100%',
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
    width: '100%',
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
  explorerRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
  },
  explorerIconColor: { color: theme.colors.primary },
  explorerText: {
    ...theme.fonts.bodySmall,
    color: theme.colors.primary,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
    width: '100%',
  },
}));
