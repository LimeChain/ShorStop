import { router } from 'expo-router';
import { Pressable, Text, View } from 'react-native';
import { SafeAreaView, useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Icon } from '@/components/ui/icon';
import { useAccounts } from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import { useProofs } from '@/context/proofs-context';
import type React from 'react';

export default function HomeScreen() {
  const { accounts, isLoading: accountsLoading } = useAccounts();
  const { proofs, isLoading: proofsLoading } = useProofs();
  const { events, isLoading: historyLoading } = useHistory();
  const insets = useSafeAreaInsets();

  const isLoading = accountsLoading || proofsLoading || historyLoading;
  const hasIdentity = !isLoading && accounts.length > 0;

  const readyProofCount = proofs.filter(p => p.status === 'ready').length;
  const migrationCount = events.filter(e => e.type === 'migration_executed').length;

  if (!isLoading && !hasIdentity) {
    return <NoIdentityView bottomInset={insets.bottom} />;
  }

  return (
    <SafeAreaView style={[styles.container, { paddingBottom: insets.bottom + 24 }]}>
      <View style={styles.header}>
        <Text style={styles.title}>Shor Stop</Text>
        <Pressable
          onPress={() => router.push('/home/settings')}
          hitSlop={8}
          accessibilityRole="button"
          accessibilityLabel="Settings"
        >
          <Icon name="settings-outline" size={22} color={styles.settingsIconColor.color} />
        </Pressable>
      </View>

      <View style={styles.rows}>
        <SummaryRow
          icon="finger-print"
          title="Accounts"
          subtitle={`${accounts.length} Total Account${accounts.length !== 1 ? 's' : ''}`}
          onPress={() => router.navigate('/accounts')}
        />
        <SummaryRow
          icon="document-lock-outline"
          title="Proofs"
          subtitle={`${readyProofCount} Active Proof${readyProofCount !== 1 ? 's' : ''}`}
          onPress={() => router.navigate('/proofs')}
        />
        <SummaryRow
          icon="swap-horizontal"
          title="Migrations"
          subtitle={`${migrationCount} Successful Migration${migrationCount !== 1 ? 's' : ''}`}
          onPress={() => router.navigate('/migrate')}
        />
      </View>
    </SafeAreaView>
  );
}

interface SummaryRowProps {
  icon: React.ComponentProps<typeof Icon>['name'];
  title: string;
  subtitle: string;
  onPress: () => void;
}

function SummaryRow({ icon, title, subtitle, onPress }: SummaryRowProps) {
  return (
    <Pressable
      style={({ pressed }) => [styles.row, pressed && styles.rowPressed]}
      onPress={onPress}
      accessibilityRole="button"
    >
      <View style={styles.rowIconWrap}>
        <Icon name={icon} size={22} color={styles.rowIconColor.color} />
      </View>
      <View style={styles.rowText}>
        <Text style={styles.rowTitle}>{title}</Text>
        <Text style={styles.rowSubtitle}>{subtitle}</Text>
      </View>
      <Icon name="chevron-forward" size={18} color={styles.chevronColor.color} />
    </Pressable>
  );
}

function NoIdentityView({ bottomInset }: { bottomInset: number }) {
  return (
    <View style={[styles.emptyContainer, { paddingBottom: bottomInset + 24 }]}>
      <View style={styles.emptyHero}>
        <Icon name="shield-outline" size={64} color={styles.emptyIconColor.color} />
        <Text style={styles.emptyTitle}>NO POST-QUANTUM IDENTITY</Text>
        <Text style={styles.emptyBody}>
          No Post-Quantum Identity detected on this device. Generate a new PQ keypair to begin the
          migration process.
        </Text>
      </View>
      <View style={styles.tray}>
        <Button
          label="GENERATE NEW PQ IDENTITY"
          variant="primary"
          size="big"
          onPress={() => router.navigate('/accounts/generate')}
          haptic="medium"
        />
      </View>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flex: 1,
    backgroundColor: theme.colors.background,
    paddingHorizontal: theme.spacing.md,
    paddingTop: theme.spacing.lg,
    gap: theme.spacing.xl,
  },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  settingsIconColor: {
    color: theme.colors.textSecondary,
  },
  title: {
    ...theme.fonts.display,
    fontSize: 36,
    color: theme.colors.text,
  },
  rows: {
    gap: theme.spacing.sm,
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    padding: theme.spacing.md,
  },
  rowPressed: {
    opacity: 0.75,
  },
  rowIconWrap: {
    width: 48,
    height: 48,
    borderRadius: theme.radius.md,
    backgroundColor: theme.colors.primaryGlowSoft,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.primary,
    alignItems: 'center',
    justifyContent: 'center',
  },
  rowIconColor: {
    color: theme.colors.primary,
  },
  rowText: {
    flex: 1,
    gap: 2,
  },
  rowTitle: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  rowSubtitle: {
    ...theme.fonts.bodySmall,
    color: theme.colors.primary,
  },
  chevronColor: {
    color: theme.colors.textSecondary,
  },
  // Empty state
  emptyContainer: {
    flex: 1,
    backgroundColor: theme.colors.background,
    paddingHorizontal: theme.spacing.xl,
    justifyContent: 'space-between',
  },
  emptyHero: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.lg,
  },
  emptyIconColor: {
    color: theme.colors.textSecondary,
  },
  emptyTitle: {
    ...theme.fonts.title,
    fontSize: 22,
    color: theme.colors.text,
    textAlign: 'center',
  },
  emptyBody: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
    marginBottom: theme.spacing.lg,
  },
}));
