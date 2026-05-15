import { router } from 'expo-router';
import { Pressable, Text, View } from 'react-native';
import { SafeAreaView, useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { Icon } from '@/components/ui/icon';
import { useAccounts } from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import { useProofs } from '@/context/proofs-context';
import type React from 'react';

export default function HomeScreen() {
  const { accounts } = useAccounts();
  const { proofs } = useProofs();
  const { events } = useHistory();
  const insets = useSafeAreaInsets();

  const readyProofCount = proofs.filter(p => p.status === 'ready').length;
  const migrationCount = events.filter(e => e.type === 'migration_executed').length;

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
}));
