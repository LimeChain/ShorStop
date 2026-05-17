import { router, Stack } from 'expo-router';
import { useCallback, useMemo, useRef, useState } from 'react';
import { Pressable, SectionList, Text, useWindowDimensions, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { FilterBar } from '@/components/ui/filter-bar';
import { Icon } from '@/components/ui/icon';
import type { Algorithm, SourceAlgorithm } from '@/constants/types';
import { useAccounts, type Account } from '@/context/accounts-context';

type AccountFilter = 'all' | Algorithm | SourceAlgorithm;

const FILTER_OPTIONS: { value: AccountFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'ml-dsa', label: 'ML-DSA' },
  { value: 'ecdsa', label: 'ECDSA' },
  { value: 'ed25519', label: 'Ed25519' },
];

type TitleItem = { kind: 'title' };
type EmptyItem = { kind: 'empty' };
type AccountItem = { kind: 'account'; data: Account };
type SectionItem = TitleItem | EmptyItem | AccountItem;
type ListSection = { key: string; data: SectionItem[] };

const HEADER_TITLE_THRESHOLD = 64;

export default function AccountsScreen() {
  const { accounts, isLoading } = useAccounts();
  const insets = useSafeAreaInsets();
  const [filter, setFilter] = useState<AccountFilter>('all');
  const [headerTitleShown, setHeaderTitleShown] = useState(false);
  const headerTitleShownRef = useRef(false);

  const filtered = useMemo(
    () => (filter === 'all' ? accounts : accounts.filter(a => a.algorithm === filter)),
    [accounts, filter],
  );

  const sections = useMemo<ListSection[]>(() => {
    const items: SectionItem[] =
      filtered.length > 0
        ? filtered.map(a => ({ kind: 'account', data: a }))
        : [{ kind: 'empty' }];
    return [
      { key: 'title', data: [{ kind: 'title' }] },
      { key: 'content', data: items },
    ];
  }, [filtered]);

  const handleScroll = useCallback(
    ({ nativeEvent }: { nativeEvent: { contentOffset: { y: number } } }) => {
      const shown = nativeEvent.contentOffset.y > HEADER_TITLE_THRESHOLD;
      if (shown !== headerTitleShownRef.current) {
        headerTitleShownRef.current = shown;
        setHeaderTitleShown(shown);
      }
    },
    [],
  );

  const renderSectionHeader = useCallback(
    ({ section }: { section: ListSection }) => {
      if (section.key === 'title') return <View />;
      return (
        <View style={styles.stickyFilter}>
          <FilterBar options={FILTER_OPTIONS} value={filter} onChange={setFilter} />
        </View>
      );
    },
    [filter],
  );

  const renderItem = useCallback(
    ({ item }: { item: SectionItem }) => {
      if (item.kind === 'title') {
        return (
          <View style={styles.pageHeader}>
            <Text style={styles.pageTitle}>Accounts</Text>
            <Text style={styles.pageSubtitle}>
              Your post-quantum cryptographic identities.
            </Text>
          </View>
        );
      }
      if (item.kind === 'empty') return <EmptyAccounts filter={filter} />;
      const { data: account } = item;
      const masked = account.publicKey.slice(0, 10) + '...' + account.publicKey.slice(-6);
      return (
        <Pressable
          onPress={() => router.push(`/accounts/${account.id}`)}
          style={({ pressed }) => pressed && styles.rowPressed}
          accessibilityRole="button"
        >
          <Card style={styles.accountRow}>
            <View style={styles.accountIconWrap}>
              <Icon name="shield-checkmark" size={18} color={styles.accountIconColor.color} />
            </View>
            <View style={styles.accountContent}>
              <Text style={styles.accountTitle}>{account.label ?? masked}</Text>
              {account.label && <Text style={styles.accountKeyMuted}>{masked}</Text>}
              <DataRow label="ALGORITHM:" value={account.algorithm.toUpperCase()} />
              <DataRow label="CHAIN:" value={account.chain.toUpperCase()} />
            </View>
            <Icon name="chevron-forward" size={16} color={styles.chevronColor.color} />
          </Card>
        </Pressable>
      );
    },
    [filter],
  );

  const keyExtractor = useCallback((item: SectionItem) => {
    if (item.kind === 'title') return 'title';
    if (item.kind === 'empty') return 'empty';
    return item.data.id;
  }, []);

  if (!isLoading && accounts.length === 0) {
    return <NoAccountsView bottomInset={insets.bottom} />;
  }

  return (
    <>
      <Stack.Screen options={{ headerTitle: headerTitleShown ? 'ACCOUNTS' : '' }} />
      <SectionList
        sections={sections}
        renderItem={renderItem}
        renderSectionHeader={renderSectionHeader}
        keyExtractor={keyExtractor}
        style={styles.list}
        contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 8 }]}
        stickySectionHeadersEnabled
        onScroll={handleScroll}
        scrollEventThrottle={16}
        ListFooterComponent={
          <View style={styles.tray}>
            <Button
              label="GENERATE NEW PQ ACCOUNT"
              variant="primary"
              size="medium"
              onPress={() => router.navigate('/accounts/generate')}
              haptic="medium"
            />
            <Pressable
              style={styles.importRow}
              onPress={() => router.navigate('/accounts/import')}
              accessibilityRole="button"
            >
              <Icon name="qr-code-outline" size={18} color={styles.importIconColor.color} />
              <Text style={styles.importLabel}>Import legacy accounts</Text>
            </Pressable>
          </View>
        }
        showsVerticalScrollIndicator={false}
      />
    </>
  );
}

function DataRow({ label, value }: { label: string; value: string }) {
  return (
    <View style={styles.dataRow}>
      <Text style={styles.dataLabel}>{label}</Text>
      <Text style={styles.dataValue}>{value}</Text>
    </View>
  );
}

function EmptyAccounts({ filter }: { filter: AccountFilter }) {
  const { height } = useWindowDimensions();
  return (
    <View style={[styles.emptyFiltered, { minHeight: height * 0.45 }]}>
      <Icon name="finger-print" size={48} color={styles.emptyIconColor.color} />
      <Text style={styles.emptyTitle}>
        {filter === 'all' ? 'NO ACCOUNTS' : `NO ${filter.toUpperCase()} ACCOUNTS`}
      </Text>
    </View>
  );
}

function NoAccountsView({ bottomInset }: { bottomInset: number }) {
  return (
    <View style={[styles.noAccountsContainer, { paddingBottom: bottomInset + 24 }]}>
      <Card style={styles.noAccountsCard}>
        <View style={styles.noAccountsIconArea}>
          <View style={styles.noAccountsIconCircle}>
            <Icon name="finger-print" size={56} color={styles.emptyIconColor.color} />
          </View>
        </View>
        <Text style={styles.noAccountsTitle}>No Accounts</Text>
        <Text style={styles.noAccountsBody}>
          No Post-Quantum accounts detected. A quantum-resistant cryptographic account is required
          to migrate the funds.
        </Text>
        <View style={styles.tray}>
          <Button
            label="GENERATE NEW PQ ACCOUNT"
            variant="primary"
            size="big"
            leftIcon={<Icon name="add-circle" size={18} color={styles.addIconColor.color} />}
            onPress={() => router.navigate('/accounts/generate')}
            haptic="medium"
          />
        </View>
        <Pressable
          style={styles.importRow}
          onPress={() => router.navigate('/accounts/import')}
          accessibilityRole="button"
        >
          <Icon name="qr-code-outline" size={18} color={styles.importIconColor.color} />
          <Text style={styles.importLabel}>Import legacy accounts</Text>
        </Pressable>
      </Card>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  list: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
  content: {
    padding: theme.spacing.md,
    gap: theme.spacing.sm,
  },
  stickyFilter: {
    paddingVertical: theme.spacing.sm,
    backgroundColor: theme.colors.background,
  },
  pageHeader: {
    gap: theme.spacing.sm,
    marginBottom: theme.spacing.sm,
  },
  pageTitle: {
    ...theme.fonts.display,
    fontSize: 28,
    color: theme.colors.text,
  },
  pageSubtitle: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
    marginTop: theme.spacing.sm,
  },
  accountRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
  },
  rowPressed: { opacity: 0.75 },
  accountIconWrap: {
    width: 40,
    height: 40,
    borderRadius: theme.radius.md,
    backgroundColor: theme.colors.glassFill,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
    flexShrink: 0,
    alignSelf: 'flex-start',
    marginTop: 2,
  },
  accountIconColor: { color: theme.colors.primary },
  accountContent: {
    flex: 1,
    gap: 4,
  },
  accountTitle: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
    fontSize: 15,
  },
  accountKeyMuted: {
    ...theme.fonts.mono,
    fontSize: 11,
    color: theme.colors.textSecondary,
  },
  dataRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
  },
  dataLabel: {
    ...theme.fonts.label,
    fontSize: 10,
    color: theme.colors.textSecondary,
  },
  dataValue: {
    ...theme.fonts.mono,
    fontSize: 11,
    color: theme.colors.primary,
  },
  chevronColor: { color: theme.colors.textSecondary },
  emptyFiltered: {
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.md,
    paddingHorizontal: theme.spacing.xl,
  },
  emptyIconColor: { color: theme.colors.textSecondary },
  emptyTitle: { ...theme.fonts.label, color: theme.colors.textSecondary },
  // Full empty state (no accounts at all)
  noAccountsContainer: {
    flex: 1,
    backgroundColor: theme.colors.background,
    paddingHorizontal: theme.spacing.md,
    justifyContent: 'center',
  },
  noAccountsCard: {
    gap: theme.spacing.lg,
    paddingVertical: theme.spacing.xl,
    paddingHorizontal: theme.spacing.lg,
  },
  noAccountsIconArea: {
    alignSelf: 'center',
    width: 120,
    height: 120,
    alignItems: 'center',
    justifyContent: 'center',
  },
  noAccountsIconCircle: {
    width: 96,
    height: 96,
    borderRadius: 48,
    borderWidth: 1,
    borderStyle: 'dashed',
    borderColor: theme.colors.border,
    alignItems: 'center',
    justifyContent: 'center',
  },
  noAccountsTitle: {
    ...theme.fonts.display,
    fontSize: 24,
    color: theme.colors.text,
    textAlign: 'center',
  },
  noAccountsBody: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  addIconColor: { color: theme.colors.onPrimary },
  importRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
    justifyContent: 'center',
    paddingVertical: theme.spacing.sm,
  },
  importIconColor: { color: theme.colors.textSecondary },
  importLabel: { ...theme.fonts.body, color: theme.colors.text },
}));
