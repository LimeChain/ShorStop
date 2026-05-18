import { router, Stack } from 'expo-router';
import { memo, useCallback, useMemo, useRef, useState } from 'react';
import { Pressable, SectionList, Text, TextInput, useWindowDimensions, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { Card } from '@/components/ui/card';
import { FilterBar } from '@/components/ui/filter-bar';
import { Icon } from '@/components/ui/icon';
import { StatusChip } from '@/components/ui/status-chip';
import type { ProofStatus } from '@/constants/types';
import { useProofs, type StoredProof } from '@/context/proofs-context';

type ProofFilter = ProofStatus;

const FILTER_OPTIONS: { value: ProofFilter; label: string }[] = [
  { value: 'ready', label: 'Ready' },
  { value: 'used', label: 'Used' },
  { value: 'outdated', label: 'Outdated' },
];

const STATUS_CHIP_VARIANT: Record<ProofStatus, 'primary' | 'success' | 'neutral'> = {
  ready: 'primary',
  used: 'success',
  outdated: 'neutral',
};

type TitleItem = { kind: 'title' };
type EmptyItem = { kind: 'empty' };
type ProofItem = { kind: 'proof'; data: StoredProof };
type SectionItem = TitleItem | EmptyItem | ProofItem;
type ListSection = { key: string; data: SectionItem[] };

const HEADER_TITLE_THRESHOLD = 64;

function truncate(value: string, head = 8, tail = 6): string {
  if (value.length <= head + tail + 3) return value;
  return value.slice(0, head) + '...' + value.slice(-tail);
}

export default function ProofsScreen() {
  const { proofs } = useProofs();
  const insets = useSafeAreaInsets();
  const [filter, setFilter] = useState<ProofFilter>('ready');
  const [search, setSearch] = useState('');
  const [headerTitleShown, setHeaderTitleShown] = useState(false);
  const headerTitleShownRef = useRef(false);

  const filtered = useMemo(() => {
    const byStatus = proofs.filter(p => p.status === filter);
    if (!search.trim()) return byStatus;
    const q = search.toLowerCase();
    return byStatus.filter(
      p => p.rootHash.toLowerCase().includes(q) || p.algorithm.includes(q) || p.chain.includes(q),
    );
  }, [proofs, filter, search]);

  const sections = useMemo<ListSection[]>(() => {
    const items: SectionItem[] =
      filtered.length > 0
        ? filtered.map(p => ({ kind: 'proof', data: p }))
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
        <StickyHeader
          search={search}
          onSearchChange={setSearch}
          filter={filter}
          onFilterChange={setFilter}
        />
      );
    },
    [filter, search],
  );

  const renderItem = useCallback(
    ({ item }: { item: SectionItem }) => {
      if (item.kind === 'title') {
        return (
          <View style={styles.pageHeader}>
            <Text style={styles.pageTitle}>Cryptographic Proofs</Text>
            <Text style={styles.pageSubtitle}>
              Manage and execute generated post-quantum valid assertions.
            </Text>
          </View>
        );
      }
      if (item.kind === 'empty') return <EmptyProofs filter={filter} />;
      const { data: proof } = item;
      const idDisplay =
        proof.rootHash.slice(0, 8) + '...-PQ_' + proof.pqPublicKey.slice(6, 14) + '...-' + proof.id.slice(0, 10);
      const legacyMasked = truncate(proof.legacyAddress);
      const pqMasked = truncate(proof.pqPublicKey);
      return (
        <Pressable
          style={({ pressed }) => [pressed && styles.proofCardPressed]}
          onPress={() => router.push(`/proofs/${proof.id}`)}
          accessibilityRole="button"
        >
          <Card style={styles.proofCard}>
            <View style={styles.proofCardHeader}>
              <Text style={styles.proofId} numberOfLines={1}>{idDisplay}</Text>
              <StatusChip
                label={proof.status.toUpperCase()}
                variant={STATUS_CHIP_VARIANT[proof.status]}
              />
            </View>
            <View style={styles.proofDataRow}>
              <Text style={styles.proofDataLabel}>ORIGINAL ACCOUNT</Text>
              <Text style={styles.proofDataValue}>{legacyMasked}</Text>
            </View>
            <View style={styles.proofDataRow}>
              <Text style={styles.proofDataLabel}>PQ PUBLIC KEY</Text>
              <Text style={styles.proofDataValue}>{pqMasked}</Text>
            </View>
            <View style={styles.proofCardFooter}>
              <View style={styles.proofBadges}>
                <View style={styles.badge}>
                  <Icon name="hardware-chip-outline" size={12} color={styles.badgeIconColor.color} />
                  <Text style={styles.badgeText}>{proof.algorithm.toUpperCase()}</Text>
                </View>
                <View style={styles.badge}>
                  <Icon name="link-outline" size={12} color={styles.badgeIconColor.color} />
                  <Text style={styles.badgeText}>{proof.chain.toUpperCase()}</Text>
                </View>
              </View>
              <Icon name="chevron-forward" size={18} color={styles.chevronColor.color} />
            </View>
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

  return (
    <>
      <Stack.Screen options={{ headerTitle: headerTitleShown ? 'PROOFS' : '' }} />
      <View style={styles.container}>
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
          showsVerticalScrollIndicator={false}
        />
        <Pressable
          style={[styles.fab, { bottom: insets.bottom + 24 }]}
          onPress={() => router.navigate('/migrate')}
          accessibilityRole="button"
          accessibilityLabel="Create new proof"
        >
          <Icon name="add" size={28} color={styles.fabIconColor.color} />
        </Pressable>
      </View>
    </>
  );
}

interface StickyHeaderProps {
  search: string;
  onSearchChange: (value: string) => void;
  filter: ProofFilter;
  onFilterChange: (value: ProofFilter) => void;
}

// Memoized so the TextInput keeps its identity across unrelated section
// re-renders. Without this, SectionList rebuilding the header on every
// `filtered` change can drop keyboard focus on Android mid-typing.
const StickyHeader = memo(function StickyHeader({
  search,
  onSearchChange,
  filter,
  onFilterChange,
}: StickyHeaderProps) {
  return (
    <View style={styles.stickyHeader}>
      <View style={styles.searchRow}>
        <Icon name="search" size={16} color={styles.searchIconColor.color} />
        <TextInput
          style={styles.searchInput}
          value={search}
          onChangeText={onSearchChange}
          placeholder="Search by root hash or algorithm..."
          placeholderTextColor={styles.placeholder.color}
          autoCorrect={false}
          autoCapitalize="none"
        />
      </View>
      <FilterBar options={FILTER_OPTIONS} value={filter} onChange={onFilterChange} />
    </View>
  );
});

function EmptyProofs({ filter }: { filter: ProofFilter }) {
  const { height } = useWindowDimensions();
  return (
    <View style={[styles.emptyContainer, { minHeight: height * 0.45 }]}>
      <Icon name="document-lock-outline" size={48} color={styles.emptyIconColor.color} />
      <Text style={styles.emptyTitle}>
        {filter === 'ready'
          ? 'NO READY PROOFS'
          : filter === 'used'
            ? 'NO USED PROOFS'
            : 'NO OUTDATED PROOFS'}
      </Text>
      <Text style={styles.emptyBody}>
        {filter === 'ready'
          ? 'Go to the Migrate tab to generate a new cryptographic proof.'
          : 'Proofs will appear here once created.'}
      </Text>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
  list: {
    flex: 1,
  },
  content: {
    padding: theme.spacing.md,
    gap: theme.spacing.sm,
  },
  stickyHeader: {
    gap: theme.spacing.sm,
    paddingBottom: theme.spacing.sm,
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
  searchRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
    backgroundColor: theme.colors.backgroundInput,
    borderRadius: theme.radius.md,
    borderWidth: 1,
    borderColor: theme.colors.border,
    paddingHorizontal: theme.spacing.md,
    paddingVertical: theme.spacing.sm,
  },
  searchIconColor: { color: theme.colors.textSecondary },
  searchInput: {
    flex: 1,
    ...theme.fonts.body,
    color: theme.colors.text,
    padding: 0,
  },
  placeholder: { color: theme.colors.textSecondary },
  proofCardPressed: { opacity: 0.75 },
  proofCard: { gap: theme.spacing.sm },
  proofCardHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'flex-start',
    gap: theme.spacing.sm,
  },
  proofId: {
    ...theme.fonts.mono,
    fontSize: 12,
    color: theme.colors.text,
    flex: 1,
  },
  proofDataRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  proofDataLabel: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  proofDataValue: {
    ...theme.fonts.mono,
    fontSize: 12,
    color: theme.colors.text,
  },
  proofCardFooter: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginTop: theme.spacing.xs,
    paddingTop: theme.spacing.sm,
    borderTopWidth: StyleSheet.hairlineWidth,
    borderTopColor: theme.colors.border,
  },
  proofBadges: { flexDirection: 'row', gap: theme.spacing.sm },
  badge: { flexDirection: 'row', alignItems: 'center', gap: 4 },
  badgeIconColor: { color: theme.colors.textSecondary },
  badgeText: { ...theme.fonts.label, color: theme.colors.textSecondary },
  chevronColor: { color: theme.colors.textSecondary },
  fab: {
    position: 'absolute',
    right: 20,
    width: 56,
    height: 56,
    borderRadius: 28,
    backgroundColor: theme.colors.primary,
    alignItems: 'center',
    justifyContent: 'center',
    shadowColor: theme.colors.primaryGlow,
    shadowOffset: { width: 0, height: 4 },
    shadowOpacity: 1,
    shadowRadius: 12,
    elevation: 8,
  },
  fabIconColor: { color: theme.colors.onPrimary },
  emptyContainer: {
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.md,
    paddingHorizontal: theme.spacing.xl,
  },
  emptyIconColor: { color: theme.colors.textSecondary },
  emptyTitle: { ...theme.fonts.label, color: theme.colors.textSecondary },
  emptyBody: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
}));
