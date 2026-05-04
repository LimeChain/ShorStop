import { router, Stack } from 'expo-router';
import { useCallback, useMemo, useRef, useState } from 'react';
import { Pressable, SectionList, Text, useWindowDimensions, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { Card } from '@/components/ui/card';
import { FilterBar } from '@/components/ui/filter-bar';
import { Icon } from '@/components/ui/icon';
import type { HistoryEventType } from '@/constants/types';
import { useHistory, type HistoryEvent } from '@/context/history-context';
import { useProofs, type StoredProof } from '@/context/proofs-context';

type HistoryFilter = 'all' | HistoryEventType;

const FILTER_OPTIONS: { value: HistoryFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'account_created', label: 'Accounts' },
  { value: 'proof_generated', label: 'Proofs' },
  { value: 'migration_executed', label: 'Migrations' },
];

type TitleItem = { kind: 'title' };
type DateHeaderItem = { kind: 'date-header'; label: string };
type EventItem = { kind: 'event' } & HistoryEvent;
type EmptyItem = { kind: 'empty' };
type SectionItem = TitleItem | DateHeaderItem | EventItem | EmptyItem;
type ListSection = { key: string; data: SectionItem[] };

function buildSections(events: HistoryEvent[]): ListSection[] {
  const todayStart = new Date();
  todayStart.setHours(0, 0, 0, 0);
  const yesterdayStart = new Date(todayStart);
  yesterdayStart.setDate(yesterdayStart.getDate() - 1);

  function dateLabel(timestamp: number): string {
    const d = new Date(timestamp);
    d.setHours(0, 0, 0, 0);
    if (d.getTime() === todayStart.getTime()) return 'TODAY';
    if (d.getTime() === yesterdayStart.getTime()) return 'YESTERDAY';
    return new Date(timestamp)
      .toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
      .toUpperCase();
  }

  const sorted = [...events].sort((a, b) => b.timestamp - a.timestamp);
  const flatItems: SectionItem[] = [];
  let lastLabel = '';

  for (const event of sorted) {
    const label = dateLabel(event.timestamp);
    if (label !== lastLabel) {
      flatItems.push({ kind: 'date-header', label });
      lastLabel = label;
    }
    flatItems.push({ kind: 'event', ...event });
  }

  return [
    { key: 'title', data: [{ kind: 'title' }] },
    { key: 'content', data: flatItems.length > 0 ? flatItems : [{ kind: 'empty' } as EmptyItem] },
  ];
}

const EVENT_ICON: Record<HistoryEventType, React.ComponentProps<typeof Icon>['name']> = {
  account_created: 'finger-print',
  proof_generated: 'document-lock-outline',
  migration_executed: 'swap-horizontal',
};

const EVENT_TITLE: Record<HistoryEventType, string> = {
  account_created: 'PQ Account Created',
  proof_generated: 'Proof Generated',
  migration_executed: 'Migration Executed',
};

const HEADER_TITLE_THRESHOLD = 64;

function truncate(value: string, head = 8, tail = 6): string {
  if (value.length <= head + tail + 3) return value;
  return value.slice(0, head) + '...' + value.slice(-tail);
}

export default function HistoryScreen() {
  const { events } = useHistory();
  const { proofs } = useProofs();
  const insets = useSafeAreaInsets();
  const [filter, setFilter] = useState<HistoryFilter>('all');
  const [headerTitleShown, setHeaderTitleShown] = useState(false);
  const headerTitleShownRef = useRef(false);

  const proofMap = useMemo(
    () => new Map<string, StoredProof>(proofs.map(p => [p.id, p])),
    [proofs],
  );

  const filtered = useMemo(
    () => (filter === 'all' ? events : events.filter(e => e.type === filter)),
    [events, filter],
  );

  const sections = useMemo(() => buildSections(filtered), [filtered]);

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
            <Text style={styles.pageTitle}>History</Text>
            <Text style={styles.pageSubtitle}>Cryptographic event logs and audit trails.</Text>
          </View>
        );
      }
      if (item.kind === 'empty') {
        return <EmptyHistory filter={filter} />;
      }
      if (item.kind === 'date-header') {
        return (
          <View style={styles.sectionHeader}>
            <Text style={styles.sectionTitle}>{item.label}</Text>
            <View style={styles.sectionDivider} />
          </View>
        );
      }
      const eventItem = item as EventItem;
      return (
        <EventRow
          event={eventItem}
          proofMap={proofMap}
          onPress={() => router.push(`/history/${eventItem.id}`)}
        />
      );
    },
    [proofMap, filter],
  );

  const keyExtractor = useCallback((item: SectionItem) => {
    if (item.kind === 'title') return 'title';
    if (item.kind === 'empty') return 'empty';
    if (item.kind === 'date-header') return `date:${item.label}`;
    return item.id;
  }, []);

  return (
    <>
      <Stack.Screen options={{ headerTitle: headerTitleShown ? 'HISTORY' : '' }} />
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
    </>
  );
}

interface EventRowProps {
  event: HistoryEvent;
  proofMap: Map<string, StoredProof>;
  onPress: () => void;
}

function EventRow({ event, proofMap, onPress }: EventRowProps) {
  const time = new Date(event.timestamp).toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });

  const proof =
    event.type === 'proof_generated' || event.type === 'migration_executed'
      ? proofMap.get(event.proofId)
      : undefined;

  return (
    <Pressable
      style={({ pressed }) => [pressed && styles.rowPressed]}
      onPress={onPress}
      accessibilityRole="button"
    >
      <Card style={styles.eventRow}>
        <View style={styles.eventIconWrap}>
          <Icon name={EVENT_ICON[event.type]} size={18} color={styles.eventIconColor.color} />
        </View>
        <View style={styles.eventContent}>
          <View style={styles.titleRow}>
            <Text style={styles.eventTitle}>{EVENT_TITLE[event.type]}</Text>
            <Text style={styles.eventTime}>{time}</Text>
          </View>
          {event.type === 'account_created' && (
            <>
              <DataRow label="PUB. KEY:" value={truncate(event.publicKey)} isPrimary />
              <DataRow label="CHAIN:" value={event.chain.toUpperCase()} isPrimary />
            </>
          )}
          {(event.type === 'proof_generated' || event.type === 'migration_executed') && (
            <>
              <DataRow
                label="SOURCE:"
                value={proof ? truncate(proof.legacyAddress) : '—'}
                isPrimary={false}
              />
              <DataRow
                label="TARGET:"
                value={proof ? truncate(proof.pqPublicKey) : '—'}
                isPrimary
              />
            </>
          )}
        </View>
        <Icon name="chevron-forward" size={16} color={styles.chevronColor.color} />
      </Card>
    </Pressable>
  );
}

function DataRow({
  label,
  value,
  isPrimary,
}: {
  label: string;
  value: string;
  isPrimary: boolean;
}) {
  return (
    <View style={styles.dataRow}>
      <Text style={styles.dataLabel}>{label}</Text>
      <Text style={[styles.dataValue, isPrimary && styles.dataValuePrimary]}>{value}</Text>
    </View>
  );
}

function EmptyHistory({ filter }: { filter: HistoryFilter }) {
  const { height } = useWindowDimensions();
  return (
    <View style={[styles.emptyContainer, { minHeight: height * 0.45 }]}>
      <Icon name="time-outline" size={48} color={styles.emptyIconColor.color} />
      <Text style={styles.emptyTitle}>
        {filter === 'all' ? 'NO HISTORY' : `NO ${filter.replace('_', ' ').toUpperCase()} EVENTS`}
      </Text>
      <Text style={styles.emptyBody}>Events will appear here as you use the app.</Text>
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
    gap: theme.spacing.xs,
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
  sectionHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
    marginTop: theme.spacing.md,
    marginBottom: theme.spacing.sm,
  },
  sectionTitle: {
    ...theme.fonts.label,
    color: theme.colors.primary,
  },
  sectionDivider: {
    flex: 1,
    height: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.border,
  },
  eventRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
    marginBottom: theme.spacing.sm,
  },
  rowPressed: { opacity: 0.75 },
  eventIconWrap: {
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
  eventIconColor: { color: theme.colors.textSecondary },
  eventContent: {
    flex: 1,
    gap: 4,
  },
  titleRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  eventTitle: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
    fontSize: 15,
  },
  eventTime: {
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
    color: theme.colors.textSecondary,
  },
  dataValuePrimary: { color: theme.colors.primary },
  chevronColor: { color: theme.colors.textSecondary },
  emptyContainer: {
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.md,
    paddingHorizontal: theme.spacing.xl,
  },
  emptyIconColor: { color: theme.colors.textSecondary },
  emptyTitle: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  emptyBody: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
}));
