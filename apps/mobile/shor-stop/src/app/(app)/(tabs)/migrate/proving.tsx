import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { cancelAnimation, Easing, runOnJS, useSharedValue, withTiming } from 'react-native-reanimated';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { CircularProgress } from '@/components/ui/circular-progress';
import { Icon } from '@/components/ui/icon';
import { FORGE_LOG_SEQUENCE, type LogEntry } from '@/data/dummy';
import { useAccounts } from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import { useMigration } from '@/context/migration-context';
import { useProofs } from '@/context/proofs-context';
import { chainToSourceAlgorithm } from '@/constants/types';

const PROVE_DURATION = 8000;
const CANCEL_DRAIN_MS = 600;

export default function ProvingScreen() {
  const insets = useSafeAreaInsets();
  const { setProof, selectedAccountKey } = useMigration();
  const { addProof } = useProofs();
  const { addEvent } = useHistory();
  const { accounts } = useAccounts();

  const progress = useSharedValue(0);
  const [displayPct, setDisplayPct] = useState(0);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [cancelling, setCancelling] = useState(false);
  const logIndexRef = useRef(0);
  const cancelled = useRef(false);

  const handleComplete = useCallback(async () => {
    if (cancelled.current) return;

    const idBytes = await Crypto.getRandomBytesAsync(8);
    const id = Array.from(idBytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');

    const hashBytes = await Crypto.getRandomBytesAsync(32);
    const rootHash =
      '0x' +
      Array.from(hashBytes.slice(0, 4))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('') +
      '...' +
      Array.from(hashBytes.slice(28))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');

    const activeAccount =
      accounts.find(a => a.publicKey === selectedAccountKey) ?? accounts[0];
    const algorithm = activeAccount?.algorithm ?? 'fn-dsa';
    const chain = activeAccount?.chain ?? 'solana';
    const sourceAlgorithm = chainToSourceAlgorithm(chain);
    const pqPublicKey = activeAccount?.publicKey ?? 'pqpub1unknown';
    const legacyAddress = '0x' + id + '...unknown';

    addProof({
      id,
      rootHash,
      generatedAt: Date.now(),
      target: 'Solana Mainnet',
      feeEstimate: '0.000005 SOL',
      algorithm,
      chain,
      sourceAlgorithm,
      pqPublicKey,
      legacyAddress,
      status: 'ready',
    });

    addEvent({
      id: id + '_evt',
      timestamp: Date.now(),
      type: 'proof_generated',
      proofId: id,
      rootHash,
      target: 'Solana Mainnet',
      algorithm,
      chain,
    });

    setProof({
      id,
      rootHash,
      generatedAt: Date.now(),
      target: 'Solana Mainnet',
      feeEstimate: '0.000005 SOL',
    });

    router.replace('/migrate/ready');
  }, [accounts, selectedAccountKey, addProof, addEvent, setProof]);

  const handleCancel = useCallback(() => {
    if (cancelling) return;
    setCancelling(true);
    cancelled.current = true;
    cancelAnimation(progress);
    setTimeout(() => router.back(), CANCEL_DRAIN_MS);
  }, [cancelling, progress]);

  useEffect(() => {
    progress.value = withTiming(1, { duration: PROVE_DURATION, easing: Easing.linear }, finished => {
      if (finished) runOnJS(handleComplete)();
    });

    const interval = setInterval(() => {
      const pct = Math.round(progress.value * 100);
      runOnJS(setDisplayPct)(pct);

      const targetCount = Math.floor((pct / 100) * FORGE_LOG_SEQUENCE.length);
      if (logIndexRef.current < targetCount) {
        const newEntries = FORGE_LOG_SEQUENCE.slice(logIndexRef.current, targetCount);
        runOnJS(setLogs)((prev: LogEntry[]) => [...prev, ...newEntries]);
        logIndexRef.current = targetCount;
      }
    }, 200);

    return () => {
      clearInterval(interval);
      cancelAnimation(progress);
    };
  }, []);

  return (
    <ScrollView
      style={styles.scroll}
      contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}
    >
      <Text style={styles.eyebrow}>THE FORGE</Text>
      <Text style={styles.pageTitle}>Proving Execution</Text>

      <View style={styles.progressCard}>
        <CircularProgress
          progress={progress}
          displayText={`${displayPct}%`}
          size={180}
          strokeWidth={10}
        />
        <Text style={styles.progressLabel}>Cryptographic Proof</Text>
        <View style={styles.statusRow}>
          <View style={styles.statusDot} />
          <Text style={styles.statusText}>
            {displayPct < 100 ? 'Computing Node Alpha' : 'Complete'}
          </Text>
        </View>
      </View>

      <View style={styles.logCard}>
        <View style={styles.logHeader}>
          <Icon name="terminal" size={14} color={styles.logHeaderIconColor.color} />
          <Text style={styles.logHeaderText}>REAL-TIME SYSTEM LOG</Text>
          <View style={styles.logDots}>
            <View style={[styles.logDot, styles.logDotGray]} />
            <View style={[styles.logDot, styles.logDotGray]} />
            <View style={[styles.logDot, styles.logDotYellow]} />
          </View>
        </View>
        <View style={styles.logContent}>
          {logs.map((entry, i) => (
            <LogLine key={i} entry={entry} />
          ))}
        </View>
      </View>

      <Pressable
        style={[styles.cancelButton, cancelling && styles.cancelButtonDimmed]}
        onPress={handleCancel}
        disabled={cancelling}
        accessibilityRole="button"
      >
        <Icon
          name={cancelling ? 'hourglass-outline' : 'close-circle'}
          size={18}
          color={styles.cancelIconColor.color}
        />
        <Text style={styles.cancelText}>{cancelling ? 'CANCELLING…' : 'CANCEL PROVING'}</Text>
      </Pressable>
    </ScrollView>
  );
}

function LogLine({ entry }: { entry: LogEntry }) {
  logLineStyles.useVariants({ level: entry.level });
  return (
    <Text style={logLineStyles.text}>
      <Text style={logLineStyles.timestamp}>[{entry.timestamp}] </Text>
      {entry.message}
    </Text>
  );
}

const logLineStyles = StyleSheet.create(theme => ({
  text: {
    ...theme.fonts.mono,
    fontSize: 12,
    variants: {
      level: {
        info: { color: theme.colors.textSecondary },
        success: { color: theme.colors.text },
        warning: { color: theme.colors.error },
        error: { color: theme.colors.error },
      },
    },
  },
  timestamp: {
    color: theme.colors.textSecondary,
    fontSize: 12,
  },
}));

const styles = StyleSheet.create(theme => ({
  scroll: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
  content: {
    padding: theme.spacing.md,
    gap: theme.spacing.lg,
    alignItems: 'center',
  },
  eyebrow: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
    alignSelf: 'center',
  },
  pageTitle: {
    ...theme.fonts.display,
    fontSize: 28,
    color: theme.colors.text,
    marginTop: -theme.spacing.sm,
  },
  progressCard: {
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    padding: theme.spacing.lg,
    alignItems: 'center',
    gap: theme.spacing.md,
    width: '100%',
  },
  progressLabel: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  statusRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
  },
  statusDot: {
    width: 8,
    height: 8,
    borderRadius: 4,
    backgroundColor: theme.colors.primary,
  },
  statusText: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
  },
  logCard: {
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    overflow: 'hidden',
    width: '100%',
  },
  logHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
    padding: theme.spacing.sm,
    borderBottomWidth: StyleSheet.hairlineWidth,
    borderBottomColor: theme.colors.border,
  },
  logHeaderIconColor: { color: theme.colors.textSecondary },
  logHeaderText: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
    flex: 1,
  },
  logDots: { flexDirection: 'row', gap: 4 },
  logDot: { width: 8, height: 8, borderRadius: 4 },
  logDotGray: { backgroundColor: theme.colors.textSecondary },
  logDotYellow: { backgroundColor: theme.colors.primary },
  logContent: {
    padding: theme.spacing.sm,
    gap: 4,
    minHeight: 160,
    backgroundColor: theme.colors.backgroundInput,
  },
  cancelButton: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
    paddingVertical: theme.spacing.md,
    paddingHorizontal: theme.spacing.lg,
    borderRadius: theme.radius.lg,
    borderWidth: 1,
    borderColor: theme.colors.border,
    backgroundColor: theme.colors.backgroundElevated,
  },
  cancelButtonDimmed: {
    opacity: 0.5,
  },
  cancelIconColor: { color: theme.colors.textSecondary },
  cancelText: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
}));
