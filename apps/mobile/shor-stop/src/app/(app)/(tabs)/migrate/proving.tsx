import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import {
  plonky3ProveBip39ToSolana,
  plonky3VerifyBip39ToSolana,
} from 'mopro-ffi';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { cancelAnimation, Easing, useSharedValue, withTiming } from 'react-native-reanimated';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { CircularProgress } from '@/components/ui/circular-progress';
import { Icon } from '@/components/ui/icon';
import { FORGE_LOG_SEQUENCE, type LogEntry } from '@/data/dummy';
import { isPqAccount, useAccounts } from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import { useMigration } from '@/context/migration-context';
import { useMopro } from '@/context/mopro-context';
import { useProofs } from '@/context/proofs-context';
import { chainToSourceAlgorithm } from '@/constants/types';

// PBKDF2 round count baked into the BIP-39 spec. Smaller values produce
// proofs over an *identical* constraint shape (same AIRs, same lookups)
// but with shorter PBKDF2 / SHA-512 trace heights, so they're great for
// smoke runs. Production must use 2048 to bind to a real BIP-39 seed.
const BIP39_PBKDF2_ITERATIONS = 2048;

// Reanimated target for the visual progress bar while the prover runs.
// Eases toward PROVE_HOLD_PROGRESS over PROVE_ANIM_DURATION_MS so the bar
// stays alive even on fast machines; the actual snap to 1.0 only happens
// once prove + verify resolve. We pick a long ramp because the real BIP-39
// → Solana prove takes seconds-to-tens-of-seconds depending on hardware.
const PROVE_ANIM_DURATION_MS = 30000;
const COMPLETE_ANIM_DURATION_MS = 350;
const CANCEL_DRAIN_MS = 600;
const PROVE_HOLD_PROGRESS = 0.95;

// Both 32 because that's what `plonky3_prove_bip39_to_solana` accepts —
// PQ destination addresses and Solana blockhashes are both 32 bytes.
const ADDRESS_BYTES = 32;

function bytesToHex(view: Uint8Array, offset: number, length: number): string {
  let out = '';
  for (let i = offset; i < offset + length; i++) {
    out += view[i].toString(16).padStart(2, '0');
  }
  return out;
}

function uint8ToArrayBuffer(view: Uint8Array): ArrayBuffer {
  // Slice into a fresh ArrayBuffer so the FFI never sees a view with
  // a non-zero byteOffset; uniffi's lowering reads byteLength from the
  // ArrayBuffer directly, not from the originating view.
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer;
}

function shortHash(view: Uint8Array): string {
  const head = bytesToHex(view, 0, Math.min(4, view.length));
  const tail = bytesToHex(view, Math.max(0, view.length - 4), Math.min(4, view.length));
  return `0x${head}...${tail}`;
}

// SHA-256 of the selected PQ pubkey string, truncated to 32 bytes. Until
// the destination identity carries a real 32-byte representation, this
// gives the proof something stable to commit to per-account. Hash is
// length-preserving, so the same selected account always yields the
// same `pq_destination_address` committed in the proof.
async function deriveDemoPqDestination(publicKey: string): Promise<Uint8Array> {
  const digestHex = await Crypto.digestStringAsync(
    Crypto.CryptoDigestAlgorithm.SHA256,
    publicKey,
    { encoding: Crypto.CryptoEncoding.HEX },
  );
  const out = new Uint8Array(ADDRESS_BYTES);
  for (let i = 0; i < ADDRESS_BYTES; i++) {
    out[i] = parseInt(digestHex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

type Phase =
  | { kind: 'proving' }
  | { kind: 'cancelling' }
  | { kind: 'error'; message: string };

export default function ProvingScreen() {
  const insets = useSafeAreaInsets();
  const { seedPhrase, setProof, selectedAccountKey } = useMigration();
  const { addProof } = useProofs();
  const { addEvent } = useHistory();
  const { accounts } = useAccounts();
  const { ready: moproReady, error: moproError } = useMopro();

  const progress = useSharedValue(0);
  const [displayPct, setDisplayPct] = useState(0);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [phase, setPhase] = useState<Phase>({ kind: 'proving' });
  const logIndexRef = useRef(0);
  const cancelled = useRef(false);
  const startedRef = useRef(false);

  const handleCompleteImpl = useCallback(
    async (
      proofBytes: ArrayBuffer,
      elapsedMs: number,
      solanaAddress: Uint8Array,
    ) => {
      if (cancelled.current) return;

      const idBytes = await Crypto.getRandomBytesAsync(8);
      const id = bytesToHex(idBytes, 0, idBytes.length);

      // The Solana address proven by the chain is the canonical 32-byte
      // Ed25519 pubkey for m/44'/501'/0'/0'. We display it as hex in the
      // UI (base58 would need an extra dep — fine to add later if the
      // copy-to-wallet flow needs it).
      const provenAddressHex = '0x' + bytesToHex(solanaAddress, 0, solanaAddress.length);
      const rootHash = shortHash(new Uint8Array(proofBytes));

      // Migration destinations are PQ accounts by construction (see
      // migrate/index.tsx's AccountSelector filter). Narrow here so the
      // proof event records the algorithm with type 'ml-dsa'.
      const pqAccounts = accounts.filter(isPqAccount);
      const activeAccount =
        pqAccounts.find(a => a.publicKey === selectedAccountKey) ?? pqAccounts[0];
      const algorithm = activeAccount?.algorithm ?? 'ml-dsa';
      const chain = activeAccount?.chain ?? 'solana';
      const sourceAlgorithm = chainToSourceAlgorithm(chain);
      const pqPublicKey = activeAccount?.publicKey ?? 'pqpub1unknown';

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
        legacyAddress: provenAddressHex,
        status: 'ready',
      });

      addEvent({
        id: Crypto.randomUUID(),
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

      setLogs(prev => [
        ...prev,
        {
          timestamp: '✓',
          message: `Plonky3 BIP-39 → Solana OK · ${elapsedMs} ms · ${proofBytes.byteLength}B`,
          level: 'success',
        },
      ]);

      router.replace('/migrate/ready');
    },
    [accounts, selectedAccountKey, addProof, addEvent, setProof],
  );

  // Stash the latest impl in a ref so the prove effect mounts exactly
  // once. Without this, a parent context re-render mid-prove would tear
  // the effect down, set `aborted = true`, and the restarted effect would
  // short-circuit on `startedRef` — silently swallowing the in-flight proof.
  const handleCompleteRef = useRef(handleCompleteImpl);
  useEffect(() => {
    handleCompleteRef.current = handleCompleteImpl;
  }, [handleCompleteImpl]);

  const handleCancel = useCallback(() => {
    if (phase.kind === 'cancelling') return;
    if (phase.kind === 'error') {
      cancelled.current = true;
      router.back();
      return;
    }
    setPhase({ kind: 'cancelling' });
    cancelled.current = true;
    cancelAnimation(progress);
    setTimeout(() => router.back(), CANCEL_DRAIN_MS);
  }, [phase, progress]);

  useEffect(() => {
    if (!moproReady) {
      if (moproError) {
        setPhase({ kind: 'error', message: `Mopro init failed: ${moproError.message}` });
      }
      return;
    }
    if (startedRef.current) return;
    startedRef.current = true;

    const mnemonicText = seedPhrase.trim();
    if (mnemonicText.length === 0) {
      setPhase({
        kind: 'error',
        message: 'No mnemonic provided — return to Migrate and enter the seed phrase.',
      });
      return;
    }
    const mnemonicBytes = new TextEncoder().encode(mnemonicText);
    if (mnemonicBytes.byteLength > 128) {
      setPhase({
        kind: 'error',
        message: `Mnemonic is ${mnemonicBytes.byteLength}B (v1 max = 128B). 24-word phrases need the long-key path.`,
      });
      return;
    }

    const activeAccount =
      accounts.find(a => a.publicKey === selectedAccountKey) ?? accounts[0];
    const pqPublicKey = activeAccount?.publicKey ?? null;
    if (!pqPublicKey) {
      setPhase({
        kind: 'error',
        message: 'No PQ destination account selected.',
      });
      return;
    }

    progress.value = withTiming(PROVE_HOLD_PROGRESS, {
      duration: PROVE_ANIM_DURATION_MS,
      easing: Easing.out(Easing.cubic),
    });

    const interval = setInterval(() => {
      const pct = Math.round(progress.value * 100);
      setDisplayPct(pct);
      const targetCount = Math.floor((pct / 100) * FORGE_LOG_SEQUENCE.length);
      if (logIndexRef.current < targetCount) {
        const newEntries = FORGE_LOG_SEQUENCE.slice(logIndexRef.current, targetCount);
        setLogs(prev => [...prev, ...newEntries]);
        logIndexRef.current = targetCount;
      }
    }, 200);

    let aborted = false;
    (async () => {
      try {
        const pqDest = await deriveDemoPqDestination(pqPublicKey);
        // The proof binds a recent blockhash. We don't have a Solana RPC
        // wired yet, so the demo fills it with cryptographically random
        // bytes — the on-chain settlement step is what will eventually
        // need a real `getLatestBlockhash` result.
        const blockhash = await Crypto.getRandomBytesAsync(ADDRESS_BYTES);

        const proveResult = await plonky3ProveBip39ToSolana(
          uint8ToArrayBuffer(mnemonicBytes),
          uint8ToArrayBuffer(pqDest),
          uint8ToArrayBuffer(blockhash),
          BIP39_PBKDF2_ITERATIONS,
        );
        if (aborted) return;

        const verification = await plonky3VerifyBip39ToSolana(proveResult.proof);
        if (aborted) return;

        const provenAddress = new Uint8Array(verification.solanaAddress);
        // Defence-in-depth: the verifier already enforces both bindings
        // via the AIR public values, but cross-check here too so a
        // future native-binding regression doesn't ship a "verified"
        // proof whose committed values don't match what we requested.
        const verifiedPqDest = new Uint8Array(verification.pqDestinationAddress);
        const verifiedBlockhash = new Uint8Array(verification.recentBlockhash);
        if (!bytesEqual(verifiedPqDest, pqDest)) {
          throw new Error('Verifier returned a different PQ destination than the prover committed to.');
        }
        if (!bytesEqual(verifiedBlockhash, blockhash)) {
          throw new Error('Verifier returned a different blockhash than the prover committed to.');
        }

        const elapsedMs = Number(proveResult.elapsedMs);
        cancelAnimation(progress);
        progress.value = withTiming(1, {
          duration: COMPLETE_ANIM_DURATION_MS,
          easing: Easing.out(Easing.cubic),
        });
        setTimeout(() => {
          handleCompleteRef.current(proveResult.proof, elapsedMs, provenAddress);
        }, COMPLETE_ANIM_DURATION_MS);
      } catch (e: unknown) {
        if (aborted) return;
        const message = e instanceof Error ? e.message : String(e);
        cancelAnimation(progress);
        setPhase({ kind: 'error', message });
      }
    })();

    return () => {
      aborted = true;
      clearInterval(interval);
      cancelAnimation(progress);
    };
  }, [moproReady, moproError, progress, seedPhrase, selectedAccountKey, accounts]);

  const statusLine =
    phase.kind === 'error'
      ? 'Prover error'
      : !moproReady
        ? 'Initializing Mopro runtime…'
        : displayPct < 100
          ? 'Proving BIP-39 → Solana chain'
          : 'Complete';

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
        <Text style={styles.progressLabel}>
          Plonky3 · BIP-39 → Solana (c={BIP39_PBKDF2_ITERATIONS})
        </Text>
        <View style={styles.statusRow}>
          <View style={[styles.statusDot, phase.kind === 'error' && styles.statusDotError]} />
          <Text style={styles.statusText}>{statusLine}</Text>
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
          {phase.kind === 'error' && (
            <LogLine
              entry={{ timestamp: '!', message: phase.message, level: 'error' }}
            />
          )}
        </View>
      </View>

      <Pressable
        style={[styles.cancelButton, phase.kind === 'cancelling' && styles.cancelButtonDimmed]}
        onPress={handleCancel}
        disabled={phase.kind === 'cancelling'}
        accessibilityRole="button"
      >
        <Icon
          name={phase.kind === 'cancelling' ? 'hourglass-outline' : 'close-circle'}
          size={18}
          color={styles.cancelIconColor.color}
        />
        <Text style={styles.cancelText}>
          {phase.kind === 'cancelling'
            ? 'CANCELLING…'
            : phase.kind === 'error'
              ? 'BACK'
              : 'CANCEL PROVING'}
        </Text>
      </Pressable>
    </ScrollView>
  );
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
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
    textAlign: 'center',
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
  statusDotError: {
    backgroundColor: theme.colors.error,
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
