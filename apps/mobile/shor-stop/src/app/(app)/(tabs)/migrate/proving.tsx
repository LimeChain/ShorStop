import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import {
  plonky3ProveBip39ToSolana,
  plonky3VerifyBip39ToSolana,
} from 'mopro-ffi';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ActivityIndicator, Pressable, ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import { Icon } from '@/components/ui/icon';
import { PIN_LENGTH } from '@/constants/pin';
import {
  isPqAccount,
  useAccounts,
  type LegacyAccount,
  type PqAccount,
} from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import { useMigration } from '@/context/migration-context';
import { useMopro } from '@/context/mopro-context';
import { useProofs } from '@/context/proofs-context';
import { chainToSourceAlgorithm } from '@/constants/types';
import { parseSolanaDerivationIndex } from '@/security/derivation-solana';
import { SecureString } from '@/security/secure-string';
import { InvalidPinError, unlockMekWithPinString } from '@/security/unlock-mek';
import { hasStoredMnemonic, loadMnemonic } from '@/security/wallet-vault';

// PBKDF2 round count baked into the BIP-39 spec. Smaller values produce
// proofs over an *identical* constraint shape (same AIRs, same lookups)
// but with shorter PBKDF2 / SHA-512 trace heights, so they're great for
// smoke runs. Production must use 2048 to bind to a real BIP-39 seed.
const BIP39_PBKDF2_ITERATIONS = 2048;

// Both 32 because that's what `plonky3_prove_bip39_to_solana` accepts —
// PQ destination addresses and Solana blockhashes are both 32 bytes.
const ADDRESS_BYTES = 32;

// Phase enumeration for the prove flow. Each step's label is what the
// user sees in the stepper; `id` is stable across runs for telemetry.
// Per Requirements §4.1, progress is reported as a phase counter, not
// a continuous fraction. There's no Plonky3 hook for inner-prover
// progress, so the "generate-proof" step parks for ~25 s on a real
// run — that's load-bearing behaviour, not a stall.
interface ProveStep {
  id: string;
  label: string;
}
const PROVE_STEPS: ProveStep[] = [
  { id: 'load-mnemonic', label: 'Loading mnemonic' },
  { id: 'generate-proof', label: 'Generating proof' },
  { id: 'verify-proof', label: 'Verifying proof' },
  { id: 'record', label: 'Recording' },
];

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

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

type Phase =
  | { kind: 'unlocking'; pin: string; error?: string; busy: boolean }
  | { kind: 'proving' }
  | { kind: 'error'; message: string };

export default function ProvingScreen() {
  const insets = useSafeAreaInsets();
  const {
    setProof,
    selectedLegacyAccountId,
    selectedPqAccountId,
  } = useMigration();
  const { addProof } = useProofs();
  const { addEvent } = useHistory();
  const { accounts } = useAccounts();
  const { ready: moproReady, error: moproError } = useMopro();

  const [phase, setPhase] = useState<Phase>({ kind: 'unlocking', pin: '', busy: false });
  // Position in PROVE_STEPS; only meaningful while phase.kind === 'proving'.
  const [stepIndex, setStepIndex] = useState(0);
  // The mnemonic SecureString lives in a ref so the prove call's
  // borrow doesn't churn React state. Cleared on success, cancel, error,
  // and unmount.
  const mnemonicRef = useRef<SecureString | null>(null);
  const cancelled = useRef(false);
  const startedRef = useRef(false);
  // Render-time refs so the long-lived prove effect doesn't have to
  // depend on (and re-fire for) every accounts / selection / mopro
  // state change. The effect gates on phase substates only.
  const accountsRef = useRef(accounts);
  accountsRef.current = accounts;
  const selectedLegacyIdRef = useRef(selectedLegacyAccountId);
  selectedLegacyIdRef.current = selectedLegacyAccountId;
  const selectedPqIdRef = useRef(selectedPqAccountId);
  selectedPqIdRef.current = selectedPqAccountId;
  const moproReadyRef = useRef(moproReady);
  moproReadyRef.current = moproReady;
  const moproErrorRef = useRef(moproError);
  moproErrorRef.current = moproError;

  const onPinChange = useCallback((next: string) => {
    setPhase(p =>
      p.kind === 'unlocking' && !p.busy ? { ...p, pin: next, error: undefined } : p,
    );
  }, []);

  const handleCancel = useCallback(() => {
    cancelled.current = true;
    mnemonicRef.current?.clear();
    mnemonicRef.current = null;
    router.back();
  }, []);

  // Zero any mnemonic still in memory on unmount.
  useEffect(() => {
    return () => {
      cancelled.current = true;
      mnemonicRef.current?.clear();
      mnemonicRef.current = null;
    };
  }, []);

  // PIN → MEK → mnemonic → prove → verify → record. One async block
  // drives the entire post-PIN flow; each phase boundary advances the
  // stepper before the corresponding work starts.
  const phaseKind = phase.kind;
  const phasePin = phase.kind === 'unlocking' ? phase.pin : '';
  const phaseBusy = phase.kind === 'unlocking' ? phase.busy : false;
  useEffect(() => {
    if (phaseKind !== 'unlocking' || phasePin.length !== PIN_LENGTH || phaseBusy) {
      return;
    }
    if (startedRef.current) return;
    startedRef.current = true;
    setPhase(p => (p.kind === 'unlocking' ? { ...p, busy: true } : p));

    (async () => {
      const pinForUnlock = phasePin;
      try {
        if (!(await hasStoredMnemonic())) {
          setPhase({
            kind: 'error',
            message: 'No stored mnemonic — import legacy accounts first.',
          });
          return;
        }

        // Switch the screen to the stepper view immediately so step 1
        // (Loading mnemonic) is visible while PBKDF2 + AES-GCM run.
        setStepIndex(0);
        setPhase({ kind: 'proving' });

        let mek;
        try {
          mek = await unlockMekWithPinString(pinForUnlock);
        } catch (err) {
          if (err instanceof InvalidPinError) {
            startedRef.current = false;
            setPhase({ kind: 'unlocking', pin: '', error: 'Incorrect PIN.', busy: false });
            return;
          }
          throw err;
        }
        if (cancelled.current) {
          mek.clear();
          return;
        }
        try {
          const mnemonic = await loadMnemonic(mek);
          if (!mnemonic) {
            setPhase({ kind: 'error', message: 'Stored mnemonic could not be loaded.' });
            return;
          }
          mnemonicRef.current = mnemonic;
        } finally {
          mek.clear();
        }
        if (cancelled.current) return;

        // Resolve inputs from the selections set on the migrate screen.
        // Mirror that screen's fallback: when the user never explicitly
        // picked one, the first account of the kind is the default.
        const currentAccounts = accountsRef.current;
        const currentLegacyId = selectedLegacyIdRef.current;
        const currentPqId = selectedPqIdRef.current;
        const legacyAccount =
          currentAccounts.find(
            (a): a is LegacyAccount => !isPqAccount(a) && a.id === currentLegacyId,
          ) ?? currentAccounts.find((a): a is LegacyAccount => !isPqAccount(a));
        if (!legacyAccount) {
          setPhase({ kind: 'error', message: 'No source legacy account selected.' });
          return;
        }
        const accountIndex = parseSolanaDerivationIndex(legacyAccount.derivationPath);
        if (accountIndex === null) {
          setPhase({
            kind: 'error',
            message: `Source account derivation path is not a recognised Solana path: ${legacyAccount.derivationPath}`,
          });
          return;
        }
        const changeIndex = 0;

        const pqAccount =
          currentAccounts.find(
            (a): a is PqAccount => isPqAccount(a) && a.id === currentPqId,
          ) ?? currentAccounts.find((a): a is PqAccount => isPqAccount(a));
        if (!pqAccount) {
          setPhase({ kind: 'error', message: 'No PQ destination account selected.' });
          return;
        }

        // Wait for Mopro runtime. Quick poll because the only signal
        // we have is the context flag; in practice this is already
        // true by the time we reach here.
        while (!moproReadyRef.current) {
          if (moproErrorRef.current) {
            throw new Error(`Mopro init failed: ${moproErrorRef.current.message}`);
          }
          await new Promise(resolve => setTimeout(resolve, 50));
          if (cancelled.current) return;
        }

        // Step 2/4: Generating proof.
        setStepIndex(1);
        const mnemonicBytes = mnemonicRef.current!.borrowBytes(b => b);
        if (mnemonicBytes.byteLength > 128) {
          setPhase({
            kind: 'error',
            message: `Mnemonic is ${mnemonicBytes.byteLength}B (v1 max = 128B). 24-word phrases need the long-key path.`,
          });
          return;
        }
        const pqDest = await deriveDemoPqDestination(pqAccount.publicKey);
        // The proof binds a recent blockhash. We don't have a Solana
        // RPC wired yet, so the demo fills it with cryptographically
        // random bytes — the on-chain settlement step is what will
        // eventually need a real `getLatestBlockhash` result.
        const blockhash = await Crypto.getRandomBytesAsync(ADDRESS_BYTES);
        const proveResult = await plonky3ProveBip39ToSolana(
          uint8ToArrayBuffer(mnemonicBytes),
          uint8ToArrayBuffer(pqDest),
          uint8ToArrayBuffer(blockhash),
          accountIndex,
          changeIndex,
          BIP39_PBKDF2_ITERATIONS,
        );
        if (cancelled.current) return;

        // Step 3/4: Verifying proof.
        setStepIndex(2);
        const verification = await plonky3VerifyBip39ToSolana(proveResult.proof);
        if (cancelled.current) return;

        const provenAddress = new Uint8Array(verification.solanaAddress);
        // Defence-in-depth: the verifier already enforces both bindings
        // via the AIR public values, but cross-check here too so a
        // future native-binding regression doesn't ship a "verified"
        // proof whose committed values don't match what we requested.
        const verifiedPqDest = new Uint8Array(verification.pqDestinationAddress);
        const verifiedBlockhash = new Uint8Array(verification.recentBlockhash);
        if (!bytesEqual(verifiedPqDest, pqDest)) {
          throw new Error(
            'Verifier returned a different PQ destination than the prover committed to.',
          );
        }
        if (!bytesEqual(verifiedBlockhash, blockhash)) {
          throw new Error(
            'Verifier returned a different blockhash than the prover committed to.',
          );
        }

        // Step 4/4: Recording.
        setStepIndex(3);
        const idBytes = await Crypto.getRandomBytesAsync(8);
        const id = bytesToHex(idBytes, 0, idBytes.length);
        const provenAddressHex =
          '0x' + bytesToHex(provenAddress, 0, provenAddress.length);
        const rootHash = shortHash(new Uint8Array(proveResult.proof));
        const algorithm = pqAccount.algorithm;
        const chain = pqAccount.chain;
        const sourceAlgorithm = chainToSourceAlgorithm(chain);

        addProof({
          id,
          rootHash,
          generatedAt: Date.now(),
          target: 'Solana Mainnet',
          feeEstimate: '0.000005 SOL',
          algorithm,
          chain,
          sourceAlgorithm,
          pqPublicKey: pqAccount.publicKey,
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

        if (cancelled.current) return;
        router.replace('/migrate/ready');
      } catch (err) {
        if (cancelled.current) return;
        const message = err instanceof Error ? err.message : String(err);
        setPhase({ kind: 'error', message });
      } finally {
        mnemonicRef.current?.clear();
        mnemonicRef.current = null;
      }
    })();
  }, [phaseKind, phasePin, phaseBusy, addProof, addEvent, setProof]);

  if (phase.kind === 'unlocking') {
    return (
      <Auth
        title="ENTER PIN"
        pin={phase.pin}
        onPinChange={onPinChange}
        pinLength={PIN_LENGTH}
        message={
          phase.error ? (
            <Text style={styles.error}>{phase.error}</Text>
          ) : (
            <Text style={styles.unlockHint}>
              Your PIN unlocks the master key. Your stored mnemonic is decrypted
              for the proof and zeroed when proving finishes.
            </Text>
          )
        }
      />
    );
  }

  return (
    <ScrollView
      style={styles.scroll}
      contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}
    >
      <Text style={styles.pageTitle}>Proving Execution</Text>

      <Text style={styles.subTitle}>
        Plonky3 · BIP-39 → Solana (c={BIP39_PBKDF2_ITERATIONS})
      </Text>

      <View style={styles.stepper}>
        {PROVE_STEPS.map((step, index) => {
          const status: 'done' | 'current' | 'pending' =
            phase.kind === 'error'
              ? index < stepIndex
                ? 'done'
                : index === stepIndex
                  ? 'current'
                  : 'pending'
              : index < stepIndex
                ? 'done'
                : index === stepIndex
                  ? 'current'
                  : 'pending';
          return (
            <StepperRow
              key={step.id}
              number={index + 1}
              total={PROVE_STEPS.length}
              label={step.label}
              status={status}
              isError={phase.kind === 'error' && index === stepIndex}
            />
          );
        })}
      </View>

      {phase.kind === 'error' && (
        <View style={styles.errorCard}>
          <Icon name="warning" size={16} color={styles.errorIconColor.color} />
          <Text style={styles.errorMessage}>{phase.message}</Text>
        </View>
      )}

      <Pressable
        style={styles.cancelButton}
        onPress={handleCancel}
        accessibilityRole="button"
      >
        <Icon
          name={phase.kind === 'error' ? 'arrow-back' : 'close-circle'}
          size={18}
          color={styles.cancelIconColor.color}
        />
        <Text style={styles.cancelText}>
          {phase.kind === 'error' ? 'BACK' : 'CANCEL PROVING'}
        </Text>
      </Pressable>
    </ScrollView>
  );
}

interface StepperRowProps {
  number: number;
  total: number;
  label: string;
  status: 'done' | 'current' | 'pending';
  isError: boolean;
}

function StepperRow({ number, total, label, status, isError }: StepperRowProps) {
  stepperRowStyles.useVariants({ status: isError ? 'error' : status });
  return (
    <View style={stepperRowStyles.row}>
      <View style={stepperRowStyles.indicator}>
        {status === 'done' ? (
          <Icon name="checkmark" size={14} color={stepperRowStyles.indicatorIconDone.color} />
        ) : status === 'current' && !isError ? (
          <ActivityIndicator size="small" color={stepperRowStyles.indicatorIconDone.color} />
        ) : isError ? (
          <Icon name="warning" size={14} color={stepperRowStyles.indicatorIconError.color} />
        ) : (
          <Text style={stepperRowStyles.indicatorNumber}>{number}</Text>
        )}
      </View>
      <View style={stepperRowStyles.body}>
        <Text style={stepperRowStyles.counter}>STEP {number} / {total}</Text>
        <Text style={stepperRowStyles.label}>{label}</Text>
      </View>
    </View>
  );
}

const stepperRowStyles = StyleSheet.create(theme => ({
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
    paddingVertical: theme.spacing.sm,
  },
  indicator: {
    width: 32,
    height: 32,
    borderRadius: 16,
    alignItems: 'center',
    justifyContent: 'center',
    borderWidth: StyleSheet.hairlineWidth,
    variants: {
      status: {
        done: {
          backgroundColor: theme.colors.primaryGlowSoft,
          borderColor: theme.colors.primary,
        },
        current: {
          backgroundColor: theme.colors.backgroundElevated,
          borderColor: theme.colors.primary,
        },
        pending: {
          backgroundColor: theme.colors.glassFill,
          borderColor: theme.colors.glassBorder,
        },
        error: {
          backgroundColor: theme.colors.backgroundElevated,
          borderColor: theme.colors.error,
        },
      },
    },
  },
  indicatorNumber: {
    ...theme.fonts.label,
    fontSize: 12,
    color: theme.colors.textSecondary,
  },
  indicatorIconDone: { color: theme.colors.primary },
  indicatorIconError: { color: theme.colors.error },
  body: {
    flex: 1,
    gap: 2,
  },
  counter: {
    ...theme.fonts.label,
    fontSize: 10,
    variants: {
      status: {
        done: { color: theme.colors.primary },
        current: { color: theme.colors.primary },
        pending: { color: theme.colors.textSecondary },
        error: { color: theme.colors.error },
      },
    },
  },
  label: {
    ...theme.fonts.body,
    variants: {
      status: {
        done: { color: theme.colors.text },
        current: { color: theme.colors.text, fontWeight: '600' },
        pending: { color: theme.colors.textSecondary },
        error: { color: theme.colors.error, fontWeight: '600' },
      },
    },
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
  },
  pageTitle: {
    ...theme.fonts.display,
    fontSize: 28,
    color: theme.colors.text,
  },
  subTitle: {
    ...theme.fonts.mono,
    fontSize: 12,
    color: theme.colors.textSecondary,
    marginTop: -theme.spacing.sm,
  },
  stepper: {
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    paddingHorizontal: theme.spacing.md,
    paddingVertical: theme.spacing.sm,
  },
  errorCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.sm,
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.md,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.error,
    padding: theme.spacing.md,
  },
  errorIconColor: { color: theme.colors.error },
  errorMessage: {
    flex: 1,
    ...theme.fonts.bodySmall,
    color: theme.colors.error,
  },
  cancelButton: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.sm,
    paddingVertical: theme.spacing.sm,
  },
  cancelIconColor: { color: theme.colors.textSecondary },
  cancelText: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  error: {
    fontSize: 13,
    color: theme.colors.error,
    textAlign: 'center',
  },
  unlockHint: {
    ...theme.fonts.bodySmall,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
}));
