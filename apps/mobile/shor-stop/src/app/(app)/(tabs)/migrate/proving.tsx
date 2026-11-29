import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import {
  plonky3ProveBip39ToSolana,
  plonky3VerifyBip39ToSolana,
} from 'mopro-ffi';
import { useEffect, useRef, useState } from 'react';
import { ActivityIndicator, Pressable, ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { Icon } from '@/components/ui/icon';
import {
  isPqAccount,
  useAccounts,
  type LegacyAccount,
  type PqAccount,
} from '@/context/accounts-context';
import { useAuthGate } from '@/context/auth-gate';
import { useHistory } from '@/context/history-context';
import { useMigration } from '@/context/migration-context';
import { useMopro } from '@/context/mopro-context';
import { useProofs } from '@/context/proofs-context';
import { chainToSourceAlgorithm } from '@/constants/types';
import { parseSolanaDerivationIndex } from '@/security/derivation-solana';
import { assertVerifiedSolanaSource } from '@/security/proof-solana-source';
import { SecureString } from '@/security/secure-string';
import { hasStoredMnemonic, loadMnemonic } from '@/security/wallet-vault';

// PBKDF2 round count baked into the BIP-39 spec. Smaller values produce
// proofs over an *identical* constraint shape (same AIRs, same lookups)
// but with shorter PBKDF2 / SHA-512 trace heights, so they're great for
// smoke runs. Production must use 2048 to bind to a real BIP-39 seed.
const BIP39_PBKDF2_ITERATIONS = 2048;

// Both 32 because that's what `plonky3_prove_bip39_to_solana` accepts —
// PQ destination addresses and Solana blockhashes are both 32 bytes.
const ADDRESS_BYTES = 32;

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
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer;
}

function shortHash(view: Uint8Array): string {
  const head = bytesToHex(view, 0, Math.min(4, view.length));
  const tail = bytesToHex(view, Math.max(0, view.length - 4), Math.min(4, view.length));
  return `0x${head}...${tail}`;
}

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

type Phase = 'authenticating' | 'proving' | 'error';

export default function ProvingScreen() {
  const insets = useSafeAreaInsets();
  const { setProof, selectedLegacyAccountId, selectedPqAccountId } = useMigration();
  const { addProof } = useProofs();
  const { addEvent } = useHistory();
  const { accounts } = useAccounts();
  const { ready: moproReady, error: moproError } = useMopro();
  const { requireAuth } = useAuthGate();

  const [phase, setPhase] = useState<Phase>('authenticating');
  const [stepIndex, setStepIndex] = useState(0);
  const [errorMsg, setErrorMsg] = useState('');
  const mnemonicRef = useRef<SecureString | null>(null);
  const cancelled = useRef(false);
  const startedRef = useRef(false);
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

  const handleCancel = () => {
    cancelled.current = true;
    mnemonicRef.current?.clear();
    mnemonicRef.current = null;
    router.back();
  };

  useEffect(() => {
    return () => {
      cancelled.current = true;
      mnemonicRef.current?.clear();
      mnemonicRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;

    (async () => {
      const authResult = await requireAuth({
        reason: 'Authenticate to generate proof',
        needsMek: true,
        cancellable: true,
      });
      if (!authResult.ok) {
        router.back();
        return;
      }
      const mek = authResult.mek;

      try {
        setPhase('proving');
        setStepIndex(0);

        if (!(await hasStoredMnemonic())) {
          setErrorMsg('No stored mnemonic — import legacy accounts first.');
          setPhase('error');
          return;
        }

        try {
          const mnemonic = await loadMnemonic(mek);
          if (!mnemonic) {
            setErrorMsg('Stored mnemonic could not be loaded.');
            setPhase('error');
            return;
          }
          mnemonicRef.current = mnemonic;
        } finally {
          mek.clear();
        }
        if (cancelled.current) return;

        const currentAccounts = accountsRef.current;
        const currentLegacyId = selectedLegacyIdRef.current;
        const currentPqId = selectedPqIdRef.current;
        const legacyAccount =
          currentAccounts.find(
            (a): a is LegacyAccount => !isPqAccount(a) && a.id === currentLegacyId,
          ) ?? currentAccounts.find((a): a is LegacyAccount => !isPqAccount(a));
        if (!legacyAccount) {
          setErrorMsg('No source legacy account selected.');
          setPhase('error');
          return;
        }
        const accountIndex = parseSolanaDerivationIndex(legacyAccount.derivationPath);
        if (accountIndex === null) {
          setErrorMsg(
            `Source account derivation path is not a recognised Solana path: ${legacyAccount.derivationPath}`,
          );
          setPhase('error');
          return;
        }
        const changeIndex = 0;

        const pqAccount =
          currentAccounts.find(
            (a): a is PqAccount => isPqAccount(a) && a.id === currentPqId,
          ) ?? currentAccounts.find((a): a is PqAccount => isPqAccount(a));
        if (!pqAccount) {
          setErrorMsg('No PQ destination account selected.');
          setPhase('error');
          return;
        }

        while (!moproReadyRef.current) {
          if (moproErrorRef.current) {
            throw new Error(`Mopro init failed: ${moproErrorRef.current.message}`);
          }
          await new Promise(resolve => setTimeout(resolve, 50));
          if (cancelled.current) return;
        }

        setStepIndex(1);
        const mnemonicBytes = mnemonicRef.current!.borrowBytes(b => b);
        if (mnemonicBytes.byteLength > 128) {
          setErrorMsg(
            `Mnemonic is ${mnemonicBytes.byteLength}B (v1 max = 128B). 24-word phrases need the long-key path.`,
          );
          setPhase('error');
          return;
        }
        const pqDest = await deriveDemoPqDestination(pqAccount.publicKey);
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

        setStepIndex(2);
        const verification = await plonky3VerifyBip39ToSolana(proveResult.proof);
        if (cancelled.current) return;

        const provenAddress = new Uint8Array(verification.solanaAddress);
        assertVerifiedSolanaSource(provenAddress, legacyAccount.publicKey);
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

        setStepIndex(3);
        const idBytes = await Crypto.getRandomBytesAsync(8);
        const id = bytesToHex(idBytes, 0, idBytes.length);
        const provenAddressHex = '0x' + bytesToHex(provenAddress, 0, provenAddress.length);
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
        setErrorMsg(err instanceof Error ? err.message : String(err));
        setPhase('error');
      } finally {
        mnemonicRef.current?.clear();
        mnemonicRef.current = null;
      }
    })();
  }, [requireAuth, addProof, addEvent, setProof]);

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
            phase === 'authenticating'
              ? 'pending'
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
              isError={phase === 'error' && index === stepIndex}
            />
          );
        })}
      </View>

      {phase === 'error' && (
        <View style={styles.errorCard}>
          <Icon name="warning" size={16} color={styles.errorIconColor.color} />
          <Text style={styles.errorMessage}>{errorMsg}</Text>
        </View>
      )}

      <Pressable
        style={styles.cancelButton}
        onPress={handleCancel}
        accessibilityRole="button"
      >
        <Icon
          name={phase === 'error' ? 'arrow-back' : 'close-circle'}
          size={18}
          color={styles.cancelIconColor.color}
        />
        <Text style={styles.cancelText}>
          {phase === 'error' ? 'BACK' : 'CANCEL PROVING'}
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
}));
