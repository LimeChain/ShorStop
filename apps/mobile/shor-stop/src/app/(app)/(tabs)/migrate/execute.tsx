import * as Crypto from 'expo-crypto';
import { router, useLocalSearchParams } from 'expo-router';
import { useCallback, useEffect, useState } from 'react';
import { Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import Button from '@/components/ui/button';
import { ExternalLink } from '@/components/external-link';
import { Icon } from '@/components/ui/icon';
import { PIN_LENGTH } from '@/constants/pin';
import { useHistory } from '@/context/history-context';
import { useMigration } from '@/context/migration-context';
import { useProofs } from '@/context/proofs-context';
import { authenticateBiometric, useBiometricCapability } from '@/hooks/use-biometrics';

type Phase = 'auth' | 'pin' | 'submitting' | 'success' | 'error';

const SOLANA_EXPLORER = 'https://explorer.solana.com/tx/';

async function mockSubmitTransaction(): Promise<string> {
  await new Promise(resolve => setTimeout(resolve, 3000));
  const bytes = await Crypto.getRandomBytesAsync(32);
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, 64);
}

export default function ExecuteScreen() {
  const insets = useSafeAreaInsets();
  const capability = useBiometricCapability();
  const { proof: migrationProof, reset } = useMigration();
  const { proofs, updateProofStatus } = useProofs();
  const { addEvent } = useHistory();
  const { proofId: routeProofId } = useLocalSearchParams<{ proofId?: string }>();

  const proof = routeProofId
    ? proofs.find(p => p.id === routeProofId)
    : migrationProof
      ? { id: migrationProof.id, chain: 'solana' as const }
      : null;

  const [phase, setPhase] = useState<Phase>('auth');
  const [pin, setPin] = useState('');
  const [txHash, setTxHash] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const submitTransaction = useCallback(async () => {
    setPhase('submitting');
    try {
      const hash = await mockSubmitTransaction();
      setTxHash(hash);

      if (proof) {
        updateProofStatus(proof.id, 'used');
        addEvent({
          id: proof.id + '_migration',
          timestamp: Date.now(),
          type: 'migration_executed',
          txHash: hash,
          proofId: proof.id,
          chain: 'chain' in proof ? proof.chain : 'solana',
        });
      }

      reset();
      setPhase('success');
    } catch {
      setErrorMsg('Transaction failed. Network unavailable.');
      setPhase('error');
    }
  }, [proof, updateProofStatus, addEvent, reset]);

  useEffect(() => {
    if (phase !== 'auth') return;
    if (capability === null) return;

    if (capability.hasHardware && capability.isEnrolled) {
      authenticateBiometric('Authenticate to execute migration').then(success => {
        if (success) {
          submitTransaction();
        } else {
          setPhase('pin');
        }
      });
    } else {
      setPhase('pin');
    }
  }, [capability, phase, submitTransaction]);

  useEffect(() => {
    if (pin.length !== PIN_LENGTH) return;
    import('@/hooks/use-pin').then(({ verifyPin }) => {
      verifyPin(pin).then(valid => {
        if (valid) {
          submitTransaction();
        } else {
          setErrorMsg('Incorrect PIN.');
          setPin('');
        }
      });
    });
  }, [pin, submitTransaction]);

  if (phase === 'pin') {
    return (
      <Auth
        title="VERIFY IDENTITY"
        pin={pin}
        onPinChange={setPin}
        pinLength={PIN_LENGTH}
        message={
          errorMsg ? <Text style={styles.pinError}>{errorMsg}</Text> : undefined
        }
      />
    );
  }

  if (phase === 'submitting') {
    return (
      <View style={[styles.centered, { paddingBottom: insets.bottom }]}>
        <Icon name="swap-horizontal" size={48} color={styles.primaryIconColor.color} />
        <Text style={styles.submittingTitle}>SUBMITTING</Text>
        <Text style={styles.submittingBody}>Broadcasting transaction to Solana Mainnet…</Text>
      </View>
    );
  }

  if (phase === 'success') {
    return (
      <View style={[styles.centered, { paddingBottom: insets.bottom + 24 }]}>
        <View style={styles.successBadge}>
          <Icon name="checkmark-circle" size={56} color={styles.successIconColor.color} />
        </View>
        <Text style={styles.successTitle}>MIGRATION COMPLETE</Text>
        <Text style={styles.successBody}>
          Funds successfully moved to PQ-Vault on Solana Mainnet.
        </Text>
        <ExternalLink href={`${SOLANA_EXPLORER}${txHash}`} style={styles.explorerLink}>
          <View style={styles.explorerRow}>
            <Icon name="open-outline" size={14} color={styles.explorerIconColor.color} />
            <Text style={styles.explorerText}>View on Solana Explorer</Text>
          </View>
        </ExternalLink>
        <View style={styles.tray}>
          <Button
            label="GO HOME"
            variant="primary"
            size="big"
            onPress={() => router.replace('/')}
            haptic="medium"
          />
        </View>
      </View>
    );
  }

  if (phase === 'error') {
    return (
      <View style={[styles.centered, { paddingBottom: insets.bottom + 24 }]}>
        <Icon name="close-circle" size={56} color={styles.errorIconColor.color} />
        <Text style={styles.errorTitle}>TRANSACTION FAILED</Text>
        <Text style={styles.errorBody}>{errorMsg}</Text>
        <View style={styles.buttonRow}>
          <Button
            label="RETRY"
            variant="primary"
            size="medium"
            onPress={() => { setPhase('auth'); setErrorMsg(''); }}
            haptic="medium"
          />
          <Button
            label="GO HOME"
            variant="outline"
            size="medium"
            onPress={() => router.replace('/')}
          />
        </View>
      </View>
    );
  }

  return <View style={styles.centered} />;
}

const styles = StyleSheet.create(theme => ({
  centered: {
    flex: 1,
    backgroundColor: theme.colors.background,
    alignItems: 'center',
    justifyContent: 'center',
    padding: theme.spacing.xl,
    gap: theme.spacing.lg,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
    width: '100%',
  },
  primaryIconColor: { color: theme.colors.primary },
  submittingTitle: {
    ...theme.fonts.title,
    fontSize: 22,
    color: theme.colors.text,
  },
  submittingBody: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  successBadge: { padding: theme.spacing.md },
  successIconColor: { color: theme.colors.success },
  successTitle: {
    ...theme.fonts.title,
    fontSize: 22,
    color: theme.colors.text,
  },
  successBody: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  explorerLink: { textDecorationLine: 'none' },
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
  errorIconColor: { color: theme.colors.error },
  errorTitle: {
    ...theme.fonts.title,
    fontSize: 22,
    color: theme.colors.text,
  },
  errorBody: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    textAlign: 'center',
  },
  buttonRow: {
    width: '100%',
    gap: theme.spacing.sm,
  },
  pinError: {
    fontSize: 13,
    color: theme.colors.error,
    textAlign: 'center',
  },
}));
