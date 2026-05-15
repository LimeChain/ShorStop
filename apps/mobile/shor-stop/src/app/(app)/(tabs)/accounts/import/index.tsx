import * as Crypto from 'expo-crypto';
import { router } from 'expo-router';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { validateMnemonic as bip39Validate } from '@scure/bip39';
import { useCallback, useEffect, useState } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Auth from '@/components/ui/auth';
import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Icon } from '@/components/ui/icon';
import { SegmentedControl } from '@/components/ui/segmented-control';
import { SectionLabel } from '@/components/ui/text';
import { Spinner } from '@/components/ui/spinner';
import { MAX_DERIVATION_SCAN_INDEX } from '@/constants/storage-keys';
import type { Chain } from '@/constants/types';
import { useAccounts } from '@/context/accounts-context';
import { useHistory } from '@/context/history-context';
import {
  findSolanaDerivationIndex,
  isWellFormedSolanaAddress,
  solanaDerivationPath,
} from '@/security/derivation-solana';
import { SecureString } from '@/security/secure-string';
import { InvalidPinError, unlockMekWithPinString } from '@/security/unlock-mek';
import { storeMnemonic } from '@/security/wallet-vault';

const PIN_LENGTH = 6;

const CHAIN_OPTIONS = [
  { value: 'solana' as const, label: 'Solana' },
  { value: 'ethereum' as const, label: 'Ethereum', disabled: true },
];

type AddressEntry = {
  id: string;
  input: string;
  // After import, status is one of:
  //   'matched' — derivation found an exact match at `index`
  //   'unmatched' — address not derived in [0, MAX_DERIVATION_SCAN_INDEX]
  //   'invalid' — failed isWellFormedSolanaAddress
  // While editing, status is 'pending'.
  status: 'pending' | 'matched' | 'unmatched' | 'invalid';
  matchedIndex?: number;
};

type Phase =
  | { kind: 'editing' }
  | { kind: 'unlocking'; pin: string; error?: string; busy: boolean }
  | { kind: 'importing' }
  | { kind: 'complete'; entries: AddressEntry[]; importedCount: number };

function newEntry(initial = ''): AddressEntry {
  return { id: Crypto.randomUUID(), input: initial, status: 'pending' };
}

export default function ImportLegacyScreen() {
  const insets = useSafeAreaInsets();
  const { addLegacyAccount } = useAccounts();
  const { addEvent } = useHistory();

  const [chain] = useState<Chain>('solana');
  const [mnemonic, setMnemonic] = useState('');
  const [addresses, setAddresses] = useState<AddressEntry[]>([newEntry()]);
  const [phase, setPhase] = useState<Phase>({ kind: 'editing' });

  const cleanedMnemonic = mnemonic.trim().replace(/\s+/g, ' ').toLowerCase();
  const mnemonicLooksValid =
    cleanedMnemonic.length > 0 && bip39Validate(cleanedMnemonic, wordlist);
  const filledAddresses = addresses.filter(a => a.input.trim().length > 0);
  const canSubmit =
    mnemonicLooksValid &&
    filledAddresses.length > 0 &&
    filledAddresses.every(a => isWellFormedSolanaAddress(a.input.trim()));

  const updateAddress = useCallback((id: string, input: string) => {
    setAddresses(prev =>
      prev.map(a => (a.id === id ? { ...a, input, status: 'pending' as const } : a)),
    );
  }, []);

  const addAddressRow = useCallback(() => {
    setAddresses(prev => [...prev, newEntry()]);
  }, []);

  const removeAddressRow = useCallback((id: string) => {
    setAddresses(prev => (prev.length === 1 ? prev : prev.filter(a => a.id !== id)));
  }, []);

  const beginUnlock = useCallback(() => {
    setPhase({ kind: 'unlocking', pin: '', busy: false });
  }, []);

  const onPinChange = useCallback((next: string) => {
    setPhase(p =>
      p.kind === 'unlocking' && !p.busy ? { ...p, pin: next, error: undefined } : p,
    );
  }, []);

  useEffect(() => {
    if (phase.kind !== 'unlocking' || phase.pin.length !== PIN_LENGTH || phase.busy) {
      return;
    }
    let cancelled = false;
    setPhase(p => (p.kind === 'unlocking' ? { ...p, busy: true } : p));
    (async () => {
      try {
        const mek = await unlockMekWithPinString(phase.pin);
        if (cancelled) {
          mek.clear();
          return;
        }
        setPhase({ kind: 'importing' });
        try {
          // Persist the mnemonic encrypted under the MEK first. The
          // SecureString is scoped to this block so we zero plaintext
          // bytes the moment we no longer need them. Note: `mnemonic`
          // is still a plain JS string held by React state; we'll clear
          // it from state at the end of the success path.
          const mnemonicSecure = SecureString.fromUtf8(cleanedMnemonic);
          try {
            await storeMnemonic(mnemonicSecure, mek);
          } finally {
            mnemonicSecure.clear();
          }

          const scanned: AddressEntry[] = [];
          let importedCount = 0;
          for (const entry of addresses) {
            const trimmed = entry.input.trim();
            if (trimmed.length === 0) {
              continue;
            }
            if (!isWellFormedSolanaAddress(trimmed)) {
              scanned.push({ ...entry, status: 'invalid' });
              continue;
            }
            const index = await findSolanaDerivationIndex(
              cleanedMnemonic,
              trimmed,
              MAX_DERIVATION_SCAN_INDEX,
            );
            if (index === null) {
              scanned.push({ ...entry, status: 'unmatched' });
              continue;
            }
            const account = await addLegacyAccount({
              publicKey: trimmed,
              derivationPath: solanaDerivationPath(index),
              algorithm: 'ed25519',
              chain,
            });
            addEvent({
              id: Crypto.randomUUID(),
              timestamp: Date.now(),
              type: 'account_created',
              publicKey: account.publicKey,
              algorithm: account.algorithm,
              chain: account.chain,
            });
            scanned.push({ ...entry, status: 'matched', matchedIndex: index });
            importedCount += 1;
          }
          if (cancelled) return;
          setPhase({ kind: 'complete', entries: scanned, importedCount });
          setMnemonic('');
        } finally {
          mek.clear();
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof InvalidPinError) {
          setPhase({ kind: 'unlocking', pin: '', error: 'Incorrect PIN.', busy: false });
        } else {
          const message = err instanceof Error ? err.message : 'Import failed.';
          setPhase({ kind: 'unlocking', pin: '', error: message, busy: false });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [phase, addresses, cleanedMnemonic, chain, addLegacyAccount, addEvent]);

  const handleDone = useCallback(() => {
    router.replace('/accounts');
  }, []);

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
              Your PIN unlocks the master key. Your mnemonic is then stored encrypted under it.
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
      keyboardShouldPersistTaps="handled"
    >
      <Text style={styles.pageTitle}>Import Legacy Accounts</Text>
      <Text style={styles.pageSubtitle}>
        Recover existing addresses from a seed phrase. Your mnemonic is stored encrypted under
        your master key and used only to derive accounts during migration.
      </Text>

      <View style={styles.section}>
        <SectionLabel text="CHAIN" />
        <SegmentedControl
          options={CHAIN_OPTIONS}
          value={chain}
          onChange={() => {
            /* Solana-only for v1; the picker exists so future chains drop in without UI churn. */
          }}
        />
      </View>

      <View style={styles.section}>
        <SectionLabel text="SEED PHRASE" />
        <TextInput
          style={styles.mnemonicInput}
          value={mnemonic}
          onChangeText={setMnemonic}
          placeholder="12 or 24 words, space-separated"
          placeholderTextColor={styles.placeholder.color}
          multiline
          numberOfLines={3}
          autoCorrect={false}
          autoCapitalize="none"
          contextMenuHidden
          spellCheck={false}
          editable={phase.kind === 'editing'}
        />
        {mnemonic.length > 0 && !mnemonicLooksValid && (
          <View style={styles.warningRow}>
            <Icon name="warning" size={14} color={styles.warningIconColor.color} />
            <Text style={styles.warningText}>
              Mnemonic isn&apos;t a valid BIP-39 phrase yet.
            </Text>
          </View>
        )}
      </View>

      <View style={styles.section}>
        <SectionLabel text="ADDRESSES TO IMPORT" />
        {addresses.map((entry, idx) => {
          const trimmed = entry.input.trim();
          const localValid = trimmed.length === 0 || isWellFormedSolanaAddress(trimmed);
          const completeEntry =
            phase.kind === 'complete'
              ? phase.entries.find(e => e.id === entry.id)
              : undefined;
          return (
            <AddressRow
              key={entry.id}
              value={entry.input}
              placeholder={`Address ${idx + 1}`}
              onChange={text => updateAddress(entry.id, text)}
              onRemove={addresses.length > 1 ? () => removeAddressRow(entry.id) : undefined}
              invalid={!localValid}
              result={completeEntry}
              editable={phase.kind === 'editing'}
            />
          );
        })}
        {phase.kind === 'editing' && (
          <Pressable style={styles.addRow} onPress={addAddressRow} accessibilityRole="button">
            <Icon name="add-circle" size={18} color={styles.addIconColor.color} />
            <Text style={styles.addLabel}>Add another address</Text>
          </Pressable>
        )}
      </View>

      {phase.kind === 'editing' && (
        <View style={styles.tray}>
          <Button
            label="IMPORT"
            variant="primary"
            size="big"
            disabled={!canSubmit}
            onPress={beginUnlock}
            haptic="heavy"
          />
        </View>
      )}

      {phase.kind === 'importing' && <Spinner />}

      {phase.kind === 'complete' && (
        <>
          <Card style={styles.successCard}>
            <Icon
              name="checkmark-circle"
              size={24}
              color={styles.successIconColor.color}
            />
            <View style={styles.successText}>
              <Text style={styles.successTitle}>
                {phase.importedCount} account{phase.importedCount === 1 ? '' : 's'} imported
              </Text>
              <Text style={styles.successBody}>
                Mnemonic stored encrypted under your master key. Unmatched addresses (if any) were
                not found in indices 0–{MAX_DERIVATION_SCAN_INDEX}; double-check spelling or rerun
                with a wider scan range.
              </Text>
            </View>
          </Card>

          <View style={styles.tray}>
            <Button
              label="DONE"
              variant="primary"
              size="big"
              onPress={handleDone}
              haptic="medium"
            />
          </View>
        </>
      )}
    </ScrollView>
  );
}

interface AddressRowProps {
  value: string;
  placeholder: string;
  onChange: (text: string) => void;
  onRemove?: () => void;
  invalid: boolean;
  result?: AddressEntry;
  editable: boolean;
}

function AddressRow({
  value,
  placeholder,
  onChange,
  onRemove,
  invalid,
  result,
  editable,
}: AddressRowProps) {
  const statusBadge =
    result?.status === 'matched' ? (
      <Text style={styles.badgeOk}>idx {result.matchedIndex}</Text>
    ) : result?.status === 'unmatched' ? (
      <Text style={styles.badgeWarn}>not found</Text>
    ) : result?.status === 'invalid' ? (
      <Text style={styles.badgeWarn}>invalid</Text>
    ) : null;

  return (
    <View>
      <View style={[styles.addressRow, invalid && styles.addressRowInvalid]}>
        <TextInput
          style={styles.addressInput}
          value={value}
          onChangeText={onChange}
          placeholder={placeholder}
          placeholderTextColor={styles.placeholder.color}
          autoCorrect={false}
          autoCapitalize="none"
          spellCheck={false}
          editable={editable}
        />
        {statusBadge}
        {onRemove && editable && (
          <Pressable
            onPress={onRemove}
            hitSlop={8}
            accessibilityRole="button"
            accessibilityLabel="Remove address"
          >
            <Icon name="close-circle" size={20} color={styles.removeIconColor.color} />
          </Pressable>
        )}
      </View>
    </View>
  );
}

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
  pageSubtitle: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    marginTop: -theme.spacing.sm,
  },
  section: { gap: theme.spacing.sm },
  mnemonicInput: {
    backgroundColor: theme.colors.backgroundInput,
    borderRadius: theme.radius.md,
    borderWidth: 1,
    borderColor: theme.colors.border,
    padding: theme.spacing.md,
    ...theme.fonts.body,
    color: theme.colors.text,
    minHeight: 90,
    textAlignVertical: 'top',
  },
  placeholder: { color: theme.colors.textSecondary },
  warningRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
  },
  warningIconColor: { color: theme.colors.error },
  warningText: { ...theme.fonts.bodySmall, color: theme.colors.error },
  addressRow: {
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
  addressRowInvalid: {
    borderColor: theme.colors.error,
  },
  addressInput: {
    flex: 1,
    ...theme.fonts.mono,
    fontSize: 13,
    color: theme.colors.text,
  },
  addRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
    paddingVertical: theme.spacing.sm,
    alignSelf: 'flex-start',
  },
  addIconColor: { color: theme.colors.primary },
  addLabel: {
    ...theme.fonts.body,
    color: theme.colors.primary,
  },
  removeIconColor: { color: theme.colors.textSecondary },
  badgeOk: {
    ...theme.fonts.label,
    color: theme.colors.success,
  },
  badgeWarn: {
    ...theme.fonts.label,
    color: theme.colors.error,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
  successCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.md,
  },
  successIconColor: { color: theme.colors.success },
  successText: { flex: 1, gap: theme.spacing.xs },
  successTitle: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  successBody: {
    ...theme.fonts.bodySmall,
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
