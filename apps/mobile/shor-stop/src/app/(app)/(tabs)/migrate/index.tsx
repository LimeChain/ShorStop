import { router, Stack } from 'expo-router';
import { useCallback, useRef, useState } from 'react';
import { Pressable, ScrollView, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Icon } from '@/components/ui/icon';
import { SegmentedControl } from '@/components/ui/segmented-control';
import { SectionLabel } from '@/components/ui/text';
import { chainToSourceAlgorithm, type Chain, type ComputeEngine, type ProofEngine } from '@/constants/types';
import { useAccounts, type Account } from '@/context/accounts-context';
import { useMigration } from '@/context/migration-context';
import { DUMMY_DERIVED_ACCOUNTS } from '@/data/dummy';

const COMPUTE_OPTIONS: { value: ComputeEngine; label: string; disabled?: boolean }[] = [
  { value: 'gpu', label: 'GPU' },
  { value: 'cpu', label: 'CPU' },
  { value: 'cloud', label: 'Cloud', disabled: true },
];

const PROOF_ENGINE_OPTIONS: { value: ProofEngine; label: string }[] = [
  { value: 'jolt', label: 'JOLT' },
  { value: 'sp1', label: 'SP1' },
  { value: 'noir', label: 'NOIR' },
];

const SEED_PHRASE_HINT: Record<Chain, string> = {
  solana: '12 or 24-word recovery phrase…',
  ethereum: '12 or 24-word recovery phrase…',
};

const HEADER_TITLE_THRESHOLD = 64;

export default function MigrateScreen() {
  const insets = useSafeAreaInsets();
  const { accounts } = useAccounts();
  const {
    seedPhrase,
    setSeedPhrase,
    selectedAccountKey,
    setSelectedAccountKey,
    derivationIndex,
    setDerivationIndex,
    computeEngine,
    setComputeEngine,
    proofEngine,
    setProofEngine,
  } = useMigration();

  const activeAccount =
    accounts.find(a => a.publicKey === selectedAccountKey) ?? accounts[0] ?? null;
  const activeChain = activeAccount?.chain ?? 'solana';
  const sourceAlgorithm = chainToSourceAlgorithm(activeChain);

  const [headerTitleShown, setHeaderTitleShown] = useState(false);
  const headerTitleShownRef = useRef(false);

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

  return (
    <>
      <Stack.Screen options={{ headerTitle: headerTitleShown ? 'MIGRATE' : '' }} />
      <ScrollView
        style={styles.scroll}
        contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}
        onScroll={handleScroll}
        scrollEventThrottle={16}
        keyboardShouldPersistTaps="handled"
      >
        <Text style={styles.pageTitle}>Migrate Account</Text>
        <Text style={styles.pageSubtitle}>Configure quantum-resistant key transfer.</Text>

        <View style={styles.section}>
          <SectionLabel text="DESTINATION IDENTITY" />
          {accounts.length > 0 ? (
            <AccountSelector
              accounts={accounts}
              value={activeAccount?.publicKey ?? null}
              onChange={setSelectedAccountKey}
            />
          ) : (
            <Card>
              <Text style={styles.noIdentityText}>
                No PQ account found. Generate one in the Accounts tab first.
              </Text>
            </Card>
          )}
        </View>

        <View style={styles.section}>
          <SectionLabel text="LEGACY SEED PHRASE" />
          <TextInput
            style={styles.seedInput}
            value={seedPhrase}
            onChangeText={setSeedPhrase}
            placeholder={`Enter ${SEED_PHRASE_HINT[activeChain]}`}
            placeholderTextColor={styles.placeholder.color}
            multiline
            numberOfLines={3}
            autoCorrect={false}
            autoCapitalize="none"
            contextMenuHidden
            spellCheck={false}
          />
          <View style={styles.warningRow}>
            <Icon name="warning" size={14} color={styles.warningIconColor.color} />
            <Text style={styles.warningText}>Never share this phrase. Local processing only.</Text>
          </View>
        </View>

        <View style={styles.section}>
          <SectionLabel text="LEGACY ACCOUNT" />
          <DerivationIndexSelector value={derivationIndex} onChange={setDerivationIndex} />
        </View>

        <View style={styles.section}>
          <View style={styles.paramsHeader}>
            <Icon name="options" size={16} color={styles.paramsIconColor.color} />
            <Text style={styles.paramsTitle}>PARAMETERS</Text>
          </View>
          <View style={styles.divider} />

          <View style={styles.paramGroup}>
            <SectionLabel text="SOURCE ALG" />
            <View style={styles.derivedRow}>
              <Icon name="lock-closed" size={14} color={styles.derivedIconColor.color} />
              <Text style={styles.derivedText}>
                {sourceAlgorithm.toUpperCase()} — derived from {activeChain.toUpperCase()} chain
              </Text>
            </View>
          </View>

          <View style={styles.paramGroup}>
            <SectionLabel text="COMPUTE ENGINE" />
            <SegmentedControl
              options={COMPUTE_OPTIONS}
              value={computeEngine}
              onChange={setComputeEngine}
            />
          </View>

          <View style={styles.paramGroup}>
            <SectionLabel text="PROOF ENGINE" />
            <SegmentedControl
              options={PROOF_ENGINE_OPTIONS}
              value={proofEngine}
              onChange={setProofEngine}
            />
          </View>
        </View>

        <View style={styles.tray}>
          <Button
            label="INITIALIZE PROOF"
            variant="primary"
            size="big"
            disabled={!seedPhrase.trim() || !activeAccount}
            onPress={() => router.push('/migrate/proving')}
            haptic="heavy"
          />
        </View>
      </ScrollView>
    </>
  );
}

interface DerivationIndexSelectorProps {
  value: number;
  onChange: (idx: number) => void;
}

function DerivationIndexSelector({ value, onChange }: DerivationIndexSelectorProps) {
  const [open, setOpen] = useState(false);
  const selected = DUMMY_DERIVED_ACCOUNTS.find(a => a.index === value) ?? DUMMY_DERIVED_ACCOUNTS[0];

  return (
    <View>
      <Pressable
        style={({ pressed }) => [styles.derivationButton, pressed && styles.selectorPressed]}
        onPress={() => setOpen(v => !v)}
        accessibilityRole="button"
      >
        <View style={styles.selectorAvatar}>
          <Icon name="wallet" size={16} color={styles.avatarIconColor.color} />
        </View>
        <View style={styles.derivationContent}>
          <Text style={styles.derivationAddress}>{selected.address}</Text>
          <Text style={[
            styles.derivationBalance,
            selected.balance !== '0.000 SOL' && styles.derivationBalanceNonZero,
          ]}>
            {`${selected.balance} · m/44'/501'/${selected.index}'/0'`}
          </Text>
        </View>
        <Icon
          name={open ? 'chevron-up' : 'chevron-down'}
          size={16}
          color={styles.selectorChevronColor.color}
        />
      </Pressable>

      {open && (
        <View style={styles.dropdownMenu}>
          {DUMMY_DERIVED_ACCOUNTS.map(account => {
            const isSelected = account.index === value;
            return (
              <Pressable
                key={account.index}
                style={({ pressed }) => [
                  styles.dropdownItem,
                  isSelected && styles.dropdownItemSelected,
                  pressed && styles.selectorPressed,
                ]}
                onPress={() => { onChange(account.index); setOpen(false); }}
                accessibilityRole="menuitem"
              >
                <View style={styles.dropdownItemContent}>
                  <Text style={[styles.derivationAddress, isSelected && styles.dropdownItemKeySelected]}>
                    {account.address}
                  </Text>
                  <Text style={[
                    styles.derivationBalance,
                    account.balance !== '0.000 SOL' && styles.derivationBalanceNonZero,
                  ]}>
                    {`${account.balance} · m/44'/501'/${account.index}'/0'`}
                  </Text>
                </View>
                {isSelected && (
                  <Icon name="checkmark" size={16} color={styles.checkmarkColor.color} />
                )}
              </Pressable>
            );
          })}
        </View>
      )}
    </View>
  );
}

interface AccountSelectorProps {
  accounts: Account[];
  value: string | null;
  onChange: (key: string) => void;
}

function AccountSelector({ accounts, value, onChange }: AccountSelectorProps) {
  const [open, setOpen] = useState(false);
  const selected = accounts.find(a => a.publicKey === value) ?? accounts[0];

  return (
    <View>
      <Pressable
        style={({ pressed }) => [styles.selectorButton, pressed && styles.selectorPressed]}
        onPress={() => setOpen(v => !v)}
        accessibilityRole="button"
      >
        <View style={styles.selectorAvatar}>
          <Icon name="person" size={16} color={styles.avatarIconColor.color} />
        </View>
        <View style={styles.selectorContent}>
          <Text style={styles.selectorKey}>
            {selected.publicKey.slice(0, 8)}...{selected.publicKey.slice(-6)}
          </Text>
          <Text style={styles.selectorMeta}>
            {selected.algorithm.toUpperCase()} · {selected.chain.toUpperCase()}
          </Text>
        </View>
        <Icon
          name={open ? 'chevron-up' : 'chevron-down'}
          size={16}
          color={styles.selectorChevronColor.color}
        />
      </Pressable>

      {open && (
        <View style={styles.dropdownMenu}>
          {accounts.map(account => {
            const isSelected = account.publicKey === selected.publicKey;
            return (
              <Pressable
                key={account.publicKey}
                style={({ pressed }) => [
                  styles.dropdownItem,
                  isSelected && styles.dropdownItemSelected,
                  pressed && styles.selectorPressed,
                ]}
                onPress={() => {
                  onChange(account.publicKey);
                  setOpen(false);
                }}
                accessibilityRole="menuitem"
              >
                <View style={styles.dropdownItemContent}>
                  <Text style={[styles.selectorKey, isSelected && styles.dropdownItemKeySelected]}>
                    {account.publicKey.slice(0, 8)}...{account.publicKey.slice(-6)}
                  </Text>
                  <Text style={styles.selectorMeta}>
                    {account.algorithm.toUpperCase()} · {account.chain.toUpperCase()}
                  </Text>
                </View>
                {isSelected && (
                  <Icon name="checkmark" size={16} color={styles.checkmarkColor.color} />
                )}
              </Pressable>
            );
          })}
        </View>
      )}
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
  section: {
    gap: theme.spacing.sm,
  },
  // Account selector
  selectorButton: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    padding: theme.spacing.md,
  },
  selectorPressed: { opacity: 0.75 },
  selectorAvatar: {
    width: 36,
    height: 36,
    borderRadius: 18,
    backgroundColor: theme.colors.glassFill,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
    flexShrink: 0,
  },
  avatarIconColor: { color: theme.colors.textSecondary },
  selectorContent: {
    flex: 1,
    gap: 2,
  },
  selectorKey: {
    ...theme.fonts.mono,
    fontSize: 13,
    color: theme.colors.text,
  },
  selectorMeta: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  selectorChevronColor: { color: theme.colors.textSecondary },
  dropdownMenu: {
    marginTop: theme.spacing.xs,
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    overflow: 'hidden',
  },
  dropdownItem: {
    flexDirection: 'row',
    alignItems: 'center',
    padding: theme.spacing.md,
    gap: theme.spacing.md,
    borderBottomWidth: StyleSheet.hairlineWidth,
    borderBottomColor: theme.colors.border,
  },
  dropdownItemSelected: {
    backgroundColor: theme.colors.primaryGlowSoft,
  },
  dropdownItemContent: {
    flex: 1,
    gap: 2,
  },
  dropdownItemKeySelected: {
    color: theme.colors.primary,
  },
  checkmarkColor: { color: theme.colors.primary },
  noIdentityText: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
  },
  seedInput: {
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
  warningText: {
    ...theme.fonts.bodySmall,
    color: theme.colors.error,
  },
  paramsHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
  },
  paramsIconColor: { color: theme.colors.textSecondary },
  paramsTitle: {
    ...theme.fonts.label,
    color: theme.colors.text,
  },
  divider: {
    height: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.border,
  },
  paramGroup: { gap: theme.spacing.sm },
  derivedRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.md,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    paddingVertical: theme.spacing.sm,
    paddingHorizontal: theme.spacing.md,
  },
  derivedIconColor: { color: theme.colors.textSecondary },
  derivedText: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  derivationButton: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    padding: theme.spacing.md,
  },
  derivationContent: {
    flex: 1,
    gap: 2,
  },
  derivationAddress: {
    ...theme.fonts.mono,
    fontSize: 13,
    color: theme.colors.text,
  },
  derivationBalance: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  derivationBalanceNonZero: {
    color: theme.colors.success,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
}));
