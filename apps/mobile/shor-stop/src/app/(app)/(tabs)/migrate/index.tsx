import { router, Stack } from 'expo-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { chainToSourceAlgorithm } from '@/constants/types';
import {
  isPqAccount,
  useAccounts,
  type Account,
  type LegacyAccount,
  type PqAccount,
} from '@/context/accounts-context';
import { useMigration } from '@/context/migration-context';

const HEADER_TITLE_THRESHOLD = 64;

export default function MigrateScreen() {
  const insets = useSafeAreaInsets();
  const { accounts } = useAccounts();
  const {
    selectedLegacyAccountId,
    setSelectedLegacyAccountId,
    selectedPqAccountId,
    setSelectedPqAccountId,
  } = useMigration();

  // Split the accounts list by kind. Legacy accounts are the migration
  // source (mnemonic-derived); PQ accounts are the destination. The
  // Plonky3 circuit now takes the account index as a public input, so
  // any imported legacy account is a valid migration source.
  const legacyAccounts = useMemo(
    () => accounts.filter((a): a is LegacyAccount => !isPqAccount(a)),
    [accounts],
  );
  const pqAccounts = useMemo(
    () => accounts.filter((a): a is PqAccount => isPqAccount(a)),
    [accounts],
  );

  const activeLegacy =
    legacyAccounts.find(a => a.id === selectedLegacyAccountId) ?? legacyAccounts[0] ?? null;
  const activePq =
    pqAccounts.find(a => a.id === selectedPqAccountId) ?? pqAccounts[0] ?? null;

  // Mirror the displayed defaults into context so the downstream
  // proving screen sees the same selection without the user having
  // to actively tap the dropdown. We only write when the context is
  // null OR points at an id that no longer exists (e.g. the account
  // was deleted) — never overwrite an explicit user choice.
  useEffect(() => {
    if (activeLegacy && selectedLegacyAccountId !== activeLegacy.id) {
      setSelectedLegacyAccountId(activeLegacy.id);
    }
  }, [activeLegacy, selectedLegacyAccountId, setSelectedLegacyAccountId]);
  useEffect(() => {
    if (activePq && selectedPqAccountId !== activePq.id) {
      setSelectedPqAccountId(activePq.id);
    }
  }, [activePq, selectedPqAccountId, setSelectedPqAccountId]);

  const sourceAlgorithm = activeLegacy
    ? activeLegacy.algorithm
    : chainToSourceAlgorithm(activePq?.chain ?? 'solana');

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

  const canProceed = !!activeLegacy && !!activePq;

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
        <Text style={styles.pageSubtitle}>
          Move funds from an imported legacy account to a post-quantum identity.
        </Text>

        <View style={styles.section}>
          <SectionLabel text="SOURCE ACCOUNT" />
          {legacyAccounts.length > 0 ? (
            <LegacyAccountSelector
              accounts={legacyAccounts}
              value={activeLegacy?.id ?? null}
              onChange={setSelectedLegacyAccountId}
            />
          ) : (
            <Card>
              <Text style={styles.noIdentityText}>
                No legacy accounts found. Import one from the Accounts tab first.
              </Text>
            </Card>
          )}
        </View>

        <View style={styles.section}>
          <SectionLabel text="DESTINATION IDENTITY" />
          {pqAccounts.length > 0 ? (
            <PqAccountSelector
              accounts={pqAccounts}
              value={activePq?.id ?? null}
              onChange={setSelectedPqAccountId}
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
                {sourceAlgorithm.toUpperCase()}
                {activeLegacy && ` · ${activeLegacy.derivationPath}`}
              </Text>
            </View>
          </View>
        </View>

        <View style={styles.tray}>
          <Button
            label="INITIALIZE PROOF"
            variant="primary"
            size="big"
            disabled={!canProceed}
            onPress={() => router.push('/migrate/proving')}
            haptic="heavy"
          />
        </View>
      </ScrollView>
    </>
  );
}

interface LegacyAccountSelectorProps {
  accounts: LegacyAccount[];
  value: string | null;
  onChange: (id: string) => void;
}

function LegacyAccountSelector({ accounts, value, onChange }: LegacyAccountSelectorProps) {
  const [open, setOpen] = useState(false);
  const selected = accounts.find(a => a.id === value) ?? accounts[0];

  return (
    <View>
      <Pressable
        style={({ pressed }) => [styles.selectorButton, pressed && styles.selectorPressed]}
        onPress={() => setOpen(v => !v)}
        accessibilityRole="button"
      >
        <View style={styles.selectorAvatar}>
          <Icon name="wallet" size={16} color={styles.avatarIconColor.color} />
        </View>
        <View style={styles.selectorContent}>
          <Text style={styles.selectorKey}>
            {selected.label ?? maskedPublicKey(selected.publicKey)}
          </Text>
          <Text style={styles.selectorMeta}>
            {selected.algorithm.toUpperCase()} · {selected.chain.toUpperCase()} ·{' '}
            {selected.derivationPath}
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
          {accounts.map(account => (
            <SelectorRow
              key={account.id}
              account={account}
              isSelected={account.id === selected.id}
              onSelect={() => {
                onChange(account.id);
                setOpen(false);
              }}
            />
          ))}
        </View>
      )}
    </View>
  );
}

interface PqAccountSelectorProps {
  accounts: PqAccount[];
  value: string | null;
  onChange: (id: string) => void;
}

function PqAccountSelector({ accounts, value, onChange }: PqAccountSelectorProps) {
  const [open, setOpen] = useState(false);
  const selected = accounts.find(a => a.id === value) ?? accounts[0];

  return (
    <View>
      <Pressable
        style={({ pressed }) => [styles.selectorButton, pressed && styles.selectorPressed]}
        onPress={() => setOpen(v => !v)}
        accessibilityRole="button"
      >
        <View style={styles.selectorAvatar}>
          <Icon name="shield-checkmark" size={16} color={styles.avatarIconColor.color} />
        </View>
        <View style={styles.selectorContent}>
          <Text style={styles.selectorKey}>
            {selected.label ?? maskedPublicKey(selected.publicKey)}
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
          {accounts.map(account => (
            <SelectorRow
              key={account.id}
              account={account}
              isSelected={account.id === selected.id}
              onSelect={() => {
                onChange(account.id);
                setOpen(false);
              }}
            />
          ))}
        </View>
      )}
    </View>
  );
}

interface SelectorRowProps {
  account: Account;
  isSelected: boolean;
  onSelect: () => void;
}

function SelectorRow({ account, isSelected, onSelect }: SelectorRowProps) {
  return (
    <Pressable
      style={({ pressed }) => [
        styles.dropdownItem,
        isSelected && styles.dropdownItemSelected,
        pressed && styles.selectorPressed,
      ]}
      onPress={onSelect}
      accessibilityRole="menuitem"
    >
      <View style={styles.dropdownItemContent}>
        <Text style={[styles.selectorKey, isSelected && styles.dropdownItemKeySelected]}>
          {account.label ?? maskedPublicKey(account.publicKey)}
        </Text>
        <Text style={styles.selectorMeta}>
          {account.algorithm.toUpperCase()} · {account.chain.toUpperCase()}
        </Text>
      </View>
      {isSelected && <Icon name="checkmark" size={16} color={styles.checkmarkColor.color} />}
    </Pressable>
  );
}

function maskedPublicKey(pk: string): string {
  return `${pk.slice(0, 8)}...${pk.slice(-6)}`;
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
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
  warningRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
  },
  warningIconColor: { color: theme.colors.error },
  warningText: {
    ...theme.fonts.bodySmall,
    color: theme.colors.error,
    flex: 1,
  },
}));
