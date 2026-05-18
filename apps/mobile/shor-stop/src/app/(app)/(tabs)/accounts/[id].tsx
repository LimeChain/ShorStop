import { router, useLocalSearchParams } from 'expo-router';
import { useCallback, useState } from 'react';
import { ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Dialog } from '@/components/ui/dialog';
import { CopyButton } from '@/components/ui/copy-button';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { isPqAccount, useAccounts } from '@/context/accounts-context';

export default function AccountDetailScreen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const { accounts, removeAccount } = useAccounts();
  const insets = useSafeAreaInsets();
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [removing, setRemoving] = useState(false);

  const account = accounts.find(a => a.id === id);

  const openConfirm = useCallback(() => setConfirmOpen(true), []);
  const closeConfirm = useCallback(() => setConfirmOpen(false), []);

  const handleRemove = useCallback(async () => {
    if (!account) return;
    setRemoving(true);
    try {
      await removeAccount(account.id);
      router.back();
    } finally {
      setRemoving(false);
      setConfirmOpen(false);
    }
  }, [account, removeAccount]);

  if (!account) {
    return (
      <View style={styles.centered}>
        <Icon name="warning" size={40} color={styles.errorColor.color} />
        <Text style={styles.notFoundText}>Account not found.</Text>
      </View>
    );
  }

  return (
    <ScrollView
      style={styles.scroll}
      contentContainerStyle={[styles.content, { paddingBottom: insets.bottom + 24 }]}
    >
      <View style={styles.headerRow}>
        <View style={styles.iconCircle}>
          <Icon
            name={isPqAccount(account) ? 'shield-checkmark' : 'wallet'}
            size={22}
            color={styles.iconColor.color}
          />
        </View>
        <View style={styles.headerText}>
          <Text style={styles.title} numberOfLines={1}>
            {account.label ?? 'Unnamed account'}
          </Text>
          <Text style={styles.subtitle}>
            {account.algorithm.toUpperCase()} · {account.chain.toUpperCase()}
          </Text>
        </View>
      </View>

      <Card style={styles.section}>
        <SectionLabel text="PUBLIC KEY" />
        <View style={styles.valueRow}>
          <Text style={styles.monoValue} selectable numberOfLines={4}>
            {account.publicKey}
          </Text>
          <CopyButton value={account.publicKey} />
        </View>
      </Card>

      {!isPqAccount(account) && (
        <Card style={styles.section}>
          <SectionLabel text="DERIVATION PATH" />
          <View style={styles.valueRow}>
            <Text style={styles.monoValue} selectable>
              {account.derivationPath}
            </Text>
            <CopyButton value={account.derivationPath} />
          </View>
        </Card>
      )}

      <View style={styles.twoCol}>
        <Card style={styles.statCard}>
          <SectionLabel text="ALGORITHM" />
          <Text style={styles.statValue}>{account.algorithm.toUpperCase()}</Text>
        </Card>
        <Card style={styles.statCard}>
          <SectionLabel text="CHAIN" />
          <Text style={styles.statValue}>{account.chain.toUpperCase()}</Text>
        </Card>
      </View>

      <Card style={styles.section}>
        <SectionLabel text="CREATED" />
        <Text style={styles.statValue}>
          {new Date(account.createdAt).toLocaleString()}
        </Text>
      </Card>

      <View style={styles.tray}>
        <Button
          label={removing ? 'REMOVING...' : 'REMOVE ACCOUNT'}
          variant="outline"
          size="medium"
          disabled={removing}
          onPress={openConfirm}
          haptic="medium"
          leftIcon={<Icon name="trash" size={16} color={styles.dangerIconColor.color} />}
        />
      </View>

      <Dialog
        visible={confirmOpen}
        title="Remove account?"
        message={
          isPqAccount(account)
            ? 'The wrapped secret key for this account will be deleted. This cannot be undone.'
            : 'This legacy account will be removed from the list. The mnemonic itself is unaffected.'
        }
        confirmLabel="Remove"
        destructive
        loading={removing}
        onConfirm={handleRemove}
        onCancel={closeConfirm}
      />
    </ScrollView>
  );
}

const styles = StyleSheet.create(theme => ({
  scroll: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
  content: {
    padding: theme.spacing.md,
    gap: theme.spacing.md,
  },
  centered: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.md,
    backgroundColor: theme.colors.background,
  },
  notFoundText: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
  },
  errorColor: { color: theme.colors.error },
  headerRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
  },
  iconCircle: {
    width: 48,
    height: 48,
    borderRadius: 24,
    backgroundColor: theme.colors.glassFill,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
  },
  iconColor: { color: theme.colors.primary },
  headerText: { flex: 1, gap: 2 },
  title: {
    ...theme.fonts.display,
    fontSize: 22,
    color: theme.colors.text,
  },
  subtitle: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  section: { gap: theme.spacing.sm },
  valueRow: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: theme.spacing.sm,
  },
  monoValue: {
    ...theme.fonts.mono,
    fontSize: 12,
    color: theme.colors.text,
    flex: 1,
  },
  twoCol: {
    flexDirection: 'row',
    gap: theme.spacing.sm,
  },
  statCard: {
    flex: 1,
    gap: theme.spacing.xs,
  },
  statValue: {
    ...theme.fonts.subtitle,
    fontWeight: '600',
    color: theme.colors.text,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
  },
  dangerIconColor: { color: theme.colors.error },
}));
