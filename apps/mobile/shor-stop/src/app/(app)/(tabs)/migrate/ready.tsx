import { router } from 'expo-router';
import { Pressable, ScrollView, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import Button from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Icon } from '@/components/ui/icon';
import { SectionLabel } from '@/components/ui/text';
import { CopyButton } from '@/components/ui/copy-button';
import { useMigration } from '@/context/migration-context';

export default function ReadyScreen() {
  const insets = useSafeAreaInsets();
  const { proof } = useMigration();

  if (!proof) {
    router.replace('/migrate');
    return null;
  }

  return (
    <View style={[styles.container, { paddingBottom: insets.bottom + 24 }]}>
      {/* Header row */}
      <View style={[styles.topBar, { paddingTop: insets.top + 16 }]}>
        <Pressable
          onPress={() => router.replace('/')}
          style={styles.closeButton}
          accessibilityRole="button"
          accessibilityLabel="Close"
        >
          <Icon name="close" size={20} color={styles.closeIconColor.color} />
        </Pressable>
        <Text style={styles.eyebrow}>PROTOCOL STATE</Text>
        <View style={styles.closeButton} />
      </View>

      <ScrollView
        contentContainerStyle={styles.scrollContent}
        showsVerticalScrollIndicator={false}
      >
        {/* Badge */}
        <View style={styles.badgeArea}>
          <View style={styles.badgeOuter}>
            <View style={styles.badgeInner}>
              <Icon name="checkmark-circle" size={40} color={styles.checkIconColor.color} />
            </View>
          </View>
        </View>

        <Text style={styles.pageTitle}>Proof Ready</Text>
        <Text style={styles.pageSubtitle}>Cryptographic proof generated locally. Confirm migration</Text>

        {/* Computation card */}
        <Card style={styles.computationCard}>
          <View style={styles.computationHeader}>
            <SectionLabel text="COMPUTATION" />
            <Text style={styles.computationPct}>100%</Text>
          </View>
          <View style={styles.progressTrack}>
            <View style={styles.progressFull} />
          </View>
          <View style={styles.successRow}>
            <Icon name="checkmark-circle" size={16} color={styles.successIconColor.color} />
            <Text style={styles.successText}>Status: Proof Generated Successfully</Text>
          </View>
        </Card>

        {/* Root hash */}
        <Card style={styles.hashCard}>
          <View style={styles.hashHeader}>
            <SectionLabel text="ROOT HASH" />
            <CopyButton value={proof.rootHash} size={16} />
          </View>
          <Text style={styles.hashText} selectable>{proof.rootHash}</Text>
        </Card>

        {/* Target + Fee */}
        <View style={styles.twoCol}>
          <Card style={styles.statCard}>
            <SectionLabel text="TARGET" />
            <Text style={styles.statValue}>{proof.target}</Text>
          </Card>
          <Card style={styles.statCard}>
            <SectionLabel text="FEE EST." />
            <Text style={styles.statValue}>{proof.feeEstimate}</Text>
          </Card>
        </View>

        {/* ZK path row */}
        <Card style={styles.zkRow}>
          <View style={styles.zkLeft}>
            <View style={styles.zkIconWrap}>
              <Icon name="shield-checkmark" size={18} color={styles.zkIconColor.color} />
            </View>
            <View>
              <Text style={styles.zkTitle}>Zero-Knowledge Path</Text>
              <Text style={styles.zkSubtitle}>VERIFIED BY SHOR STOP</Text>
            </View>
          </View>
          <Icon name="information-circle-outline" size={18} color={styles.infoIconColor.color} />
        </Card>

        <Text style={styles.signatureNotice}>ACTION REQUIRES HARDWARE SIGNATURE</Text>

        <Button
          label="Execute On-Chain Migration"
          variant="primary"
          size="big"
          onPress={() => router.push('/migrate/execute')}
          haptic="heavy"
          leftIcon={<Icon name="rocket" size={18} color={styles.executeIconColor.color} />}
        />
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flex: 1,
    backgroundColor: theme.colors.background,
  },
  topBar: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: theme.spacing.md,
    paddingBottom: theme.spacing.sm,
  },
  closeButton: {
    width: 36,
    height: 36,
    borderRadius: 18,
    backgroundColor: theme.colors.glassFill,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
  },
  closeIconColor: {
    color: theme.colors.text,
  },
  eyebrow: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  scrollContent: {
    padding: theme.spacing.md,
    gap: theme.spacing.md,
    alignItems: 'center',
  },
  badgeArea: {
    alignItems: 'center',
    justifyContent: 'center',
    paddingVertical: theme.spacing.md,
  },
  badgeOuter: {
    width: 100,
    height: 100,
    borderRadius: 50,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.border,
    alignItems: 'center',
    justifyContent: 'center',
  },
  badgeInner: {
    width: 72,
    height: 72,
    borderRadius: 36,
    backgroundColor: theme.colors.glassFill,
    borderWidth: 1,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
  },
  checkIconColor: {
    color: theme.colors.primaryMuted,
  },
  pageTitle: {
    ...theme.fonts.display,
    fontSize: 28,
    color: theme.colors.text,
    textAlign: 'center',
  },
  pageSubtitle: {
    ...theme.fonts.body,
    color: theme.colors.textSecondary,
    textAlign: 'center',
    marginTop: -theme.spacing.sm,
  },
  computationCard: {
    gap: theme.spacing.sm,
    width: '100%',
  },
  computationHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  computationPct: {
    ...theme.fonts.mono,
    color: theme.colors.text,
  },
  progressTrack: {
    height: 4,
    borderRadius: 2,
    backgroundColor: theme.colors.backgroundSelected,
    overflow: 'hidden',
  },
  progressFull: {
    height: '100%',
    width: '100%',
    backgroundColor: theme.colors.primary,
    borderRadius: 2,
  },
  successRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.xs,
  },
  successIconColor: {
    color: theme.colors.success,
  },
  successText: {
    ...theme.fonts.bodySmall,
    color: theme.colors.success,
  },
  hashCard: {
    gap: theme.spacing.sm,
    width: '100%',
  },
  hashHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  hashText: {
    ...theme.fonts.mono,
    color: theme.colors.text,
  },
  twoCol: {
    flexDirection: 'row',
    gap: theme.spacing.sm,
    width: '100%',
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
  zkRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    width: '100%',
  },
  zkLeft: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
  },
  zkIconWrap: {
    width: 36,
    height: 36,
    borderRadius: 18,
    backgroundColor: theme.colors.glassFill,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
  },
  zkIconColor: {
    color: theme.colors.primary,
  },
  zkTitle: {
    ...theme.fonts.bodySmall,
    fontWeight: '600',
    color: theme.colors.text,
  },
  zkSubtitle: {
    ...theme.fonts.label,
    fontSize: 9,
    color: theme.colors.textSecondary,
  },
  infoIconColor: {
    color: theme.colors.textSecondary,
  },
  signatureNotice: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  executeIconColor: {
    color: theme.colors.onPrimary,
  },
}));
