import { router } from 'expo-router';
import { Pressable, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

import { Icon } from '@/components/ui/icon';
import { useSession } from '@/context/auth-context';

export default function SettingsScreen() {
  const { signOut } = useSession();
  const insets = useSafeAreaInsets();

  const handleSignOut = () => {
    signOut();
    router.replace('/');
  };

  return (
    <View style={[styles.container, { paddingBottom: insets.bottom + 24 }]}>
      <View style={styles.section}>
        <Pressable
          style={({ pressed }) => [styles.row, pressed && styles.rowPressed]}
          onPress={handleSignOut}
          accessibilityRole="button"
        >
          <View style={styles.rowIconWrap}>
            <Icon name="log-out-outline" size={20} color={styles.destructiveIconColor.color} />
          </View>
          <Text style={styles.rowLabel}>Sign Out</Text>
          <Icon name="chevron-forward" size={16} color={styles.chevronColor.color} />
        </Pressable>
      </View>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flex: 1,
    backgroundColor: theme.colors.background,
    paddingHorizontal: theme.spacing.md,
    paddingTop: theme.spacing.lg,
  },
  section: {
    backgroundColor: theme.colors.backgroundElevated,
    borderRadius: theme.radius.lg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: theme.colors.glassBorder,
    overflow: 'hidden',
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.md,
    padding: theme.spacing.md,
  },
  rowPressed: { opacity: 0.65 },
  rowIconWrap: {
    width: 32,
    height: 32,
    borderRadius: theme.radius.sm,
    backgroundColor: theme.colors.errorMuted,
    alignItems: 'center',
    justifyContent: 'center',
  },
  destructiveIconColor: { color: theme.colors.error },
  rowLabel: {
    ...theme.fonts.body,
    color: theme.colors.error,
    flex: 1,
  },
  chevronColor: { color: theme.colors.textSecondary },
}));
