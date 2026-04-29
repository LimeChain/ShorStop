import Button from '@/components/ui/button';
import { Spacing } from '@/constants/theme';
import { router } from 'expo-router';
import { SymbolView } from 'expo-symbols';
import { useCallback } from 'react';
import { Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { StyleSheet } from 'react-native-unistyles';

export default function Welcome() {
  const insets = useSafeAreaInsets();
  const handleGetStarted = useCallback(() => router.push('/enter-pin'), []);

  return (
    <View
      style={[
        styles.container,
        {
          paddingTop: insets.top + Spacing.lg,
          paddingBottom: insets.bottom + Spacing.lg,
        },
      ]}
    >
      <View style={styles.hero}>
        <View style={styles.stack}>
          <View style={styles.squircleOuter} />
          <View style={styles.squircleInner}>
            <SymbolView
              name="lock.shield.fill"
              tintColor={styles.shieldColor.color}
              size={56}
              resizeMode="scaleAspectFit"
            />
          </View>
        </View>

        <Text style={styles.title}>Shor Stop</Text>
        <Text style={styles.subtitle}>
          Secure your legacy assets{'\n'}against the quantum threat.
        </Text>
      </View>

      <View style={styles.footer}>
        <View style={styles.tray}>
          <Button
            label="Get Started"
            haptic="medium"
            rightIcon={
              <SymbolView
                name="arrow.right"
                tintColor={styles.arrowColor.color}
                size={18}
                resizeMode="scaleAspectFit"
              />
            }
            onPress={handleGetStarted}
          />
        </View>
      </View>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    flex: 1,
    paddingHorizontal: theme.spacing.margin,
    justifyContent: 'space-between',
    backgroundColor: theme.colors.background,
  },
  hero: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    gap: theme.spacing.lg,
  },
  stack: {
    width: 170,
    height: 170,
    alignItems: 'center',
    justifyContent: 'center',
    marginBottom: theme.spacing.md,
  },
  squircleOuter: {
    position: 'absolute',
    width: 170,
    height: 170,
    borderRadius: theme.radius.xl,
    borderWidth: 1,
    borderColor: theme.colors.primaryGlow,
    transform: [{ rotate: '-12deg' }],
  },
  squircleInner: {
    width: 130,
    height: 130,
    borderRadius: theme.radius.xl,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.glassFill,
    borderColor: theme.colors.glassBorder,
    alignItems: 'center',
    justifyContent: 'center',
  },
  title: {
    ...theme.fonts.title,
    textAlign: 'center',
    textTransform: 'uppercase',
    color: theme.colors.primary,
  },
  subtitle: {
    ...theme.fonts.subtitle,
    textAlign: 'center',
    color: theme.colors.textSecondary,
  },
  footer: {
    gap: theme.spacing.md,
  },
  tray: {
    borderRadius: theme.radius.xl,
    padding: theme.spacing.sm,
    borderWidth: StyleSheet.hairlineWidth,
    backgroundColor: theme.colors.backgroundElevated,
    borderColor: theme.colors.border,
    shadowColor: theme.colors.primaryGlow,
    shadowOffset: { width: 0, height: 0 },
    shadowOpacity: 1,
    shadowRadius: 28,
    elevation: 12,
  },
  shieldColor: {
    color: theme.colors.primary,
  },
  arrowColor: {
    color: theme.colors.onPrimary,
  },
}));
