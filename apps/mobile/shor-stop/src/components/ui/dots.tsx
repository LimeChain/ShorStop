import { View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

interface DotsProps {
  count: number;
  current: number;
}

export function Dots({ count, current }: DotsProps) {
  return (
    <View style={styles.row}>
      {Array.from({ length: count }).map((_, i) => (
        <View key={i} style={i === current ? styles.active : styles.inactive} />
      ))}
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: theme.spacing.sm,
  },
  active: {
    width: 24,
    height: 8,
    borderRadius: theme.radius.full,
    backgroundColor: theme.colors.primary,
  },
  inactive: {
    width: 8,
    height: 8,
    borderRadius: theme.radius.full,
    backgroundColor: theme.colors.textSecondary,
    opacity: 0.4,
  },
}));
