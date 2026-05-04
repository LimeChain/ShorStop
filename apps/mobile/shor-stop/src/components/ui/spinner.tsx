import { ActivityIndicator, View } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

interface SpinnerProps {
  size?: 'small' | 'large';
}

export function Spinner({ size = 'large' }: SpinnerProps) {
  return (
    <View style={styles.container}>
      <ActivityIndicator size={size} color={styles.indicator.color} />
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    alignItems: 'center',
    justifyContent: 'center',
    padding: theme.spacing.lg,
  },
  indicator: {
    color: theme.colors.primary,
  },
}));
