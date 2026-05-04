import { useNavigation } from '@react-navigation/native';
import { StyleSheet } from 'react-native-unistyles';

import { IconButton } from './button';
import { Icon } from './icon';

export function BackButton() {
  const navigation = useNavigation();
  return (
    <IconButton
      variant="secondary"
      size="small"
      icon={<Icon name="chevron-back" size={18} color={styles.iconColor.color} />}
      onPress={navigation.goBack}
      accessibilityLabel="Go back"
    />
  );
}

const styles = StyleSheet.create(theme => ({
  iconColor: {
    color: theme.colors.text,
  },
}));
