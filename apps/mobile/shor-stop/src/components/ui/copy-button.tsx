import * as Clipboard from 'expo-clipboard';
import { useCallback, useState } from 'react';
import { Pressable } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Icon } from './icon';

interface CopyButtonProps {
  value: string;
  size?: number;
}

export function CopyButton({ value, size = 18 }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = useCallback(async () => {
    await Clipboard.setStringAsync(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }, [value]);

  return (
    <Pressable
      onPress={handleCopy}
      hitSlop={8}
      accessibilityRole="button"
      accessibilityLabel="Copy to clipboard"
    >
      <Icon
        name={copied ? 'checkmark' : 'copy-outline'}
        size={size}
        color={copied ? styles.copied.color : styles.idle.color}
      />
    </Pressable>
  );
}

const styles = StyleSheet.create(theme => ({
  idle: { color: theme.colors.textSecondary },
  copied: { color: theme.colors.success },
}));
