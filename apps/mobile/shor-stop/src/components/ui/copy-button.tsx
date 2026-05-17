import * as Clipboard from 'expo-clipboard';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

import { Icon } from './icon';

const COPIED_FEEDBACK_MS = 1500;

interface CopyButtonProps {
  value: string;
  size?: number;
}

export function CopyButton({ value, size = 18 }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timeoutRef.current !== null) clearTimeout(timeoutRef.current);
    };
  }, []);

  const handleCopy = useCallback(async () => {
    await Clipboard.setStringAsync(value);
    setCopied(true);
    if (timeoutRef.current !== null) clearTimeout(timeoutRef.current);
    timeoutRef.current = setTimeout(() => setCopied(false), COPIED_FEEDBACK_MS);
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
