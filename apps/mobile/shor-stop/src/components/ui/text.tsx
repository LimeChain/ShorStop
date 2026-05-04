import { type ReactNode } from 'react';
import { Text } from 'react-native';
import { StyleSheet } from 'react-native-unistyles';

interface SectionLabelProps {
  text: string;
}

export function SectionLabel({ text }: SectionLabelProps) {
  return <Text style={styles.sectionLabel}>{text}</Text>;
}

interface ParagraphProps {
  children: ReactNode;
  secondary?: boolean;
}

export function Paragraph({ children, secondary = false }: ParagraphProps) {
  styles.useVariants({ secondary });
  return <Text style={styles.paragraph}>{children}</Text>;
}

const styles = StyleSheet.create(theme => ({
  sectionLabel: {
    ...theme.fonts.label,
    color: theme.colors.textSecondary,
  },
  paragraph: {
    ...theme.fonts.body,
    variants: {
      secondary: {
        true: { color: theme.colors.textSecondary },
        false: { color: theme.colors.text },
      },
    },
  },
}));
