import { StyleSheet } from 'react-native-unistyles';
import { appThemes } from './src/constants/theme';

const settings = {
  adaptiveThemes: true,
};

type AppThemes = typeof appThemes;

declare module 'react-native-unistyles' {
  export interface UnistylesThemes extends AppThemes {}
}

StyleSheet.configure({
  themes: appThemes,
  settings,
});
