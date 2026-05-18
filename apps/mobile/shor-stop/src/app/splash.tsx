import { useAuthGate } from '@/context/auth-gate';
import { SplashScreen } from 'expo-router';

SplashScreen.preventAutoHideAsync();

export function SplashScreenController() {
  const { phase } = useAuthGate();

  if (phase !== 'hydrating') {
    SplashScreen.hide();
  }

  return null;
}
