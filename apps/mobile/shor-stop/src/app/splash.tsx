import { useSession } from '@/context/auth-context';
import { useLock } from '@/context/lock-context';
import { SplashScreen } from 'expo-router';

SplashScreen.preventAutoHideAsync();

export function SplashScreenController() {
  const { isLoading: sessionLoading } = useSession();
  const { isLoading: lockLoading } = useLock();

  if (!sessionLoading && !lockLoading) {
    SplashScreen.hide();
  }

  return null;
}
