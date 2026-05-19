import { router } from 'expo-router';
import { useEffect, useState } from 'react';

import Auth from '@/components/ui/auth';
import { PIN_LENGTH } from '@/constants/pin';
import { SecureString } from '@/security/secure-string';
import { useOnboarding } from './_layout';

export default function EnterPin() {
  const { setPin: setOnboardingPin } = useOnboarding();
  const [pin, setPin] = useState('');

  useEffect(() => {
    if (pin.length !== PIN_LENGTH) return;
    // Promote the typed digits to a SecureString immediately so the
    // onboarding context holds zero-able bytes. The local string state
    // is reset to '' on the same tick — its original immutable buffer
    // still survives in JS heap until GC, but the reachable lifetime
    // is bounded.
    setOnboardingPin(SecureString.fromUtf8(pin));
    setPin('');
    router.push('/confirm-pin');
  }, [pin, setOnboardingPin]);

  return <Auth title="Choose PIN" pin={pin} onPinChange={setPin} pinLength={PIN_LENGTH} />;
}
