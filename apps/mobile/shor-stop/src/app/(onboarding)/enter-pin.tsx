import { router } from 'expo-router';
import { useEffect, useState } from 'react';

import Auth from '@/components/ui/auth';
import { useOnboarding } from './_layout';

const PIN_LENGTH = 6;

export default function EnterPin() {
  const { setPin: setChosenPin } = useOnboarding();
  const [pin, setPin] = useState('');

  useEffect(() => {
    if (pin.length === PIN_LENGTH) {
      setChosenPin(pin);
      router.push('/confirm-pin');
    }
  }, [pin, setChosenPin]);

  return <Auth title="Choose PIN" pin={pin} onPinChange={setPin} pinLength={PIN_LENGTH} />;
}
