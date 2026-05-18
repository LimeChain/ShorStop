import Button from '@/components/ui/button';
import { useAuthGate } from '@/context/auth-gate';
import { View } from 'react-native';

export default function TabTwoScreen() {
  const { lock } = useAuthGate();
  return (
    <View>
      <Button label="Lock" onPress={lock}></Button>
    </View>
  );
}
