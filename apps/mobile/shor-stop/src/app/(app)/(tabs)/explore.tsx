import Button from '@/components/ui/button';
import { useSession } from '@/context/auth-context';
import { View } from 'react-native';

export default function TabTwoScreen() {
  const { signOut } = useSession();
  return (
    <View>
      <Button label="Log out" onPress={signOut}></Button>
    </View>
  );
}
