import { useMemo } from 'react';
import { Text, View } from 'react-native';
import Animated, { useAnimatedProps } from 'react-native-reanimated';
import Svg, { Circle } from 'react-native-svg';
import { StyleSheet } from 'react-native-unistyles';

import type { SharedValue } from 'react-native-reanimated';

const AnimatedCircle = Animated.createAnimatedComponent(Circle);

interface CircularProgressProps {
  progress: SharedValue<number>;
  displayText: string;
  size?: number;
  strokeWidth?: number;
}

export function CircularProgress({
  progress,
  displayText,
  size = 200,
  strokeWidth = 12,
}: CircularProgressProps) {
  const { radius, circumference, cx, cy } = useMemo(() => {
    const r = (size - strokeWidth) / 2;
    return { radius: r, circumference: 2 * Math.PI * r, cx: size / 2, cy: size / 2 };
  }, [size, strokeWidth]);

  const animatedProps = useAnimatedProps(() => ({
    strokeDashoffset: circumference * (1 - progress.value),
  }));

  return (
    <View style={[styles.container, { width: size, height: size }]}>
      <Svg width={size} height={size}>
        {/* Track */}
        <Circle
          cx={cx}
          cy={cy}
          r={radius}
          stroke={styles.track.color}
          strokeWidth={strokeWidth}
          fill="none"
          opacity={0.2}
        />
        {/* Progress arc */}
        <AnimatedCircle
          cx={cx}
          cy={cy}
          r={radius}
          stroke={styles.arc.color}
          strokeWidth={strokeWidth}
          fill="none"
          strokeDasharray={circumference}
          animatedProps={animatedProps}
          strokeLinecap="round"
          rotation="-90"
          origin={`${cx}, ${cy}`}
        />
      </Svg>
      <View style={styles.center}>
        <Text style={styles.text}>{displayText}</Text>
      </View>
    </View>
  );
}

const styles = StyleSheet.create(theme => ({
  container: {
    alignItems: 'center',
    justifyContent: 'center',
  },
  center: {
    position: 'absolute',
    alignItems: 'center',
    justifyContent: 'center',
  },
  text: {
    ...theme.fonts.display,
    fontSize: 40,
    color: theme.colors.text,
  },
  track: {
    color: theme.colors.border,
  },
  arc: {
    color: theme.colors.primary,
  },
}));
