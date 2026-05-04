const path = require('path');

// Tells RN community autolinking (which Expo SDK 55 forwards to via
// `expoAutolinking.rnConfigCommand` in Podfile/settings.gradle) where to
// find the `mopro-ffi` TurboModule package. Required because the package
// lives outside node_modules — it's emitted by `mopro build --platform
// react-native` into `libs/mopro/mopro-bindings/MoproReactNativeBindings/`.
module.exports = {
  dependencies: {
    'mopro-ffi': {
      root: path.join(
        __dirname,
        '../../../libs/mopro/mopro-bindings/MoproReactNativeBindings',
      ),
      platforms: { ios: {}, android: {} },
    },
  },
};
