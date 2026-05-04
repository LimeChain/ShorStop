const { getDefaultConfig } = require('expo/metro-config');
const path = require('path');

const projectRoot = __dirname;
const moproBindingsRoot = path.resolve(
  projectRoot,
  '../../../libs/mopro/mopro-bindings/MoproReactNativeBindings',
);

const config = getDefaultConfig(projectRoot);

// The mopro bindings package lives outside the project root. Tell Metro
// to:
//   1. watch it for HMR (so source edits to the bindings ripple through);
//   2. include its dir as a nodeModulesPaths entry so `import 'mopro-ffi'`
//      resolves there as well as in the local node_modules.
//
// We deliberately leave hierarchical lookup ENABLED (the default) so Metro
// can still walk up from any file to find packages — that's how nested
// transitive deps like `@react-native/virtualized-lists` are located when
// npm hoists them oddly.
config.watchFolders = [...(config.watchFolders ?? []), moproBindingsRoot];

config.resolver.nodeModulesPaths = [
  ...(config.resolver.nodeModulesPaths ?? []),
  path.resolve(projectRoot, 'node_modules'),
  moproBindingsRoot,
];

module.exports = config;
