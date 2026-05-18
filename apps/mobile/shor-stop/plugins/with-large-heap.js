// Expo config plugin: set android:largeHeap="true" on <application>.
//
// Default Android per-process heap is ~256–512 MB depending on device.
// largeHeap bumps it to the device's "large" cap (typically 1–4 GB on
// modern phones — vendor-set, not a fixed multiplier). The Plonky3
// BIP-39 → Solana prove peaks at ~3.92 GB on Apple Silicon laptops, so
// without this the prover OOM-kills before it finishes the first
// FRI commit.
//
// largeHeap has no effect when the device couldn't have given the
// process more memory anyway, so it's safe to always set. Trade-off
// noted in the Android docs: GC pauses get longer as the heap grows.
// Acceptable for our case — the prove call is a one-shot, not a
// steady-state loop.

const { withAndroidManifest } = require('@expo/config-plugins');

module.exports = function withLargeHeap(config) {
  return withAndroidManifest(config, modConfig => {
    const application = modConfig.modResults.manifest.application?.[0];
    if (!application) {
      throw new Error(
        'withLargeHeap: AndroidManifest.xml has no <application> element to patch.',
      );
    }
    application.$['android:largeHeap'] = 'true';
    return modConfig;
  });
};
