/*
 * Shim translation unit: brings the vendored mldsa-native C library
 * into the Pod's compilation by #include of the SCU aggregator.
 *
 * CocoaPods silently drops `../cpp/...` entries from `s.source_files`
 * when materialising the Xcode build phase, so the C sources can't
 * live outside `ios/`. Including them here makes the preprocessor
 * paste them into this TU at compile time. The actual sources still
 * live at `modules/pq-mldsa/cpp/mldsa-native/` so the Android CMake
 * build can reference them directly.
 */
#include "../cpp/mldsa-native/mldsa/mldsa_native.c"
