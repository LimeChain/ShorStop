/*
 * Shim: pulls in the AArch64 ASM aggregator. Same reason as
 * _mldsa_native.c — CocoaPods can't reach paths outside `ios/`.
 */
#include "../cpp/mldsa-native/mldsa/mldsa_native_asm.S"
