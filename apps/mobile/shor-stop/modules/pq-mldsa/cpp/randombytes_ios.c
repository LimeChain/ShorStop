/*
 * randombytes implementation for iOS.
 *
 * mldsa-native declares `extern void randombytes(uint8_t*, size_t)` and
 * calls it for every entropy draw (keygen seed, signing nonce). We satisfy
 * the symbol here using SecRandomCopyBytes, Apple's audited CSPRNG.
 *
 * On iOS, SecRandomCopyBytes draws from a Yarrow/Fortuna-style pool
 * seeded by the Secure Enclave's hardware entropy. It does not block and
 * cannot fail except under unrecoverable kernel state, where abort() is
 * the correct response — a wallet that signs with bad entropy is worse
 * than a wallet that crashes.
 */

#include <Security/SecRandom.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

void randombytes(uint8_t *out, size_t len) {
  if (out == NULL || len == 0) {
    return;
  }
  if (SecRandomCopyBytes(kSecRandomDefault, len, out) != errSecSuccess) {
    abort();
  }
}
