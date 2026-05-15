/*
 * randombytes implementation for Android.
 *
 * mldsa-native declares `extern void randombytes(uint8_t*, size_t)` and
 * calls it for every entropy draw (keygen seed, signing nonce). We read
 * directly from /dev/urandom rather than libc's getrandom() shim because
 * /dev/urandom is universally available (every Android version, every
 * ABI) and well-audited; getrandom() in the NDK is only exposed from
 * API 28 onwards and adds no security over /dev/urandom on a system
 * whose CSPRNG was seeded at boot — which on Android is guaranteed long
 * before any app process starts.
 *
 * A failure to obtain entropy is unrecoverable for a wallet; we abort
 * rather than fall through to a degraded signing path.
 */

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

void randombytes(uint8_t *out, size_t len) {
  if (out == NULL || len == 0) {
    return;
  }
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    abort();
  }
  while (len > 0) {
    ssize_t n = read(fd, out, len);
    if (n <= 0) {
      close(fd);
      abort();
    }
    out += (size_t)n;
    len -= (size_t)n;
  }
  close(fd);
}
