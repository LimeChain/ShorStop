/*
 * JNI shim for pq-code-package/mldsa-native.
 *
 * Three primitives exposed to Kotlin: keypair, sign, verify. The Kotlin
 * side performs the AES-GCM wrapping of the secret key under the MEK
 * using javax.crypto.Cipher (FIPS-validated platform crypto), so JNI
 * stays a thin transport layer over the C library.
 *
 * keypair returns a single concatenated byte array (pk || sk). Splitting
 * it into two return values would require allocating a Java object via
 * JNI; concatenation is simpler and the Kotlin side zeroes the sk slice
 * after wrapping.
 */

#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "mldsa_native.h"

/* ML-DSA-65 sizes (FIPS 204), mirrored from MLDSA_CRYPTO_*BYTES in
 * vendor/mldsa-native/mldsa/src/params.h. Pinned here so the JNI surface
 * doesn't depend on the C library's preprocessor stack at the call site. */
#define MLDSA_PUBLIC_KEY_BYTES 1952
#define MLDSA_SECRET_KEY_BYTES 4032
#define MLDSA_SIGNATURE_BYTES  3309

/* Empty context buffer — FIPS 204 lets the signature context string be
 * empty, in which case the signed payload is the raw message bytes. The
 * Kotlin layer never exposes a context parameter; if the wallet ever
 * needs domain separation, that goes into the message bytes. */
static const uint8_t empty_ctx[1] = {0};

JNIEXPORT jbyteArray JNICALL
Java_expo_modules_pqmldsa_PqMldsaNative_keypair(JNIEnv *env, jclass cls) {
  (void)cls;
  uint8_t pk[MLDSA_PUBLIC_KEY_BYTES];
  uint8_t sk[MLDSA_SECRET_KEY_BYTES];

  if (mldsa_keypair(pk, sk) != 0) {
    return NULL;
  }

  jbyteArray out =
      (*env)->NewByteArray(env, MLDSA_PUBLIC_KEY_BYTES + MLDSA_SECRET_KEY_BYTES);
  if (out == NULL) {
    memset(sk, 0, sizeof(sk));
    return NULL;
  }
  (*env)->SetByteArrayRegion(env, out, 0, MLDSA_PUBLIC_KEY_BYTES,
                             (const jbyte *)pk);
  (*env)->SetByteArrayRegion(env, out, MLDSA_PUBLIC_KEY_BYTES,
                             MLDSA_SECRET_KEY_BYTES, (const jbyte *)sk);
  memset(sk, 0, sizeof(sk));
  return out;
}

JNIEXPORT jbyteArray JNICALL
Java_expo_modules_pqmldsa_PqMldsaNative_sign(JNIEnv *env, jclass cls,
                                             jbyteArray message_java,
                                             jbyteArray sk_java) {
  (void)cls;
  jsize message_len = (*env)->GetArrayLength(env, message_java);
  jsize sk_len = (*env)->GetArrayLength(env, sk_java);
  if (sk_len != MLDSA_SECRET_KEY_BYTES) {
    return NULL;
  }

  jbyte *message = (*env)->GetByteArrayElements(env, message_java, NULL);
  jbyte *sk = (*env)->GetByteArrayElements(env, sk_java, NULL);
  if (message == NULL || sk == NULL) {
    if (message) (*env)->ReleaseByteArrayElements(env, message_java, message, JNI_ABORT);
    if (sk) (*env)->ReleaseByteArrayElements(env, sk_java, sk, JNI_ABORT);
    return NULL;
  }

  uint8_t sig[MLDSA_SIGNATURE_BYTES];
  size_t siglen = 0;
  int rc = mldsa_signature(sig, &siglen, (const uint8_t *)message,
                           (size_t)message_len, empty_ctx, 0,
                           (const uint8_t *)sk);

  (*env)->ReleaseByteArrayElements(env, message_java, message, JNI_ABORT);
  (*env)->ReleaseByteArrayElements(env, sk_java, sk, JNI_ABORT);

  if (rc != 0 || siglen != MLDSA_SIGNATURE_BYTES) {
    return NULL;
  }

  jbyteArray out = (*env)->NewByteArray(env, (jsize)siglen);
  if (out == NULL) {
    return NULL;
  }
  (*env)->SetByteArrayRegion(env, out, 0, (jsize)siglen, (const jbyte *)sig);
  return out;
}

JNIEXPORT jboolean JNICALL
Java_expo_modules_pqmldsa_PqMldsaNative_verify(JNIEnv *env, jclass cls,
                                               jbyteArray sig_java,
                                               jbyteArray message_java,
                                               jbyteArray pk_java) {
  (void)cls;
  jsize sig_len = (*env)->GetArrayLength(env, sig_java);
  jsize message_len = (*env)->GetArrayLength(env, message_java);
  jsize pk_len = (*env)->GetArrayLength(env, pk_java);
  if (pk_len != MLDSA_PUBLIC_KEY_BYTES) {
    return JNI_FALSE;
  }

  jbyte *sig = (*env)->GetByteArrayElements(env, sig_java, NULL);
  jbyte *message = (*env)->GetByteArrayElements(env, message_java, NULL);
  jbyte *pk = (*env)->GetByteArrayElements(env, pk_java, NULL);

  int rc = -1;
  if (sig != NULL && message != NULL && pk != NULL) {
    rc = mldsa_verify((const uint8_t *)sig, (size_t)sig_len,
                      (const uint8_t *)message, (size_t)message_len,
                      empty_ctx, 0, (const uint8_t *)pk);
  }

  if (sig) (*env)->ReleaseByteArrayElements(env, sig_java, sig, JNI_ABORT);
  if (message) (*env)->ReleaseByteArrayElements(env, message_java, message, JNI_ABORT);
  if (pk) (*env)->ReleaseByteArrayElements(env, pk_java, pk, JNI_ABORT);

  return rc == 0 ? JNI_TRUE : JNI_FALSE;
}
