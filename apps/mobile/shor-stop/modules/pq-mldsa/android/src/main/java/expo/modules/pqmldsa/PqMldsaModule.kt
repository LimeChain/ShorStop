package expo.modules.pqmldsa

import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// AAD binds the wrapped private-key blob to its purpose. Any cross-vault
// substitution (e.g. swapping in the mnemonic vault's blob) would fail
// the GCM auth check even under the same MEK.
private val VAULT_AAD = "shorstop|v1|pq-mldsa65-sk".toByteArray(Charsets.UTF_8)

private const val MLDSA_PUBLIC_KEY_BYTES = 1952
private const val MLDSA_SECRET_KEY_BYTES = 4032

private const val AES_KEY_BYTES = 32
private const val AES_GCM_NONCE_BYTES = 12
private const val AES_GCM_TAG_BITS = 128
private const val AES_GCM_TAG_BYTES = AES_GCM_TAG_BITS / 8

private class InvalidMekLength : CodedException("invalid_mek_length")
private class InvalidPublicKeyLength : CodedException("invalid_public_key_length")
private class WrappedBlobTooShort : CodedException("wrapped_blob_too_short")
private class UnwrappedLengthMismatch : CodedException("unwrapped_length_mismatch")
private class WrapFailed : CodedException("wrap_failed")
private class UnwrapFailed : CodedException("unwrap_failed")
private class KeygenFailed : CodedException("keygen_failed")
private class SignFailed : CodedException("sign_failed")

class PqMldsaModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("PqMldsa")

    AsyncFunction("generateKeypair") { mek: ByteArray ->
      requireMek(mek)
      val concat = PqMldsaNative.keypair() ?: throw KeygenFailed()
      val pk = concat.copyOfRange(0, MLDSA_PUBLIC_KEY_BYTES)
      val sk = concat.copyOfRange(MLDSA_PUBLIC_KEY_BYTES,
                                  MLDSA_PUBLIC_KEY_BYTES + MLDSA_SECRET_KEY_BYTES)
      // Zero the JNI-returned concat array's secret-key bytes promptly,
      // along with the freshly-allocated sk copy after wrapping.
      concat.fill(0, MLDSA_PUBLIC_KEY_BYTES,
                  MLDSA_PUBLIC_KEY_BYTES + MLDSA_SECRET_KEY_BYTES)
      val wrapped = wrap(sk, mek)
      sk.fill(0)
      mapOf("publicKey" to pk, "wrappedPrivateKey" to wrapped)
    }

    AsyncFunction("sign") { wrappedPrivateKey: ByteArray, message: ByteArray, mek: ByteArray ->
      requireMek(mek)
      val sk = unwrap(wrappedPrivateKey, mek)
      if (sk.size != MLDSA_SECRET_KEY_BYTES) {
        sk.fill(0)
        throw UnwrappedLengthMismatch()
      }
      val sig = try {
        PqMldsaNative.sign(message, sk) ?: throw SignFailed()
      } finally {
        sk.fill(0)
      }
      sig
    }

    Function("verify") { publicKey: ByteArray, message: ByteArray, signature: ByteArray ->
      if (publicKey.size != MLDSA_PUBLIC_KEY_BYTES) {
        throw InvalidPublicKeyLength()
      }
      PqMldsaNative.verify(signature, message, publicKey)
    }
  }

  private fun requireMek(mek: ByteArray) {
    if (mek.size != AES_KEY_BYTES) throw InvalidMekLength()
  }

  private fun wrap(plaintext: ByteArray, mek: ByteArray): ByteArray {
    val nonce = ByteArray(AES_GCM_NONCE_BYTES).also { SecureRandom().nextBytes(it) }
    val cipher = try {
      Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.ENCRYPT_MODE,
             SecretKeySpec(mek, "AES"),
             GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
        updateAAD(VAULT_AAD)
      }
    } catch (_: Exception) { throw WrapFailed() }
    // Java AES-GCM returns ciphertext || tag concatenated.
    val ct = try { cipher.doFinal(plaintext) } catch (_: Exception) { throw WrapFailed() }
    // Wire format: nonce(12) || ciphertext || tag(16). Matches iOS.
    return nonce + ct
  }

  private fun unwrap(blob: ByteArray, mek: ByteArray): ByteArray {
    if (blob.size < AES_GCM_NONCE_BYTES + AES_GCM_TAG_BYTES) {
      throw WrappedBlobTooShort()
    }
    val nonce = blob.copyOfRange(0, AES_GCM_NONCE_BYTES)
    val ct = blob.copyOfRange(AES_GCM_NONCE_BYTES, blob.size)
    return try {
      Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.DECRYPT_MODE,
             SecretKeySpec(mek, "AES"),
             GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
        updateAAD(VAULT_AAD)
        doFinal(ct)
      }
    } catch (_: Exception) { throw UnwrapFailed() }
  }
}

// JNI bridge to vendor/mldsa-native via android/src/main/cpp/pq_mldsa_jni.c.
// Kept as a sibling object rather than a nested class so its method
// names map cleanly to the JNI symbol convention
// Java_expo_modules_pqmldsa_PqMldsaNative_*.
private object PqMldsaNative {
  init { System.loadLibrary("pq_mldsa") }
  @JvmStatic external fun keypair(): ByteArray?
  @JvmStatic external fun sign(message: ByteArray, sk: ByteArray): ByteArray?
  @JvmStatic external fun verify(sig: ByteArray, message: ByteArray, pk: ByteArray): Boolean
}
