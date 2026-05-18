import CryptoKit
import ExpoModulesCore
import Foundation

// AAD binds the wrapped private-key blob to its purpose. A swap with
// another vault entry (e.g. the mnemonic blob) under the same MEK would
// fail the GCM auth check.
private let vaultAAD: Data = "shorstop|v1|pq-mldsa65-sk".data(using: .utf8)!

private let aesKeyBytes = 32
private let aesGcmNonceBytes = 12
private let aesGcmTagBytes = 16

private enum PqError: String, Error {
  case invalidMekLength
  case invalidPublicKeyLength
  case wrappedBlobTooShort
  case unwrappedLengthMismatch
  case wrapFailed
  case unwrapFailed
  case keygenFailed
  case signFailed
}

public class PqMldsaModule: Module {
  public func definition() -> ModuleDefinition {
    Name("PqMldsa")

    // generateKeypair(mek): generates an ML-DSA-65 keypair, returns the
    // public key concatenated with the AES-GCM-wrapped secret key as a
    // single Data buffer. The JS facade splits at PUBLIC_KEY_BYTES.
    //
    // Wire format: pk(1952) || nonce(12) || ciphertext(4032) || tag(16).
    // Total: 6012 bytes.
    //
    // We return a single Data instead of a [String: Data] dict because
    // Expo Modules SDK's dictionary marshaling for Data values appears
    // to hang silently for Data-typed dict values. Stock Expo modules
    // (expo-secure-store, etc.) only ever return primitives or `Record` structs;
    // the path through ConvertibleResult is presumably unexercised. Single
    // Data is the simplest cross-platform shape.
    AsyncFunction("generateKeypair") { (mek: Data) -> Data in
      try Self.requireMek(mek)
      var pk = Data(count: Int(MldsaPublicKeyBytes))
      var sk = Data(count: Int(MldsaSecretKeyBytes))

      let rc = pk.withUnsafeMutableBytes { pkBuf -> Int32 in
        sk.withUnsafeMutableBytes { skBuf -> Int32 in
          MldsaNative.keypair(
            pkBuf.baseAddress!.assumingMemoryBound(to: UInt8.self),
            sk: skBuf.baseAddress!.assumingMemoryBound(to: UInt8.self)
          )
        }
      }
      guard rc == 0 else { throw PqError.keygenFailed }

      let wrapped = try Self.wrap(plaintext: sk, mek: mek)
      Self.zero(&sk)
      var combined = Data(capacity: pk.count + wrapped.count)
      combined.append(pk)
      combined.append(wrapped)
      return combined
    }

    // sign(wrappedPrivateKey, message, mek): unwraps the secret key,
    // produces a 3309 B ML-DSA-65 signature, zeroes the unwrapped key.
    AsyncFunction("sign") { (wrappedPrivateKey: Data, message: Data, mek: Data) -> Data in
      try Self.requireMek(mek)
      var sk = try Self.unwrap(blob: wrappedPrivateKey, mek: mek)
      guard sk.count == Int(MldsaSecretKeyBytes) else {
        Self.zero(&sk)
        throw PqError.unwrappedLengthMismatch
      }

      var sig = Data(count: Int(MldsaSignatureBytes))
      var siglen: size_t = 0

      let rc = sig.withUnsafeMutableBytes { sigBuf -> Int32 in
        message.withUnsafeBytes { msgBuf -> Int32 in
          sk.withUnsafeBytes { skBuf -> Int32 in
            MldsaNative.signature(
              sigBuf.baseAddress!.assumingMemoryBound(to: UInt8.self),
              siglen: &siglen,
              message: msgBuf.baseAddress!.assumingMemoryBound(to: UInt8.self),
              messageLen: message.count,
              sk: skBuf.baseAddress!.assumingMemoryBound(to: UInt8.self)
            )
          }
        }
      }
      Self.zero(&sk)
      guard rc == 0 else { throw PqError.signFailed }
      return sig.prefix(siglen)
    }

    // verify(publicKey, message, signature): returns true iff the
    // signature is a valid ML-DSA-65 signature over the message under
    // the public key.
    Function("verify") { (publicKey: Data, message: Data, signature: Data) -> Bool in
      guard publicKey.count == Int(MldsaPublicKeyBytes) else {
        throw PqError.invalidPublicKeyLength
      }
      let rc = signature.withUnsafeBytes { sigBuf -> Int32 in
        message.withUnsafeBytes { msgBuf -> Int32 in
          publicKey.withUnsafeBytes { pkBuf -> Int32 in
            MldsaNative.verify(
              sigBuf.baseAddress!.assumingMemoryBound(to: UInt8.self),
              siglen: signature.count,
              message: msgBuf.baseAddress!.assumingMemoryBound(to: UInt8.self),
              messageLen: message.count,
              pk: pkBuf.baseAddress!.assumingMemoryBound(to: UInt8.self)
            )
          }
        }
      }
      return rc == 0
    }
  }

  private static func requireMek(_ mek: Data) throws {
    if mek.count != aesKeyBytes { throw PqError.invalidMekLength }
  }

  private static func wrap(plaintext: Data, mek: Data) throws -> Data {
    let key = SymmetricKey(data: mek)
    let sealed: AES.GCM.SealedBox
    do {
      sealed = try AES.GCM.seal(plaintext, using: key, authenticating: vaultAAD)
    } catch {
      throw PqError.wrapFailed
    }
    // Wire format: nonce(12) || ciphertext || tag(16). Matches the
    // Android side so blobs are portable between platforms.
    var blob = Data(capacity: aesGcmNonceBytes + sealed.ciphertext.count + aesGcmTagBytes)
    blob.append(contentsOf: sealed.nonce)
    blob.append(sealed.ciphertext)
    blob.append(sealed.tag)
    return blob
  }

  private static func unwrap(blob: Data, mek: Data) throws -> Data {
    guard blob.count >= aesGcmNonceBytes + aesGcmTagBytes else {
      throw PqError.wrappedBlobTooShort
    }
    let nonceData = blob.prefix(aesGcmNonceBytes)
    let tagData = blob.suffix(aesGcmTagBytes)
    let ciphertext = blob.dropFirst(aesGcmNonceBytes).dropLast(aesGcmTagBytes)
    let key = SymmetricKey(data: mek)
    do {
      let nonce = try AES.GCM.Nonce(data: nonceData)
      let sealed = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tagData)
      return try AES.GCM.open(sealed, using: key, authenticating: vaultAAD)
    } catch {
      throw PqError.unwrapFailed
    }
  }

  private static func zero(_ data: inout Data) {
    data.withUnsafeMutableBytes { buf in
      if let p = buf.baseAddress { memset_s(p, buf.count, 0, buf.count) }
    }
  }
}
