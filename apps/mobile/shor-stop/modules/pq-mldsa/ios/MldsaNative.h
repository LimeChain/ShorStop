// Objective-C facade over pq-code-package/mldsa-native.
//
// Swift cannot directly call C functions declared in vendored library
// headers without per-target bridging-header plumbing. The cleanest
// alternative is a thin Obj-C wrapper that exposes the three primitives
// we use as class methods; Swift gets automatic interop via the umbrella
// header that CocoaPods generates for the module.
//
// Constants here mirror MLDSA_CRYPTO_PUBLICKEYBYTES / SECRETKEYBYTES /
// BYTES for ML-DSA-65 (FIPS 204). They are declared explicitly so a
// caller reading this header doesn't have to chase the C library's
// preprocessor stack.

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

extern const NSUInteger MldsaPublicKeyBytes;   // 1952
extern const NSUInteger MldsaSecretKeyBytes;   // 4032
extern const NSUInteger MldsaSignatureBytes;   // 3309

@interface MldsaNative : NSObject

// Returns 0 on success. pk must point to MldsaPublicKeyBytes, sk to
// MldsaSecretKeyBytes. Both are filled.
+ (int)keypair:(uint8_t *)pk sk:(uint8_t *)sk;

// Returns 0 on success. sig must point to MldsaSignatureBytes; siglen
// receives the actual length (always MldsaSignatureBytes for ML-DSA-65).
+ (int)signature:(uint8_t *)sig
          siglen:(size_t *)siglen
         message:(const uint8_t *)message
      messageLen:(size_t)messageLen
              sk:(const uint8_t *)sk;

// Returns 0 on success (signature verifies), non-zero on failure.
+ (int)verify:(const uint8_t *)sig
       siglen:(size_t)siglen
      message:(const uint8_t *)message
   messageLen:(size_t)messageLen
           pk:(const uint8_t *)pk;

@end

NS_ASSUME_NONNULL_END
