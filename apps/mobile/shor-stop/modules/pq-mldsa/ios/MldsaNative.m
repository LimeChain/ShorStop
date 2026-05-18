#import "MldsaNative.h"

// The vendored library's namespaced API. With MLD_CONFIG_NAMESPACE_PREFIX
// set to "mldsa" by the podspec, the underlying symbols are exported as
// mldsa_keypair / mldsa_signature / mldsa_verify.
#import "mldsa_native.h"

const NSUInteger MldsaPublicKeyBytes = 1952;
const NSUInteger MldsaSecretKeyBytes = 4032;
const NSUInteger MldsaSignatureBytes = 3309;

@implementation MldsaNative

+ (int)keypair:(uint8_t *)pk sk:(uint8_t *)sk {
  return mldsa_keypair(pk, sk);
}

+ (int)signature:(uint8_t *)sig
          siglen:(size_t *)siglen
         message:(const uint8_t *)message
      messageLen:(size_t)messageLen
              sk:(const uint8_t *)sk {
  // Empty context: per FIPS 204 the context bytes are prepended to the
  // message before hashing. We never use the context field; signatures
  // are over the message bytes alone.
  static const uint8_t empty_ctx[1] = {0};
  return mldsa_signature(sig, siglen, message, messageLen, empty_ctx, 0, sk);
}

+ (int)verify:(const uint8_t *)sig
       siglen:(size_t)siglen
      message:(const uint8_t *)message
   messageLen:(size_t)messageLen
           pk:(const uint8_t *)pk {
  static const uint8_t empty_ctx[1] = {0};
  return mldsa_verify(sig, siglen, message, messageLen, empty_ctx, 0, pk);
}

@end
