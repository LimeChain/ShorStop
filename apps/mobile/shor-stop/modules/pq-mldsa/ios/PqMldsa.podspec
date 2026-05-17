require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'PqMldsa'
  s.version        = package['version']
  s.summary        = package['description']
  s.description    = package['description']
  s.license        = 'MIT'
  s.author         = ''
  s.homepage       = 'https://example.invalid/shorstop'
  s.platforms      = { :ios => '15.1', :tvos => '15.1' }
  s.swift_version  = '5.4'
  s.source         = { :git => '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.frameworks = 'Security', 'Foundation'

  # Vendored C library + iOS-specific entropy source + Obj-C facade + Swift module.
  # CocoaPods drops `..`-traversal paths from `source_files`, so the
  # C sources are pulled in via small shim TUs in this directory:
  #   _mldsa_native.c     → SCU aggregator
  #   _mldsa_native_asm.S → AArch64 ASM aggregator
  #   _randombytes_ios.c  → SecRandomCopyBytes-based randombytes
  # Each shim is one `#include` of the real source under `../cpp/...`,
  # resolved by the preprocessor at compile time relative to the
  # shim's actual filesystem location.
  s.source_files = [
    'MldsaNative.{h,m}',
    'PqMldsaModule.swift',
    '_mldsa_native.c',
    '_mldsa_native_asm.S',
    '_randombytes_ios.c'
  ]

  # The aggregator files reference all sources under mldsa-native/mldsa/
  # via relative #include; CocoaPods needs them present in the sandbox
  # without compiling them as standalone TUs.
  s.preserve_paths = '../cpp/mldsa-native/**/*'

  s.public_header_files = 'MldsaNative.h'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_OBJC_BRIDGING_HEADER' => '',
    'HEADER_SEARCH_PATHS' => [
      '"${PODS_TARGET_SRCROOT}/../cpp/mldsa-native/mldsa"',
      '"${PODS_TARGET_SRCROOT}/../cpp/mldsa-native/mldsa/src"',
      '"${PODS_TARGET_SRCROOT}/../cpp/mldsa-native/mldsa/src/fips202"'
    ].join(' '),
    'GCC_PREPROCESSOR_DEFINITIONS' => [
      'MLD_CONFIG_PARAMETER_SET=65',
      'MLD_CONFIG_NAMESPACE_PREFIX=mldsa',
      'MLD_CONFIG_USE_NATIVE_BACKEND_ARITH=1',
      'MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202=1'
    ].join(' '),
    'OTHER_CFLAGS' => '-Wno-unused-function -Wno-unused-parameter'
  }
end
