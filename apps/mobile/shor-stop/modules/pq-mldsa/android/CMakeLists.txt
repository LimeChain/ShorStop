cmake_minimum_required(VERSION 3.22)

project(pq_mldsa LANGUAGES C ASM)

set(MLDSA_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../cpp/mldsa-native)

# Two SCU aggregator files cover the entire library. Per-file backends
# under mldsa/src/native/aarch64 and mldsa/src/fips202/native/aarch64
# are #included by these aggregators conditionally on MLD_SYS_AARCH64,
# which sys.h auto-defines when __AARCH64EL__ is set. We only ship
# aarch64 ABIs (see build.gradle abiFilters), so the x86_64 #include
# blocks are never reached.
add_library(pq_mldsa SHARED
  ${MLDSA_DIR}/mldsa/mldsa_native.c
  ${MLDSA_DIR}/mldsa/mldsa_native_asm.S
  ${CMAKE_CURRENT_SOURCE_DIR}/../cpp/randombytes_android.c
  ${CMAKE_CURRENT_SOURCE_DIR}/src/main/cpp/pq_mldsa_jni.c
)

target_include_directories(pq_mldsa PRIVATE
  ${MLDSA_DIR}/mldsa
  ${MLDSA_DIR}/mldsa/src
  ${MLDSA_DIR}/mldsa/src/fips202
)

target_compile_definitions(pq_mldsa PRIVATE
  MLD_CONFIG_PARAMETER_SET=65
  MLD_CONFIG_NAMESPACE_PREFIX=mldsa
  MLD_CONFIG_USE_NATIVE_BACKEND_ARITH=1
  MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202=1
)

target_compile_options(pq_mldsa PRIVATE
  -Wno-unused-function
  -Wno-unused-parameter
  -O2
)

# log is needed for any future __android_log_print debugging; harmless
# when unused.
find_library(log-lib log)
target_link_libraries(pq_mldsa ${log-lib})
