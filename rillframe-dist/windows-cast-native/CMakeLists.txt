cmake_minimum_required(VERSION 3.22)
cmake_policy(SET CMP0091 NEW)
set(static_msvc_runtime "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_MSVC_RUNTIME_LIBRARY "${static_msvc_runtime}")
project(RillframeWindowsCastAuth LANGUAGES C CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "The Cast verifier target requires 64-bit Windows.")
endif()
# Normalize before expanding lists into target sources, even for callers that
# bypass the PowerShell wrapper and use untyped cache values.
string(REPLACE "\\" "/" openscreen "${OPENSCREEN_CHECKOUT}")
string(REPLACE "\\" "/" host_protoc "${RILLFRAME_HOST_PROTOC}")
if(NOT EXISTS "${openscreen}/cast/sender/c_abi/rillframe_cast_auth.cc")
  message(FATAL_ERROR "Set OPENSCREEN_CHECKOUT to the pinned, patched Open Screen source.")
endif()
if(CMAKE_CROSSCOMPILING AND NOT host_protoc)
  message(FATAL_ERROR "Cross compilation needs a host protoc built from the pinned Protobuf source.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(BUILD_SHARED_LIBS OFF)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(OPENSSL_NO_ASM ON CACHE BOOL "" FORCE)
set(ABSL_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(ABSL_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
set(ABSL_PROPAGATE_CXX_STD ON CACHE BOOL "" FORCE)
set(protobuf_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(protobuf_BUILD_CONFORMANCE OFF CACHE BOOL "" FORCE)
set(protobuf_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(protobuf_BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(protobuf_INSTALL OFF CACHE BOOL "" FORCE)
set(protobuf_LOCAL_DEPENDENCIES_ONLY ON CACHE BOOL "" FORCE)
set(protobuf_WITH_ZLIB OFF CACHE BOOL "" FORCE)
# Abseil and Protobuf each override the inherited CRT in their own CMake scope.
# Keep the verifier and the bundled protoc executable on the same static CRT.
set(ABSL_MSVC_STATIC_RUNTIME ON CACHE BOOL "" FORCE)
set(protobuf_MSVC_STATIC_RUNTIME ON CACHE BOOL "" FORCE)

if(host_protoc)
  set(protobuf_BUILD_PROTOC_BINARIES OFF CACHE BOOL "" FORCE)
  set(protobuf_BUILD_LIBPROTOC OFF CACHE BOOL "" FORCE)
  set(protobuf_BUILD_LIBUPB OFF CACHE BOOL "" FORCE)
  execute_process(
    COMMAND "${host_protoc}" --version
    RESULT_VARIABLE protoc_exit
    OUTPUT_VARIABLE protoc_version
    OUTPUT_STRIP_TRAILING_WHITESPACE)
  if(NOT protoc_exit EQUAL 0 OR NOT protoc_version STREQUAL "libprotoc 33.6")
    message(FATAL_ERROR "Expected host libprotoc 33.6 from the pinned Open Screen checkout.")
  endif()
  set(protoc_command "${host_protoc}")
else()
  set(protobuf_BUILD_PROTOC_BINARIES ON CACHE BOOL "" FORCE)
  set(protobuf_BUILD_LIBPROTOC ON CACHE BOOL "" FORCE)
  # The bundled libprotoc links libupb and uses its bootstrap descriptors.
  set(protobuf_BUILD_LIBUPB ON CACHE BOOL "" FORCE)
  set(protoc_command protoc)
endif()

add_subdirectory("${openscreen}/third_party/boringssl/src" boringssl EXCLUDE_FROM_ALL)
add_subdirectory("${openscreen}/third_party/abseil/src" abseil EXCLUDE_FROM_ALL)
if(MINGW)
  # cctz's POSIX branch tests _MSC_VER rather than _WIN32. MinGW still
  # uses the Windows CRT: its file open is blocking, with an explicit
  # no-inheritance flag.
  target_compile_definitions(absl_time_zone PRIVATE
    O_NONBLOCK=0 O_CLOEXEC=_O_NOINHERIT)
endif()
add_subdirectory("${openscreen}/third_party/protobuf" protobuf EXCLUDE_FROM_ALL)

set(generated "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(proto_paths
  cast/common/certificate/proto/revocation.proto
  cast/common/channel/proto/cast_channel.proto)
set(generated_sources "")
foreach(proto IN LISTS proto_paths)
  string(REGEX REPLACE "\\.proto$" ".pb.cc" generated_source "${proto}")
  string(REGEX REPLACE "\\.proto$" ".pb.h" generated_header "${proto}")
  add_custom_command(
    OUTPUT "${generated}/${generated_source}" "${generated}/${generated_header}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${generated}"
    COMMAND "${protoc_command}" --cpp_out=${generated} --proto_path=${openscreen} "${openscreen}/${proto}"
    DEPENDS "${openscreen}/${proto}" "${protoc_command}"
    VERBATIM)
  list(APPEND generated_sources "${generated}/${generated_source}")
endforeach()

# Deliberately exclude Open Screen's POSIX platform, Cast socket, discovery,
# sender factory, and receiver. Rust owns the transport.
set(verifier_sources
  cast/sender/c_abi/rillframe_cast_auth.cc
  cast/sender/channel/cast_auth_util.cc
  cast/common/certificate/boringssl_parsed_certificate.cc
  cast/common/certificate/boringssl_trust_store.cc
  cast/common/certificate/boringssl_util.cc
  cast/common/certificate/cast_cert_validator.cc
  cast/common/certificate/cast_crl.cc
  cast/common/certificate/date_time.cc
  platform/base/error.cc
  platform/impl/time.cc
  util/crypto/certificate_utils.cc
  util/crypto/pem_helpers.cc
  util/crypto/sha2.cc)
list(TRANSFORM verifier_sources PREPEND "${openscreen}/")

function(add_cast_verifier target)
  add_library(${target} SHARED
    ${verifier_sources} ${generated_sources} verifier_logging.cc)
  set_target_properties(${target} PROPERTIES PREFIX "" WINDOWS_EXPORT_ALL_SYMBOLS OFF)
  target_include_directories(${target} PRIVATE "${openscreen}" "${generated}")
  target_compile_definitions(${target} PRIVATE RILLFRAME_CAST_AUTH_BUILD_DLL)
  target_link_libraries(${target} PRIVATE crypto protobuf::libprotobuf-lite)
  if(MINGW)
    target_link_options(${target} PRIVATE -static -Wl,--exclude-all-symbols)
  endif()
endfunction()

add_cast_verifier(rillframe_cast_auth)
option(RILLFRAME_BUILD_CAST_FIXTURE "Build a separate synthetic-roots DLL for tests" OFF)
if(RILLFRAME_BUILD_CAST_FIXTURE)
  file(READ "${openscreen}/cast/sender/c_abi/rillframe_cast_auth.cc" abi_source)
  if(NOT abi_source MATCHES "RILLFRAME_CAST_AUTH_TEST_FIXTURE_ROOTS"
     OR NOT EXISTS "${openscreen}/cast/sender/c_abi/test_roots.inc")
    message(FATAL_ERROR "Apply the test fixture patch and generate the synthetic roots first.")
  endif()
  add_cast_verifier(rillframe_cast_auth_fixture)
  target_compile_definitions(rillframe_cast_auth_fixture PRIVATE
    RILLFRAME_CAST_AUTH_TEST_FIXTURE_ROOTS)
endif()

add_executable(rillframe_cast_auth_c_smoke EXCLUDE_FROM_ALL
  "${openscreen}/cast/sender/c_abi/rillframe_cast_auth_c_smoke.c")
target_include_directories(rillframe_cast_auth_c_smoke PRIVATE "${openscreen}/cast/sender/c_abi")
target_link_libraries(rillframe_cast_auth_c_smoke PRIVATE rillframe_cast_auth)
if(MINGW)
  target_link_options(rillframe_cast_auth_c_smoke PRIVATE -static)
endif()

# Fail at configure time if a pinned dependency has selected a different CRT.
set(crt_targets absl_base absl_log_globals libprotobuf-lite crypto
  rillframe_cast_auth rillframe_cast_auth_c_smoke)
if(NOT host_protoc)
  list(APPEND crt_targets libprotobuf libupb libprotoc protoc)
endif()
foreach(target IN LISTS crt_targets)
  get_target_property(runtime ${target} MSVC_RUNTIME_LIBRARY)
  if(NOT runtime STREQUAL static_msvc_runtime)
    message(FATAL_ERROR "${target} selects ${runtime}; expected ${static_msvc_runtime}.")
  endif()
endforeach()
