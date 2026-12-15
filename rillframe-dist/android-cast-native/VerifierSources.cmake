# Reuse only the strict certificate/authentication build inputs; no sender/network sources.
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
set(cast_verifier_logging "${CMAKE_CURRENT_LIST_DIR}/verifier_logging.cc")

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
