#ifndef RILLFRAME_CAST_AUTH_H_
#define RILLFRAME_CAST_AUTH_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Mark declarations before MSVC sees the corresponding DLL definitions. */
#if defined(_WIN32) && defined(RILLFRAME_CAST_AUTH_BUILD_DLL)
#define RILLFRAME_CAST_AUTH_API __declspec(dllexport)
#else
#define RILLFRAME_CAST_AUTH_API
#endif

#define RILLFRAME_CAST_AUTH_ABI_1 1u
#define RILLFRAME_CAST_AUTH_NONCE_BYTES 16u
#define RILLFRAME_CAST_AUTH_MAX_TLS_DER_BYTES (16u * 1024u)
#define RILLFRAME_CAST_AUTH_MAX_REPLY_BYTES (64u * 1024u)
#define RILLFRAME_CAST_AUTH_MAX_INTERMEDIATES 8u

typedef struct rillframe_cast_auth_context rillframe_cast_auth_context;
typedef int32_t rillframe_cast_auth_status;
typedef int32_t rillframe_cast_auth_policy;

enum {
  RILLFRAME_CAST_AUTH_OK = 0,
  RILLFRAME_CAST_AUTH_INVALID_ARGUMENT = 1,
  RILLFRAME_CAST_AUTH_SIZE_LIMIT = 2,
  RILLFRAME_CAST_AUTH_TLS_CERTIFICATE = 3,
  RILLFRAME_CAST_AUTH_MALFORMED_REPLY = 4,
  RILLFRAME_CAST_AUTH_ALREADY_USED = 5,
  RILLFRAME_CAST_AUTH_NONCE = 6,
  RILLFRAME_CAST_AUTH_DIGEST = 7,
  RILLFRAME_CAST_AUTH_DEVICE_CERTIFICATE = 8,
  RILLFRAME_CAST_AUTH_CRL = 9,
  RILLFRAME_CAST_AUTH_DEVICE_REVOKED = 10,
  RILLFRAME_CAST_AUTH_SIGNATURE = 11,
  RILLFRAME_CAST_AUTH_REJECTED = 12,
  RILLFRAME_CAST_AUTH_INTERNAL = 13,
};

enum {
  RILLFRAME_CAST_AUTH_POLICY_NONE = 0,
  RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED = 1,
  RILLFRAME_CAST_AUTH_POLICY_AUDIO_ONLY = 2,
};

RILLFRAME_CAST_AUTH_API uint32_t rillframe_cast_auth_abi_version(void);

/*
 * Call after completing TLS, with the DER of that connection's actual peer
 * leaf obtained locally from the TLS stack. The library parses and holds its
 * own certificate and uses the built-in Open Screen device and CRL roots.
 * It neither opens the connection nor validates peer origin on its own.
 *
 * Caller owns input and output buffers and must keep them valid, readable or
 * writable as applicable, and non-overlapping for the call. The nonce buffer
 * must be exactly RILLFRAME_CAST_AUTH_NONCE_BYTES. On success, send that nonce
 * and request SHA-256 on the same connection. The caller owns the returned
 * handle and must release it with rillframe_cast_auth_free(). On failure,
 * a usable out_context is set to NULL.
 */
RILLFRAME_CAST_AUTH_API rillframe_cast_auth_status
rillframe_cast_auth_begin(
    const uint8_t* peer_der,
    size_t peer_der_size,
    uint8_t* out_nonce,
    size_t out_nonce_size,
    rillframe_cast_auth_context** out_context);

/*
 * Verify exactly one serialized CastMessage body, without its 4-byte frame
 * length, read from the same TLS connection. A non-NULL handle is consumed on
 * the first call, even for malformed or missing input. Concurrent verify calls
 * on the same handle are allowed if they use separate buffers; one claims it.
 * The policy output is NONE on failure, where output storage was supplied.
 */
RILLFRAME_CAST_AUTH_API rillframe_cast_auth_status
rillframe_cast_auth_verify(
    rillframe_cast_auth_context* context,
    const uint8_t* reply,
    size_t reply_size,
    rillframe_cast_auth_policy* out_policy);

/*
 * Release exactly once after all calls using the handle have returned. NULL is
 * allowed. The handle is invalid after this call.
 */
RILLFRAME_CAST_AUTH_API void rillframe_cast_auth_free(rillframe_cast_auth_context* context);

#undef RILLFRAME_CAST_AUTH_API

#ifdef __cplusplus
}
#endif

#endif  /* RILLFRAME_CAST_AUTH_H_ */
