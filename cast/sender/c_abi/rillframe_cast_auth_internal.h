#ifndef RILLFRAME_CAST_AUTH_INTERNAL_H_
#define RILLFRAME_CAST_AUTH_INTERNAL_H_

#include <memory>

#include "cast/common/public/trust_store.h"
#include "cast/sender/c_abi/rillframe_cast_auth.h"
#include "platform/base/byte_span.h"

namespace openscreen::cast {

// Internal constructor also used by synthetic trust-root fixtures. This is
// hidden in the library; the public C ABI always uses the built-in roots.
rillframe_cast_auth_status BeginCastAuth(
    ByteView peer_der,
    ByteBuffer out_nonce,
    std::unique_ptr<TrustStore> device_roots,
    std::unique_ptr<TrustStore> crl_roots,
    rillframe_cast_auth_context** out_context);

}  // namespace openscreen::cast

#endif  // RILLFRAME_CAST_AUTH_INTERNAL_H_
