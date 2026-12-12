#include "cast/sender/c_abi/rillframe_cast_auth_internal.h"

#include <algorithm>
#include <atomic>
#include <memory>
#include <utility>

#include "cast/common/channel/proto/cast_channel.pb.h"
#include "cast/common/public/parsed_certificate.h"
#include "cast/sender/channel/cast_auth_util.h"
#include "platform/base/error.h"

using openscreen::ByteView;
using openscreen::Error;
using openscreen::cast::AuthContext;
using openscreen::cast::ParsedCertificate;
using openscreen::cast::TrustStore;

struct rillframe_cast_auth_context {
  rillframe_cast_auth_context(
      AuthContext nonce,
      std::unique_ptr<ParsedCertificate> peer,
      std::unique_ptr<TrustStore> device,
      std::unique_ptr<TrustStore> crl)
      : nonce(std::move(nonce)),
        peer(std::move(peer)),
        device_roots(std::move(device)),
        crl_roots(std::move(crl)) {}

  std::atomic_flag used;
  AuthContext nonce;
  std::unique_ptr<ParsedCertificate> peer;
  std::unique_ptr<TrustStore> device_roots;
  std::unique_ptr<TrustStore> crl_roots;
};

namespace {

rillframe_cast_auth_status CastAuthStatus(Error::Code error) {
  switch (error) {
    case Error::Code::kCastV2WrongPayloadType:
    case Error::Code::kCastV2NoPayload:
    case Error::Code::kCastV2PayloadParsingFailed:
    case Error::Code::kCastV2MessageError:
    case Error::Code::kCastV2NoResponse:
    case Error::Code::kCastV2InvalidMessage:
      return RILLFRAME_CAST_AUTH_MALFORMED_REPLY;
    case Error::Code::kCastV2TlsCertValidityPeriodTooLong:
    case Error::Code::kCastV2TlsCertValidStartDateInFuture:
    case Error::Code::kCastV2TlsCertExpired:
    case Error::Code::kErrCertSerialize:
      return RILLFRAME_CAST_AUTH_TLS_CERTIFICATE;
    case Error::Code::kCastV2SenderNonceMismatch:
      return RILLFRAME_CAST_AUTH_NONCE;
    case Error::Code::kCastV2DigestUnsupported:
      return RILLFRAME_CAST_AUTH_DIGEST;
    case Error::Code::kCastV2CertNotSignedByTrustedCa:
    case Error::Code::kCastV2PeerCertEmpty:
    case Error::Code::kErrCertsParse:
      return RILLFRAME_CAST_AUTH_DEVICE_CERTIFICATE;
    case Error::Code::kErrCrlInvalid:
      return RILLFRAME_CAST_AUTH_CRL;
    case Error::Code::kErrCertsRevoked:
      return RILLFRAME_CAST_AUTH_DEVICE_REVOKED;
    case Error::Code::kCastV2SignedBlobsMismatch:
    case Error::Code::kCastV2SignatureEmpty:
      return RILLFRAME_CAST_AUTH_SIGNATURE;
    case Error::Code::kCertificateValidationError:
      return RILLFRAME_CAST_AUTH_INTERNAL;
    default:
      return RILLFRAME_CAST_AUTH_REJECTED;
  }
}

}  // namespace

namespace openscreen::cast {

rillframe_cast_auth_status BeginCastAuth(
    ByteView peer_der,
    ByteBuffer out_nonce,
    std::unique_ptr<TrustStore> device_roots,
    std::unique_ptr<TrustStore> crl_roots,
    rillframe_cast_auth_context** out_context) {
  *out_context = nullptr;
  if (peer_der.empty() ||
      out_nonce.size() != RILLFRAME_CAST_AUTH_NONCE_BYTES) {
    return RILLFRAME_CAST_AUTH_INVALID_ARGUMENT;
  }
  if (peer_der.size() > RILLFRAME_CAST_AUTH_MAX_TLS_DER_BYTES) {
    return RILLFRAME_CAST_AUTH_SIZE_LIMIT;
  }
  auto parsed = ParsedCertificate::ParseFromDER(peer_der);
  if (!parsed) {
    return RILLFRAME_CAST_AUTH_TLS_CERTIFICATE;
  }
  // The upstream DER reader can accept a valid X509 prefix. Require the full
  // input, so the verifier binds the reply to exactly the bytes supplied here.
  auto encoded = parsed.value()->SerializeToDER(0);
  if (!encoded || !std::ranges::equal(encoded.value(), peer_der)) {
    return RILLFRAME_CAST_AUTH_TLS_CERTIFICATE;
  }

  auto nonce = AuthContext::CreateFresh();
  if (!nonce || nonce.value().nonce().size() != out_nonce.size() ||
      !device_roots || !crl_roots) {
    return RILLFRAME_CAST_AUTH_INTERNAL;
  }
  auto context = std::make_unique<rillframe_cast_auth_context>(
      std::move(nonce.value()), std::move(parsed.value()),
      std::move(device_roots), std::move(crl_roots));
  std::ranges::copy(context->nonce.nonce(), out_nonce.begin());
  *out_context = context.release();
  return RILLFRAME_CAST_AUTH_OK;
}

}  // namespace openscreen::cast

// Export only the C ABI entry points on both platforms.
#ifdef _WIN32
#define RILLFRAME_EXPORT __declspec(dllexport)
#else
#define RILLFRAME_EXPORT __attribute__((visibility("default")))
#endif

extern "C" RILLFRAME_EXPORT uint32_t rillframe_cast_auth_abi_version(void) {
  return RILLFRAME_CAST_AUTH_ABI_1;
}

extern "C" RILLFRAME_EXPORT rillframe_cast_auth_status rillframe_cast_auth_begin(
    const uint8_t* peer_der,
    size_t peer_der_size,
    uint8_t* out_nonce,
    size_t out_nonce_size,
    rillframe_cast_auth_context** out_context) {
  if (!out_context) {
    return RILLFRAME_CAST_AUTH_INVALID_ARGUMENT;
  }
  *out_context = nullptr;
  if (!peer_der || peer_der_size == 0 || !out_nonce ||
      out_nonce_size != RILLFRAME_CAST_AUTH_NONCE_BYTES) {
    return RILLFRAME_CAST_AUTH_INVALID_ARGUMENT;
  }
  if (peer_der_size > RILLFRAME_CAST_AUTH_MAX_TLS_DER_BYTES) {
    return RILLFRAME_CAST_AUTH_SIZE_LIMIT;
  }
  return openscreen::cast::BeginCastAuth(
      ByteView(peer_der, peer_der_size),
      openscreen::ByteBuffer(out_nonce, out_nonce_size),
      openscreen::cast::CastTrustStore::Create(),
      openscreen::cast::CastCRLTrustStore::Create(), out_context);
}

extern "C" RILLFRAME_EXPORT rillframe_cast_auth_status rillframe_cast_auth_verify(
    rillframe_cast_auth_context* context,
    const uint8_t* reply,
    size_t reply_size,
    rillframe_cast_auth_policy* out_policy) {
  if (out_policy) {
    *out_policy = RILLFRAME_CAST_AUTH_POLICY_NONE;
  }
  if (!context) {
    return RILLFRAME_CAST_AUTH_INVALID_ARGUMENT;
  }
  if (context->used.test_and_set(std::memory_order_relaxed)) {
    return RILLFRAME_CAST_AUTH_ALREADY_USED;
  }
  if (!out_policy || !reply || reply_size == 0) {
    return RILLFRAME_CAST_AUTH_INVALID_ARGUMENT;
  }
  if (reply_size > RILLFRAME_CAST_AUTH_MAX_REPLY_BYTES) {
    return RILLFRAME_CAST_AUTH_SIZE_LIMIT;
  }
  openscreen::cast::proto::CastMessage message;
  if (!message.ParseFromArray(reply, static_cast<int>(reply_size))) {
    return RILLFRAME_CAST_AUTH_MALFORMED_REPLY;
  }
  // Bound the existing verifier's certificate path search independently
  // from the wire-size cap. The strict verifier also validates the envelope.
  openscreen::cast::proto::DeviceAuthMessage auth;
  if (!auth.ParseFromString(message.payload_binary())) {
    return RILLFRAME_CAST_AUTH_MALFORMED_REPLY;
  }
  if (auth.response().intermediate_certificate_size() >
      static_cast<int>(RILLFRAME_CAST_AUTH_MAX_INTERMEDIATES)) {
    return RILLFRAME_CAST_AUTH_SIZE_LIMIT;
  }
  auto result = openscreen::cast::AuthenticateChallengeReplyStrict(
      message, *context->peer, context->nonce, *context->device_roots,
      *context->crl_roots);
  if (!result) {
    return CastAuthStatus(result.error().code());
  }
  switch (result.value()) {
    case openscreen::cast::CastDeviceCertPolicy::kAudioOnly:
      *out_policy = RILLFRAME_CAST_AUTH_POLICY_AUDIO_ONLY;
      return RILLFRAME_CAST_AUTH_OK;
    case openscreen::cast::CastDeviceCertPolicy::kUnrestricted:
      *out_policy = RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED;
      return RILLFRAME_CAST_AUTH_OK;
  }
  return RILLFRAME_CAST_AUTH_REJECTED;
}

extern "C" RILLFRAME_EXPORT void rillframe_cast_auth_free(
    rillframe_cast_auth_context* context) {
  delete context;
}
