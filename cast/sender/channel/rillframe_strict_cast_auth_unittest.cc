// Isolated fixture for the Rillframe Open Screen authentication experiment.

#include "cast/sender/channel/cast_auth_util.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#if defined(RILLFRAME_TEST_C_ABI)
#include <openssl/x509v3.h>

#include <array>
#include <barrier>
#include <thread>

#include "cast/sender/c_abi/rillframe_cast_auth_internal.h"
#endif

#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "cast/common/certificate/proto/revocation.pb.h"
#include "cast/common/channel/message_util.h"
#include "cast/common/channel/proto/cast_channel.pb.h"
#include "cast/common/public/parsed_certificate.h"
#include "cast/common/public/trust_store.h"
#include "cast/sender/channel/message_util.h"
#include "gtest/gtest.h"
#include "platform/api/time.h"
#include "util/crypto/certificate_utils.h"
#include "util/osp_logging.h"

namespace openscreen::cast {
namespace {

using namespace std::chrono_literals;

struct Certificate {
  bssl::UniquePtr<EVP_PKEY> key;
  bssl::UniquePtr<X509> cert;
};

Certificate MakeCertificate(std::string_view name,
                            std::chrono::seconds issued_at,
                            bool ca,
                            const Certificate* issuer = nullptr,
                            std::chrono::seconds lifetime = 24h) {
  auto key = GenerateRsaKeyPair();
  OSP_CHECK(key);
  auto certificate = CreateSelfSignedX509Certificate(
      name, lifetime, *key, issued_at, ca, issuer ? issuer->cert.get() : nullptr,
      issuer ? issuer->key.get() : nullptr);
  OSP_CHECK(certificate);
  return {std::move(key), std::move(certificate.value())};
}

std::vector<uint8_t> CertificateDer(const X509& certificate) {
  auto der = ExportX509CertificateToDer(certificate);
  OSP_CHECK(der);
  return std::move(der.value());
}

std::string Sign(std::string_view data, EVP_PKEY& key, const EVP_MD* digest) {
  bssl::UniquePtr<EVP_MD_CTX> context(EVP_MD_CTX_new());
  OSP_CHECK(context);
  OSP_CHECK_EQ(EVP_DigestSignInit(context.get(), nullptr, digest, nullptr, &key),
               1);
  size_t length = EVP_PKEY_size(&key);
  std::string signature(length, '\0');
  OSP_CHECK_EQ(EVP_DigestSign(
                   context.get(), reinterpret_cast<uint8_t*>(signature.data()),
                   &length, reinterpret_cast<const uint8_t*>(data.data()),
                   data.size()),
               1);
  signature.resize(length);
  return signature;
}

void AdvanceHandshake(SSL& ssl) {
  if (SSL_is_init_finished(&ssl)) {
    return;
  }
  const int result = SSL_do_handshake(&ssl);
  if (result != 1) {
    const int error = SSL_get_error(&ssl, result);
    OSP_CHECK(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE);
  }
}

std::unique_ptr<ParsedCertificate> CompleteTlsAndGetPeer(
    const Certificate& server_certificate) {
  bssl::UniquePtr<SSL_CTX> client_context(SSL_CTX_new(TLS_method()));
  bssl::UniquePtr<SSL_CTX> server_context(SSL_CTX_new(TLS_method()));
  OSP_CHECK(client_context && server_context);
  // Cast checks device identity at the application layer over the TLS
  // transcript's leaf certificate. The test endpoints have synthetic certs.
  SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_NONE, nullptr);
  OSP_CHECK_EQ(SSL_CTX_use_certificate(server_context.get(),
                                       server_certificate.cert.get()),
               1);
  OSP_CHECK_EQ(SSL_CTX_use_PrivateKey(server_context.get(),
                                      server_certificate.key.get()),
               1);
  bssl::UniquePtr<SSL> client(SSL_new(client_context.get()));
  bssl::UniquePtr<SSL> server(SSL_new(server_context.get()));
  OSP_CHECK(client && server);
  BIO* client_bio = nullptr;
  BIO* server_bio = nullptr;
  OSP_CHECK_EQ(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), 1);
  SSL_set_bio(client.get(), client_bio, client_bio);
  SSL_set_bio(server.get(), server_bio, server_bio);
  SSL_set_connect_state(client.get());
  SSL_set_accept_state(server.get());

  for (int round = 0; round < 32; ++round) {
    AdvanceHandshake(*client);
    AdvanceHandshake(*server);
    if (SSL_is_init_finished(client.get()) &&
        SSL_is_init_finished(server.get())) {
      bssl::UniquePtr<X509> received(SSL_get_peer_certificate(client.get()));
      OSP_CHECK(received);
      auto peer = ParsedCertificate::ParseFromDER(CertificateDer(*received));
      OSP_CHECK(peer);
      return std::move(peer.value());
    }
  }

  OSP_CHECK(false) << "In-memory TLS handshake did not complete.";
  return nullptr;
}

struct TestCredentials {
  const std::chrono::seconds now = GetWallTimeSinceUnixEpoch();
  Certificate device_root = MakeCertificate("Test Cast root", now - 1h, true);
  Certificate crl_root = MakeCertificate("Test CRL root", now - 1h, true);
  Certificate device =
      MakeCertificate("Test Cast device", now - 1h, false, &device_root);
  Certificate crl_signer =
      MakeCertificate("Test CRL signer", now - 1h, false, &crl_root);
  Certificate peer = MakeCertificate("Test TLS peer", now - 1h, false);

  // Same key, different leaf DER. If the verifier bound only the public key,
  // a proof for the first handshake would incorrectly pass the second.
  Certificate OtherPeer() const {
    OSP_CHECK(EVP_PKEY_up_ref(peer.key.get()));
    auto certificate = CreateSelfSignedX509Certificate(
        "Other test TLS peer", 24h, *peer.key, now - 1h);
    OSP_CHECK(certificate);
    return {bssl::UniquePtr<EVP_PKEY>(peer.key.get()),
            std::move(certificate.value())};
  }
};

class StrictCastAuthTest : public ::testing::Test {
 protected:
  static void SetUpTestSuite() { credentials = new TestCredentials(); }
  static void TearDownTestSuite() {
    delete credentials;
    credentials = nullptr;
  }

  void SetUp() override {
    auto generated = AuthContext::CreateFresh();
    ASSERT_TRUE(generated);
    context = std::make_unique<AuthContext>(generated.value());
    cast_trust = TrustStore::CreateInstanceForTest(
        CertificateDer(*credentials->device_root.cert));
    crl_trust = TrustStore::CreateInstanceForTest(
        CertificateDer(*credentials->crl_root.cert));
    ASSERT_TRUE(cast_trust && crl_trust);
  }

  proto::CrlBundle MakeCrl(std::chrono::seconds not_before,
                           std::chrono::seconds not_after,
                           bool revoked = false) const {
    proto::TbsCrl data;
    data.set_version(0);
    data.set_not_before_seconds(not_before.count());
    data.set_not_after_seconds(not_after.count());
    if (revoked) {
      std::string spki = GetSpkiTlv(credentials->device.cert.get());
      uint8_t digest[SHA256_DIGEST_LENGTH];
      SHA256(reinterpret_cast<const uint8_t*>(spki.data()), spki.size(),
             digest);
      data.add_revoked_public_key_hashes(digest, sizeof(digest));
    }

    proto::CrlBundle bundle;
    auto& crl = *bundle.add_crls();
    OSP_CHECK(data.SerializeToString(crl.mutable_tbs_crl()));
    crl.set_signer_cert(ByteViewToString(
        CertificateDer(*credentials->crl_signer.cert)));
    crl.set_signature(
        Sign(crl.tbs_crl(), *credentials->crl_signer.key, EVP_sha256()));
    return bundle;
  }

  proto::CrlBundle ValidCrl(bool revoked = false) const {
    return MakeCrl(credentials->now - 30min, credentials->now + 1h, revoked);
  }

  proto::AuthResponse ReplyFor(
      const std::string& nonce,
      const X509& signed_tls_peer,
      const proto::CrlBundle& crl,
      proto::HashAlgorithm algorithm = proto::SHA256,
      const Certificate* chosen_device = nullptr) const {
    const Certificate& device = chosen_device ? *chosen_device
                                               : credentials->device;
    proto::AuthResponse response;
    response.set_sender_nonce(nonce);
    response.set_hash_algorithm(algorithm);
    response.set_signature_algorithm(proto::RSASSA_PKCS1v15);
    response.set_client_auth_certificate(
        ByteViewToString(CertificateDer(*device.cert)));
    OSP_CHECK(crl.SerializeToString(response.mutable_crl()));
    const std::string signed_data =
        nonce + ByteViewToString(CertificateDer(signed_tls_peer));
    response.set_signature(Sign(signed_data, *device.key,
                                algorithm == proto::SHA1 ? EVP_sha1()
                                                         : EVP_sha256()));
    return response;
  }

  proto::CastMessage Envelope(const proto::AuthResponse& response) const {
    // Reuse the sender's challenge framing, replacing it with a receiver reply.
    auto message = CreateAuthChallengeMessage(*context);
    message.set_source_id(kPlatformReceiverId);
    message.set_destination_id(kPlatformSenderId);
    proto::DeviceAuthMessage reply;
    *reply.mutable_response() = response;
    OSP_CHECK(reply.SerializeToString(message.mutable_payload_binary()));
    return message;
  }

  ErrorOr<CastDeviceCertPolicy> VerifyOnCurrentPeer(
      const proto::AuthResponse& response) const {
    auto actual_peer = CompleteTlsAndGetPeer(credentials->peer);
    return Verify(Envelope(response), *actual_peer);
  }

  ErrorOr<CastDeviceCertPolicy> Verify(const proto::CastMessage& message,
                                       const ParsedCertificate& peer) const {
    return AuthenticateChallengeReplyStrict(message, peer, *context,
                                             *cast_trust, *crl_trust);
  }

  proto::AuthResponse ValidReply() const {
    return ReplyFor(context->nonce(), *credentials->peer.cert, ValidCrl());
  }

  static TestCredentials* credentials;
  std::unique_ptr<AuthContext> context;
  std::unique_ptr<TrustStore> cast_trust;
  std::unique_ptr<TrustStore> crl_trust;
};

TestCredentials* StrictCastAuthTest::credentials = nullptr;

TEST_F(StrictCastAuthTest, AcceptsFreshSha256ProofForActualTlsPeer) {
  proto::DeviceAuthMessage challenge;
  ASSERT_TRUE(challenge.ParseFromString(
      CreateAuthChallengeMessage(*context).payload_binary()));
  EXPECT_EQ(challenge.challenge().sender_nonce(), context->nonce());
  EXPECT_EQ(challenge.challenge().hash_algorithm(), proto::SHA256);

  auto result = VerifyOnCurrentPeer(ValidReply());
  ASSERT_TRUE(result) << result.error();
  EXPECT_EQ(result.value(), CastDeviceCertPolicy::kUnrestricted);
}

TEST_F(StrictCastAuthTest, RejectsProofFromAnotherAuthenticationAttempt) {
  auto other = AuthContext::CreateFresh();
  ASSERT_TRUE(other);
  ASSERT_NE(other.value().nonce(), context->nonce());
  auto result = VerifyOnCurrentPeer(
      ReplyFor(other.value().nonce(), *credentials->peer.cert, ValidCrl()));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2SenderNonceMismatch);
}

TEST_F(StrictCastAuthTest, RejectsReplayThroughCopiedContextOnAnotherTlsSession) {
  const auto copied_context = *context;
  const auto reply = ValidReply();
  auto first_result = VerifyOnCurrentPeer(reply);
  ASSERT_TRUE(first_result) << first_result.error();

  auto peer = CompleteTlsAndGetPeer(credentials->peer);
  auto replay = AuthenticateChallengeReplyStrict(
      Envelope(reply), *peer, copied_context, *cast_trust, *crl_trust);
  ASSERT_FALSE(replay);
  EXPECT_EQ(replay.error().code(), Error::Code::kCastV2SenderNonceMismatch);
}

TEST_F(StrictCastAuthTest, RejectsReusableNonceEvenWhenItMatchesTheProof) {
  const auto reusable = AuthContext::Create();
  auto reply = ReplyFor(reusable.nonce(), *credentials->peer.cert, ValidCrl());
  auto peer = CompleteTlsAndGetPeer(credentials->peer);
  auto result = AuthenticateChallengeReplyStrict(
      Envelope(reply), *peer, reusable, *cast_trust, *crl_trust);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2SenderNonceMismatch);
}

TEST_F(StrictCastAuthTest, RejectsMissingNonceEvenIfSignatureIsValid) {
  auto reply = ReplyFor("", *credentials->peer.cert, ValidCrl());
  reply.clear_sender_nonce();
  auto result = VerifyOnCurrentPeer(reply);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2SenderNonceMismatch);
}

TEST_F(StrictCastAuthTest, RejectsSha1EvenIfSignatureIsValid) {
  auto result = VerifyOnCurrentPeer(ReplyFor(
      context->nonce(), *credentials->peer.cert, ValidCrl(), proto::SHA1));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2DigestUnsupported);
}

TEST_F(StrictCastAuthTest, RejectsMislabelledSignatureAlgorithm) {
  auto reply = ValidReply();
  reply.set_signature_algorithm(proto::RSASSA_PSS);
  auto result = VerifyOnCurrentPeer(reply);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2InvalidMessage);
}

TEST_F(StrictCastAuthTest, RejectsUnrelatedTlsPeerWithSameKey) {
  auto other_peer = CompleteTlsAndGetPeer(credentials->OtherPeer());
  auto result = Verify(Envelope(ValidReply()), *other_peer);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2SignedBlobsMismatch);
}

TEST_F(StrictCastAuthTest, RejectsExpiredTlsPeerEvenIfBoundToTheProof) {
  auto expired = MakeCertificate("Expired test TLS peer",
                                 credentials->now - 25h, false);
  auto reply = ReplyFor(context->nonce(), *expired.cert, ValidCrl());
  auto peer = CompleteTlsAndGetPeer(expired);
  auto result = Verify(Envelope(reply), *peer);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2TlsCertExpired);
}

TEST_F(StrictCastAuthTest, RejectsTlsPeerNotYetValid) {
  auto future = MakeCertificate("Future test TLS peer",
                                credentials->now + 1h, false);
  auto reply = ReplyFor(context->nonce(), *future.cert, ValidCrl());
  auto peer = CompleteTlsAndGetPeer(future);
  auto result = Verify(Envelope(reply), *peer);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(),
            Error::Code::kCastV2TlsCertValidStartDateInFuture);
}

TEST_F(StrictCastAuthTest, RejectsTlsPeerWithMoreThanFourDaysRemaining) {
  auto long_lived = MakeCertificate("Long-lived test TLS peer",
                                    credentials->now - 1h, false, nullptr,
                                    24h * 6);
  auto reply = ReplyFor(context->nonce(), *long_lived.cert, ValidCrl());
  auto peer = CompleteTlsAndGetPeer(long_lived);
  auto result = Verify(Envelope(reply), *peer);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(),
            Error::Code::kCastV2TlsCertValidityPeriodTooLong);
}

TEST_F(StrictCastAuthTest, RejectsUntrustedDeviceChain) {
  cast_trust = TrustStore::CreateInstanceForTest(
      CertificateDer(*credentials->crl_root.cert));
  ASSERT_TRUE(cast_trust);
  auto result = VerifyOnCurrentPeer(ValidReply());
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2CertNotSignedByTrustedCa);
}

TEST_F(StrictCastAuthTest, RejectsMissingCrl) {
  auto reply = ValidReply();
  reply.clear_crl();
  auto result = VerifyOnCurrentPeer(reply);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kErrCrlInvalid);
}

TEST_F(StrictCastAuthTest, RejectsExpiredCrl) {
  auto crl = MakeCrl(credentials->now - 2h, credentials->now - 1h);
  auto result = VerifyOnCurrentPeer(
      ReplyFor(context->nonce(), *credentials->peer.cert, crl));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kErrCrlInvalid);
}

TEST_F(StrictCastAuthTest, RejectsFutureCrl) {
  auto crl = MakeCrl(credentials->now + 1h, credentials->now + 2h);
  auto result = VerifyOnCurrentPeer(
      ReplyFor(context->nonce(), *credentials->peer.cert, crl));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kErrCrlInvalid);
}

TEST_F(StrictCastAuthTest, RejectsForgedCrl) {
  auto crl = ValidCrl();
  auto* signature = crl.mutable_crls(0)->mutable_signature();
  ASSERT_FALSE(signature->empty());
  (*signature)[0] ^= 1;
  auto result = VerifyOnCurrentPeer(
      ReplyFor(context->nonce(), *credentials->peer.cert, crl));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kErrCrlInvalid);
}

TEST_F(StrictCastAuthTest, RejectsUntrustedCrlSigner) {
  crl_trust = TrustStore::CreateInstanceForTest(
      CertificateDer(*credentials->device_root.cert));
  ASSERT_TRUE(crl_trust);
  auto result = VerifyOnCurrentPeer(ValidReply());
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kErrCrlInvalid);
}

TEST_F(StrictCastAuthTest, RejectsRevokedDevice) {
  auto result = VerifyOnCurrentPeer(
      ReplyFor(context->nonce(), *credentials->peer.cert, ValidCrl(true)));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kErrCertsRevoked);
}

TEST_F(StrictCastAuthTest, RejectsReplyOutsideAuthNamespace) {
  auto message = Envelope(ValidReply());
  message.set_namespace_("urn:x-cast:unrelated");
  auto peer = CompleteTlsAndGetPeer(credentials->peer);
  auto result = Verify(message, *peer);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2InvalidMessage);
}

TEST_F(StrictCastAuthTest, RejectsMixedChallengeAndReply) {
  auto message = Envelope(ValidReply());
  proto::DeviceAuthMessage mixed;
  ASSERT_TRUE(mixed.ParseFromString(message.payload_binary()));
  mixed.mutable_challenge()->set_sender_nonce(context->nonce());
  ASSERT_TRUE(mixed.SerializeToString(message.mutable_payload_binary()));
  auto peer = CompleteTlsAndGetPeer(credentials->peer);
  auto result = Verify(message, *peer);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), Error::Code::kCastV2InvalidMessage);
}

#if defined(RILLFRAME_TEST_C_ABI)

class CastAuthAbiTest : public StrictCastAuthTest {
 protected:
  struct Attempt {
    std::array<uint8_t, RILLFRAME_CAST_AUTH_NONCE_BYTES> nonce;
    std::unique_ptr<rillframe_cast_auth_context,
                    decltype(&rillframe_cast_auth_free)>
        context{nullptr, &rillframe_cast_auth_free};
  };

  Attempt Open(const Certificate& tls_peer, bool built_in_roots = false) {
    auto peer = CompleteTlsAndGetPeer(tls_peer);
    auto der = peer->SerializeToDER(0);
    OSP_CHECK(der);
    Attempt attempt{};
    rillframe_cast_auth_context* raw = nullptr;
    if (built_in_roots) {
      OSP_CHECK_EQ(
          rillframe_cast_auth_begin(der.value().data(), der.value().size(),
                                    attempt.nonce.data(), attempt.nonce.size(),
                                    &raw),
          RILLFRAME_CAST_AUTH_OK);
    } else {
      OSP_CHECK_EQ(BeginCastAuth(
                       der.value(), attempt.nonce,
                       TrustStore::CreateInstanceForTest(
                           CertificateDer(*credentials->device_root.cert)),
                       TrustStore::CreateInstanceForTest(
                           CertificateDer(*credentials->crl_root.cert)),
                       &raw),
                   RILLFRAME_CAST_AUTH_OK);
    }
    attempt.context.reset(raw);
    return attempt;
  }

  proto::AuthResponse ReplyForAttempt(const Attempt& attempt,
                                      const X509& signed_peer,
                                      const Certificate* chosen_device = nullptr) {
    return ReplyFor(ByteViewToString(attempt.nonce), signed_peer, ValidCrl(),
                    proto::SHA256, chosen_device);
  }

  rillframe_cast_auth_status VerifyReply(const Attempt& attempt,
                                         const proto::AuthResponse& response,
                                         rillframe_cast_auth_policy* policy) {
    std::string body = Envelope(response).SerializeAsString();
    return rillframe_cast_auth_verify(
        attempt.context.get(), reinterpret_cast<const uint8_t*>(body.data()),
        body.size(), policy);
  }
};

TEST_F(CastAuthAbiTest, AcceptsProofAndRejectsReuseThroughOpaqueHandle) {
  Attempt attempt = Open(credentials->peer);
  auto response = ReplyForAttempt(attempt, *credentials->peer.cert);
  rillframe_cast_auth_policy policy = RILLFRAME_CAST_AUTH_POLICY_NONE;
  EXPECT_EQ(VerifyReply(attempt, response, &policy), RILLFRAME_CAST_AUTH_OK);
  EXPECT_EQ(policy, RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED);
  EXPECT_EQ(VerifyReply(attempt, response, &policy),
            RILLFRAME_CAST_AUTH_ALREADY_USED);
  EXPECT_EQ(policy, RILLFRAME_CAST_AUTH_POLICY_NONE);
}

TEST_F(CastAuthAbiTest, PreservesTheAudioOnlyCertificatePolicy) {
  Certificate device = MakeCertificate("Audio-only device", credentials->now - 1h,
                                       false, &credentials->device_root);
  bssl::UniquePtr<POLICYINFO> audio_only(POLICYINFO_new());
  bssl::UniquePtr<CERTIFICATEPOLICIES> policies(CERTIFICATEPOLICIES_new());
  ASSERT_TRUE(audio_only && policies);
  ASN1_OBJECT_free(audio_only->policyid);
  audio_only->policyid = OBJ_txt2obj("1.3.6.1.4.1.11129.2.5.2", 1);
  ASSERT_TRUE(audio_only->policyid);
  ASSERT_TRUE(sk_POLICYINFO_push(policies.get(), audio_only.get()));
  audio_only.release();
  ASSERT_EQ(X509_add1_ext_i2d(device.cert.get(), NID_certificate_policies,
                              policies.get(), 0, 0),
            1);
  ASSERT_GT(X509_sign(device.cert.get(), credentials->device_root.key.get(),
                      EVP_sha256()),
            0);
  Attempt attempt = Open(credentials->peer);
  auto response = ReplyForAttempt(attempt, *credentials->peer.cert, &device);
  rillframe_cast_auth_policy policy = RILLFRAME_CAST_AUTH_POLICY_NONE;
  EXPECT_EQ(VerifyReply(attempt, response, &policy), RILLFRAME_CAST_AUTH_OK);
  EXPECT_EQ(policy, RILLFRAME_CAST_AUTH_POLICY_AUDIO_ONLY);
}

TEST_F(CastAuthAbiTest, TheExportedEntryUsesBuiltInRoots) {
  Attempt attempt = Open(credentials->peer, /*built_in_roots=*/true);
  auto response = ReplyForAttempt(attempt, *credentials->peer.cert);
  rillframe_cast_auth_policy policy = RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED;
  EXPECT_EQ(VerifyReply(attempt, response, &policy), RILLFRAME_CAST_AUTH_CRL);
  EXPECT_EQ(policy, RILLFRAME_CAST_AUTH_POLICY_NONE);
}

TEST_F(CastAuthAbiTest, RejectsProofForAnotherStoredTlsPeer) {
  Attempt attempt = Open(credentials->OtherPeer());
  auto response = ReplyForAttempt(attempt, *credentials->peer.cert);
  rillframe_cast_auth_policy policy = RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED;
  EXPECT_EQ(VerifyReply(attempt, response, &policy),
            RILLFRAME_CAST_AUTH_SIGNATURE);
  EXPECT_EQ(policy, RILLFRAME_CAST_AUTH_POLICY_NONE);
}

TEST_F(CastAuthAbiTest, CapsIntermediateCountBeforeCertificatePathSearch) {
  Attempt attempt = Open(credentials->peer);
  auto response = ReplyForAttempt(attempt, *credentials->peer.cert);
  for (size_t i = 0; i <= RILLFRAME_CAST_AUTH_MAX_INTERMEDIATES; ++i) {
    response.add_intermediate_certificate(response.client_auth_certificate());
  }
  rillframe_cast_auth_policy policy = RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED;
  EXPECT_EQ(VerifyReply(attempt, response, &policy),
            RILLFRAME_CAST_AUTH_SIZE_LIMIT);
  EXPECT_EQ(policy, RILLFRAME_CAST_AUTH_POLICY_NONE);
}

TEST_F(CastAuthAbiTest, ConcurrentCallsConsumeExactlyOneAttempt) {
  Attempt attempt = Open(credentials->peer);
  auto response = ReplyForAttempt(attempt, *credentials->peer.cert);
  std::array<rillframe_cast_auth_status, 2> status;
  std::array<rillframe_cast_auth_policy, 2> policy;
  std::barrier start{2};
  auto verify = [&](size_t index) {
    start.arrive_and_wait();
    status[index] = VerifyReply(attempt, response, &policy[index]);
  };
  std::thread first(verify, 0);
  verify(1);
  first.join();

  const size_t winner = status[0] == RILLFRAME_CAST_AUTH_OK ? 0 : 1;
  EXPECT_EQ(status[winner], RILLFRAME_CAST_AUTH_OK);
  EXPECT_EQ(status[1 - winner], RILLFRAME_CAST_AUTH_ALREADY_USED);
  EXPECT_EQ(policy[winner], RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED);
  EXPECT_EQ(policy[1 - winner], RILLFRAME_CAST_AUTH_POLICY_NONE);
}

#endif  // defined(RILLFRAME_TEST_C_ABI)

}  // namespace
}  // namespace openscreen::cast
