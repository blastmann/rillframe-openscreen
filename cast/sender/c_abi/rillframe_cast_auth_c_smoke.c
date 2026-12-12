#include "rillframe_cast_auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition)                                             \
  do {                                                               \
    if (!(condition)) {                                              \
      fprintf(stderr, "check failed at line %d: %s\n", __LINE__,       \
              #condition);                                           \
      return 1;                                                      \
    }                                                                \
  } while (0)

int main(int argc, char** argv) {
  CHECK(argc == 2);
  CHECK(rillframe_cast_auth_abi_version() == RILLFRAME_CAST_AUTH_ABI_1);

  uint8_t der[RILLFRAME_CAST_AUTH_MAX_TLS_DER_BYTES + 1] = {0};
  FILE* data = fopen(argv[1], "rb");
  CHECK(data != NULL);
  const size_t der_size = fread(der, 1, sizeof(der), data);
  CHECK(fclose(data) == 0);
  CHECK(der_size > 0 && der_size < sizeof(der));

  rillframe_cast_auth_context* first = NULL;
  rillframe_cast_auth_context* second = NULL;
  uint8_t nonce[RILLFRAME_CAST_AUTH_NONCE_BYTES] = {0};
  uint8_t other_nonce[RILLFRAME_CAST_AUTH_NONCE_BYTES] = {0};
  uint8_t malformed[] = {0xff};
  uint8_t too_large[RILLFRAME_CAST_AUTH_MAX_REPLY_BYTES + 1] = {0};
  rillframe_cast_auth_policy policy = RILLFRAME_CAST_AUTH_POLICY_UNRESTRICTED;

  CHECK(rillframe_cast_auth_begin(NULL, der_size, nonce, sizeof(nonce),
                                 &first) == RILLFRAME_CAST_AUTH_INVALID_ARGUMENT);
  CHECK(first == NULL);
  CHECK(rillframe_cast_auth_begin(der, der_size, nonce, sizeof(nonce) - 1,
                                 &first) == RILLFRAME_CAST_AUTH_INVALID_ARGUMENT);
  CHECK(first == NULL);
  CHECK(rillframe_cast_auth_begin(der, sizeof(der), nonce, sizeof(nonce),
                                 &first) == RILLFRAME_CAST_AUTH_SIZE_LIMIT);
  CHECK(first == NULL);
  CHECK(rillframe_cast_auth_begin(der, der_size + 1, nonce, sizeof(nonce),
                                 &first) == RILLFRAME_CAST_AUTH_TLS_CERTIFICATE);
  CHECK(first == NULL);
  CHECK(rillframe_cast_auth_begin(der, der_size, nonce, sizeof(nonce),
                                 &first) == RILLFRAME_CAST_AUTH_OK);
  CHECK(rillframe_cast_auth_begin(der, der_size, other_nonce,
                                 sizeof(other_nonce),
                                 &second) == RILLFRAME_CAST_AUTH_OK);
  CHECK(first != NULL && second != NULL && first != second);
  CHECK(memcmp(nonce, other_nonce, sizeof(nonce)) != 0);

  CHECK(rillframe_cast_auth_verify(first, malformed, sizeof(malformed),
                                  &policy) ==
        RILLFRAME_CAST_AUTH_MALFORMED_REPLY);
  CHECK(policy == RILLFRAME_CAST_AUTH_POLICY_NONE);
  CHECK(rillframe_cast_auth_verify(first, malformed, sizeof(malformed),
                                  &policy) == RILLFRAME_CAST_AUTH_ALREADY_USED);
  CHECK(rillframe_cast_auth_verify(second, too_large, sizeof(too_large),
                                  &policy) == RILLFRAME_CAST_AUTH_SIZE_LIMIT);
  CHECK(rillframe_cast_auth_verify(second, NULL, 0, NULL) ==
        RILLFRAME_CAST_AUTH_ALREADY_USED);
  CHECK(rillframe_cast_auth_verify(NULL, malformed, sizeof(malformed),
                                  &policy) ==
        RILLFRAME_CAST_AUTH_INVALID_ARGUMENT);
  CHECK(policy == RILLFRAME_CAST_AUTH_POLICY_NONE);

  rillframe_cast_auth_free(first);
  rillframe_cast_auth_free(second);
  rillframe_cast_auth_free(NULL);
  puts("C ABI v1 smoke passed");
  return 0;
}
