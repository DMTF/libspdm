/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

/* Data string for HMAC validation. */
const char *m_libspdm_hmac_data = "Hi There";

/* Key value for HMAC-SHA-256 validation. (from "4. Test Vectors" of IETF RFC4231) */
uint8_t m_libspdm_hmac_sha256_key[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
};

/* Result for HMAC-SHA-256 ("Hi There"). (from "4. Test Vectors" of IETF RFC4231) */
uint8_t m_libspdm_hmac_sha256_digest[] = {
    0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf,
    0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83,
    0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
};

/* Result for HMAC-SHA3-256 ("Hi There") with the same key. */
uint8_t m_libspdm_hmac_sha3_256_digest[] = {
    0xba, 0x85, 0x19, 0x23, 0x10, 0xdf, 0xfa, 0x96, 0xe2, 0xa3, 0xa4,
    0x0e, 0x69, 0x77, 0x43, 0x51, 0x14, 0x0b, 0xb7, 0x18, 0x5e, 0x12,
    0x02, 0xcd, 0xcc, 0x91, 0x75, 0x89, 0xf9, 0x5e, 0x16, 0xbb
};

/* Result for HMAC-SM3-256 ("Hi There") with the same key. */
uint8_t m_libspdm_hmac_sm3_256_digest[] = {
    0x51, 0xb0, 0x0d, 0x1f, 0xb4, 0x98, 0x32, 0xbf, 0xb0, 0x1c, 0x3c,
    0xe2, 0x78, 0x48, 0xe5, 0x9f, 0x87, 0x1d, 0x9b, 0xa9, 0x38, 0xdc,
    0x56, 0x3b, 0x33, 0x8c, 0xa9, 0x64, 0x75, 0x5c, 0xce, 0x70
};

static void libspdm_test_crypt_hmac_sha256(void **state)
{
#if LIBSPDM_SHA256_SUPPORT
    uint8_t digest[LIBSPDM_SHA256_DIGEST_SIZE];

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_hmac_sha256_all(m_libspdm_hmac_data, 8, m_libspdm_hmac_sha256_key, 20,
                                        digest));
    assert_memory_equal(digest, m_libspdm_hmac_sha256_digest, LIBSPDM_SHA256_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA256_SUPPORT */
}

static void libspdm_test_crypt_hmac_sha3_256(void **state)
{
#if LIBSPDM_SHA3_256_SUPPORT
    uint8_t digest[LIBSPDM_SHA3_256_DIGEST_SIZE];

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_hmac_sha3_256_all(m_libspdm_hmac_data, 8, m_libspdm_hmac_sha256_key, 20,
                                          digest));
    assert_memory_equal(digest, m_libspdm_hmac_sha3_256_digest, LIBSPDM_SHA3_256_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA3_256_SUPPORT */
}

static void libspdm_test_crypt_hmac_sm3_256(void **state)
{
#if LIBSPDM_SM3_256_SUPPORT
    uint8_t digest[LIBSPDM_SM3_256_DIGEST_SIZE];

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_hmac_sm3_256_all(m_libspdm_hmac_data, 8, m_libspdm_hmac_sha256_key, 20,
                                         digest));
    assert_memory_equal(digest, m_libspdm_hmac_sm3_256_digest, LIBSPDM_SM3_256_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SM3_256_SUPPORT */
}

int libspdm_crypt_hmac_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_hmac_sha256),
        cmocka_unit_test(libspdm_test_crypt_hmac_sha3_256),
        cmocka_unit_test(libspdm_test_crypt_hmac_sm3_256),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
