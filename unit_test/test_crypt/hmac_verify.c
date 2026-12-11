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

/* Data, key and result for HMAC-SHA3-256. (From "Sample #1" of the NIST HMAC-SHA3-256 example
 * values) */
const char *m_libspdm_hmac_sha3_256_data = "Sample message for keylen<blocklen";

uint8_t m_libspdm_hmac_sha3_256_key[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

uint8_t m_libspdm_hmac_sha3_256_digest[] = {
    0x4f, 0xe8, 0xe2, 0x02, 0xc4, 0xf0, 0x58, 0xe8, 0xdd, 0xdc, 0x23,
    0xd8, 0xc3, 0x4e, 0x46, 0x73, 0x43, 0xe2, 0x35, 0x55, 0xe2, 0x4f,
    0xc2, 0xf0, 0x25, 0xd5, 0x98, 0xf5, 0x58, 0xf6, 0x72, 0x05
};

/* Key and result for HMAC-SM3-256 ("Hi There"). (From Appendix D.3 of GM/T 0042-2015) */
uint8_t m_libspdm_hmac_sm3_256_key[32] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
};

uint8_t m_libspdm_hmac_sm3_256_digest[] = {
    0xc0, 0xba, 0x18, 0xc6, 0x8b, 0x90, 0xc8, 0x8b, 0xc0, 0x7d, 0xe7,
    0x94, 0xbf, 0xc7, 0xd2, 0xc8, 0xd1, 0x9e, 0xc3, 0x1e, 0xd8, 0x77,
    0x3b, 0xc2, 0xb3, 0x90, 0xc9, 0x60, 0x4e, 0x0b, 0xe1, 0x1e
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
    assert_true(libspdm_hmac_sha3_256_all(m_libspdm_hmac_sha3_256_data,
                                          libspdm_ascii_str_len(m_libspdm_hmac_sha3_256_data),
                                          m_libspdm_hmac_sha3_256_key,
                                          sizeof(m_libspdm_hmac_sha3_256_key), digest));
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
    assert_true(libspdm_hmac_sm3_256_all(m_libspdm_hmac_data, 8, m_libspdm_hmac_sm3_256_key,
                                         sizeof(m_libspdm_hmac_sm3_256_key), digest));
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
