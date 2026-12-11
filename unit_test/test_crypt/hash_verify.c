/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

#if (LIBSPDM_SHA256_SUPPORT) || (LIBSPDM_SHA384_SUPPORT) || (LIBSPDM_SHA512_SUPPORT) || \
    (LIBSPDM_SM3_256_SUPPORT)
/* Message string for digest validation. */
static const char m_libspdm_hash_data[] = "abc";
#endif /* (LIBSPDM_SHA256_SUPPORT) || ... (LIBSPDM_SM3_256_SUPPORT) */

/* Message for SHA-3 digest validation: 200 bytes of 0xA3, the 1600-bit message of the NIST
 * SHA-3 example values. */
#define LIBSPDM_SHA3_DATA_SIZE 200
#define LIBSPDM_SHA3_DATA_BYTE 0xA3

static void libspdm_test_crypt_sha256(void **state)
{
#if LIBSPDM_SHA256_SUPPORT
    /* Result for SHA-256("abc"). (From "B.1 SHA-256 Example" of NIST FIPS 180-2) */
    const uint8_t expected_digest[LIBSPDM_SHA256_DIGEST_SIZE] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
        0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
        0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };

    void *hash_ctx;
    size_t data_size;
    uint8_t digest[LIBSPDM_SHA256_DIGEST_SIZE];

    data_size = strlen(m_libspdm_hash_data);

    libspdm_zero_mem(digest, sizeof(digest));
    hash_ctx = libspdm_sha256_new();
    assert_non_null(hash_ctx);
    assert_true(libspdm_sha256_init(hash_ctx));
    assert_true(libspdm_sha256_update(hash_ctx, m_libspdm_hash_data, data_size));
    assert_true(libspdm_sha256_final(hash_ctx, digest));
    libspdm_sha256_free(hash_ctx);
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA256_DIGEST_SIZE);

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_sha256_hash_all(m_libspdm_hash_data, data_size, digest));
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA256_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA256_SUPPORT */
}

static void libspdm_test_crypt_sha384(void **state)
{
#if LIBSPDM_SHA384_SUPPORT
    /* Result for SHA-384("abc"). (from "D.1 SHA-384 Example" of NIST FIPS 180-2) */
    const uint8_t expected_digest[LIBSPDM_SHA384_DIGEST_SIZE] = {
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69,
        0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
        0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b,
        0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
    };

    void *hash_ctx;
    size_t data_size;
    uint8_t digest[LIBSPDM_SHA384_DIGEST_SIZE];

    data_size = strlen(m_libspdm_hash_data);

    libspdm_zero_mem(digest, sizeof(digest));
    hash_ctx = libspdm_sha384_new();
    assert_non_null(hash_ctx);
    assert_true(libspdm_sha384_init(hash_ctx));
    assert_true(libspdm_sha384_update(hash_ctx, m_libspdm_hash_data, data_size));
    assert_true(libspdm_sha384_final(hash_ctx, digest));
    libspdm_sha384_free(hash_ctx);
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA384_DIGEST_SIZE);

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_sha384_hash_all(m_libspdm_hash_data, data_size, digest));
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA384_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA384_SUPPORT */
}

static void libspdm_test_crypt_sha512(void **state)
{
#if LIBSPDM_SHA512_SUPPORT
    /* Result for SHA-512("abc"). (from "C.1 SHA-512 Example" of NIST FIPS 180-2) */
    const uint8_t expected_digest[LIBSPDM_SHA512_DIGEST_SIZE] = {
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73,
        0x49, 0xae, 0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9,
        0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a, 0x21,
        0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23,
        0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8,
        0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f
    };

    void *hash_ctx;
    size_t data_size;
    uint8_t digest[LIBSPDM_SHA512_DIGEST_SIZE];

    data_size = strlen(m_libspdm_hash_data);

    libspdm_zero_mem(digest, sizeof(digest));
    hash_ctx = libspdm_sha512_new();
    assert_non_null(hash_ctx);
    assert_true(libspdm_sha512_init(hash_ctx));
    assert_true(libspdm_sha512_update(hash_ctx, m_libspdm_hash_data, data_size));
    assert_true(libspdm_sha512_final(hash_ctx, digest));
    libspdm_sha512_free(hash_ctx);
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA512_DIGEST_SIZE);

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_sha512_hash_all(m_libspdm_hash_data, data_size, digest));
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA512_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA512_SUPPORT */
}

static void libspdm_test_crypt_sha3_256(void **state)
{
#if LIBSPDM_SHA3_256_SUPPORT
    /* Result for SHA3-256 of the 1600-bit message. (From the NIST SHA-3 example values) */
    const uint8_t expected_digest[LIBSPDM_SHA3_256_DIGEST_SIZE] = {
        0x79, 0xf3, 0x8a, 0xde, 0xc5, 0xc2, 0x03, 0x07,
        0xa9, 0x8e, 0xf7, 0x6e, 0x83, 0x24, 0xaf, 0xbf,
        0xd4, 0x6c, 0xfd, 0x81, 0xb2, 0x2e, 0x39, 0x73,
        0xc6, 0x5f, 0xa1, 0xbd, 0x9d, 0xe3, 0x17, 0x87
    };

    void *hash_ctx;
    uint8_t data[LIBSPDM_SHA3_DATA_SIZE];
    uint8_t digest[LIBSPDM_SHA3_256_DIGEST_SIZE];

    libspdm_set_mem(data, sizeof(data), LIBSPDM_SHA3_DATA_BYTE);

    libspdm_zero_mem(digest, sizeof(digest));
    hash_ctx = libspdm_sha3_256_new();
    assert_non_null(hash_ctx);
    assert_true(libspdm_sha3_256_init(hash_ctx));
    assert_true(libspdm_sha3_256_update(hash_ctx, data, sizeof(data)));
    assert_true(libspdm_sha3_256_final(hash_ctx, digest));
    libspdm_sha3_256_free(hash_ctx);
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA3_256_DIGEST_SIZE);

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_sha3_256_hash_all(data, sizeof(data), digest));
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA3_256_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA3_256_SUPPORT */
}

static void libspdm_test_crypt_sha3_384(void **state)
{
#if LIBSPDM_SHA3_384_SUPPORT
    /* Result for SHA3-384 of the 1600-bit message. (From the NIST SHA-3 example values) */
    const uint8_t expected_digest[LIBSPDM_SHA3_384_DIGEST_SIZE] = {
        0x18, 0x81, 0xde, 0x2c, 0xa7, 0xe4, 0x1e, 0xf9, 0x5d, 0xc4,
        0x73, 0x2b, 0x8f, 0x5f, 0x00, 0x2b, 0x18, 0x9c, 0xc1, 0xe4,
        0x2b, 0x74, 0x16, 0x8e, 0xd1, 0x73, 0x26, 0x49, 0xce, 0x1d,
        0xbc, 0xdd, 0x76, 0x19, 0x7a, 0x31, 0xfd, 0x55, 0xee, 0x98,
        0x9f, 0x2d, 0x70, 0x50, 0xdd, 0x47, 0x3e, 0x8f
    };

    void *hash_ctx;
    uint8_t data[LIBSPDM_SHA3_DATA_SIZE];
    uint8_t digest[LIBSPDM_SHA3_384_DIGEST_SIZE];

    libspdm_set_mem(data, sizeof(data), LIBSPDM_SHA3_DATA_BYTE);

    libspdm_zero_mem(digest, sizeof(digest));
    hash_ctx = libspdm_sha3_384_new();
    assert_non_null(hash_ctx);
    assert_true(libspdm_sha3_384_init(hash_ctx));
    assert_true(libspdm_sha3_384_update(hash_ctx, data, sizeof(data)));
    assert_true(libspdm_sha3_384_final(hash_ctx, digest));
    libspdm_sha3_384_free(hash_ctx);
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA3_384_DIGEST_SIZE);

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_sha3_384_hash_all(data, sizeof(data), digest));
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA3_384_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA3_384_SUPPORT */
}

static void libspdm_test_crypt_sha3_512(void **state)
{
#if LIBSPDM_SHA3_512_SUPPORT
    /* Result for SHA3-512 of the 1600-bit message. (From the NIST SHA-3 example values) */
    const uint8_t expected_digest[LIBSPDM_SHA3_512_DIGEST_SIZE] = {
        0xe7, 0x6d, 0xfa, 0xd2, 0x20, 0x84, 0xa8, 0xb1, 0x46, 0x7f,
        0xcf, 0x2f, 0xfa, 0x58, 0x36, 0x1b, 0xec, 0x76, 0x28, 0xed,
        0xf5, 0xf3, 0xfd, 0xc0, 0xe4, 0x80, 0x5d, 0xc4, 0x8c, 0xae,
        0xec, 0xa8, 0x1b, 0x7c, 0x13, 0xc3, 0x0a, 0xdf, 0x52, 0xa3,
        0x65, 0x95, 0x84, 0x73, 0x9a, 0x2d, 0xf4, 0x6b, 0xe5, 0x89,
        0xc5, 0x1c, 0xa1, 0xa4, 0xa8, 0x41, 0x6d, 0xf6, 0x54, 0x5a,
        0x1c, 0xe8, 0xba, 0x00
    };

    void *hash_ctx;
    uint8_t data[LIBSPDM_SHA3_DATA_SIZE];
    uint8_t digest[LIBSPDM_SHA3_512_DIGEST_SIZE];

    libspdm_set_mem(data, sizeof(data), LIBSPDM_SHA3_DATA_BYTE);

    libspdm_zero_mem(digest, sizeof(digest));
    hash_ctx = libspdm_sha3_512_new();
    assert_non_null(hash_ctx);
    assert_true(libspdm_sha3_512_init(hash_ctx));
    assert_true(libspdm_sha3_512_update(hash_ctx, data, sizeof(data)));
    assert_true(libspdm_sha3_512_final(hash_ctx, digest));
    libspdm_sha3_512_free(hash_ctx);
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA3_512_DIGEST_SIZE);

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_sha3_512_hash_all(data, sizeof(data), digest));
    assert_memory_equal(digest, expected_digest, LIBSPDM_SHA3_512_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SHA3_512_SUPPORT */
}

static void libspdm_test_crypt_sm3_256(void **state)
{
#if LIBSPDM_SM3_256_SUPPORT
    /* Result for SM3("abc"). (From Example 1 (A.1) of GM/T 0004-2012) */
    const uint8_t expected_digest[LIBSPDM_SM3_256_DIGEST_SIZE] = {
        0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
        0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
        0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
        0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0
    };

    size_t data_size;
    uint8_t digest[LIBSPDM_SM3_256_DIGEST_SIZE];

    data_size = strlen(m_libspdm_hash_data);

    libspdm_zero_mem(digest, sizeof(digest));
    assert_true(libspdm_sm3_256_hash_all(m_libspdm_hash_data, data_size, digest));
    assert_memory_equal(digest, expected_digest, LIBSPDM_SM3_256_DIGEST_SIZE);
#else
    skip();
#endif /* LIBSPDM_SM3_256_SUPPORT */
}

int libspdm_crypt_hash_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_sha256),
        cmocka_unit_test(libspdm_test_crypt_sha384),
        cmocka_unit_test(libspdm_test_crypt_sha512),
        cmocka_unit_test(libspdm_test_crypt_sha3_256),
        cmocka_unit_test(libspdm_test_crypt_sha3_384),
        cmocka_unit_test(libspdm_test_crypt_sha3_512),
        cmocka_unit_test(libspdm_test_crypt_sm3_256),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
