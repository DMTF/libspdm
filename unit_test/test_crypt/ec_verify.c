/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

/**
 * P-256 key and the SHA-256 signature of the message "sample". (From "A.2.5. ECDSA, 256 Bits
 * (Prime Field)" of IETF RFC6979)
 **/
uint8_t m_libspdm_ec_public_key[] = {
    0x60, 0xFE, 0xD4, 0xBA, 0x25, 0x5A, 0x9D, 0x31, 0xC9, 0x61, 0xEB, 0x74, 0xC6, 0x35, 0x6D, 0x68,
    0xC0, 0x49, 0xB8, 0x92, 0x3B, 0x61, 0xFA, 0x6C, 0xE6, 0x69, 0x62, 0x2E, 0x60, 0xF2, 0x9F, 0xB6,
    0x79, 0x03, 0xFE, 0x10, 0x08, 0xB8, 0xBC, 0x99, 0xA4, 0x1A, 0xE9, 0xE9, 0x56, 0x28, 0xBC, 0x64,
    0xF2, 0xF1, 0xB2, 0x0C, 0x2D, 0x7E, 0x9F, 0x51, 0x77, 0xA3, 0xC2, 0x94, 0xD4, 0x46, 0x22, 0x99,
};

uint8_t m_libspdm_ec_private_key[] = {
    0xC9, 0xAF, 0xA9, 0xD8, 0x45, 0xBA, 0x75, 0x16, 0x6B, 0x5C, 0x21, 0x57, 0x67, 0xB1, 0xD6, 0x93,
    0x4E, 0x50, 0xC3, 0xDB, 0x36, 0xE8, 0x9B, 0x12, 0x7B, 0x8A, 0x62, 0x2B, 0x12, 0x0F, 0x67, 0x21,
};

uint8_t m_libspdm_ec_sample_signature[] = {
    0xEF, 0xD4, 0x8B, 0x2A, 0xAC, 0xB6, 0xA8, 0xFD, 0x11, 0x40, 0xDD, 0x9C, 0xD4, 0x5E, 0x81, 0xD6,
    0x9D, 0x2C, 0x87, 0x7B, 0x56, 0xAA, 0xF9, 0x91, 0xC3, 0x4D, 0x0E, 0xA8, 0x4E, 0xAF, 0x37, 0x16,
    0xF7, 0xCB, 0x1C, 0x94, 0x2D, 0x65, 0x7C, 0x41, 0xD4, 0x36, 0xC7, 0xA1, 0xB6, 0xE2, 0x9F, 0x65,
    0xF3, 0xE9, 0x00, 0xDB, 0xB9, 0xAF, 0xF4, 0x06, 0x4D, 0xC4, 0xAB, 0x2F, 0x84, 0x3A, 0xCD, 0xA8,
};

/* SHA-256 of the message "sample". */
uint8_t m_libspdm_ec_sample_hash[] = {
    0xAF, 0x2B, 0xDB, 0xE1, 0xAA, 0x9B, 0x6E, 0xC1, 0xE2, 0xAD, 0xE1, 0xD6, 0x94, 0xF4, 0x1F, 0xC7,
    0x1A, 0x83, 0x1D, 0x02, 0x68, 0xE9, 0x89, 0x15, 0x62, 0x11, 0x3D, 0x8A, 0x62, 0xAD, 0xD1, 0xBF,
};

#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
static void libspdm_test_crypt_ecdh(size_t nid, size_t key_size)
{
    void *ec1;
    void *ec2;
    uint8_t public1[66 * 2];
    size_t public1_length;
    uint8_t public2[66 * 2];
    size_t public2_length;
    uint8_t key1[66];
    size_t key1_length;
    uint8_t key2[66];
    size_t key2_length;

    public1_length = sizeof(public1);
    public2_length = sizeof(public2);
    key1_length = sizeof(key1);
    key2_length = sizeof(key2);

    ec1 = libspdm_ec_new_by_nid(nid);
    assert_non_null(ec1);
    ec2 = libspdm_ec_new_by_nid(nid);
    assert_non_null(ec2);

    assert_true(libspdm_ec_generate_key(ec1, public1, &public1_length));
    assert_int_equal(public1_length, key_size * 2);
    assert_true(libspdm_ec_generate_key(ec2, public2, &public2_length));
    assert_int_equal(public2_length, key_size * 2);

    assert_true(libspdm_ec_compute_key(ec1, public2, public2_length, key1, &key1_length));
    assert_int_equal(key1_length, key_size);
    assert_true(libspdm_ec_compute_key(ec2, public1, public1_length, key2, &key2_length));
    assert_int_equal(key2_length, key_size);
    assert_memory_equal(key1, key2, key1_length);

    libspdm_ec_free(ec1);
    libspdm_ec_free(ec2);
}

static void libspdm_test_crypt_ecdsa(size_t nid)
{
    void *ec;
    uint8_t public_key[66 * 2];
    size_t public_key_length;
    uint8_t hash_value[LIBSPDM_SHA256_DIGEST_SIZE];
    uint8_t signature[66 * 2];
    size_t sig_size;

    public_key_length = sizeof(public_key);
    ec = libspdm_ec_new_by_nid(nid);
    assert_non_null(ec);
    assert_true(libspdm_ec_generate_key(ec, public_key, &public_key_length));

    libspdm_set_mem(hash_value, sizeof(hash_value), 0x5A);
    sig_size = sizeof(signature);
    assert_true(libspdm_ecdsa_sign(ec, LIBSPDM_CRYPTO_NID_SHA256, hash_value, sizeof(hash_value),
                                   signature, &sig_size));
    assert_true(libspdm_ecdsa_verify(ec, LIBSPDM_CRYPTO_NID_SHA256, hash_value, sizeof(hash_value),
                                     signature, sig_size));

    libspdm_ec_free(ec);
}
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */

static void libspdm_test_crypt_ecdh_secp384r1(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    libspdm_test_crypt_ecdh(LIBSPDM_CRYPTO_NID_SECP384R1, 48);
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

static void libspdm_test_crypt_ecdh_secp521r1(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    libspdm_test_crypt_ecdh(LIBSPDM_CRYPTO_NID_SECP521R1, 66);
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

static void libspdm_test_crypt_ecdsa_p256(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    libspdm_test_crypt_ecdsa(LIBSPDM_CRYPTO_NID_ECDSA_NIST_P256);
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

static void libspdm_test_crypt_ecdsa_p521(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    libspdm_test_crypt_ecdsa(LIBSPDM_CRYPTO_NID_ECDSA_NIST_P521);
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

static void libspdm_test_crypt_ecdsa_set_pub_key(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    void *ec1;
    void *ec2;
    uint8_t public1[66 * 2];
    size_t public1_length;
    uint8_t public2[66 * 2];
    size_t public2_length;
    uint8_t hash_value[LIBSPDM_SHA256_DIGEST_SIZE];
    uint8_t signature[66 * 2];
    size_t sig_size;

    public1_length = sizeof(public1);
    public2_length = sizeof(public2);
    ec1 = libspdm_ec_new_by_nid(LIBSPDM_CRYPTO_NID_ECDSA_NIST_P256);
    assert_non_null(ec1);
    ec2 = libspdm_ec_new_by_nid(LIBSPDM_CRYPTO_NID_ECDSA_NIST_P256);
    assert_non_null(ec2);

    /* Context 2 verifies with the public key exported from context 1. */
    assert_true(libspdm_ec_generate_key(ec1, public1, &public1_length));
    assert_true(libspdm_ec_get_pub_key(ec1, public2, &public2_length));
    assert_true(libspdm_ec_set_pub_key(ec2, public2, public2_length));

    libspdm_set_mem(hash_value, sizeof(hash_value), 0x5A);
    sig_size = sizeof(signature);
    assert_true(libspdm_ecdsa_sign(ec1, LIBSPDM_CRYPTO_NID_SHA256, hash_value, sizeof(hash_value),
                                   signature, &sig_size));
    assert_true(libspdm_ecdsa_verify(ec2, LIBSPDM_CRYPTO_NID_SHA256, hash_value,
                                     sizeof(hash_value), signature, sig_size));

    libspdm_ec_free(ec1);
    libspdm_ec_free(ec2);
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

static void libspdm_test_crypt_ecdsa_set_priv_key(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    void *ec;
    uint8_t hash_value[LIBSPDM_SHA256_DIGEST_SIZE];
    uint8_t signature[66 * 2];
    size_t sig_size;

    ec = libspdm_ec_new_by_nid(LIBSPDM_CRYPTO_NID_ECDSA_NIST_P256);
    assert_non_null(ec);
    assert_true(libspdm_ec_set_pub_key(ec, m_libspdm_ec_public_key,
                                       sizeof(m_libspdm_ec_public_key)));
    assert_true(libspdm_ec_set_priv_key(ec, m_libspdm_ec_private_key,
                                        sizeof(m_libspdm_ec_private_key)));

    assert_true(libspdm_ecdsa_verify(ec, LIBSPDM_CRYPTO_NID_SHA256, m_libspdm_ec_sample_hash,
                                     sizeof(m_libspdm_ec_sample_hash),
                                     m_libspdm_ec_sample_signature,
                                     sizeof(m_libspdm_ec_sample_signature)));

    libspdm_set_mem(hash_value, sizeof(hash_value), 0x5A);
    sig_size = sizeof(signature);
    assert_true(libspdm_ecdsa_sign(ec, LIBSPDM_CRYPTO_NID_SHA256, hash_value, sizeof(hash_value),
                                   signature, &sig_size));
    assert_true(libspdm_ecdsa_verify(ec, LIBSPDM_CRYPTO_NID_SHA256, hash_value, sizeof(hash_value),
                                     signature, sig_size));

    libspdm_ec_free(ec);
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

int libspdm_crypt_ec_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_ecdh_secp384r1),
        cmocka_unit_test(libspdm_test_crypt_ecdh_secp521r1),
        cmocka_unit_test(libspdm_test_crypt_ecdsa_p256),
        cmocka_unit_test(libspdm_test_crypt_ecdsa_p521),
        cmocka_unit_test(libspdm_test_crypt_ecdsa_set_pub_key),
        cmocka_unit_test(libspdm_test_crypt_ecdsa_set_priv_key),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
