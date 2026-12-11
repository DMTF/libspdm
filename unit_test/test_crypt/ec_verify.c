/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

/*ecp256 key: https://lapo.it/asn1js/#MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgjqRWI_stNQKCZwHIIL9pQLqos_cTSZ2Q3L5XaPaE-hGhRANCAAR-X9hTLdaMSJxS9gNglcAxjLCocVJ5I6msv8D7iLloQfRC_RsnQFl5UkTDAKfkavduNdy0AM2VR4XMmD6I9E1D*/
uint8_t m_libspdm_ec_public_key[] = {
    0x7E, 0x5F, 0xD8, 0x53, 0x2D, 0xD6, 0x8C, 0x48, 0x9C, 0x52, 0xF6, 0x03, 0x60, 0x95, 0xC0, 0x31,
    0x8C, 0xB0, 0xA8, 0x71, 0x52, 0x79, 0x23, 0xA9, 0xAC, 0xBF, 0xC0, 0xFB, 0x88, 0xB9, 0x68, 0x41,
    0xF4, 0x42, 0xFD, 0x1B, 0x27, 0x40, 0x59, 0x79, 0x52, 0x44, 0xC3, 0x00, 0xA7, 0xE4, 0x6A, 0xF7,
    0x6E, 0x35, 0xDC, 0xB4, 0x00, 0xCD, 0x95, 0x47, 0x85, 0xCC, 0x98, 0x3E, 0x88, 0xF4, 0x4D, 0x43,
};

uint8_t m_libspdm_ec_private_key[] = {
    0x8E, 0xA4, 0x56, 0x23, 0xFB, 0x2D, 0x35, 0x02, 0x82, 0x67, 0x01, 0xC8, 0x20, 0xBF, 0x69, 0x40,
    0xBA, 0xA8, 0xB3, 0xF7, 0x13, 0x49, 0x9D, 0x90, 0xDC, 0xBE, 0x57, 0x68, 0xF6, 0x84, 0xFA, 0x11,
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
