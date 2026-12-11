/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

#define DEFAULT_SM2_ID "1234567812345678"

static void libspdm_test_crypt_sm2_key_exchange(void **state)
{
#if LIBSPDM_SM2_KEY_EXCHANGE_SUPPORT
    void *sm2_1;
    void *sm2_2;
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

    sm2_1 = libspdm_sm2_key_exchange_new_by_nid(LIBSPDM_CRYPTO_NID_SM2_KEY_EXCHANGE_P256);
    assert_non_null(sm2_1);
    sm2_2 = libspdm_sm2_key_exchange_new_by_nid(LIBSPDM_CRYPTO_NID_SM2_KEY_EXCHANGE_P256);
    assert_non_null(sm2_2);

    assert_true(libspdm_sm2_key_exchange_init(sm2_1, LIBSPDM_CRYPTO_NID_SM3_256, NULL, 0, NULL, 0,
                                              true));
    assert_true(libspdm_sm2_key_exchange_init(sm2_1, LIBSPDM_CRYPTO_NID_SM3_256, NULL, 0, NULL, 0,
                                              false));

    assert_true(libspdm_sm2_key_exchange_generate_key(sm2_1, public1, &public1_length));
    assert_int_equal(public1_length, 32 * 2);
    assert_true(libspdm_sm2_key_exchange_generate_key(sm2_2, public2, &public2_length));
    assert_int_equal(public2_length, 32 * 2);

    key1_length = 16;
    assert_true(libspdm_sm2_key_exchange_compute_key(sm2_1, public2, public2_length, key1,
                                                     &key1_length));
    key2_length = 16;
    assert_true(libspdm_sm2_key_exchange_compute_key(sm2_2, public1, public1_length, key2,
                                                     &key2_length));
    assert_memory_equal(key1, key2, key1_length);

    libspdm_sm2_key_exchange_free(sm2_1);
    libspdm_sm2_key_exchange_free(sm2_2);
#else
    skip();
#endif /* LIBSPDM_SM2_KEY_EXCHANGE_SUPPORT */
}

static void libspdm_test_crypt_sm2_dsa_sign_verify(void **state)
{
#if LIBSPDM_SM2_DSA_SUPPORT
    void *sm2;
    uint8_t public_key[66 * 2];
    size_t public_key_length;
    uint8_t message[] = "Sm2Test";
    uint8_t signature[66 * 2];
    size_t sig_size;

    public_key_length = sizeof(public_key);
    sm2 = libspdm_sm2_dsa_new_by_nid(LIBSPDM_CRYPTO_NID_SM2_DSA_P256);
    assert_non_null(sm2);
    assert_true(libspdm_sm2_dsa_generate_key(sm2, public_key, &public_key_length));

    sig_size = sizeof(signature);
    assert_true(libspdm_sm2_dsa_sign(sm2, LIBSPDM_CRYPTO_NID_SM3_256, (uint8_t *)DEFAULT_SM2_ID,
                                     sizeof(DEFAULT_SM2_ID) - 1, message, sizeof(message),
                                     signature, &sig_size));
    assert_true(libspdm_sm2_dsa_verify(sm2, LIBSPDM_CRYPTO_NID_SM3_256, (uint8_t *)DEFAULT_SM2_ID,
                                       sizeof(DEFAULT_SM2_ID) - 1, message, sizeof(message),
                                       signature, sig_size));

    libspdm_sm2_dsa_free(sm2);
#else
    skip();
#endif /* LIBSPDM_SM2_DSA_SUPPORT */
}

static void libspdm_test_crypt_sm2_dsa_set_pub_key(void **state)
{
#if LIBSPDM_SM2_DSA_SUPPORT
    void *sm2_1;
    void *sm2_2;
    uint8_t public1[66 * 2];
    size_t public1_length;
    uint8_t public2[66 * 2];
    size_t public2_length;
    uint8_t message[] = "Sm2Test";
    uint8_t signature[66 * 2];
    size_t sig_size;

    public1_length = sizeof(public1);
    public2_length = sizeof(public2);
    sm2_1 = libspdm_sm2_dsa_new_by_nid(LIBSPDM_CRYPTO_NID_SM2_DSA_P256);
    assert_non_null(sm2_1);
    sm2_2 = libspdm_sm2_dsa_new_by_nid(LIBSPDM_CRYPTO_NID_SM2_DSA_P256);
    assert_non_null(sm2_2);

    /* Context 2 verifies with the public key exported from context 1. */
    assert_true(libspdm_sm2_dsa_generate_key(sm2_1, public1, &public1_length));
    assert_true(libspdm_sm2_dsa_get_pub_key(sm2_1, public2, &public2_length));
    assert_true(libspdm_sm2_dsa_set_pub_key(sm2_2, public2, public2_length));

    sig_size = sizeof(signature);
    assert_true(libspdm_sm2_dsa_sign(sm2_1, LIBSPDM_CRYPTO_NID_SM3_256, (uint8_t *)DEFAULT_SM2_ID,
                                     sizeof(DEFAULT_SM2_ID) - 1, message, sizeof(message),
                                     signature, &sig_size));
    assert_true(libspdm_sm2_dsa_verify(sm2_2, LIBSPDM_CRYPTO_NID_SM3_256,
                                       (uint8_t *)DEFAULT_SM2_ID, sizeof(DEFAULT_SM2_ID) - 1,
                                       message, sizeof(message), signature, sig_size));

    libspdm_sm2_dsa_free(sm2_1);
    libspdm_sm2_dsa_free(sm2_2);
#else
    skip();
#endif /* LIBSPDM_SM2_DSA_SUPPORT */
}

int libspdm_crypt_sm2_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_sm2_key_exchange),
        cmocka_unit_test(libspdm_test_crypt_sm2_dsa_sign_verify),
        cmocka_unit_test(libspdm_test_crypt_sm2_dsa_set_pub_key),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
