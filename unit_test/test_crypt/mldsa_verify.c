/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

static void libspdm_test_crypt_mldsa_44_sign_verify(void **state)
{
#if LIBSPDM_ML_DSA_SUPPORT
    void *mldsa1;
    void *mldsa2;
    uint8_t message[] = "MlDsaTest";
    uint8_t context[] = "MlDsaContext";
    uint8_t signature1[4627];
    size_t sig1_size;
    uint8_t pub_key1[2592];
    size_t pub_key1_size;

    mldsa1 = libspdm_mldsa_new(LIBSPDM_CRYPTO_NID_ML_DSA_44);
    assert_non_null(mldsa1);
    mldsa2 = libspdm_mldsa_new(LIBSPDM_CRYPTO_NID_ML_DSA_44);
    assert_non_null(mldsa2);

    sig1_size = sizeof(signature1);
    assert_true(libspdm_mldsa_sign(mldsa1, context, sizeof(context), message, sizeof(message),
                                   signature1, &sig1_size));
    assert_int_equal(sig1_size, 2420);

    /* Context 2 verifies with the public key exported from context 1. */
    pub_key1_size = sizeof(pub_key1);
    assert_true(libspdm_mldsa_get_pubkey(mldsa1, pub_key1, &pub_key1_size));
    assert_true(libspdm_mldsa_set_pubkey(mldsa2, pub_key1, pub_key1_size));
    assert_true(libspdm_mldsa_verify(mldsa2, context, sizeof(context), message, sizeof(message),
                                     signature1, sig1_size));

    libspdm_mldsa_free(mldsa1);
    libspdm_mldsa_free(mldsa2);
#else
    skip();
#endif /* LIBSPDM_ML_DSA_SUPPORT */
}

int libspdm_crypt_mldsa_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_mldsa_44_sign_verify),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
