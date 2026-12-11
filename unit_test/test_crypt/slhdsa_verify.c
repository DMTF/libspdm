/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

static void libspdm_test_crypt_slhdsa_sha2_128s_sign_verify(void **state)
{
#if LIBSPDM_SLH_DSA_SUPPORT
    void *slhdsa1;
    void *slhdsa2;
    uint8_t message[] = "SlhDsaTest";
    uint8_t context[] = "SlhDsaContext";
    uint8_t signature1[49856];
    size_t sig1_size;
    uint8_t pub_key1[64];
    size_t pub_key1_size;

    slhdsa1 = libspdm_slhdsa_new(LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_128S);
    assert_non_null(slhdsa1);
    slhdsa2 = libspdm_slhdsa_new(LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_128S);
    assert_non_null(slhdsa2);

    sig1_size = sizeof(signature1);
    assert_true(libspdm_slhdsa_sign(slhdsa1, context, sizeof(context), message, sizeof(message),
                                    signature1, &sig1_size));
    assert_int_equal(sig1_size, 7856);

    /* Context 2 verifies with the public key exported from context 1. */
    pub_key1_size = sizeof(pub_key1);
    assert_true(libspdm_slhdsa_get_pubkey(slhdsa1, pub_key1, &pub_key1_size));
    assert_true(libspdm_slhdsa_set_pubkey(slhdsa2, pub_key1, pub_key1_size));
    assert_true(libspdm_slhdsa_verify(slhdsa2, context, sizeof(context), message, sizeof(message),
                                      signature1, sig1_size));

    libspdm_slhdsa_free(slhdsa1);
    libspdm_slhdsa_free(slhdsa2);
#else
    skip();
#endif /* LIBSPDM_SLH_DSA_SUPPORT */
}

int libspdm_crypt_slhdsa_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_slhdsa_sha2_128s_sign_verify),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
