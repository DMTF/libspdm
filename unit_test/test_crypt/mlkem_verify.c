/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

static void libspdm_test_crypt_mlkem_512(void **state)
{
#if LIBSPDM_ML_KEM_SUPPORT
    void *mlkem1;
    void *mlkem2;
    uint8_t encap_key1[1568];
    size_t encap_key1_length;
    uint8_t cipher_text2[1568];
    size_t cipher_text2_length;
    uint8_t shared_secret1[32];
    size_t shared_secret1_length;
    uint8_t shared_secret2[32];
    size_t shared_secret2_length;

    encap_key1_length = sizeof(encap_key1);
    cipher_text2_length = sizeof(cipher_text2);
    shared_secret1_length = sizeof(shared_secret1);
    shared_secret2_length = sizeof(shared_secret2);

    mlkem1 = libspdm_mlkem_new_by_name(LIBSPDM_CRYPTO_NID_ML_KEM_512);
    assert_non_null(mlkem1);
    mlkem2 = libspdm_mlkem_new_by_name(LIBSPDM_CRYPTO_NID_ML_KEM_512);
    assert_non_null(mlkem2);

    assert_true(libspdm_mlkem_generate_key(mlkem1, encap_key1, &encap_key1_length));
    assert_int_equal(encap_key1_length, 800);

    assert_true(libspdm_mlkem_encapsulate(mlkem2, encap_key1, encap_key1_length,
                                          cipher_text2, &cipher_text2_length,
                                          shared_secret2, &shared_secret2_length));
    assert_int_equal(cipher_text2_length, 768);
    assert_int_equal(shared_secret2_length, 32);

    assert_true(libspdm_mlkem_decapsulate(mlkem1, cipher_text2, cipher_text2_length,
                                          shared_secret1, &shared_secret1_length));
    assert_int_equal(shared_secret1_length, 32);
    assert_memory_equal(shared_secret1, shared_secret2, shared_secret1_length);

    libspdm_mlkem_free(mlkem1);
    libspdm_mlkem_free(mlkem2);
#else
    skip();
#endif /* LIBSPDM_ML_KEM_SUPPORT */
}

int libspdm_crypt_mlkem_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_mlkem_512),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
