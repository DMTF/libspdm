/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

static void libspdm_test_crypt_dh_ffdhe2048(void **state)
{
#if LIBSPDM_FFDHE_SUPPORT
    void *dh1;
    void *dh2;
    uint8_t ff_public_key1[256];
    size_t ff_public_key1_length;
    uint8_t ff_public_key2[256];
    size_t ff_public_key2_length;
    uint8_t ff_key1[256];
    size_t ff_key1_length;
    uint8_t ff_key2[256];
    size_t ff_key2_length;

    ff_public_key1_length = sizeof(ff_public_key1);
    ff_public_key2_length = sizeof(ff_public_key2);
    ff_key1_length = sizeof(ff_key1);
    ff_key2_length = sizeof(ff_key2);

    dh1 = libspdm_dh_new_by_nid(LIBSPDM_CRYPTO_NID_FFDHE2048);
    assert_non_null(dh1);
    dh2 = libspdm_dh_new_by_nid(LIBSPDM_CRYPTO_NID_FFDHE2048);
    assert_non_null(dh2);

    assert_true(libspdm_dh_generate_key(dh1, ff_public_key1, &ff_public_key1_length));
    assert_int_equal(ff_public_key1_length, 256);
    assert_true(libspdm_dh_generate_key(dh2, ff_public_key2, &ff_public_key2_length));
    assert_int_equal(ff_public_key2_length, 256);

    assert_true(libspdm_dh_compute_key(dh1, ff_public_key2, ff_public_key2_length,
                                       ff_key1, &ff_key1_length));
    assert_int_equal(ff_key1_length, 256);
    assert_true(libspdm_dh_compute_key(dh2, ff_public_key1, ff_public_key1_length,
                                       ff_key2, &ff_key2_length));
    assert_int_equal(ff_key2_length, 256);

    assert_memory_equal(ff_key1, ff_key2, ff_key1_length);

    libspdm_dh_free(dh1);
    libspdm_dh_free(dh2);
#else
    skip();
#endif /* LIBSPDM_FFDHE_SUPPORT */
}

int libspdm_crypt_dh_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_dh_ffdhe2048),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
