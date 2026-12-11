/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

static void libspdm_test_crypt_ed25519_sign_verify(void **state)
{
#if LIBSPDM_EDDSA_ED25519_SUPPORT
    void *ecd;
    uint8_t message[] = "EdDsaTest";
    uint8_t signature[32 * 2];
    size_t sig_size;

    ecd = libspdm_ecd_new_by_nid(LIBSPDM_CRYPTO_NID_EDDSA_ED25519);
    assert_non_null(ecd);

    sig_size = sizeof(signature);
    assert_true(libspdm_eddsa_sign(ecd, LIBSPDM_CRYPTO_NID_NULL, NULL, 0, message,
                                   sizeof(message), signature, &sig_size));
    assert_true(libspdm_eddsa_verify(ecd, LIBSPDM_CRYPTO_NID_NULL, NULL, 0, message,
                                     sizeof(message), signature, sig_size));

    libspdm_ecd_free(ecd);
#else
    skip();
#endif /* LIBSPDM_EDDSA_ED25519_SUPPORT */
}

static void libspdm_test_crypt_ed448_sign_verify(void **state)
{
#if LIBSPDM_EDDSA_ED448_SUPPORT
    void *ecd;
    uint8_t message[] = "EdDsaTest";
    uint8_t context[] = "EdDsaTestContext";
    uint8_t signature[57 * 2];
    size_t sig_size;

    ecd = libspdm_ecd_new_by_nid(LIBSPDM_CRYPTO_NID_EDDSA_ED448);
    assert_non_null(ecd);

    sig_size = sizeof(signature);
    assert_true(libspdm_eddsa_sign(ecd, LIBSPDM_CRYPTO_NID_NULL, context, sizeof(context) - 1,
                                   message, sizeof(message), signature, &sig_size));
    assert_true(libspdm_eddsa_verify(ecd, LIBSPDM_CRYPTO_NID_NULL, context, sizeof(context) - 1,
                                     message, sizeof(message), signature, sig_size));

    libspdm_ecd_free(ecd);
#else
    skip();
#endif /* LIBSPDM_EDDSA_ED448_SUPPORT */
}

int libspdm_crypt_ecd_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_ed25519_sign_verify),
        cmocka_unit_test(libspdm_test_crypt_ed448_sign_verify),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
