/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

size_t libspdm_ascii_str_len(const char *string)
{
    size_t length;

    LIBSPDM_ASSERT(string != NULL);
    if (string == NULL) {
        return 0;
    }

    for (length = 0; *string != '\0'; string++, length++) {
        ;
    }
    return length;
}

void libspdm_my_print(const char *message)
{
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "%s", message));
}

static void libspdm_test_crypt_digest(void **state)
{
    assert_true(libspdm_validate_crypt_digest());
}

static void libspdm_test_crypt_hmac(void **state)
{
    assert_true(libspdm_validate_crypt_hmac());
}

static void libspdm_test_crypt_hkdf(void **state)
{
    assert_true(libspdm_validate_crypt_hkdf());
}

static void libspdm_test_crypt_aead_cipher(void **state)
{
#if (LIBSPDM_AEAD_GCM_SUPPORT) || (LIBSPDM_AEAD_CHACHA20_POLY1305_SUPPORT) || \
    (LIBSPDM_AEAD_SM4_SUPPORT)
    assert_true(libspdm_validate_crypt_aead_cipher());
#else
    skip();
#endif
}

static void libspdm_test_crypt_rsa(void **state)
{
#if (LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT)
    assert_true(libspdm_validate_crypt_rsa());
#else
    skip();
#endif /* (LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT) */
}

static void libspdm_test_crypt_rsa_2(void **state)
{
#if LIBSPDM_RSA_SSA_SUPPORT
    assert_true(libspdm_validate_crypt_rsa_2());
#else
    skip();
#endif /* LIBSPDM_RSA_SSA_SUPPORT */
}

static void libspdm_test_crypt_x509_ecp256(void **state)
{
#if LIBSPDM_ECDSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("ecp256", sizeof("ecp256")));
#else
    skip();
#endif /* LIBSPDM_ECDSA_SUPPORT */
}

static void libspdm_test_crypt_x509_pathlen_constraints(void **state)
{
    assert_true(libspdm_validate_crypt_x509_verify_cert_chain_pathlen_constraints());
}

static void libspdm_test_crypt_x509_name_constraints(void **state)
{
#if !LIBSPDM_SKIP_NAME_CONSTRAINTS_CHECK
    assert_true(libspdm_validate_crypt_x509_verify_cert_chain_name_constraints());
#else
    skip();
#endif /* !LIBSPDM_SKIP_NAME_CONSTRAINTS_CHECK */
}

static void libspdm_test_crypt_x509_construct_certificate_stack(void **state)
{
    assert_true(libspdm_validate_crypt_x509_construct_certificate_stack());
}

static void libspdm_test_crypt_x509_ecp384(void **state)
{
#if LIBSPDM_ECDSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("ecp384", sizeof("ecp384")));
#else
    skip();
#endif /* LIBSPDM_ECDSA_SUPPORT */
}

static void libspdm_test_crypt_x509_rsa2048(void **state)
{
#if LIBSPDM_RSA_SSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("rsa2048", sizeof("rsa2048")));
#else
    skip();
#endif /* LIBSPDM_RSA_SSA_SUPPORT */
}

static void libspdm_test_crypt_x509_rsa3072(void **state)
{
#if LIBSPDM_RSA_SSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("rsa3072", sizeof("rsa3072")));
#else
    skip();
#endif /* LIBSPDM_RSA_SSA_SUPPORT */
}

static void libspdm_test_crypt_x509_expiration(void **state)
{
    assert_true(libspdm_validate_crypt_x509_expiration());
}

static void libspdm_test_crypt_x509_ed25519(void **state)
{
#if LIBSPDM_EDDSA_ED25519_SUPPORT
    assert_true(libspdm_validate_crypt_x509("ed25519", sizeof("ed25519")));
#else
    skip();
#endif /* LIBSPDM_EDDSA_ED25519_SUPPORT */
}

static void libspdm_test_crypt_x509_ed448(void **state)
{
#if LIBSPDM_EDDSA_ED448_SUPPORT
    assert_true(libspdm_validate_crypt_x509("ed448", sizeof("ed448")));
#else
    skip();
#endif /* LIBSPDM_EDDSA_ED448_SUPPORT */
}

static void libspdm_test_crypt_x509_sm2(void **state)
{
#if LIBSPDM_SM2_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("sm2", sizeof("sm2")));
#else
    skip();
#endif /* LIBSPDM_SM2_DSA_SUPPORT */
}

static void libspdm_test_crypt_x509_mldsa44(void **state)
{
#if LIBSPDM_ML_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("mldsa44", sizeof("mldsa44")));
#else
    skip();
#endif /* LIBSPDM_ML_DSA_SUPPORT */
}

static void libspdm_test_crypt_x509_mldsa65(void **state)
{
#if LIBSPDM_ML_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("mldsa65", sizeof("mldsa65")));
#else
    skip();
#endif /* LIBSPDM_ML_DSA_SUPPORT */
}

static void libspdm_test_crypt_x509_mldsa87(void **state)
{
#if LIBSPDM_ML_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("mldsa87", sizeof("mldsa87")));
#else
    skip();
#endif /* LIBSPDM_ML_DSA_SUPPORT */
}

static void libspdm_test_crypt_x509_slh_dsa_sha2_128s(void **state)
{
#if LIBSPDM_SLH_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_x509("slh-dsa-sha2-128s", sizeof("slh-dsa-sha2-128s")));
#else
    skip();
#endif /* LIBSPDM_SLH_DSA_SUPPORT */
}

static void libspdm_test_crypt_dh(void **state)
{
#if LIBSPDM_FFDHE_SUPPORT
    assert_true(libspdm_validate_crypt_dh());
#else
    skip();
#endif /* LIBSPDM_FFDHE_SUPPORT */
}

static void libspdm_test_crypt_ec(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    assert_true(libspdm_validate_crypt_ec());
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

static void libspdm_test_crypt_ec_2(void **state)
{
#if (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT)
    assert_true(libspdm_validate_crypt_ec_2());
#else
    skip();
#endif /* (LIBSPDM_ECDHE_SUPPORT) && (LIBSPDM_ECDSA_SUPPORT) */
}

static void libspdm_test_crypt_ecd(void **state)
{
#if (LIBSPDM_EDDSA_ED25519_SUPPORT) || (LIBSPDM_EDDSA_ED448_SUPPORT)
    assert_true(libspdm_validate_crypt_ecd());
#else
    skip();
#endif /* (LIBSPDM_EDDSA_ED25519_SUPPORT) || (LIBSPDM_EDDSA_ED448_SUPPORT) */
}

static void libspdm_test_crypt_ecd_2(void **state)
{
#if (LIBSPDM_EDDSA_ED25519_SUPPORT) || (LIBSPDM_EDDSA_ED448_SUPPORT)
    assert_true(libspdm_validate_crypt_ecd_2());
#else
    skip();
#endif /* (LIBSPDM_EDDSA_ED25519_SUPPORT) || (LIBSPDM_EDDSA_ED448_SUPPORT) */
}

static void libspdm_test_crypt_sm2(void **state)
{
#if (LIBSPDM_SM2_DSA_SUPPORT) || (LIBSPDM_SM2_KEY_EXCHANGE_SUPPORT)
    assert_true(libspdm_validate_crypt_sm2());
#else
    skip();
#endif /* (LIBSPDM_SM2_DSA_SUPPORT) || (LIBSPDM_SM2_KEY_EXCHANGE_SUPPORT) */
}

static void libspdm_test_crypt_sm2_2(void **state)
{
#if LIBSPDM_SM2_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_sm2_2());
#else
    skip();
#endif /* LIBSPDM_SM2_DSA_SUPPORT */
}

static void libspdm_test_crypt_prng(void **state)
{
    assert_true(libspdm_validate_crypt_prng());
}

static void libspdm_test_crypt_mlkem(void **state)
{
#if LIBSPDM_ML_KEM_SUPPORT
    assert_true(libspdm_validate_crypt_mlkem());
#else
    skip();
#endif /* LIBSPDM_ML_KEM_SUPPORT */
}

static void libspdm_test_crypt_mldsa(void **state)
{
#if LIBSPDM_ML_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_mldsa());
#else
    skip();
#endif /* LIBSPDM_ML_DSA_SUPPORT */
}

static void libspdm_test_crypt_mldsa_2(void **state)
{
#if LIBSPDM_ML_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_mldsa_2());
#else
    skip();
#endif /* LIBSPDM_ML_DSA_SUPPORT */
}

static void libspdm_test_crypt_slhdsa(void **state)
{
#if LIBSPDM_SLH_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_slhdsa());
#else
    skip();
#endif /* LIBSPDM_SLH_DSA_SUPPORT */
}

static void libspdm_test_crypt_slhdsa_2(void **state)
{
#if LIBSPDM_SLH_DSA_SUPPORT
    assert_true(libspdm_validate_crypt_slhdsa_2());
#else
    skip();
#endif /* LIBSPDM_SLH_DSA_SUPPORT */
}

static int libspdm_crypt_test_main(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_digest),
        cmocka_unit_test(libspdm_test_crypt_hmac),
        cmocka_unit_test(libspdm_test_crypt_hkdf),
        cmocka_unit_test(libspdm_test_crypt_aead_cipher),
        cmocka_unit_test(libspdm_test_crypt_rsa),
        cmocka_unit_test(libspdm_test_crypt_rsa_2),
        cmocka_unit_test(libspdm_test_crypt_x509_ecp256),
        cmocka_unit_test(libspdm_test_crypt_x509_pathlen_constraints),
        cmocka_unit_test(libspdm_test_crypt_x509_name_constraints),
        cmocka_unit_test(libspdm_test_crypt_x509_construct_certificate_stack),
        cmocka_unit_test(libspdm_test_crypt_x509_ecp384),
        cmocka_unit_test(libspdm_test_crypt_x509_rsa2048),
        cmocka_unit_test(libspdm_test_crypt_x509_rsa3072),
        cmocka_unit_test(libspdm_test_crypt_x509_expiration),
        cmocka_unit_test(libspdm_test_crypt_x509_ed25519),
        cmocka_unit_test(libspdm_test_crypt_x509_ed448),
        cmocka_unit_test(libspdm_test_crypt_x509_sm2),
        cmocka_unit_test(libspdm_test_crypt_x509_mldsa44),
        cmocka_unit_test(libspdm_test_crypt_x509_mldsa65),
        cmocka_unit_test(libspdm_test_crypt_x509_mldsa87),
        cmocka_unit_test(libspdm_test_crypt_x509_slh_dsa_sha2_128s),
        cmocka_unit_test(libspdm_test_crypt_dh),
        cmocka_unit_test(libspdm_test_crypt_ec),
        cmocka_unit_test(libspdm_test_crypt_ec_2),
        cmocka_unit_test(libspdm_test_crypt_ecd),
        cmocka_unit_test(libspdm_test_crypt_ecd_2),
        cmocka_unit_test(libspdm_test_crypt_sm2),
        cmocka_unit_test(libspdm_test_crypt_sm2_2),
        cmocka_unit_test(libspdm_test_crypt_prng),
        cmocka_unit_test(libspdm_test_crypt_mlkem),
        cmocka_unit_test(libspdm_test_crypt_mldsa),
        cmocka_unit_test(libspdm_test_crypt_mldsa_2),
        cmocka_unit_test(libspdm_test_crypt_slhdsa),
        cmocka_unit_test(libspdm_test_crypt_slhdsa_2),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}

int main(void)
{
    int return_value = 0;

    if (libspdm_crypt_test_main() != 0) {
        return_value = 1;
    }

    return return_value;
}
