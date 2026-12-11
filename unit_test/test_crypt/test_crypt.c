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

int main(void)
{
    int return_value = 0;

    if (libspdm_crypt_hash_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_hmac_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_hkdf_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_aead_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_rand_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_rsa_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_rsa_2_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_dh_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_ec_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_ec_2_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_ecd_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_ecd_2_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_sm2_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_sm2_2_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_mlkem_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_mldsa_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_mldsa_2_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_slhdsa_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_slhdsa_2_test() != 0) {
        return_value = 1;
    }
    if (libspdm_crypt_x509_test() != 0) {
        return_value = 1;
    }

    return return_value;
}
