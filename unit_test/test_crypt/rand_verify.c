/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

#define LIBSPDM_RANDOM_NUMBER_SIZE 256

static void libspdm_test_crypt_prng(void **state)
{
    uint8_t previous_random_buffer[LIBSPDM_RANDOM_NUMBER_SIZE] = { 0x0 };
    uint8_t random_buffer[LIBSPDM_RANDOM_NUMBER_SIZE] = { 0x0 };
    size_t index;

    for (index = 0; index < 10; index++) {
        assert_true(libspdm_random_bytes(random_buffer, LIBSPDM_RANDOM_NUMBER_SIZE));
        assert_memory_not_equal(previous_random_buffer, random_buffer,
                                LIBSPDM_RANDOM_NUMBER_SIZE);
        libspdm_copy_mem(previous_random_buffer, sizeof(previous_random_buffer),
                         random_buffer, LIBSPDM_RANDOM_NUMBER_SIZE);
    }
}

int libspdm_crypt_rand_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_prng),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
