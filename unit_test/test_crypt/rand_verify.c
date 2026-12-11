/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "test_crypt.h"

#define LIBSPDM_RANDOM_NUMBER_SIZE 256

uint8_t m_libspdm_previous_random_buffer[LIBSPDM_RANDOM_NUMBER_SIZE] = { 0x0 };
uint8_t m_libspdm_random_buffer[LIBSPDM_RANDOM_NUMBER_SIZE] = { 0x0 };

static void libspdm_test_crypt_prng(void **state)
{
    size_t index;

    for (index = 0; index < 10; index++) {
        assert_true(libspdm_random_bytes(m_libspdm_random_buffer, LIBSPDM_RANDOM_NUMBER_SIZE));
        assert_memory_not_equal(m_libspdm_previous_random_buffer, m_libspdm_random_buffer,
                                LIBSPDM_RANDOM_NUMBER_SIZE);
        libspdm_copy_mem(m_libspdm_previous_random_buffer, sizeof(m_libspdm_previous_random_buffer),
                         m_libspdm_random_buffer, LIBSPDM_RANDOM_NUMBER_SIZE);
    }
}

int libspdm_crypt_rand_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(libspdm_test_crypt_prng),
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}
