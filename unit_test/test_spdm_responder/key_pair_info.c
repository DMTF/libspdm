/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP

static spdm_get_key_pair_info_request_t m_libspdm_get_key_pair_info_request1 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_KEY_PAIR_INFO, 0, 0 },
    4
};
static size_t m_libspdm_get_key_pair_info_request1_size = sizeof(m_libspdm_get_key_pair_info_request1);

/**
 * Test 1: Successful response to get key pair info with key pair id 4
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and correct response message size and fields
 **/
static void rsp_key_pair_info_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;
    uint16_t public_key_info_len;
    uint8_t public_key_info_ecp256[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x03, 0x01, 0x07};

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = 4;
    public_key_info_len = sizeof(public_key_info_ecp256);

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_key_pair_info_response_t) + public_key_info_len);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_KEY_PAIR_INFO);
    assert_int_equal(spdm_response->key_pair_id, key_pair_id);
}

/**
 * Test 2:
 * An SPDM endpoint shall contain KeyPairID s starting from 1 to TotalKeyPairs inclusive and without gaps.
 * KeyPairID is set to 0.
 * Expected Behavior:  Generate error response message
 **/
static void rsp_key_pair_info_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    /* An SPDM endpoint shall contain KeyPairID s starting from 1 to TotalKeyPairs inclusive and without gaps.
     * KeyPairID is set to 0.*/
    key_pair_id = 0;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 3: The key_pair_id is greater than the total key pairs
 * Expected Behavior:  Generate error response message
 **/
static void rsp_key_pair_info_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    /* key_pair_id > total_key_pairs (0xFF exceeds any possible TotalKeyPairs) */
    key_pair_id = 0xFF;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 4: not set KEY_PAIR_INFO
 * Expected Behavior:  Generate error response message
 **/
static void rsp_key_pair_info_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    /* not set KEY_PAIR_INFO*/
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = 1;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, SPDM_GET_KEY_PAIR_INFO);
}

/**
 * Test 5: Successful response to get key pair info with key pair id 4 in SPDM 1.4.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and the response carries the
 * SPDM 1.4 PQC tail (PqcAsymAlgoCapLen + PqcAsymAlgoCapabilities + CurrentPqcAsymAlgoLen +
 * CurrentPqcAsymAlgo = 10 bytes) exactly, with no extra trailing bytes.
 **/
static void rsp_key_pair_info_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;
    uint16_t public_key_info_len;
    const uint8_t *ptr;
    const size_t pqc_tail_size = sizeof(uint8_t) + sizeof(uint32_t) +
                                 sizeof(uint8_t) + sizeof(uint32_t);
    uint8_t public_key_info_ecp256[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x03, 0x01, 0x07};

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = 4;
    public_key_info_len = sizeof(public_key_info_ecp256);

    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* The response shall be exactly the header + public key info + the 10-byte PQC tail. */
    assert_int_equal(response_size,
                     sizeof(spdm_key_pair_info_response_t) + public_key_info_len + pqc_tail_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_KEY_PAIR_INFO);
    assert_int_equal(spdm_response->key_pair_id, key_pair_id);
    assert_int_equal(spdm_response->public_key_info_len, public_key_info_len);

    /* Verify the PQC tail length prefixes are both 4 (sizeof(uint32_t)). */
    ptr = (const uint8_t *)spdm_response + sizeof(spdm_key_pair_info_response_t) +
          public_key_info_len;
    assert_int_equal(ptr[0], sizeof(uint32_t));
    assert_int_equal(ptr[sizeof(uint8_t) + sizeof(uint32_t)], sizeof(uint32_t));

    /* restore request version for subsequent runs */
    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_13;
}

/**
 * Test 6: Successful response to get key pair info in a session when the L1/L2 transcripts of the
 * session and of the connection are not empty.
 * Expected Behavior: get a KEY_PAIR_INFO response, and the L1/L2 transcript of the session is
 * reset, but not that of the connection.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_key_pair_info_case6(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_unit_test_append_message_m(spdm_context, NULL);
    libspdm_unit_test_append_message_m(spdm_context, session_info);

    response_size = sizeof(response);
    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_KEY_PAIR_INFO);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

int libspdm_rsp_key_pair_info_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Success Case to get key pair info*/
        cmocka_unit_test(rsp_key_pair_info_case1),
        /* The KeyPairID is at least 1 , KeyPairID is set to 0.*/
        cmocka_unit_test(rsp_key_pair_info_case2),
        /* KeyPairID > total_key_pairs*/
        cmocka_unit_test(rsp_key_pair_info_case3),
        /* capability not set KEY_PAIR_INFO*/
        cmocka_unit_test(rsp_key_pair_info_case4),
        /* Success Case to get key pair info in SPDM 1.4 (exact PQC tail size)*/
        cmocka_unit_test(rsp_key_pair_info_case5),
        /* Success Case in a session resets the session's L1/L2 */
        cmocka_unit_test_setup(rsp_key_pair_info_case6, libspdm_unit_test_reset_context),
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        false,
    };
    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/
