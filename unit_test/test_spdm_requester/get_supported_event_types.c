/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if LIBSPDM_EVENT_RECIPIENT_SUPPORT

static uint8_t m_supported_event_groups_list[0x1000];
static uint8_t m_spdm_request_buffer[0x1000];

static const uint32_t m_session_id = 0xffffffff;

static void set_standard_state(libspdm_context_t *spdm_context, uint32_t *session_id)
{
    libspdm_session_info_t *session_info;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_EVENT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = m_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = m_libspdm_use_aead_algo;

    *session_id = m_session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, *session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context, LIBSPDM_SESSION_STATE_ESTABLISHED);
}

#if LIBSPDM_ENABLE_MSG_LOG
static uint8_t m_msg_log_buffer[LIBSPDM_MAX_MESSAGE_L1L2_BUFFER_SIZE * 2];
#endif /* LIBSPDM_ENABLE_MSG_LOG */

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_return_t status;
    uint32_t session_id;
    uint32_t *message_session_id;
    spdm_get_supported_event_types_request_t *spdm_message;
    bool is_app_message;
    void *spdm_request_buffer;
    size_t spdm_request_size;
    libspdm_session_info_t *session_info;
    uint8_t request_buffer[0x1000];

    /* Workaround request being const. */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer), request, request_size);

    session_id = m_session_id;
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    LIBSPDM_ASSERT(session_info != NULL);

    ((libspdm_secured_message_context_t *)(session_info->secured_message_context))->
    application_secret.request_data_sequence_number--;

    spdm_request_buffer = m_spdm_request_buffer;
    spdm_request_size = sizeof(m_spdm_request_buffer);

    status = libspdm_transport_test_decode_message(spdm_context, &message_session_id,
                                                   &is_app_message, true,
                                                   request_size, request_buffer,
                                                   &spdm_request_size, &spdm_request_buffer);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(sizeof(spdm_get_supported_event_types_request_t), spdm_request_size);

    spdm_message = spdm_request_buffer;

    assert_int_equal(spdm_message->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(spdm_message->header.request_response_code, SPDM_GET_SUPPORTED_EVENT_TYPES);
    assert_int_equal(spdm_message->header.param1, 0);
    assert_int_equal(spdm_message->header.param2, 0);

    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    spdm_supported_event_types_response_t *spdm_response;
    size_t spdm_response_size;
    size_t transport_header_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t event_group_total_bytes;
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 1:
    case 2: {
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        session_id = m_session_id;

        session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
        LIBSPDM_ASSERT((session_info != NULL));

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_SUPPORTED_EVENT_TYPES;
        spdm_response->header.param1 = 1;
        spdm_response->header.param2 = 0;

        generate_dmtf_event_group(spdm_response + 1, &event_group_total_bytes, 0,
                                  true, true, true, true);
        spdm_response->supported_event_groups_list_len = event_group_total_bytes;

        spdm_response_size = sizeof(spdm_supported_event_types_response_t) +
                             event_group_total_bytes;

        /* For a secured message, copy the message from the sender buffer to the scratch buffer.
         * transport_message is always in sender buffer. */
        libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);
        libspdm_copy_mem(scratch_buffer + transport_header_size,
                         scratch_buffer_size - transport_header_size,
                         spdm_response, spdm_response_size);

        spdm_response = (void *)(scratch_buffer + transport_header_size);

        libspdm_transport_test_encode_message(spdm_context, &session_id,
                                              false, false, spdm_response_size,
                                              spdm_response, response_size, response);

        /* Workaround: Use single context to encode message and then decode message. */
        ((libspdm_secured_message_context_t *)(session_info->secured_message_context))->
        application_secret.response_data_sequence_number--;
    }
        return LIBSPDM_STATUS_SUCCESS;
    default:
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }
}

/**
 * Test 1: Successful response to get supported event types.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS with the expected values.
 **/
static void req_get_supported_event_types_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    #if LIBSPDM_ENABLE_MSG_LOG
    size_t msg_log_size;
    size_t response_size;
    const spdm_message_header_t *logged_response;
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
    uint32_t session_id;
    uint8_t event_group_count;
    uint32_t supported_event_groups_list_len = sizeof(m_supported_event_groups_list);

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 1;

    set_standard_state(spdm_context, &session_id);

    #if LIBSPDM_ENABLE_MSG_LOG
    libspdm_init_msg_log(spdm_context, m_msg_log_buffer, sizeof(m_msg_log_buffer));
    libspdm_set_msg_log_mode(spdm_context, LIBSPDM_MSG_LOG_MODE_ENABLE);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    status = libspdm_get_event_types(spdm_context, session_id, &event_group_count,
                                     &supported_event_groups_list_len,
                                     (void *)&m_supported_event_groups_list);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(event_group_count, 1);
    #if LIBSPDM_ENABLE_MSG_LOG
    /* The request is logged when it is sent and the response when it is validated, so the log
     * holds the request followed by the SPDM_SUPPORTED_EVENT_TYPES response. */
    msg_log_size = libspdm_get_msg_log_size(spdm_context);
    response_size = sizeof(spdm_supported_event_types_response_t) + supported_event_groups_list_len;
    assert_int_equal(libspdm_get_msg_log_status(spdm_context), 0);
    assert_true(msg_log_size > response_size);
    logged_response =
        (const spdm_message_header_t *)(m_msg_log_buffer + msg_log_size - response_size);
    assert_int_equal(logged_response->request_response_code, SPDM_SUPPORTED_EVENT_TYPES);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
}

/**
 * Test 2: Successful response to get supported event types when the L1/L2 transcripts of the
 * session and of the connection are not empty.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS and resets the L1/L2 transcript of the
 * session, but not that of the connection.
 **/
static void req_get_supported_event_types_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t event_group_count;
    uint32_t supported_event_groups_list_len = sizeof(m_supported_event_groups_list);
    libspdm_session_info_t *session_info;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 2;

    set_standard_state(spdm_context, &session_id);
    session_info = &spdm_context->session_info[0];

    libspdm_unit_test_append_message_m(spdm_context, NULL);
    libspdm_unit_test_append_message_m(spdm_context, session_info);

    status = libspdm_get_event_types(spdm_context, session_id, &event_group_count,
                                     &supported_event_groups_list_len,
                                     (void *)&m_supported_event_groups_list);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
}

int libspdm_req_get_supported_event_types_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_get_supported_event_types_case1),
        cmocka_unit_test_setup(req_get_supported_event_types_case2,
                               libspdm_unit_test_reset_context),
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        true,
        send_message,
        receive_message,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */
