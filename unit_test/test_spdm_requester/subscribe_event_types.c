/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if LIBSPDM_EVENT_RECIPIENT_SUPPORT

static const uint32_t m_session_id = 0xffffffff;

static uint8_t m_spdm_request_buffer[0x1000];

/* The code of the last request, and the token of the ERROR(ResponseNotReady) response. */
static uint8_t m_last_request_code;
static const uint8_t m_not_ready_token = 0xA5;

static struct m_test_params {
    uint8_t subscribe_event_group_count;
    uint32_t subscribe_list_len;
    uint8_t subscribe_list[0x1000];
} m_test_params;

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

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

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
    spdm_subscribe_event_types_request_t *spdm_message;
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

    spdm_message = spdm_request_buffer;
    m_last_request_code = spdm_message->header.request_response_code;

    assert_int_equal(spdm_message->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    if (spdm_message->header.request_response_code == SPDM_RESPOND_IF_READY) {
        assert_int_equal(spdm_message->header.param1, SPDM_SUBSCRIBE_EVENT_TYPES);
        assert_int_equal(spdm_message->header.param2, m_not_ready_token);
        return LIBSPDM_STATUS_SUCCESS;
    }
    assert_int_equal(spdm_message->header.request_response_code, SPDM_SUBSCRIBE_EVENT_TYPES);
    assert_int_equal(spdm_message->header.param1, m_test_params.subscribe_event_group_count);
    assert_int_equal(spdm_message->header.param2, 0);

    if (m_test_params.subscribe_event_group_count == 0) {
        assert_int_equal(sizeof(spdm_message->header), spdm_request_size);
    } else {
        assert_int_equal(spdm_message->subscribe_list_len, m_test_params.subscribe_list_len);
        assert_memory_equal(spdm_message + 1, m_test_params.subscribe_list,
                            spdm_message->subscribe_list_len);
    }

    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;
    spdm_subscribe_event_types_ack_response_t *spdm_response;
    spdm_error_response_t *spdm_error;
    spdm_error_data_response_not_ready_t *not_ready;
    size_t spdm_response_size;
    size_t transport_header_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;

    transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    spdm_response = (void *)((uint8_t *)*response + transport_header_size);

    session_id = m_session_id;
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    LIBSPDM_ASSERT((session_info != NULL));

    transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    spdm_response = (void *)((uint8_t *)*response + transport_header_size);

    spdm_test_context = libspdm_get_test_context();
    if ((spdm_test_context->case_id == 0x4) && (m_last_request_code == SPDM_SUBSCRIBE_EVENT_TYPES)) {
        /* The Responder is not ready, and its ExtendedErrorData makes the ERROR message larger
         * than the ACK. */
        spdm_error = (void *)spdm_response;
        spdm_response_size = sizeof(spdm_error_response_t) +
                             sizeof(spdm_error_data_response_not_ready_t);
        libspdm_zero_mem(spdm_error, spdm_response_size);
        spdm_error->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_error->header.request_response_code = SPDM_ERROR;
        spdm_error->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
        spdm_error->header.param2 = 0;
        not_ready = (void *)(spdm_error + 1);
        not_ready->rd_exponent = 1;
        not_ready->request_code = SPDM_SUBSCRIBE_EVENT_TYPES;
        not_ready->token = m_not_ready_token;
        not_ready->rd_tm = 2;
    } else {
        spdm_response_size = sizeof(spdm_subscribe_event_types_ack_response_t);
        libspdm_zero_mem(spdm_response, spdm_response_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_SUBSCRIBE_EVENT_TYPES_ACK;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
    }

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

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Test 1: Successful response to subscribe event types that clears all subscriptions.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS.
 **/
static void req_subscribe_event_types_case1(void **state)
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

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;

    set_standard_state(spdm_context, &session_id);
    m_test_params.subscribe_event_group_count = 0;
    m_test_params.subscribe_list_len = 0;

    #if LIBSPDM_ENABLE_MSG_LOG
    libspdm_init_msg_log(spdm_context, m_msg_log_buffer, sizeof(m_msg_log_buffer));
    libspdm_set_msg_log_mode(spdm_context, LIBSPDM_MSG_LOG_MODE_ENABLE);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    status = libspdm_subscribe_event_types(spdm_context, session_id,
                                           m_test_params.subscribe_event_group_count,
                                           m_test_params.subscribe_list_len, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    #if LIBSPDM_ENABLE_MSG_LOG
    /* The request is logged when it is sent and the response when it is validated, so the log
     * holds the request followed by the SPDM_SUBSCRIBE_EVENT_TYPES_ACK response. */
    msg_log_size = libspdm_get_msg_log_size(spdm_context);
    response_size = sizeof(spdm_subscribe_event_types_ack_response_t);
    assert_int_equal(libspdm_get_msg_log_status(spdm_context), 0);
    assert_true(msg_log_size > response_size);
    logged_response =
        (const spdm_message_header_t *)(m_msg_log_buffer + msg_log_size - response_size);
    assert_int_equal(logged_response->request_response_code, SPDM_SUBSCRIBE_EVENT_TYPES_ACK);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
}

/**
 * Test 2: Successful response to subscribe event types that includes one event group and two event
 *         types.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS.
 **/
static void req_subscribe_event_types_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t event_group_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;

    set_standard_state(spdm_context, &session_id);
    generate_dmtf_event_group(m_test_params.subscribe_list, &event_group_size, 0,
                              true, true, false, false);
    m_test_params.subscribe_event_group_count = 1;
    m_test_params.subscribe_list_len = event_group_size;

    status = libspdm_subscribe_event_types(spdm_context, session_id,
                                           m_test_params.subscribe_event_group_count,
                                           m_test_params.subscribe_list_len,
                                           m_test_params.subscribe_list);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
}

/**
 * Test 3: Successful response to subscribe event types that includes one event group and all event
 *         types using the AllEventTypes attribute.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS.
 **/
static void req_subscribe_event_types_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t event_group_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;

    set_standard_state(spdm_context, &session_id);
    generate_dmtf_event_group(m_test_params.subscribe_list, &event_group_size,
                              SPDM_SUBSCRIBE_EVENT_TYPES_REQUEST_ATTRIBUTE_ALL,
                              false, false, false, false);
    m_test_params.subscribe_event_group_count = 1;
    m_test_params.subscribe_list_len = event_group_size;

    status = libspdm_subscribe_event_types(spdm_context, session_id,
                                           m_test_params.subscribe_event_group_count,
                                           m_test_params.subscribe_list_len,
                                           m_test_params.subscribe_list);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
}

/**
 * Test 4: The Responder first returns an ERROR message with ErrorCode=ResponseNotReady, whose
 *         ExtendedErrorData makes it larger than SUBSCRIBE_EVENT_TYPES_ACK, and then returns
 *         SUBSCRIBE_EVENT_TYPES_ACK to RESPOND_IF_READY.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS after sending RESPOND_IF_READY.
 *                    Skipped when RESPOND_IF_READY support is compiled out.
 **/
static void req_subscribe_event_types_case4(void **state)
{
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;

    set_standard_state(spdm_context, &session_id);
    m_test_params.subscribe_event_group_count = 0;
    m_test_params.subscribe_list_len = 0;

    status = libspdm_subscribe_event_types(spdm_context, session_id,
                                           m_test_params.subscribe_event_group_count,
                                           m_test_params.subscribe_list_len, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_last_request_code, SPDM_RESPOND_IF_READY);
    #else
    skip();
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
}

/**
 * Test 5: Successful response to subscribe event types that clears all subscriptions when the
 *         L1/L2 transcripts of the session and of the connection are not empty.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS and resets the L1/L2 transcript of the
 *                    session, but not that of the connection.
 **/
static void req_subscribe_event_types_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;

    set_standard_state(spdm_context, &session_id);
    session_info = &spdm_context->session_info[0];
    m_test_params.subscribe_event_group_count = 0;
    m_test_params.subscribe_list_len = 0;

    libspdm_unit_test_append_message_m(spdm_context, NULL);
    libspdm_unit_test_append_message_m(spdm_context, session_info);

    status = libspdm_subscribe_event_types(spdm_context, session_id,
                                           m_test_params.subscribe_event_group_count,
                                           m_test_params.subscribe_list_len, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
}

/**
 * Test 6: The subscribe list length is far larger than the sender buffer.
 * Expected Behavior: Returns LIBSPDM_STATUS_BUFFER_TOO_SMALL.
 *                    With a 32-bit size_t, the sum of the sizes wraps for 0xFFFFFFF8.
 **/
static void req_subscribe_event_types_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;

    set_standard_state(spdm_context, &session_id);
    m_test_params.subscribe_event_group_count = 1;
    m_test_params.subscribe_list_len = 0xFFFFFFF8;

    status = libspdm_subscribe_event_types(spdm_context, session_id,
                                           m_test_params.subscribe_event_group_count,
                                           m_test_params.subscribe_list_len,
                                           m_test_params.subscribe_list);

    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
}

int libspdm_req_subscribe_event_types_test(void)
{
    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        true,
        send_message,
        receive_message,
    };

    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_subscribe_event_types_case1),
        cmocka_unit_test(req_subscribe_event_types_case2),
        cmocka_unit_test(req_subscribe_event_types_case3),
        cmocka_unit_test(req_subscribe_event_types_case4),
        cmocka_unit_test_setup(req_subscribe_event_types_case5, libspdm_unit_test_reset_context),
        cmocka_unit_test_setup(req_subscribe_event_types_case6, libspdm_unit_test_reset_context),
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */
