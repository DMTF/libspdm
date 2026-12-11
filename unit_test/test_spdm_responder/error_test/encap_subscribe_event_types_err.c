/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_EVENT_RECIPIENT_SUPPORT)

static uint8_t m_send_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE];
static uint8_t m_receive_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE];
static uint32_t m_session_id = 0xFFFFFFFF;

/* A subscription to every event type of the DMTF event group. */
static uint8_t m_subscribe_list[0x20];
static uint8_t m_subscribe_list_len;

static void set_standard_state(libspdm_context_t *spdm_context)
{
    libspdm_session_info_t *session_info;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EVENT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    spdm_context->latest_session_id = m_session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = m_session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, m_session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    generate_dmtf_event_group(m_subscribe_list, &m_subscribe_list_len,
                              SPDM_SUBSCRIBE_EVENT_TYPES_REQUEST_ATTRIBUTE_ALL,
                              false, false, false, false);
}

/* Build a SUBSCRIBE_EVENT_TYPES_ACK response. */
static spdm_subscribe_event_types_ack_response_t *build_response(void)
{
    spdm_subscribe_event_types_ack_response_t *spdm_response;

    spdm_response = (void *)m_receive_buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_SUBSCRIBE_EVENT_TYPES_ACK;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;

    return spdm_response;
}

/**
 * Test 1: subscribe_list_len and subscribe_list do not agree with subscribe_event_group_count.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_PARAMETER return code.
 **/
static void rsp_encap_subscribe_event_types_err_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x01;

    set_standard_state(spdm_context);

    /* {ERROR} No event groups, but a list length. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 0, m_subscribe_list_len, NULL, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    /* {ERROR} No event groups, but a list. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 0, 0, m_subscribe_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    /* {ERROR} An event group, but an empty list. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 1, 0, m_subscribe_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    /* {ERROR} An event group, but no list. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 1, m_subscribe_list_len, NULL, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
}

/**
 * Test 2: the connection is SPDM 1.2, which has no events.
 * Expected Behavior: get a LIBSPDM_STATUS_UNSUPPORTED_CAP return code.
 **/
static void rsp_encap_subscribe_event_types_err_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x02;

    set_standard_state(spdm_context);

    /* {ERROR} Events exist from SPDM 1.3. */
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 1, m_subscribe_list_len, m_subscribe_list,
        &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
}

/**
 * Test 3: the Requester is not an Event Notifier.
 * Expected Behavior: get a LIBSPDM_STATUS_UNSUPPORTED_CAP return code.
 **/
static void rsp_encap_subscribe_event_types_err_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x03;

    set_standard_state(spdm_context);

    /* {ERROR} Requester does not support EVENT_CAP. */
    spdm_context->connection_info.capability.flags &=
        ~SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EVENT_CAP;

    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 1, m_subscribe_list_len, m_subscribe_list,
        &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
}

/**
 * Test 4: the session exists but its handshake has not completed.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_STATE_LOCAL return code. Nothing is written into
 * the request buffer and its size is unchanged, and SUBSCRIBE_EVENT_TYPES is not recorded as the
 * outstanding encapsulated request.
 **/
static void rsp_encap_subscribe_event_types_err_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint8_t untouched[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x04;

    set_standard_state(spdm_context);
    session_info = &spdm_context->session_info[0];

    /* {ERROR} The session is still in its handshake phase. */
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    libspdm_zero_mem(&session_info->encap_context.last_encap_request_header,
                     sizeof(session_info->encap_context.last_encap_request_header));

    libspdm_set_mem(m_send_buffer, sizeof(m_send_buffer), 0xA5);
    libspdm_set_mem(untouched, sizeof(untouched), 0xA5);

    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 1, m_subscribe_list_len, m_subscribe_list,
        &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    assert_int_equal(request_size, sizeof(m_send_buffer));
    assert_memory_equal(m_send_buffer, untouched, sizeof(m_send_buffer));
    assert_int_equal(session_info->encap_context.last_encap_request_header.request_response_code,
                     0);
}

/**
 * Test 5: the Integrator passes a session ID that does not refer to an existing session.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_STATE_LOCAL return code.
 **/
static void rsp_encap_subscribe_event_types_err_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x05;

    set_standard_state(spdm_context);

    /* {ERROR} No session has this ID. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, 0xDEADBEEF, 1, m_subscribe_list_len, m_subscribe_list,
        &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
}

/**
 * Test 6: the subscription list is one byte larger than the encapsulated request buffer can hold.
 * Expected Behavior: get a LIBSPDM_STATUS_BUFFER_TOO_SMALL return code. Nothing is written into
 * the request buffer and its size is unchanged, and SUBSCRIBE_EVENT_TYPES is not recorded as the
 * outstanding encapsulated request.
 **/
static void rsp_encap_subscribe_event_types_err_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint8_t untouched[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t buffer_size;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x06;

    set_standard_state(spdm_context);
    session_info = &spdm_context->session_info[0];
    libspdm_zero_mem(&session_info->encap_context.last_encap_request_header,
                     sizeof(session_info->encap_context.last_encap_request_header));

    libspdm_set_mem(m_send_buffer, sizeof(m_send_buffer), 0xA5);
    libspdm_set_mem(untouched, sizeof(untouched), 0xA5);

    /* {ERROR} The buffer lacks one byte for the list. */
    buffer_size = sizeof(spdm_subscribe_event_types_request_t) + m_subscribe_list_len - 1;
    request_size = buffer_size;
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 1, m_subscribe_list_len, m_subscribe_list,
        &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);

    assert_int_equal(request_size, buffer_size);
    assert_memory_equal(m_send_buffer, untouched, sizeof(m_send_buffer));
    assert_int_equal(session_info->encap_context.last_encap_request_header.request_response_code,
                     0);
}

/**
 * Test 7: the SPDMVersion of SUBSCRIBE_EVENT_TYPES_ACK is not the negotiated version.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code.
 **/
static void rsp_encap_subscribe_event_types_err_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_subscribe_event_types_ack_response_t *spdm_response;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x07;

    set_standard_state(spdm_context);

    spdm_response = build_response();
    /* {ERROR} Negotiated version is 1.3. */
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;

    status = libspdm_process_encap_response_subscribe_event_types_ack(
        spdm_context, sizeof(spdm_subscribe_event_types_ack_response_t), spdm_response,
        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 8: the Requester answers with a response other than SUBSCRIBE_EVENT_TYPES_ACK.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code.
 **/
static void rsp_encap_subscribe_event_types_err_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_subscribe_event_types_ack_response_t *spdm_response;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x08;

    set_standard_state(spdm_context);

    spdm_response = build_response();
    /* {ERROR} The response to a different request. */
    spdm_response->header.request_response_code = SPDM_EVENT_ACK;

    status = libspdm_process_encap_response_subscribe_event_types_ack(
        spdm_context, sizeof(spdm_subscribe_event_types_ack_response_t), spdm_response,
        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 9: SUBSCRIBE_EVENT_TYPES_ACK is longer than the message header.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_SIZE return code.
 **/
static void rsp_encap_subscribe_event_types_err_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_subscribe_event_types_ack_response_t *spdm_response;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x09;

    set_standard_state(spdm_context);

    spdm_response = build_response();

    /* {ERROR} One byte follows the message header. */
    status = libspdm_process_encap_response_subscribe_event_types_ack(
        spdm_context, sizeof(spdm_subscribe_event_types_ack_response_t) + 1, spdm_response,
        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
}

/**
 * Test 10: the Requester declines SUBSCRIBE_EVENT_TYPES with an ERROR.
 * Expected Behavior: get a LIBSPDM_STATUS_ERROR_PEER return code.
 **/
static void rsp_encap_subscribe_event_types_err_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x0A;

    set_standard_state(spdm_context);

    /* {ERROR} The Requester rejects the subscription with ERROR(InvalidRequest). */
    spdm_response = (void *)m_receive_buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_ERROR;
    spdm_response->header.param1 = SPDM_ERROR_CODE_INVALID_REQUEST;
    spdm_response->header.param2 = 0;

    status = libspdm_process_encap_response_subscribe_event_types_ack(
        spdm_context, sizeof(spdm_error_response_t), spdm_response, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_ERROR_PEER);
}

int libspdm_rsp_encap_subscribe_event_types_error_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case1),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case2),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case3),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case4),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case5),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case6),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case7),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case8),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case9),
        cmocka_unit_test(rsp_encap_subscribe_event_types_err_case10),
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

#endif /* (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_EVENT_RECIPIENT_SUPPORT) */
