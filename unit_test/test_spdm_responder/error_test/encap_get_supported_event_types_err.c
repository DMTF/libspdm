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

/* The buffers that libspdm writes the Requester's response into. */
static uint8_t m_supported_event_groups_list[0x40];
static uint8_t m_event_group_count;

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
}

/* Issue the encapsulated request, so that the response is processed against the Integrator's
 * buffers, and fill those buffers so that a test can show they were not written. */
static void issue_request(libspdm_context_t *spdm_context)
{
    libspdm_return_t status;
    size_t request_size;

    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, m_session_id, &m_event_group_count, sizeof(m_supported_event_groups_list),
        m_supported_event_groups_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    m_event_group_count = 0xA5;
    libspdm_set_mem(m_supported_event_groups_list, sizeof(m_supported_event_groups_list), 0xA5);
}

/* Build a SUPPORTED_EVENT_TYPES response that carries supported_event_groups_list_len bytes of
 * list, and return its size. */
static size_t build_response(uint32_t supported_event_groups_list_len)
{
    spdm_supported_event_types_response_t *spdm_response;

    spdm_response = (void *)m_receive_buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_SUPPORTED_EVENT_TYPES;
    spdm_response->header.param1 = 1;
    spdm_response->header.param2 = 0;
    spdm_response->supported_event_groups_list_len = supported_event_groups_list_len;
    libspdm_set_mem(spdm_response + 1, supported_event_groups_list_len, 0x5A);

    return sizeof(spdm_supported_event_types_response_t) + supported_event_groups_list_len;
}

/* Show that the Integrator's buffers were not written. */
static void assert_buffers_untouched(libspdm_context_t *spdm_context)
{
    libspdm_return_t status;
    size_t payload_size;
    size_t index;

    assert_int_equal(m_event_group_count, 0xA5);
    for (index = 0; index < sizeof(m_supported_event_groups_list); index++) {
        assert_int_equal(m_supported_event_groups_list[index], 0xA5);
    }

    status = libspdm_get_encap_payload_size(spdm_context, &m_session_id, &payload_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(payload_size, 0);
}

/**
 * Test 1: the Integrator does not supply the buffers for the Requester's response.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_PARAMETER return code.
 **/
static void rsp_encap_get_supported_event_types_err_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x01;

    set_standard_state(spdm_context);

    /* {ERROR} No location for the event group count. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, m_session_id, NULL, sizeof(m_supported_event_groups_list),
        m_supported_event_groups_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    /* {ERROR} No buffer for the list. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, m_session_id, &m_event_group_count, sizeof(m_supported_event_groups_list),
        NULL, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    /* {ERROR} The buffer for the list is empty. */
    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, m_session_id, &m_event_group_count, 0,
        m_supported_event_groups_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
}

/**
 * Test 2: the connection is SPDM 1.2, which has no events.
 * Expected Behavior: get a LIBSPDM_STATUS_UNSUPPORTED_CAP return code.
 **/
static void rsp_encap_get_supported_event_types_err_case2(void **state)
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
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, m_session_id, &m_event_group_count, sizeof(m_supported_event_groups_list),
        m_supported_event_groups_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
}

/**
 * Test 3: the Requester is not an Event Notifier.
 * Expected Behavior: get a LIBSPDM_STATUS_UNSUPPORTED_CAP return code.
 **/
static void rsp_encap_get_supported_event_types_err_case3(void **state)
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
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, m_session_id, &m_event_group_count, sizeof(m_supported_event_groups_list),
        m_supported_event_groups_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
}

/**
 * Test 4: the session exists but its handshake has not completed.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_STATE_LOCAL return code. Nothing is written into
 * the request buffer and its size is unchanged, and GET_SUPPORTED_EVENT_TYPES is not recorded as
 * the outstanding encapsulated request.
 **/
static void rsp_encap_get_supported_event_types_err_case4(void **state)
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
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, m_session_id, &m_event_group_count, sizeof(m_supported_event_groups_list),
        m_supported_event_groups_list, &request_size, m_send_buffer);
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
static void rsp_encap_get_supported_event_types_err_case5(void **state)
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
    status = libspdm_get_encap_request_get_supported_event_types(
        spdm_context, 0xDEADBEEF, &m_event_group_count, sizeof(m_supported_event_groups_list),
        m_supported_event_groups_list, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
}

/**
 * Test 6: the SPDMVersion of SUPPORTED_EVENT_TYPES is not the negotiated version.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code, and the Integrator's
 * buffers are not written.
 **/
static void rsp_encap_get_supported_event_types_err_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_supported_event_types_response_t *spdm_response;
    size_t response_size;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x06;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    response_size = build_response(0x10);
    spdm_response = (void *)m_receive_buffer;
    /* {ERROR} Negotiated version is 1.3. */
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;

    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, response_size, spdm_response, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_buffers_untouched(spdm_context);
}

/**
 * Test 7: the Requester answers with a response other than SUPPORTED_EVENT_TYPES.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code, and the Integrator's
 * buffers are not written.
 **/
static void rsp_encap_get_supported_event_types_err_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_supported_event_types_response_t *spdm_response;
    size_t response_size;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x07;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    response_size = build_response(0x10);
    spdm_response = (void *)m_receive_buffer;
    /* {ERROR} The response to a different request. */
    spdm_response->header.request_response_code = SPDM_SUBSCRIBE_EVENT_TYPES_ACK;

    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, response_size, spdm_response, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_buffers_untouched(spdm_context);
}

/**
 * Test 8: SUPPORTED_EVENT_TYPES is too short to hold SupportedEventGroupsListLen.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_SIZE return code, and the Integrator's
 * buffers are not written.
 **/
static void rsp_encap_get_supported_event_types_err_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x08;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    /* SupportedEventGroupsListLen lies beyond the delivered message. It is zero so that reading it
     * would give LIBSPDM_STATUS_INVALID_MSG_FIELD instead. */
    build_response(0);

    /* {ERROR} Only the message header is delivered. */
    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, sizeof(spdm_message_header_t), m_receive_buffer, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
    assert_buffers_untouched(spdm_context);
}

/**
 * Test 9: EventGroupCount is zero.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code, and the Integrator's
 * buffers are not written.
 **/
static void rsp_encap_get_supported_event_types_err_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_supported_event_types_response_t *spdm_response;
    size_t response_size;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x09;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    response_size = build_response(0x10);
    spdm_response = (void *)m_receive_buffer;
    /* {ERROR} An Event Notifier supports at least the DMTF event group. */
    spdm_response->header.param1 = 0;

    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, response_size, spdm_response, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_buffers_untouched(spdm_context);
}

/**
 * Test 10: SupportedEventGroupsListLen is zero.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code, and the Integrator's
 * buffers are not written.
 **/
static void rsp_encap_get_supported_event_types_err_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x0A;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    /* {ERROR} The list is empty. */
    response_size = build_response(0);

    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, response_size, m_receive_buffer, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_buffers_untouched(spdm_context);
}

/**
 * Test 11: the size of SUPPORTED_EVENT_TYPES does not match SupportedEventGroupsListLen.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_SIZE return code for a response that is one
 * byte too long and for one that is one byte too short, and the Integrator's buffers are not
 * written.
 **/
static void rsp_encap_get_supported_event_types_err_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x0B;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    response_size = build_response(0x10);

    /* {ERROR} One byte follows the list. */
    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, response_size + 1, m_receive_buffer, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);

    /* {ERROR} The last byte of the list is missing. */
    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, response_size - 1, m_receive_buffer, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);

    assert_buffers_untouched(spdm_context);
}

/**
 * Test 12: the Requester's list is one byte larger than the Integrator's buffer.
 * Expected Behavior: get a LIBSPDM_STATUS_BUFFER_TOO_SMALL return code, and the Integrator's
 * buffers are not written.
 **/
static void rsp_encap_get_supported_event_types_err_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x0C;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    /* {ERROR} The list does not fit in the Integrator's buffer. */
    response_size = build_response((uint32_t)sizeof(m_supported_event_groups_list) + 1);

    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, response_size, m_receive_buffer, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
    assert_buffers_untouched(spdm_context);
}

/**
 * Test 13: the Requester declines GET_SUPPORTED_EVENT_TYPES with an ERROR.
 * Expected Behavior: get a LIBSPDM_STATUS_ERROR_PEER return code, and the Integrator's buffers are
 * not written.
 **/
static void rsp_encap_get_supported_event_types_err_case13(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x0D;

    set_standard_state(spdm_context);
    issue_request(spdm_context);

    /* {ERROR} The Requester returns ERROR(UnsupportedRequest). */
    spdm_response = (void *)m_receive_buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_ERROR;
    spdm_response->header.param1 = SPDM_ERROR_CODE_UNSUPPORTED_REQUEST;
    spdm_response->header.param2 = SPDM_GET_SUPPORTED_EVENT_TYPES;

    status = libspdm_process_encap_response_supported_event_types(
        spdm_context, sizeof(spdm_error_response_t), spdm_response, &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_ERROR_PEER);
    assert_buffers_untouched(spdm_context);
}

int libspdm_rsp_encap_get_supported_event_types_error_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case1),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case2),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case3),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case4),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case5),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case6),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case7),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case8),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case9),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case10),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case11),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case12),
        cmocka_unit_test(rsp_encap_get_supported_event_types_err_case13),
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
