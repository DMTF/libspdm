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

/**
 * Test 1: the Responder subscribes to the measurement events of the DMTF event group.
 * Expected Behavior: the request carries the subscription list, and it is recorded as the
 * outstanding encapsulated request.
 **/
static void rsp_encap_subscribe_event_types_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_subscribe_event_types_request_t *spdm_request;
    uint8_t subscribe_list[0x40];
    uint8_t subscribe_list_len;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x01;

    set_standard_state(spdm_context);
    session_info = &spdm_context->session_info[0];

    generate_dmtf_event_group(subscribe_list, &subscribe_list_len, 0,
                              false, true, true, false);

    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 1, subscribe_list_len, subscribe_list,
        &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(request_size, sizeof(spdm_subscribe_event_types_request_t) +
                     subscribe_list_len);

    spdm_request = (void *)m_send_buffer;
    assert_int_equal(spdm_request->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(spdm_request->header.request_response_code, SPDM_SUBSCRIBE_EVENT_TYPES);
    assert_int_equal(spdm_request->header.param1, 1);
    assert_int_equal(spdm_request->header.param2, 0);
    assert_int_equal(spdm_request->subscribe_list_len, subscribe_list_len);
    assert_memory_equal(spdm_request + 1, subscribe_list, subscribe_list_len);

    assert_int_equal(session_info->encap_context.last_encap_request_header.request_response_code,
                     SPDM_SUBSCRIBE_EVENT_TYPES);
    assert_true(session_info->encap_context.has_last_encap_request);
}

/**
 * Test 2: the Responder unsubscribes from all events.
 * Expected Behavior: SubscribeEventGroupCount is 0, and SubscribeListLen and SubscribeList are
 * absent, so the request is a bare message header.
 **/
static void rsp_encap_subscribe_event_types_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_subscribe_event_types_request_t *spdm_request;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x02;

    set_standard_state(spdm_context);
    session_info = &spdm_context->session_info[0];

    request_size = sizeof(m_send_buffer);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 0, 0, NULL, &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(request_size, sizeof(spdm_message_header_t));

    spdm_request = (void *)m_send_buffer;
    assert_int_equal(spdm_request->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(spdm_request->header.request_response_code, SPDM_SUBSCRIBE_EVENT_TYPES);
    assert_int_equal(spdm_request->header.param1, 0);
    assert_int_equal(spdm_request->header.param2, 0);

    assert_int_equal(session_info->encap_context.last_encap_request_header.request_response_code,
                     SPDM_SUBSCRIBE_EVENT_TYPES);
    assert_true(session_info->encap_context.has_last_encap_request);
}

/**
 * Test 3: the subscription list exactly fills the encapsulated request buffer.
 * Expected Behavior: the request is built and fills the buffer.
 **/
static void rsp_encap_subscribe_event_types_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_subscribe_event_types_request_t *spdm_request;
    uint8_t subscribe_list[0x20];
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x03;

    set_standard_state(spdm_context);

    libspdm_set_mem(subscribe_list, sizeof(subscribe_list), 0x5A);

    request_size = sizeof(spdm_subscribe_event_types_request_t) + sizeof(subscribe_list);
    status = libspdm_get_encap_request_subscribe_event_types(
        spdm_context, m_session_id, 2, (uint32_t)sizeof(subscribe_list), subscribe_list,
        &request_size, m_send_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(request_size,
                     sizeof(spdm_subscribe_event_types_request_t) + sizeof(subscribe_list));

    spdm_request = (void *)m_send_buffer;
    assert_int_equal(spdm_request->header.param1, 2);
    assert_int_equal(spdm_request->subscribe_list_len, sizeof(subscribe_list));
    assert_memory_equal(spdm_request + 1, subscribe_list, sizeof(subscribe_list));
}

/**
 * Test 4: the Requester delivers SUBSCRIBE_EVENT_TYPES_ACK.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code.
 **/
static void rsp_encap_subscribe_event_types_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_subscribe_event_types_ack_response_t *spdm_response;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x04;

    set_standard_state(spdm_context);

    spdm_response = (void *)m_receive_buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_SUBSCRIBE_EVENT_TYPES_ACK;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;

    need_continue = true;

    status = libspdm_process_encap_response_subscribe_event_types_ack(
        spdm_context, sizeof(spdm_subscribe_event_types_ack_response_t), spdm_response,
        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(need_continue);
}

int libspdm_rsp_encap_subscribe_event_types_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(rsp_encap_subscribe_event_types_case1),
        cmocka_unit_test(rsp_encap_subscribe_event_types_case2),
        cmocka_unit_test(rsp_encap_subscribe_event_types_case3),
        cmocka_unit_test(rsp_encap_subscribe_event_types_case4),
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
