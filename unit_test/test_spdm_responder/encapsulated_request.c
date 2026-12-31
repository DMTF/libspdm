/**
 *  Copyright Notice:
 *  Copyright 2021-2027 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP

static spdm_get_encapsulated_request_request_t m_libspdm_encapsulated_request_t1 = {
    {SPDM_MESSAGE_VERSION_11, SPDM_GET_ENCAPSULATED_REQUEST, 0, 0}
};
static size_t m_libspdm_encapsulated_request_t1_size = sizeof(m_libspdm_encapsulated_request_t1);

static spdm_get_encapsulated_request_request_t m_libspdm_encapsulated_request_t2 = {
    {SPDM_MESSAGE_VERSION_13, SPDM_GET_ENCAPSULATED_REQUEST, 0, 0}
};
static size_t m_libspdm_encapsulated_request_t2_size = sizeof(m_libspdm_encapsulated_request_t2);

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static uint8_t m_libspdm_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT
/* The buffer that libspdm writes the Requester's endpoint information into. */
static uint8_t m_libspdm_endpoint_info[0x20];
#endif /* LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
extern uint32_t g_event_count;
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */

static uint32_t m_case_id;
/* The number of times that the handler has been called. */
static uint32_t m_handler_calls;
/* The request code that handler case 0x9B emits, so that the per-flow legality table can be
 * driven directly rather than through a builder. */
static uint8_t m_legality_request_code;
#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
/* Set when the handler is told that the encapsulated EVENT_ACK answered its SEND_EVENT. */
static bool m_send_event_acknowledged;
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */
#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
/* The buffers that libspdm writes the Requester's SUPPORTED_EVENT_TYPES into, and the size of the
 * list that the handler reads once it has arrived. */
static uint8_t m_supported_event_groups_list[0x40];
static uint8_t m_event_group_count;
static size_t m_supported_event_groups_list_size;
/* The subscription that handler case 0xB4 requests, and whether it has been acknowledged. */
static uint8_t m_subscribe_list[0x20];
static uint8_t m_subscribe_list_len;
static bool m_subscription_acknowledged;
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */

static libspdm_return_t encap_flow_handler(
    void *spdm_context, const uint32_t *session_id, libspdm_encap_flow_type_t encap_flow_type,
    uint8_t last_request_code, libspdm_return_t encap_response_status, uint8_t error_code,
    bool *terminate_flow, size_t *request_size, void *request)
{
    assert_int_not_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    *terminate_flow = false;
    m_handler_calls++;

    if (last_request_code == 0) {
        assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);
    }
    if (error_code != 0) {
        assert_true(LIBSPDM_STATUS_IS_ERROR(encap_response_status));
    }

    switch (m_case_id) {
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case 0x1:
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        assert_int_equal(last_request_code, 0);

        return libspdm_get_encap_request_get_digests(spdm_context, session_id, request_size, request);
    case 0x2:
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        assert_int_equal(last_request_code, 0);

        return libspdm_get_encap_request_get_certificate(
            spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
            m_libspdm_local_certificate_chain, request_size, request);
    case 0xB1:
        /* Session-based mutual authentication opening with GET_DIGESTS. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);

        return libspdm_get_encap_request_get_digests(spdm_context, session_id,
                                                     request_size, request);
    case 0xB2:
        /* The same flow, but opening with GET_CERTIFICATE instead. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);

        return libspdm_get_encap_request_get_certificate(
            spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
            m_libspdm_local_certificate_chain, request_size, request);
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    case 0x3:
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        assert_int_equal(last_request_code, 0);

        *terminate_flow = true;

        return LIBSPDM_STATUS_SUCCESS;
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case 0x90:
        /* General flow within a secure session. The session is whichever one the
         * GET_ENCAPSULATED_REQUEST arrived on. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        assert_int_equal(last_request_code, 0);

        return libspdm_get_encap_request_get_digests(spdm_context, session_id, request_size,
                                                     request);
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT)
    case 0x5:
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        assert_int_equal(last_request_code, 0);

        return libspdm_get_encap_request_challenge(spdm_context, 4, NULL, request_size, request);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT) */
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    case 0x6:
        assert_non_null(session_id);
        assert_int_equal(*session_id, 0xFFFFFFFF);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        assert_int_equal(last_request_code, 0);

        return libspdm_get_encap_request_key_update(
            spdm_context, *session_id, SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY, request_size, request);
    case 0x8E:
        /* UpdateAllKeys is not legal in the encapsulated flow. */
        return libspdm_get_encap_request_key_update(
            spdm_context, *session_id, SPDM_KEY_UPDATE_OPERATIONS_UPDATE_ALL_KEYS,
            request_size, request);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
    case 0x7:
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        assert_int_equal(last_request_code, 0);

        *terminate_flow = true;

        return LIBSPDM_STATUS_SUCCESS;
#if LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT
    case 0x8:
        assert_non_null(session_id);
        assert_int_equal(*session_id, 0xFFFFFFFF);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        assert_int_equal(last_request_code, 0);

        return libspdm_get_encap_request_get_endpoint_info(
            spdm_context, session_id,
            SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
            0,
            SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
            sizeof(m_libspdm_endpoint_info), m_libspdm_endpoint_info,
            request_size, request);
    case 0x8B:
        /* GET_ENDPOINT_INFO is not legal in the basic mutual authentication flow. The Responder
         * must reject it rather than send it to the Requester. */
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

        return libspdm_get_encap_request_get_endpoint_info(
            spdm_context, session_id,
            SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
            0, 0,
            sizeof(m_libspdm_endpoint_info), m_libspdm_endpoint_info,
            request_size, request);
#endif /* LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT */
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && \
        (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    case 0x98:
        /* Session-based mutual authentication with handshake in the clear. The message arrived
         * outside of a session, but the flow belongs to the session. */
        assert_non_null(session_id);
        assert_int_equal(*session_id, 0xFFFFFFFF);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);

        return libspdm_get_encap_request_get_digests(spdm_context, session_id, request_size,
                                                     request);
    case 0x99:
        /* Same message, but without handshake in the clear the non-session context is used, so
         * this is an ordinary general flow outside of a session. */
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        *terminate_flow = true;
        return LIBSPDM_STATUS_SUCCESS;
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */
    case 0x9B: {
        /* Emit an arbitrary request code so that libspdm_is_encap_request_legal is exercised
         * for combinations no builder would produce. */
        spdm_message_header_t *header = request;
        header->spdm_version = SPDM_MESSAGE_VERSION_11;
        header->request_response_code = m_legality_request_code;
        header->param1 = 0;
        header->param2 = 0;
        *request_size = sizeof(spdm_message_header_t);
        return LIBSPDM_STATUS_SUCCESS;
    }
    case 0x8C:
        /* The Integrator's handler fails to build a request. */
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case 0x8D: {
        /* The Integrator passes a session_id that does not refer to an existing session. */
        uint32_t unknown_session_id = 0xDEADBEEF;

        return libspdm_get_encap_request_get_digests(
            spdm_context, &unknown_session_id, request_size, request);
    }
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    case 0x9C:
        *terminate_flow = true;
        break;
    case 0x9D:
        /* Produce no request while leaving the flow running, so that the Responder has to end
         * the flow itself. */
        *request_size = 0;
        break;
#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
    case 0xB0:
        /* Issue SEND_EVENT, then confirm that the encapsulated EVENT_ACK is reported as the
         * response to it rather than as a new flow. */
        assert_non_null(session_id);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_send_event(spdm_context, *session_id,
                                                        request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_SEND_EVENT);
        m_send_event_acknowledged = true;
        *terminate_flow = true;
        break;
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */
#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
    case 0xB3:
        /* Issue GET_SUPPORTED_EVENT_TYPES, then read the size of the Requester's list once the
         * encapsulated SUPPORTED_EVENT_TYPES has been delivered. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_get_supported_event_types(
                spdm_context, *session_id, &m_event_group_count,
                sizeof(m_supported_event_groups_list), m_supported_event_groups_list,
                request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_GET_SUPPORTED_EVENT_TYPES);
        assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(libspdm_get_encap_payload_size(spdm_context, session_id,
                                                        &m_supported_event_groups_list_size),
                         LIBSPDM_STATUS_SUCCESS);
        *terminate_flow = true;
        break;
    case 0xB4:
        /* Issue SUBSCRIBE_EVENT_TYPES, then confirm that the encapsulated
         * SUBSCRIBE_EVENT_TYPES_ACK is reported as the response to it. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_subscribe_event_types(
                spdm_context, *session_id, 1, m_subscribe_list_len, m_subscribe_list,
                request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_SUBSCRIBE_EVENT_TYPES);
        assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);
        m_subscription_acknowledged = true;
        *terminate_flow = true;
        break;
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case 0xA4:
        /* Retrieval of a certificate chain that spans several CERTIFICATE responses. The handler
         * starts the retrieval and is next consulted once the whole chain has arrived, as libspdm
         * requests the intermediate portions itself. */
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        assert_int_equal(error_code, 0);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_get_certificate(
                spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
                m_libspdm_local_certificate_chain, request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_GET_CERTIFICATE);
        *terminate_flow = true;
        break;
    case 0xC7:
        /* Session-based mutual authentication: the handler fails when asked for the first
         * request. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
        assert_int_equal(last_request_code, 0);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    case 0xC3: {
        /* Reject the Requester by policy instead of issuing the first encapsulated request. */
        spdm_error_response_t *err = request;

        assert_int_equal(last_request_code, 0);
        err->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        err->header.request_response_code = SPDM_ERROR;
        err->header.param1 = SPDM_ERROR_CODE_INVALID_POLICY;
        err->header.param2 = 0;
        *request_size = sizeof(spdm_error_response_t);
        return LIBSPDM_STATUS_SUCCESS;
    }
    case 0x9F: {
        /* The Integrator emits an ERROR instead of a request, but reports a size that is smaller
         * than a bare ERROR message. libspdm must reject it rather than propagate a truncated
         * message. */
        spdm_error_response_t *err = request;
        err->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        err->header.request_response_code = SPDM_ERROR;
        err->header.param1 = SPDM_ERROR_CODE_INVALID_POLICY;
        err->header.param2 = 0;
        *request_size = sizeof(spdm_error_response_t) - 1;
        return LIBSPDM_STATUS_SUCCESS;
    }
    default:
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

static void set_standard_state(libspdm_context_t *spdm_context)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    spdm_context->last_spdm_request_session_id_valid = false;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
/**
 * Test 1 (GET_ENCAPSULATED_REQUEST)
 * Expected behavior: Responder generates encapsulated GET_DIGESTS request.
 **/
static void rsp_encapsulated_request_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    spdm_get_digest_request_t *spdm_get_digests_request;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) + sizeof(spdm_digest_response_t));
    spdm_response_requester = (void *)response;

    assert_int_equal(spdm_response_requester->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    /* The first encapsulated request of a flow uses Request ID 0. */
    assert_int_equal(spdm_response_requester->header.param1, 0x0);
    assert_int_equal(spdm_response_requester->header.param2, 0);

    spdm_get_digests_request = (spdm_get_digest_request_t *)(spdm_response_requester + 1);
    assert_int_equal(spdm_get_digests_request->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_get_digests_request->header.request_response_code, SPDM_GET_DIGESTS);
    assert_int_equal(spdm_get_digests_request->header.param1, 0);
    assert_int_equal(spdm_get_digests_request->header.param2, 0);

    free(data);
}

/**
 * Test 2 (GET_ENCAPSULATED_REQUEST)
 * Expected behavior: Responder generates encapsulated GET_CERTIFICATE request.
 **/
static void rsp_encapsulated_request_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    spdm_get_certificate_request_t *spdm_get_certificate_request;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);

    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_certificate_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    /* The first encapsulated request of a flow uses Request ID 0. */
    assert_int_equal(spdm_response_requester->header.param1, 0x0);
    assert_int_equal(spdm_response_requester->header.param2, 0);

    spdm_get_certificate_request = (spdm_get_certificate_request_t *)(spdm_response_requester + 1);
    assert_int_equal(spdm_get_certificate_request->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_get_certificate_request->header.request_response_code,
                     SPDM_GET_CERTIFICATE);
    assert_int_equal(spdm_get_certificate_request->header.param1, 0);
    assert_int_equal(spdm_get_certificate_request->header.param2, 0);
    assert_int_equal(spdm_get_certificate_request->offset, 0);

    const size_t length = spdm_context->local_context.capability.max_spdm_msg_size -
                          sizeof(spdm_deliver_encapsulated_response_request_t) -
                          sizeof(spdm_get_certificate_request_t);

    assert_int_equal(spdm_get_certificate_request->length, length);

    free(data);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
/**
 * Test 3 (GET_ENCAPSULATED_REQUEST) response_state is normal and Responder does not need the
 *        encapsulated flow.
 * Expected behavior: Responder generates SPDM_ERROR_CODE_UNEXPECTED_REQUEST.
 **/
static void rsp_encapsulated_request_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t m_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    m_case_id = spdm_test_context->case_id;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.local_cert_chain_provision[0] = m_local_certificate_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] =
        sizeof(m_local_certificate_chain);
    libspdm_set_mem(m_local_certificate_chain, sizeof(m_local_certificate_chain), (uint8_t)(0xFF));
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response_requester->header.param2, 0);
}

/**
 * Test 4 (GET_ENCAPSULATED_REQUEST) response_state is need_resync.
 * Expected behavior: Responder generates SPDM_ERROR_CODE_REQUEST_RESYNCH.
 **/
static void rsp_encapsulated_request_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t m_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.local_cert_chain_provision[0] = m_local_certificate_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] =
        sizeof(m_local_certificate_chain);
    libspdm_set_mem(m_local_certificate_chain, sizeof(m_local_certificate_chain), (uint8_t)(0xFF));
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_REQUEST_RESYNCH);
    assert_int_equal(spdm_response_requester->header.param2, 0);
    assert_int_equal(m_handler_calls, 0);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT)
/**
 * Test 5 (GET_ENCAPSULATED_REQUEST)
 * Expected behavior: Responder generates encapsulated CHALLENGE request.
 **/
static void rsp_encapsulated_request_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    spdm_challenge_request_t *challenge_request;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_challenge_request_t));

    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    /* The first encapsulated request of a flow uses Request ID 0. */
    assert_int_equal(spdm_response_requester->header.param1, 0x0);
    assert_int_equal(spdm_response_requester->header.param2, 0);

    challenge_request = (spdm_challenge_request_t *)(spdm_response_requester + 1);
    assert_int_equal(challenge_request->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(challenge_request->header.request_response_code, SPDM_CHALLENGE);
    assert_int_equal(challenge_request->header.param1, 4);
    assert_int_equal(challenge_request->header.param2, 0);

    free(data);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT) */

/**
 * Test 6 (GET_ENCAPSULATED_REQUEST) inside a session.
 * Expected behavior: Responder generates encapsulated KEY_UPDATE request with UpdateKey set.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case6(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    spdm_key_update_request_t *update_request;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t data_size;
    void *data;
    size_t response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    m_case_id = spdm_test_context->case_id;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    libspdm_reset_message_b(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);
    session_info->encap_context.request_id = 0;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_key_update_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    /* The first encapsulated request of a flow uses Request ID 0. */
    assert_int_equal(spdm_response_requester->header.param1, 0x0);
    assert_int_equal(spdm_response_requester->header.param2, 0);

    update_request = (spdm_key_update_request_t *)(spdm_response_requester + 1);
    assert_int_equal(update_request->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(update_request->header.request_response_code, SPDM_KEY_UPDATE);
    assert_int_equal(update_request->header.param1, SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY);
    /* Param2 (tag) is not check as it is a random number. */

    free(data);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 7 (GET_ENCAPSULATED_REQUEST) response_state is normal and Responder does not need the
 *        encapsulated flow.
 * Expected behavior: Responder generates SPDM_ERROR_CODE_NO_PENDING_REQUESTS.
 **/
static void rsp_encapsulated_request_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t m_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    m_case_id = spdm_test_context->case_id;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.local_cert_chain_provision[0] = m_local_certificate_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] =
        sizeof(m_local_certificate_chain);
    libspdm_set_mem(m_local_certificate_chain, sizeof(m_local_certificate_chain), 0xFF);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_NO_PENDING_REQUESTS);
    assert_int_equal(spdm_response_requester->header.param2, 0);
    /* No flow is in progress after the Responder declines, so a later request must not be
     * rejected as though one were. */
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}

#if LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT
/**
 * Test 8 (GET_ENCAPSULATED_REQUEST) within a session.
 * Expected behavior: Responder generates GET_ENDPOINT_INFO.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case8(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t data_size;
    void *data;
    size_t response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    m_case_id = spdm_test_context->case_id;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    /* The handler supplies the endpoint information buffer to
     * libspdm_get_encap_request_get_endpoint_info. */

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    session_info->encap_context.request_id = 0;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;

    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_encap_e(spdm_context, session_info);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_get_endpoint_info_request_t) +
                     SPDM_NONCE_SIZE);
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    /* The first encapsulated request of a flow uses Request ID 0. */
    assert_int_equal(spdm_response_requester->header.param1, 0x0);
    assert_int_equal(spdm_response_requester->header.param2, 0);
    free(data);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 9 (GET_ENCAPSULATED_REQUEST) where the Integrator returns a request that is not legal in
 * the basic mutual authentication flow.
 * Expected behavior: Responder returns ERROR(Unspecified) and terminates the encapsulated flow.
 **/
static void rsp_encapsulated_request_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8B;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;

    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NORMAL);
}
#endif /* LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT */

/**
 * Test 10 (GET_ENCAPSULATED_REQUEST) where the Integrator's handler returns an error.
 * Expected behavior: Responder returns ERROR(Unspecified) and terminates the encapsulated flow.
 **/
static void rsp_encapsulated_request_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8C;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;

    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NORMAL);
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Test 11 (GET_ENCAPSULATED_REQUEST) where the Integrator builds a request with a session_id that
 * does not refer to an existing session.
 * Expected behavior: Responder returns ERROR(Unspecified) and terminates the encapsulated flow.
 **/
static void rsp_encapsulated_request_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8D;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.request_id = 0;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;

    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NORMAL);
}

#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

/**
 * Test 12 (GET_ENCAPSULATED_REQUEST) where the Integrator requests an encapsulated KEY_UPDATE with
 * the UpdateAllKeys operation.
 * Expected behavior: Responder returns ERROR(Unspecified) and terminates the encapsulated flow.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case12(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8E;
    m_case_id = spdm_test_context->case_id;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);
    session_info->encap_context.request_id = 0;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;

    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NORMAL);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Test 13 (GET_ENCAPSULATED_REQUEST) in two secure sessions, with both flows open at once.
 * Expected behavior: an encapsulated flow in one session does not prevent a flow from being
 * started in another session, and each session tracks its own flow.
 * Skipped if LIBSPDM_MAX_SESSION_COUNT is less than 2, as the case opens two sessions.
 **/
static void rsp_encapsulated_request_case13(void **state)
{
#if (LIBSPDM_MAX_SESSION_COUNT) >= 2
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id_1;
    uint32_t session_id_2;
    libspdm_session_info_t *session_info_1;
    libspdm_session_info_t *session_info_2;
    size_t index;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x90;
    m_case_id = spdm_test_context->case_id;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    for (index = 0; index < LIBSPDM_MAX_SESSION_COUNT; index++) {
        spdm_context->session_info[index].encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    }

    session_id_1 = 0xFFFFFFFF;
    session_info_1 = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info_1, session_id_1,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info_1->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    session_id_2 = 0xFFFFFFFE;
    session_info_2 = &spdm_context->session_info[1];
    libspdm_session_info_init(spdm_context, session_info_2, session_id_2,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info_2->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    /* Session1 starts an encapsulated flow. */
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id_1;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    assert_int_equal(session_info_1->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
    /* Session2 is untouched by Session1's flow. */
    assert_int_equal(session_info_2->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* Session2 starts its own encapsulated flow while Session1's is still open. */
    spdm_context->last_spdm_request_session_id = session_id_2;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);

    /* Both flows are open simultaneously. */
    assert_int_equal(session_info_1->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
    assert_int_equal(session_info_2->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NORMAL);

    session_info_1->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    session_info_2->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->last_spdm_request_session_id_valid = false;
#else
    skip();
#endif
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && \
    (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
/**
 * Test 14 (GET_ENCAPSULATED_REQUEST) for session-based mutual authentication when both endpoints
 * have set HANDSHAKE_IN_THE_CLEAR_CAP. The encapsulated messages are then sent outside of a
 * session, but the flow belongs to the session that KEY_EXCHANGE_RSP established.
 * Expected behavior: the request received outside of a session resolves to the session's
 * encapsulated context, and the handler is told which session the flow belongs to. Without
 * HANDSHAKE_IN_THE_CLEAR_CAP the same request uses the non-session context instead.
 **/
static void rsp_encapsulated_request_case14(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    const spdm_message_header_t *encap_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x98;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    libspdm_reset_message_b(spdm_context);

    session_id = 0xFFFFFFFF;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    spdm_context->latest_session_id = session_id;

    /* The state that KEY_EXCHANGE_RSP with MutAuthRequested bit 1 leaves behind. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    session_info->encap_context.request_id = 0;
    session_info->encap_context.has_last_encap_request = false;

    /* The message is sent outside of a session, as the handshake is in the clear. The non-session
     * context is cleared so that it can be shown to be untouched below. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.has_last_encap_request = false;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);

    encap_request = (const void *)(spdm_response_requester + 1);
    assert_int_equal(encap_request->request_response_code, SPDM_GET_DIGESTS);

    /* The flow advanced in the session's context, not the non-session one. */
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
    assert_true(session_info->encap_context.has_last_encap_request);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_false(spdm_context->encap_context.has_last_encap_request);

    /* Without handshake in the clear the same message belongs to the non-session context, so a
     * pending session flow must not capture it. */
    spdm_test_context->case_id = 0x99;
    m_case_id = spdm_test_context->case_id;
    spdm_context->connection_info.capability.flags &=
        ~(uint32_t)SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags &=
        ~(uint32_t)SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* The session's flow was left alone. */
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);

    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
/**
 * Test 15: LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID is only meaningful while session-based mutual
 * authentication is in progress.
 * Expected behavior: a session that is running some other encapsulated flow, or none at all, is
 * rejected with LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 **/
static void rsp_encapsulated_request_case15(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    libspdm_data_parameter_t parameter;
    uint32_t session_id;
    uint8_t slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9A;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    session_id = 0xFFFFFFFF;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_SESSION;
    libspdm_write_uint32(parameter.additional_data, session_id);
    slot_id = 5;

    /* No encapsulated flow at all. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                      &parameter, &slot_id, sizeof(slot_id)),
                     LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    /* A flow, but not the one the slot belongs to. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                      &parameter, &slot_id, sizeof(slot_id)),
                     LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    /* The right flow is accepted. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    session_info->encap_context.mut_auth_req_slot_id = 0;
    assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                      &parameter, &slot_id, sizeof(slot_id)),
                     LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(session_info->encap_context.mut_auth_req_slot_id, 5);

    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) */

/**
 * Test 16: the per-flow encapsulated request legality table, including the combinations that
 * depend on whether the flow belongs to a session.
 * Expected behavior: a legal request is returned in ENCAPSULATED_REQUEST; an illegal one is
 * rejected with ERROR(Unspecified) and the flow is torn down.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case16(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;
    size_t index;
    const struct {
        libspdm_encap_flow_type_t flow_type;
        bool in_session;
        uint8_t request_code;
        bool legal;
    } cases[] = {
        /* Basic mutual authentication is always outside of a session. */
        { LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, false, SPDM_GET_DIGESTS, true },
        { LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, false, SPDM_CHALLENGE, true },
        { LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, true, SPDM_GET_DIGESTS, false },
        { LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, false, SPDM_KEY_UPDATE, false },

        /* Session-based mutual authentication always belongs to a session, and retrieves only the
         * Requester's certificate chain. */
        { LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH, true, SPDM_GET_CERTIFICATE, true },
        { LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH, false, SPDM_GET_DIGESTS, false },
        { LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH, true, SPDM_CHALLENGE, false },

        /* A general flow permits more, but session management and events only within
         * a session. */
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_GET_DIGESTS, true },
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_GET_ENDPOINT_INFO, true },
        { LIBSPDM_ENCAP_FLOW_GENERAL, true, SPDM_KEY_UPDATE, true },
        { LIBSPDM_ENCAP_FLOW_GENERAL, true, SPDM_SEND_EVENT, true },
        { LIBSPDM_ENCAP_FLOW_GENERAL, true, SPDM_GET_SUPPORTED_EVENT_TYPES, true },
        { LIBSPDM_ENCAP_FLOW_GENERAL, true, SPDM_SUBSCRIBE_EVENT_TYPES, true },
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_KEY_UPDATE, false },
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_SEND_EVENT, false },
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_GET_SUPPORTED_EVENT_TYPES, false },
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_SUBSCRIBE_EVENT_TYPES, false },
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_CHALLENGE, false },
        { LIBSPDM_ENCAP_FLOW_GENERAL, false, SPDM_END_SESSION, false },
    };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9B;
    m_case_id = spdm_test_context->case_id;

    session_id = 0xFFFFFFFF;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(cases); index++) {
        libspdm_encap_context_t *encap_context;

        set_standard_state(spdm_context);
        spdm_context->connection_info.capability.flags |=
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;

        session_info = &spdm_context->session_info[0];
        libspdm_session_info_init(spdm_context, session_info, session_id,
                                  SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
        libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                                  LIBSPDM_SESSION_STATE_ESTABLISHED);

        /* The flow is placed on whichever channel the request will arrive on. */
        spdm_context->last_spdm_request_session_id_valid = cases[index].in_session;
        spdm_context->last_spdm_request_session_id = session_id;
        encap_context = cases[index].in_session ? &session_info->encap_context
                        : &spdm_context->encap_context;
        encap_context->flow_type = cases[index].flow_type;
        encap_context->request_id = 0;
        encap_context->has_last_encap_request = false;

        m_legality_request_code = cases[index].request_code;

        response_size = sizeof(response);
        status = libspdm_get_response_encapsulated_request(spdm_context,
                                                           m_libspdm_encapsulated_request_t1_size,
                                                           &m_libspdm_encapsulated_request_t1,
                                                           &response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        spdm_response_requester = (void *)response;

        if (cases[index].legal) {
            assert_int_equal(spdm_response_requester->header.request_response_code,
                             SPDM_ENCAPSULATED_REQUEST);
            assert_int_equal(encap_context->flow_type, cases[index].flow_type);
        } else {
            assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
            assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
            /* An illegal request tears the flow down. */
            assert_int_equal(encap_context->flow_type, LIBSPDM_ENCAP_FLOW_NONE);
        }

        encap_context->flow_type = LIBSPDM_ENCAP_FLOW_NONE;
        spdm_context->last_spdm_request_session_id_valid = false;
    }
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 17 (GET_ENCAPSULATED_REQUEST) the Responder itself asked for the flow in CHALLENGE_AUTH, so
 * it cannot then report that no request is pending. Only a general flow may be declined
 * with NoPendingRequests.
 * Expected behavior: Responder generates ERROR(Unspecified) and tears the flow down.
 **/
static void rsp_encapsulated_request_case17(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9C;
    m_case_id = spdm_test_context->case_id;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    spdm_context->encap_context.request_id = 0;
    spdm_context->last_spdm_request_session_id_valid = false;

    /* The state that CHALLENGE_AUTH with the basic mutual authentication bit leaves behind. */
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.has_last_encap_request = false;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    /* Not NoPendingRequests, which would contradict the Responder's own CHALLENGE_AUTH. */
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_response_requester->header.param2, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}

/**
 * Test 18 (GET_ENCAPSULATED_REQUEST) the Integrator's handler produces no request but does not
 * terminate the flow, so the Responder has nothing to encapsulate.
 * Expected behavior: the flow is torn down and ENCAPSULATED_REQUEST carries no request.
 **/
static void rsp_encapsulated_request_case18(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_request_response_t *spdm_response;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9D;
    m_case_id = spdm_test_context->case_id;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.has_last_encap_request = false;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_encapsulated_request_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_REQUEST);
    assert_int_equal(spdm_response->header.param1, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 19 (GET_ENCAPSULATED_REQUEST) the flow is marked as awaiting a reissue after
 * ResponseNotReady, but no outstanding request was retained.
 * Expected behavior: Responder returns ERROR(Unspecified) and tears the flow down.
 **/
static void rsp_encapsulated_request_case19(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA4;
    m_case_id = spdm_test_context->case_id;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.response_not_ready = true;
    spdm_context->encap_context.response_not_ready_flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    /* Nothing was retained, so there is no request to reissue. */
    spdm_context->encap_context.has_last_encap_request = false;
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    spdm_context->encap_context.response_not_ready = false;
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

/**
 * Test 20 (GET_ENCAPSULATED_REQUEST) the Integrator's handler emits an ERROR but reports a size
 * that is smaller than a bare ERROR message.
 * Expected behavior: Responder does not propagate the truncated message and returns
 * ERROR(Unspecified).
 **/
static void rsp_encapsulated_request_case20(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9F;
    m_case_id = spdm_test_context->case_id;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.has_last_encap_request = false;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    /* Not the Integrator's InvalidPolicy, which was never propagated. */
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}

#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
/**
 * Test 21 (GET_ENCAPSULATED_REQUEST then DELIVER_ENCAPSULATED_RESPONSE) a complete encapsulated
 * SEND_EVENT round trip within a session.
 * Expected behavior: the Responder records SEND_EVENT as the outstanding request, so the
 * encapsulated EVENT_ACK is validated and reported to the handler as the response to it. A
 * SEND_EVENT that is not recorded would present the EVENT_ACK as last_request_code 0, which is how
 * a new flow is signalled.
 **/
static void rsp_encapsulated_request_case21(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_encapsulated_request_response_t *spdm_response;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_event_ack_response_t *event_ack;
    const spdm_send_event_request_t *encap_request;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB0;
    m_case_id = spdm_test_context->case_id;
    m_send_event_acknowledged = false;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_EVENT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    session_info->encap_context.request_id = 0;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    session_info->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    g_event_count = 1;

    /* The Requester polls, and the Responder answers with the encapsulated SEND_EVENT. */
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_REQUEST);
    encap_request = (const void *)(spdm_response + 1);
    assert_int_equal(encap_request->header.request_response_code, SPDM_SEND_EVENT);

    /* The outstanding request is recorded, so the EVENT_ACK can be attributed to it. */
    assert_int_equal(session_info->encap_context.last_encap_request_header.request_response_code,
                     SPDM_SEND_EVENT);
    assert_true(session_info->encap_context.has_last_encap_request);

    /* The Requester delivers the EVENT_ACK. */
    spdm_request = (void *)temp_buf;
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    spdm_request->header.param1 = session_info->encap_context.request_id;
    spdm_request->header.param2 = 0;

    event_ack = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    event_ack->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    event_ack->header.request_response_code = SPDM_EVENT_ACK;
    event_ack->header.param1 = 0;
    event_ack->header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context,
        sizeof(spdm_deliver_encapsulated_response_request_t) + sizeof(spdm_event_ack_response_t),
        spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* The handler was told the EVENT_ACK answered its SEND_EVENT. */
    assert_true(m_send_event_acknowledged);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    spdm_context->last_spdm_request_session_id_valid = false;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */

#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
/**
 * Test 27 (GET_ENCAPSULATED_REQUEST then DELIVER_ENCAPSULATED_RESPONSE) a complete encapsulated
 * GET_SUPPORTED_EVENT_TYPES round trip within a session.
 * Expected behavior: the Responder issues GET_SUPPORTED_EVENT_TYPES, and the encapsulated
 * SUPPORTED_EVENT_TYPES is validated and reported to the handler as the response to it, with the
 * Requester's event groups in the Integrator's buffers. The handler then ends the flow.
 **/
static void rsp_encapsulated_request_case27(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_encapsulated_request_response_t *spdm_response;
    spdm_encapsulated_response_ack_response_t *spdm_ack;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_supported_event_types_response_t *supported_event_types;
    const spdm_get_supported_event_types_request_t *encap_request;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint8_t event_group_total_bytes;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB3;
    m_case_id = spdm_test_context->case_id;
    m_event_group_count = 0;
    m_supported_event_groups_list_size = 0;
    libspdm_zero_mem(m_supported_event_groups_list, sizeof(m_supported_event_groups_list));

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EVENT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    session_info->encap_context.request_id = 0;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    session_info->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    /* The Requester polls, and the Responder answers with the encapsulated
     * GET_SUPPORTED_EVENT_TYPES. */
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_get_supported_event_types_request_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_REQUEST);
    encap_request = (const void *)(spdm_response + 1);
    assert_int_equal(encap_request->header.request_response_code, SPDM_GET_SUPPORTED_EVENT_TYPES);

    /* The Requester delivers SUPPORTED_EVENT_TYPES with the DMTF event group. */
    spdm_request = (void *)temp_buf;
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    spdm_request->header.param1 = session_info->encap_context.request_id;
    spdm_request->header.param2 = 0;

    supported_event_types = (void *)(spdm_request + 1);
    supported_event_types->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    supported_event_types->header.request_response_code = SPDM_SUPPORTED_EVENT_TYPES;
    supported_event_types->header.param1 = 1;
    supported_event_types->header.param2 = 0;
    generate_dmtf_event_group(supported_event_types + 1, &event_group_total_bytes, 0,
                              true, true, true, true);
    supported_event_types->supported_event_groups_list_len = event_group_total_bytes;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context,
        sizeof(spdm_deliver_encapsulated_response_request_t) +
        sizeof(spdm_supported_event_types_response_t) + event_group_total_bytes,
        spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* The handler ended the flow, so no further request is encapsulated. */
    spdm_ack = (void *)response;
    assert_int_equal(spdm_ack->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_ack->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The Integrator's buffers hold the Requester's event groups. */
    assert_int_equal(m_event_group_count, 1);
    assert_int_equal(m_supported_event_groups_list_size, event_group_total_bytes);
    assert_memory_equal(m_supported_event_groups_list, supported_event_types + 1,
                        event_group_total_bytes);

    spdm_context->last_spdm_request_session_id_valid = false;
}

/**
 * Test 28 (GET_ENCAPSULATED_REQUEST then DELIVER_ENCAPSULATED_RESPONSE) a complete encapsulated
 * SUBSCRIBE_EVENT_TYPES round trip within a session.
 * Expected behavior: the Responder issues SUBSCRIBE_EVENT_TYPES with the Integrator's
 * subscription, and the encapsulated SUBSCRIBE_EVENT_TYPES_ACK is validated and reported to the
 * handler as the response to it. The handler then ends the flow.
 **/
static void rsp_encapsulated_request_case28(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_encapsulated_request_response_t *spdm_response;
    spdm_encapsulated_response_ack_response_t *spdm_ack;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_subscribe_event_types_ack_response_t *subscribe_event_types_ack;
    const spdm_subscribe_event_types_request_t *encap_request;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB4;
    m_case_id = spdm_test_context->case_id;
    m_subscription_acknowledged = false;
    generate_dmtf_event_group(m_subscribe_list, &m_subscribe_list_len,
                              SPDM_SUBSCRIBE_EVENT_TYPES_REQUEST_ATTRIBUTE_ALL,
                              false, false, false, false);

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EVENT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    session_info->encap_context.request_id = 0;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    session_info->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    /* The Requester polls, and the Responder answers with the encapsulated
     * SUBSCRIBE_EVENT_TYPES. */
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_subscribe_event_types_request_t) + m_subscribe_list_len);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_REQUEST);
    encap_request = (const void *)(spdm_response + 1);
    assert_int_equal(encap_request->header.request_response_code, SPDM_SUBSCRIBE_EVENT_TYPES);
    assert_int_equal(encap_request->header.param1, 1);
    assert_int_equal(encap_request->subscribe_list_len, m_subscribe_list_len);
    assert_memory_equal(encap_request + 1, m_subscribe_list, m_subscribe_list_len);

    /* The Requester delivers SUBSCRIBE_EVENT_TYPES_ACK. */
    spdm_request = (void *)temp_buf;
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    spdm_request->header.param1 = session_info->encap_context.request_id;
    spdm_request->header.param2 = 0;

    subscribe_event_types_ack = (void *)(spdm_request + 1);
    subscribe_event_types_ack->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    subscribe_event_types_ack->header.request_response_code = SPDM_SUBSCRIBE_EVENT_TYPES_ACK;
    subscribe_event_types_ack->header.param1 = 0;
    subscribe_event_types_ack->header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context,
        sizeof(spdm_deliver_encapsulated_response_request_t) +
        sizeof(spdm_subscribe_event_types_ack_response_t),
        spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* The handler was told that the Requester acknowledged the subscription, and ended the flow,
     * so no further request is encapsulated. */
    assert_true(m_subscription_acknowledged);
    spdm_ack = (void *)response;
    assert_int_equal(spdm_ack->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_ack->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    spdm_context->last_spdm_request_session_id_valid = false;
}
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && \
    ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
/* Set up the state that KEY_EXCHANGE_RSP leaves behind when it requests session-based mutual
 * authentication with the given MutAuthRequested value, with the next message arriving within the
 * session. */
static libspdm_session_info_t *start_session_mut_auth(libspdm_context_t *spdm_context,
                                                      uint32_t session_id,
                                                      uint8_t mut_auth_requested)
{
    libspdm_session_info_t *session_info;

    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = mut_auth_requested;
    libspdm_start_encap_flow(&session_info->encap_context, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);

    return session_info;
}

/* Undo start_session_mut_auth. */
static void end_session_mut_auth(libspdm_context_t *spdm_context, uint32_t session_id)
{
    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;
    libspdm_free_session_id(spdm_context, session_id);
    spdm_context->last_spdm_request_session_id_valid = false;
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && (...) */

/**
 * Test 26 (GET_ENCAPSULATED_REQUEST) in session-based mutual authentication the Integrator's
 * handler returns an error when asked for the first encapsulated request.
 * Expected behavior: libspdm ends the flow with ERROR(Unspecified). Mutual authentication has
 * failed, so libspdm marks the session to be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case26(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC7;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 24 (GET_ENCAPSULATED_REQUEST) in session-based mutual authentication the Integrator rejects
 * the Requester with ERROR(InvalidPolicy) instead of issuing the first encapsulated request.
 * Expected behavior: libspdm sends that ERROR and ends the flow. Mutual authentication has failed,
 * so libspdm marks the session to be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case24(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_INVALID_POLICY);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 25 (GET_ENCAPSULATED_REQUEST) in session-based mutual authentication the Integrator's handler
 * produces no request but does not terminate the flow.
 * Expected behavior: KEY_EXCHANGE_RSP requested mutual authentication, so the flow cannot end
 * without a request. libspdm responds with ERROR(Unspecified) and marks the session to be
 * terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case25(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9D;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 22 (GET_ENCAPSULATED_REQUEST and DELIVER_ENCAPSULATED_RESPONSE) the Responder advertises
 * ENCAP_CAP but the Integrator has not registered an encapsulated flow handler.
 * Expected behavior: both requests are refused with ERROR(Unspecified). libspdm must not call
 * through the unregistered handler, which an assertion alone does not prevent in a release build.
 **/
static void rsp_encapsulated_request_case22(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    /* No handler case is defined for this case_id, so the test fails if the handler is consulted. */
    spdm_test_context->case_id = 0xB2;
    m_case_id = spdm_test_context->case_id;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    /* An earlier test in this group registers a handler, and the context is shared. */
    libspdm_register_encap_flow_handler(spdm_context, NULL);

    /* Subcase 1: the Requester polls for an encapsulated request. */
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    /* No flow was started. */
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* Subcase 2: the Requester delivers an encapsulated response. */
    spdm_request = (void *)temp_buf;
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    spdm_request->header.param1 = 0;
    spdm_request->header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context,
        sizeof(spdm_deliver_encapsulated_response_request_t) + sizeof(spdm_message_header_t),
        spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Test 23: the encapsulated DIGESTS transcript window of a session flow.
 * Expected Behavior: the window stays open when the flow opens with GET_DIGESTS and closes when it
 * opens with any other encapsulated request, so that the Responder's message_encap_d matches what
 * the Requester records. DSP0274 places the encapsulated DIGESTS in the "Transcript for FINISH
 * signature, mutual authentication", so the two sides disagreeing would fail FINISH verification.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case23(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    size_t data_size;
    void *data;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    libspdm_reset_message_b(spdm_context);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];

    /* Sub Case 1: the flow opens with GET_DIGESTS, so the window stays open. */
    spdm_test_context->case_id = 0xB1;
    m_case_id = spdm_test_context->case_id;
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.request_id = 0;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(session_info->session_transcript.encap_digest_window_closed);

    /* Sub Case 2: the flow opens with GET_CERTIFICATE, so the window closes and an encapsulated
     * DIGESTS arriving later is left out of the transcript. */
    spdm_test_context->case_id = 0xB2;
    m_case_id = spdm_test_context->case_id;
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.request_id = 0;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(session_info->session_transcript.encap_digest_window_closed);

    free(data);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

/**
 * Test 29 (GET_ENCAPSULATED_REQUEST) inside a session.
 * Expected behavior: the request re-initializes the session's L1/L2 and leaves the connection's
 *                    L1/L2 alone, as the request is not part of it.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_encapsulated_request_case29(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t data_size;
    void *data;
    size_t response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;
    const spdm_message_header_t get_measurements = {
        SPDM_MESSAGE_VERSION_11, SPDM_GET_MEASUREMENTS, 0, 0
    };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    /* The encapsulated flow handler answers as in test 6, with an encapsulated KEY_UPDATE. */
    spdm_test_context->case_id = 0x6;
    m_case_id = spdm_test_context->case_id;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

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
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);
    session_info->encap_context.request_id = 0;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;

    /* Both the connection's and the session's L1/L2 hold a GET_MEASUREMENTS request. */
    libspdm_reset_message_m(spdm_context, NULL);
    status = libspdm_append_message_m(spdm_context, NULL, &get_measurements,
                                      sizeof(get_measurements));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    status = libspdm_append_message_m(spdm_context, session_info, &get_measurements,
                                      sizeof(get_measurements));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size,
                                                       response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(session_info->session_transcript.message_m.buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, sizeof(get_measurements));
#else
    assert_null(session_info->session_transcript.digest_context_l1l2);
    assert_non_null(spdm_context->transcript.digest_context_l1l2);
#endif

    libspdm_reset_message_m(spdm_context, NULL);
    free(data);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 30 (GET_ENCAPSULATED_REQUEST) before NEGOTIATE_ALGORITHMS. ENCAP_CAP is already negotiated,
 * but the encapsulated requests need the algorithms.
 * Expected behavior: the Responder returns an UnexpectedRequest error, does not call the handler,
 * and does not start a flow.
 **/
static void rsp_encapsulated_request_case30(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t2_size,
                                                       &m_libspdm_encapsulated_request_t2,
                                                       &response_size,
                                                       response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(m_handler_calls, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}

/**
 * Test 31 (GET_ENCAPSULATED_REQUEST) twice while response_state is need_resync. The first response
 * sets the connection state to NOT_STARTED.
 * Expected behavior: the Responder returns a RequestResynch error both times and does not call the
 * handler.
 **/
static void rsp_encapsulated_request_case31(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t index;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;

    for (index = 0; index < 2; index++) {
        response_size = sizeof(response);
        status = libspdm_get_response_encapsulated_request(spdm_context,
                                                           m_libspdm_encapsulated_request_t2_size,
                                                           &m_libspdm_encapsulated_request_t2,
                                                           &response_size,
                                                           response);

        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(response_size, sizeof(spdm_error_response_t));
        spdm_response = (void *)response;
        assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_13);
        assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
        assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_REQUEST_RESYNCH);
        assert_int_equal(spdm_response->header.param2, 0);
        assert_int_equal(spdm_context->connection_info.connection_state,
                         LIBSPDM_CONNECTION_STATE_NOT_STARTED);
        assert_int_equal(m_handler_calls, 0);
    }

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
}

int libspdm_rsp_encapsulated_request_test(void)
{
    const struct CMUnitTest test_cases[] = {
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
        /*Success Case: Responder generates GET_DIGESTS in BASIC_MUT_AUTH flow*/
        cmocka_unit_test(rsp_encapsulated_request_case1),
        /*Success Case: Responder generates GET_CERTIFICATE in BASIC_MUT_AUTH flow*/
        cmocka_unit_test(rsp_encapsulated_request_case2),
        /*response_state : LIBSPDM_RESPONSE_STATE_NORMAL with UnexpectedRequest error. */
        cmocka_unit_test(rsp_encapsulated_request_case3),
        /*response_state : LIBSPDM_RESPONSE_STATE_NEED_RESYNC */
        cmocka_unit_test(rsp_encapsulated_request_case4),
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT)
        /*Success Case: Responder generates CHALLENGE in BASIC_MUT_AUTH flow*/
        cmocka_unit_test(rsp_encapsulated_request_case5),
#endif
        /* Success Case: Responder generates KEY_UPDATE in the general flow */
        cmocka_unit_test(rsp_encapsulated_request_case6),
        /*response_state : LIBSPDM_RESPONSE_STATE_NORMAL with NoPendingRequests error. */
        cmocka_unit_test(rsp_encapsulated_request_case7),
#if LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT
        /* Success Case: Responder generates GET_ENDPOINT_INFO in the general flow */
        cmocka_unit_test(rsp_encapsulated_request_case8),
        /* Error Case: Integrator returns a request that is illegal in the basic mutual
         * authentication flow */
        cmocka_unit_test(rsp_encapsulated_request_case9),
#endif /* LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT */
        /* Error Case: Integrator's handler returns an error */
        cmocka_unit_test(rsp_encapsulated_request_case10),
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* Error Case: Integrator supplies a session_id for a session that does not exist */
        cmocka_unit_test(rsp_encapsulated_request_case11),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        /* Error Case: Integrator requests KEY_UPDATE with the UpdateAllKeys operation */
        cmocka_unit_test(rsp_encapsulated_request_case12),
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* Success Case: concurrent encapsulated flows in two different secure sessions */
        cmocka_unit_test(rsp_encapsulated_request_case13),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && \
        (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
        /* Success Case: session-based mutual auth with the handshake in the clear */
        cmocka_unit_test(rsp_encapsulated_request_case14),
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
        /* LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID requires a mutual auth flow */
        cmocka_unit_test(rsp_encapsulated_request_case15),
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */
        /* Per-flow encapsulated request legality, including the in-session arms */
        cmocka_unit_test(rsp_encapsulated_request_case16),
        /* Only a general flow may be declined with NoPendingRequests */
        cmocka_unit_test(rsp_encapsulated_request_case17),
        /* The Integrator's handler produces no request without terminating the flow */
        cmocka_unit_test(rsp_encapsulated_request_case18),
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
        /* RESPOND_IF_READY is due but no outstanding request was retained */
        cmocka_unit_test(rsp_encapsulated_request_case19),
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        /* The Integrator's ERROR is smaller than a bare ERROR message */
        cmocka_unit_test(rsp_encapsulated_request_case20),
        /* ENCAP_CAP is set but no encapsulated flow handler is registered */
        cmocka_unit_test(rsp_encapsulated_request_case22),
#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
        /* A complete encapsulated SEND_EVENT round trip within a session */
        cmocka_unit_test(rsp_encapsulated_request_case21),
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */
#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
        /* A complete encapsulated GET_SUPPORTED_EVENT_TYPES round trip within a session */
        cmocka_unit_test(rsp_encapsulated_request_case27),
        /* A complete encapsulated SUBSCRIBE_EVENT_TYPES round trip within a session */
        cmocka_unit_test(rsp_encapsulated_request_case28),
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* The encapsulated DIGESTS transcript window of a session flow */
        cmocka_unit_test(rsp_encapsulated_request_case23),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        /* A handler error on the first request fails session-based mutual authentication */
        cmocka_unit_test(rsp_encapsulated_request_case26),
        /* Session mutual auth: the Integrator rejects the Requester before any request */
        cmocka_unit_test(rsp_encapsulated_request_case24),
        /* Session mutual auth: the flow cannot end without a request */
        cmocka_unit_test(rsp_encapsulated_request_case25),
        /* GET_ENCAPSULATED_REQUEST in a session re-initializes only the session's L1/L2 */
        cmocka_unit_test(rsp_encapsulated_request_case29),
        /* GET_ENCAPSULATED_REQUEST before NEGOTIATE_ALGORITHMS */
        cmocka_unit_test(rsp_encapsulated_request_case30),
        /* GET_ENCAPSULATED_REQUEST twice while the Responder needs a resynchronization */
        cmocka_unit_test(rsp_encapsulated_request_case31),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
