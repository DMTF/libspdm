/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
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

static spdm_deliver_encapsulated_response_request_t m_libspdm_m_deliver_encapsulated_response_request_t1 =
{
    {SPDM_MESSAGE_VERSION_11, SPDM_DELIVER_ENCAPSULATED_RESPONSE, 0, 0}
};
static size_t m_libspdm_m_deliver_encapsulated_response_request_t1_size =
    sizeof(m_libspdm_m_deliver_encapsulated_response_request_t1);

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static uint8_t m_libspdm_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT
/* The buffer that libspdm writes the Requester's endpoint information into. */
static uint8_t m_libspdm_endpoint_info[0x20];
#endif /* LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT */

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static spdm_deliver_encapsulated_response_request_t m_libspdm_m_deliver_encapsulated_response_request_t2 =
{
    {SPDM_MESSAGE_VERSION_12, SPDM_DELIVER_ENCAPSULATED_RESPONSE, 0xFF, 0}
};
static size_t m_libspdm_m_deliver_encapsulated_response_request_t2_size =
    sizeof(m_libspdm_m_deliver_encapsulated_response_request_t2);
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
extern uint32_t g_event_count;
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */

static uint32_t m_case_id;
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/* Number of encapsulated GET_DIGESTS requests still to be issued by handler case 0x91. */
static uint8_t m_get_digests_rounds;
/* Whether handler case 0xC6 produces an illegal request, rather than ending the flow, once it has
 * retrieved the certificate chain. */
static bool m_illegal_request_after_cert_chain;
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
/* The request code that handler case 0x9B emits, so that the per-flow legality table can be
 * driven directly rather than through a builder. */
static uint8_t m_legality_request_code;
/* The error_code the handler was last called with, so that a test can show the handler was
 * reached and given the Requester's ErrorCode. */
static uint8_t m_observed_error_code;
/* The encap_response_status the handler was last called with. */
static libspdm_return_t m_observed_encap_response_status;
/* The number of times the handler has been called, so that a test can show that libspdm continued
 * a multi-message operation itself rather than consulting the Integrator. */
static uint32_t m_handler_calls;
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
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    libspdm_data_parameter_t parameter;
    uint8_t slot_id;
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */

    assert_int_not_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    *terminate_flow = false;
    m_observed_error_code = error_code;
    m_observed_encap_response_status = encap_response_status;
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
    case 0x92:
        /* Session-based mutual authentication; end the flow once DIGESTS has been processed. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
        *terminate_flow = true;
        return LIBSPDM_STATUS_SUCCESS;
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    case 0x93:
        /* Same, but the Responder examined DIGESTS and designates a different slot than the one
         * chosen at KEY_EXCHANGE time. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);

        libspdm_zero_mem(&parameter, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_SESSION;
        libspdm_write_uint32(parameter.additional_data, *session_id);

        /* A slot outside 0..7 is rejected. */
        slot_id = SPDM_MAX_SLOT_COUNT;
        assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                          &parameter, &slot_id, sizeof(slot_id)),
                         LIBSPDM_STATUS_INVALID_PARAMETER);
        /* So is the wrong data size. */
        assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                          &parameter, &slot_id, sizeof(uint32_t)),
                         LIBSPDM_STATUS_INVALID_PARAMETER);

        slot_id = 5;
        /* A session that does not exist is rejected. */
        libspdm_write_uint32(parameter.additional_data, 0xDEADBEEF);
        assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                          &parameter, &slot_id, sizeof(slot_id)),
                         LIBSPDM_STATUS_INVALID_PARAMETER);
        /* And so is any location other than the session. */
        libspdm_write_uint32(parameter.additional_data, *session_id);
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                          &parameter, &slot_id, sizeof(slot_id)),
                         LIBSPDM_STATUS_INVALID_PARAMETER);

        parameter.location = LIBSPDM_DATA_LOCATION_SESSION;
        assert_int_equal(libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,
                                          &parameter, &slot_id, sizeof(slot_id)),
                         LIBSPDM_STATUS_SUCCESS);
        *terminate_flow = true;
        return LIBSPDM_STATUS_SUCCESS;
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case 0x91:
        /* Issue GET_DIGESTS m_get_digests_rounds times, then terminate. Used to observe how the
         * Responder allocates the Request ID across several encapsulated requests. */
        if (m_get_digests_rounds > 0) {
            m_get_digests_rounds--;
            return libspdm_get_encap_request_get_digests(spdm_context, session_id, request_size,
                                                         request);
        }
        *terminate_flow = true;
        return LIBSPDM_STATUS_SUCCESS;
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
    case 0x95: {
        /* Integrator terminates the flow by emitting an ERROR instead of a request. */
        spdm_error_response_t *err = request;
        err->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        err->header.request_response_code = SPDM_ERROR;
        err->header.param1 = SPDM_ERROR_CODE_INVALID_POLICY;
        err->header.param2 = 0;
        *request_size = sizeof(spdm_error_response_t);
        return LIBSPDM_STATUS_SUCCESS;
    }
    case 0x96: {
        /* Same, but the Integrator leaves request_size at the full buffer size. libspdm must
         * bound it rather than copy that many bytes. */
        spdm_error_response_t *err = request;
        err->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        err->header.request_response_code = SPDM_ERROR;
        err->header.param1 = SPDM_ERROR_CODE_INVALID_POLICY;
        err->header.param2 = 0;
        /* deliberately does not set *request_size */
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
    case 0x81:
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        assert_int_equal(last_request_code, SPDM_GET_DIGESTS);
        *terminate_flow = true;
        break;
    case 0x82:
        break;
    case 0x8A: {
        /* Basic mutual authentication has concluded with a verified CHALLENGE_AUTH. The handler
         * then tries to continue the flow and fails, both of which libspdm must ignore. */
        spdm_get_digest_request_t *next_request = request;

        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        assert_int_equal(last_request_code, SPDM_CHALLENGE);
        assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(error_code, 0);

        assert_true(*request_size >= sizeof(*next_request));
        next_request->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        next_request->header.request_response_code = SPDM_GET_DIGESTS;
        next_request->header.param1 = 0;
        next_request->header.param2 = 0;
        *request_size = sizeof(*next_request);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }
    case 0x83:
        assert_non_null(session_id);
        assert_int_equal(*session_id, 0xFFFFFFFF);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
        assert_int_equal(last_request_code, SPDM_KEY_UPDATE);
        *terminate_flow = true;
        break;
    case 0x88:
    case 0x89:
    case 0x94:
    case 0x9C:
    case 0xA0:
    case 0xA1:
    case 0xC0:
        *terminate_flow = true;
        break;
    case 0x9D:
        /* Produce no request while leaving the flow running, so that the Responder has to end
         * the flow itself. */
        *request_size = 0;
        break;
    case 0x9E:
        /* The Integrator's handler fails. */
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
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
    case 0xA2:
        /* The DIGESTS that an ERROR(ResponseNotReady) deferred has finally been delivered. It is
         * the response to the GET_DIGESTS that RESPOND_IF_READY reissued, not to RESPOND_IF_READY
         * itself, and the flow continues from there. */
        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        assert_int_equal(last_request_code, SPDM_GET_DIGESTS);
        assert_int_equal(error_code, 0);

        return libspdm_get_encap_request_get_certificate(
            spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
            m_libspdm_local_certificate_chain, request_size, request);
    case 0xA3:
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
    case 0xA5:
        /* The same retrieval in a general flow inside a session. */
        assert_non_null(session_id);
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
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case 0xC2: {
        /* Session-based mutual authentication: retrieve the certificate chain in slot 0, then
         * fail. */
        libspdm_session_info_t *session_info;

        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_get_certificate(
                spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
                m_libspdm_local_certificate_chain, request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_GET_CERTIFICATE);
        assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);

        /* libspdm has recorded the chain by the time the Integrator examines it. */
        session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
        assert_non_null(session_info);
        assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 1 << 0);

        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }
    case 0xC4:
        /* Session-based mutual authentication: retrieve the certificate chain in slot 0, then ask
         * for the Requester's digests. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_get_certificate(
                spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
                m_libspdm_local_certificate_chain, request_size, request);
        }
        if (last_request_code == SPDM_GET_CERTIFICATE) {
            assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);
            return libspdm_get_encap_request_get_digests(spdm_context, session_id, request_size,
                                                         request);
        }
        /* The DIGESTS could not be processed, so this call only reports why the flow ended. */
        assert_int_equal(last_request_code, SPDM_GET_DIGESTS);
        break;
    case 0xC6:
        /* Retrieve the certificate chain in slot 0 in whichever flow is in progress. Once it has
         * been retrieved, either end the flow or, if m_illegal_request_after_cert_chain is set,
         * produce a request that is legal in no mutual authentication flow. */
        if (last_request_code == 0) {
            return libspdm_get_encap_request_get_certificate(
                spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
                m_libspdm_local_certificate_chain, request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_GET_CERTIFICATE);
        if (LIBSPDM_STATUS_IS_ERROR(encap_response_status)) {
            /* This call only reports why the flow ended. */
            break;
        }
        if (m_illegal_request_after_cert_chain) {
            spdm_message_header_t *header = request;

            header->spdm_version = SPDM_MESSAGE_VERSION_11;
            header->request_response_code = SPDM_KEY_UPDATE;
            header->param1 = SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY;
            header->param2 = 0;
            *request_size = sizeof(spdm_message_header_t);
            return LIBSPDM_STATUS_SUCCESS;
        }
        *terminate_flow = true;
        break;
    case 0xC7:
        /* Session-based mutual authentication: the handler fails when asked for the first
         * request. */
        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
        assert_int_equal(last_request_code, 0);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    case 0xC1: {
        /* Session-based mutual authentication: retrieve the certificate chain in slot 0, then
         * reject it by policy. */
        spdm_error_response_t *err = request;
        libspdm_session_info_t *session_info;

        assert_non_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_get_certificate(
                spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
                m_libspdm_local_certificate_chain, request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_GET_CERTIFICATE);
        assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);

        /* libspdm has recorded the chain by the time the Integrator examines it. */
        session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
        assert_non_null(session_info);
        assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 1 << 0);

        err->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        err->header.request_response_code = SPDM_ERROR;
        err->header.param1 = SPDM_ERROR_CODE_INVALID_POLICY;
        err->header.param2 = 0;
        *request_size = sizeof(spdm_error_response_t);
        return LIBSPDM_STATUS_SUCCESS;
    }
    case 0xC5: {
        /* Basic mutual authentication: retrieve the certificate chain in slot 0, then reject it by
         * policy. */
        spdm_error_response_t *err = request;

        assert_null(session_id);
        assert_int_equal(encap_flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        if (last_request_code == 0) {
            return libspdm_get_encap_request_get_certificate(
                spdm_context, session_id, 0, sizeof(m_libspdm_local_certificate_chain),
                m_libspdm_local_certificate_chain, request_size, request);
        }
        assert_int_equal(last_request_code, SPDM_GET_CERTIFICATE);
        assert_int_equal(encap_response_status, LIBSPDM_STATUS_SUCCESS);

        err->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        err->header.request_response_code = SPDM_ERROR;
        err->header.param1 = SPDM_ERROR_CODE_INVALID_POLICY;
        err->header.param2 = 0;
        *request_size = sizeof(spdm_error_response_t);
        return LIBSPDM_STATUS_SUCCESS;
    }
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
        /* Same as case 0x95, but the Integrator reports a size that is smaller than a bare ERROR
         * message. libspdm must reject it rather than propagate a truncated message. */
        spdm_error_response_t *err = request;
        err->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        err->header.request_response_code = SPDM_ERROR;
        err->header.param1 = SPDM_ERROR_CODE_INVALID_POLICY;
        err->header.param2 = 0;
        *request_size = sizeof(spdm_error_response_t) - 1;
        return LIBSPDM_STATUS_SUCCESS;
    }
    default:
        assert_true(false);
        break;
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

    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = m_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = m_libspdm_use_aead_algo;

    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
/**
 * Test 1 (GET_ENCAPSULATED_REQUEST)
 * Expected behavior: Responder generates encapsulated GET_DIGESTS request.
 **/
static void rsp_encapsulated_request_case1(void **State)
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

    spdm_test_context = *State;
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
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
static void rsp_encapsulated_request_case2(void **State)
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

    spdm_test_context = *State;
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
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
static void rsp_encapsulated_request_case3(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t m_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];

    spdm_test_context = *State;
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
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
static void rsp_encapsulated_request_case4(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t m_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    m_case_id = spdm_test_context->case_id;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT)
/**
 * Test 5 (GET_ENCAPSULATED_REQUEST)
 * Expected behavior: Responder generates encapsulated CHALLENGE request.
 **/
static void rsp_encapsulated_request_case5(void **State)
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

    spdm_test_context = *State;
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
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
 **/
static void rsp_encapsulated_request_case6(void **State)
{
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

    spdm_test_context = *State;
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
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
}

/**
 * Test 7 (GET_ENCAPSULATED_REQUEST) response_state is normal and Responder does not need the
 *        encapsulated flow.
 * Expected behavior: Responder generates SPDM_ERROR_CODE_NO_PENDING_REQUESTS.
 **/
static void rsp_encapsulated_request_case7(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t m_local_certificate_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];

    spdm_test_context = *State;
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
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->local_context.local_cert_chain_provision[0] = m_local_certificate_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] =
        sizeof(m_local_certificate_chain);
    libspdm_set_mem(m_local_certificate_chain, sizeof(m_local_certificate_chain), 0xFF);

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
 **/
static void rsp_encapsulated_request_case8(void **State)
{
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

    spdm_test_context = *State;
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
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_req_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.req_base_asym_alg = m_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
}

/**
 * Test 9 (GET_ENCAPSULATED_REQUEST) where the Integrator returns a request that is not legal in
 * the basic mutual authentication flow.
 * Expected behavior: Responder returns ERROR(Unspecified) and terminates the encapsulated flow.
 **/
static void rsp_encapsulated_request_case9(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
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
static void rsp_encapsulated_request_case10(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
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
static void rsp_encapsulated_request_case11(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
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
 **/
static void rsp_encapsulated_request_case12(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *State;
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
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static void rsp_encapsulated_response_ack_case1(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_deliver_encapsulated_response_request_t *spdm_response_requester;
    spdm_digest_response_t *spdm_response_requester_digest;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_requester_size;
    size_t spdm_response_requester_digest_size;
    size_t data_size;
    size_t response_size;
    uint8_t *digest;
    void *data;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x81;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
    spdm_context->encap_context.request_id = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    libspdm_reset_message_b(spdm_context);

    spdm_response_requester_size = sizeof(spdm_digest_response_t) +
                                   libspdm_get_hash_size(m_libspdm_use_hash_algo) +
                                   sizeof(spdm_deliver_encapsulated_response_request_t);

    spdm_response_requester = (void *)temp_buf;
    libspdm_copy_mem(spdm_response_requester,
                     sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t1,
                     m_libspdm_m_deliver_encapsulated_response_request_t1_size);

    spdm_response_requester_digest_size = sizeof(spdm_digest_response_t) +
                                          libspdm_get_hash_size(m_libspdm_use_hash_algo);
    spdm_response_requester_digest =
        (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    spdm_response_requester_digest->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response_requester_digest->header.request_response_code = SPDM_DIGESTS;
    spdm_response_requester_digest->header.param1 = 0;
    spdm_response_requester_digest->header.param2 = 0;

    digest = (void *)(spdm_response_requester_digest + 1);
    libspdm_hash_all(m_libspdm_use_hash_algo, m_libspdm_local_certificate_chain,
                     sizeof(m_libspdm_local_certificate_chain), &digest[0]);
    spdm_response_requester_digest->header.param2 |= (0x01 << 0);

    libspdm_set_mem(m_libspdm_local_certificate_chain,
                    sizeof(m_libspdm_local_certificate_chain),
                    (uint8_t)(0xFF));

    libspdm_copy_mem(spdm_response_requester + 1,
                     spdm_response_requester_digest_size,
                     spdm_response_requester_digest,
                     spdm_response_requester_digest_size);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            spdm_response_requester_size,
                                                            spdm_response_requester, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
}

static void rsp_encapsulated_response_ack_case2(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_deliver_encapsulated_response_request_t *spdm_response_requester;
    spdm_certificate_response_t *spdm_response_requester_certificate;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_requester_size;
    size_t data_size;
    size_t response_size;
    void *data;
    uint16_t portion_length;
    uint16_t remainder_length;
    static size_t calling_index = 0;

    static void *libspdm_local_certificate_chain;
    static size_t libspdm_local_certificate_chain_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x82;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.last_encap_request_header.request_response_code =
        SPDM_GET_CERTIFICATE;
    spdm_context->encap_context.request_id = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->encap_context.payload_buffer = m_libspdm_local_certificate_chain;
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->encap_context.payload_buffer_max_size = sizeof(m_libspdm_local_certificate_chain);
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    libspdm_reset_message_b(spdm_context);

    spdm_response_requester = (void *)temp_buf;
    libspdm_copy_mem(spdm_response_requester,
                     sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t1,
                     m_libspdm_m_deliver_encapsulated_response_request_t1_size);

    spdm_response_requester_certificate =
        (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));

    if (!libspdm_read_responder_public_certificate_chain(
            m_libspdm_use_hash_algo, m_libspdm_use_asym_algo,
            &libspdm_local_certificate_chain,
            &libspdm_local_certificate_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    portion_length = LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN;
    remainder_length = (uint16_t)(libspdm_local_certificate_chain_size -
                                  (LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * (calling_index + 1)));

    spdm_response_requester_certificate->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response_requester_certificate->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response_requester_certificate->header.param1 = 0;
    spdm_response_requester_certificate->header.param2 = 0;
    spdm_response_requester_certificate->portion_length = portion_length;
    spdm_response_requester_certificate->remainder_length = remainder_length;

    libspdm_copy_mem(spdm_response_requester_certificate + 1,
                     sizeof(temp_buf) - sizeof(*spdm_response_requester_certificate),
                     (uint8_t *)libspdm_local_certificate_chain +
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * calling_index,
                     portion_length);

    free(libspdm_local_certificate_chain);

    response_size = sizeof(response);
    spdm_response_requester_size = sizeof(spdm_certificate_response_t) + portion_length +
                                   sizeof(spdm_deliver_encapsulated_response_request_t);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            spdm_response_requester_size,
                                                            spdm_response_requester, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

static void rsp_encapsulated_response_ack_case3(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_deliver_encapsulated_response_request_t *spdm_response_requester;
    spdm_key_update_response_t *spdm_response_requester_key_update;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_requester_size;
    size_t data_size;
    size_t response_size;
    void *data;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x83;
    m_case_id = spdm_test_context->case_id;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    libspdm_reset_message_b(spdm_context);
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

    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    session_info->encap_context.request_id = 0;

    session_info->encap_context.last_encap_request_header.spdm_version = SPDM_MESSAGE_VERSION_11;
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_KEY_UPDATE;
    session_info->encap_context.last_encap_request_header.param1 =
        SPDM_KEY_UPDATE_OPERATIONS_VERIFY_NEW_KEY;
    session_info->encap_context.last_encap_request_header.param2 = 0;

    spdm_response_requester = (void *)temp_buf;
    libspdm_copy_mem(spdm_response_requester,
                     sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t1,
                     m_libspdm_m_deliver_encapsulated_response_request_t1_size);

    spdm_response_requester_key_update =
        (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));

    spdm_response_requester_key_update->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response_requester_key_update->header.request_response_code = SPDM_KEY_UPDATE_ACK;
    spdm_response_requester_key_update->header.param1 = SPDM_KEY_UPDATE_OPERATIONS_VERIFY_NEW_KEY;
    spdm_response_requester_key_update->header.param2 = 0;

    response_size = sizeof(response);
    spdm_response_requester_size = sizeof(spdm_key_update_response_t) +
                                   sizeof(spdm_deliver_encapsulated_response_request_t);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            spdm_response_requester_size,
                                                            spdm_response_requester, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
}

static void rsp_encapsulated_response_ack_case4(void **State)
{
    libspdm_return_t status;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context->case_id = 0x84;
    m_case_id = spdm_test_context->case_id;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    /* This flow occurs outside of a session, so the connection-wide encapsulated context is
     * used. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    libspdm_reset_message_b(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            m_libspdm_m_deliver_encapsulated_response_request_t1_size,
                                                            &m_libspdm_m_deliver_encapsulated_response_request_t1,
                                                            &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response_requester->header.param2, 0);
}

static void rsp_encapsulated_response_ack_case5(void **State)
{
    libspdm_return_t status;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;

    spdm_test_context->case_id = 0x85;
    m_case_id = spdm_test_context->case_id;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    /* No encapsulated flow is in progress on this channel. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            m_libspdm_m_deliver_encapsulated_response_request_t1_size,
                                                            &m_libspdm_m_deliver_encapsulated_response_request_t1,
                                                            &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response_requester->header.param2, 0);
}

static void rsp_encapsulated_response_ack_case6(void **State)
{
    libspdm_return_t status;
    spdm_encapsulated_request_response_t *spdm_response_requester;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    size_t data_size;
    void *data;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x86;
    m_case_id = spdm_test_context->case_id;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    status = libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                             m_libspdm_use_asym_algo, &data,
                                                             &data_size,
                                                             NULL, NULL);
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            m_libspdm_m_deliver_encapsulated_response_request_t1_size,
                                                            &m_libspdm_m_deliver_encapsulated_response_request_t1,
                                                            &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_REQUEST_RESYNCH);
    assert_int_equal(spdm_response_requester->header.param2, 0);

    free(data);
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
static void rsp_encapsulated_response_ack_case7(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_deliver_encapsulated_response_request_t *spdm_response_requester;
    spdm_certificate_response_t *spdm_response_requester_certificate;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_requester_size;
    size_t data_size;
    size_t response_size;
    void *data;
    uint16_t portion_length;
    uint16_t remainder_length;
    static size_t calling_index = 0;

    static void *libspdm_local_certificate_chain;
    static size_t libspdm_local_certificate_chain_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x87;
    m_case_id = spdm_test_context->case_id;

    /* This flow occurs outside of a session, so the connection-wide encapsulated
     * context is used. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->encap_context.request_id = 0xFF;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    libspdm_reset_message_b(spdm_context);

    spdm_response_requester = (void *)temp_buf;
    libspdm_copy_mem(spdm_response_requester,
                     sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t1,
                     m_libspdm_m_deliver_encapsulated_response_request_t1_size);

    spdm_response_requester_certificate =
        (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));

    if (!libspdm_read_responder_public_certificate_chain(
            m_libspdm_use_hash_algo, m_libspdm_use_asym_algo,
            &libspdm_local_certificate_chain,
            &libspdm_local_certificate_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    portion_length = LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN;
    remainder_length = (uint16_t)(libspdm_local_certificate_chain_size -
                                  (LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * (calling_index + 1)));

    spdm_response_requester_certificate->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response_requester_certificate->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response_requester_certificate->header.param1 = 0;
    spdm_response_requester_certificate->header.param2 = 0;
    spdm_response_requester_certificate->portion_length = portion_length;
    spdm_response_requester_certificate->remainder_length = remainder_length;

    libspdm_copy_mem(spdm_response_requester_certificate + 1,
                     sizeof(temp_buf) - sizeof(*spdm_response_requester_certificate),
                     (uint8_t *)libspdm_local_certificate_chain +
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * calling_index,
                     portion_length);

    free(libspdm_local_certificate_chain);

    response_size = sizeof(response);
    spdm_response_requester_size = sizeof(spdm_certificate_response_t) + portion_length +
                                   sizeof(spdm_deliver_encapsulated_response_request_t);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            spdm_response_requester_size,
                                                            spdm_response_requester, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response_requester = (void *)response;
    assert_int_equal(spdm_response_requester->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response_requester->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response_requester->header.param2, 0);
    free(data);
}

/**
 * Test 8 (DELIVER_ENCAPSULATED_RESPONSE) in the basic mutual authentication flow the Requester
 * delivers DIGESTS, and the Integrator's handler then ends the flow without issuing CHALLENGE.
 * Expected behavior: the Requester has not been authenticated, so the flow fails. libspdm responds
 * with ERROR(Unspecified) and ends the flow.
 **/
static void rsp_encapsulated_response_ack_case8(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    spdm_deliver_encapsulated_response_request_t *spdm_response_requester;
    spdm_digest_response_t *spdm_response_requester_digest;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_requester_size;
    size_t spdm_response_requester_digest_size;
    size_t data_size;
    size_t response_size;
    uint8_t *digest;
    void *data;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x88;
    m_case_id = spdm_test_context->case_id;

    /* This flow occurs outside of a session, so the connection-wide encapsulated
     * context is used. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->encap_context.request_id = 0xFF;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    libspdm_reset_message_b(spdm_context);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    spdm_response_requester_size = sizeof(spdm_digest_response_t) +
                                   libspdm_get_hash_size(m_libspdm_use_hash_algo) +
                                   sizeof(spdm_deliver_encapsulated_response_request_t);

    spdm_response_requester = (void *)temp_buf;
    libspdm_copy_mem(spdm_response_requester,
                     sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t2,
                     m_libspdm_m_deliver_encapsulated_response_request_t2_size);

    spdm_response_requester_digest_size = sizeof(spdm_digest_response_t) +
                                          libspdm_get_hash_size(m_libspdm_use_hash_algo);
    spdm_response_requester_digest =
        (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    spdm_response_requester_digest->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response_requester_digest->header.param1 = 0;
    spdm_response_requester_digest->header.request_response_code = SPDM_DIGESTS;
    spdm_response_requester_digest->header.param2 = 0;

    digest = (void *)(spdm_response_requester_digest + 1);
    libspdm_hash_all(m_libspdm_use_hash_algo, m_libspdm_local_certificate_chain,
                     sizeof(m_libspdm_local_certificate_chain), &digest[0]);
    spdm_response_requester_digest->header.param2 |= (0x01 << 0);

    libspdm_set_mem(m_libspdm_local_certificate_chain,
                    sizeof(m_libspdm_local_certificate_chain),
                    (uint8_t)(0xFF));

    libspdm_copy_mem(spdm_response_requester + 1,
                     spdm_response_requester_digest_size,
                     spdm_response_requester_digest,
                     spdm_response_requester_digest_size);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            spdm_response_requester_size,
                                                            spdm_response_requester, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    free(data);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Test 9: In an encapsulated request flow, a Responder issue an encapsulated request that can take up to CT time to
 * fulfill, then the Requester deliver an encapsulated ERROR message with a ResponseNotReady error code.
 * Expected behavior: the Responder shall not encapsulate another request by setting Param2 in ENCAPSULATED_RESPONSE_ACK
 * to a value of zero.
 **/
static void rsp_encapsulated_response_ack_case9(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_error_response_data_response_not_ready_t *EncapsulatedResponse;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_request_size;
    size_t EncapsulatedResponse_size;
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x89;
    m_case_id = spdm_test_context->case_id;

    /* This flow occurs outside of a session, so the connection-wide encapsulated
     * context is used. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->encap_context.request_id = 0xFF;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_b(spdm_context);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    spdm_request_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                        sizeof(spdm_error_response_data_response_not_ready_t);

    spdm_request = (void *)temp_buf;
    libspdm_copy_mem(spdm_request,
                     sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t2,
                     m_libspdm_m_deliver_encapsulated_response_request_t2_size);

    EncapsulatedResponse_size = sizeof(spdm_error_response_data_response_not_ready_t);
    EncapsulatedResponse =
        (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    EncapsulatedResponse->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    EncapsulatedResponse->header.request_response_code = SPDM_ERROR;
    EncapsulatedResponse->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    EncapsulatedResponse->header.param2 = 0;
    EncapsulatedResponse->extend_error_data.rd_exponent = 1;
    EncapsulatedResponse->extend_error_data.rd_tm = 2;
    EncapsulatedResponse->extend_error_data.request_code = SPDM_GET_DIGESTS;
    EncapsulatedResponse->extend_error_data.token = 0;

    libspdm_copy_mem(spdm_request + 1,
                     EncapsulatedResponse_size,
                     EncapsulatedResponse,
                     EncapsulatedResponse_size);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            spdm_request_size,
                                                            spdm_request, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_RESPONSE_NOT_READY);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_NOT_READY_PEER);
#else
    /* The flow cannot resume, so ResponseNotReady ends it as any other ErrorCode does. */
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    assert_int_equal(response_size, sizeof(spdm_encapsulated_response_ack_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_response->header.param1, 0);
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* The flow is terminated, but the outstanding request and the fields needed to reissue it
     * with RESPOND_IF_READY are retained. */
    assert_true(spdm_context->encap_context.response_not_ready);
    assert_int_equal(spdm_context->encap_context.response_not_ready_flow_type,
                     LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
    assert_int_equal(spdm_context->encap_context.response_not_ready_data.request_code,
                     SPDM_GET_DIGESTS);
    assert_int_equal(spdm_context->encap_context.response_not_ready_data.rd_exponent, 1);
    assert_int_equal(spdm_context->encap_context.response_not_ready_data.rd_tm, 2);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    assert_int_equal(spdm_response->ack_request_id,
                     m_libspdm_m_deliver_encapsulated_response_request_t2.header.param1);
}

/**
 * Test 17: the Requester delivers an encapsulated ERROR whose ErrorCode is not ResponseNotReady.
 * Expected behavior: the handler is called with error_code set to that ErrorCode and
 * encap_response_status set to LIBSPDM_STATUS_ERROR_PEER, and libspdm then terminates the
 * encapsulated flow by clearing ENCAPSULATED_RESPONSE_ACK.Param2. No RESPOND_IF_READY state is
 * retained, since there is no outstanding request to reissue.
 **/
static void rsp_encapsulated_response_ack_case17(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_error_response_t *encap_error;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_request_size;
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x94;
    m_case_id = spdm_test_context->case_id;

    /* This flow occurs outside of a session, so the connection-wide encapsulated context is
     * used. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->encap_context.request_id = 0xFF;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* An earlier test in this group leaves this set, and the context is shared. */
    spdm_context->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_b(spdm_context);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    spdm_request_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                        sizeof(spdm_error_response_t);

    spdm_request = (void *)temp_buf;
    libspdm_copy_mem(spdm_request, sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t2,
                     m_libspdm_m_deliver_encapsulated_response_request_t2_size);

    encap_error = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    encap_error->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    encap_error->header.request_response_code = SPDM_ERROR;
    encap_error->header.param1 = SPDM_ERROR_CODE_UNSUPPORTED_REQUEST;
    encap_error->header.param2 = 0;

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context,
                                                            spdm_request_size,
                                                            spdm_request, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* The handler was reached and told which ErrorCode the Requester returned. */
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);

    /* The flow is terminated in the ACK rather than rejected with a top-level ERROR. */
    assert_int_equal(response_size, sizeof(spdm_encapsulated_response_ack_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_response->header.param1, 0);
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* Only ResponseNotReady leaves a request outstanding. */
    assert_false(spdm_context->encap_context.response_not_ready);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    assert_int_equal(spdm_response->ack_request_id,
                     m_libspdm_m_deliver_encapsulated_response_request_t2.header.param1);
}

/* Deliver encap_response as the Requester's response to an encapsulated GET_DIGESTS in the basic
 * mutual authentication flow, and return the Responder's response to it. */
static libspdm_return_t deliver_response_to_get_digests(libspdm_context_t *spdm_context,
                                                        const void *encap_response,
                                                        size_t encap_response_size,
                                                        size_t *response_size, void *response)
{
    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_deliver_encapsulated_response_request_t *spdm_request;

    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->encap_context.request_id = 0xFF;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_b(spdm_context);
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    spdm_request = (void *)request;
    libspdm_copy_mem(spdm_request, sizeof(request),
                     &m_libspdm_m_deliver_encapsulated_response_request_t2,
                     m_libspdm_m_deliver_encapsulated_response_request_t2_size);
    libspdm_copy_mem(spdm_request + 1, sizeof(request) - sizeof(*spdm_request),
                     encap_response, encap_response_size);

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    m_handler_calls = 0;

    return libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(*spdm_request) + encap_response_size, spdm_request,
        response_size, response);
}

#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

/**
 * Test 35: the Requester delivers an encapsulated ERROR(ResponseNotReady), and the Integrator's
 * handler returns an error when told of it.
 * Expected behavior: the handler error ends the flow with ERROR(Unspecified), and libspdm does not
 * retain the deferred request.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case35(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    spdm_error_response_data_response_not_ready_t encap_error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9E;
    m_case_id = spdm_test_context->case_id;

    encap_error.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    encap_error.header.request_response_code = SPDM_ERROR;
    encap_error.header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    encap_error.header.param2 = 0;
    encap_error.extend_error_data.rd_exponent = 1;
    encap_error.extend_error_data.rd_tm = 2;
    encap_error.extend_error_data.request_code = SPDM_GET_DIGESTS;
    encap_error.extend_error_data.token = 0;

    response_size = sizeof(response);
    status = deliver_response_to_get_digests(spdm_context, &encap_error, sizeof(encap_error),
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_RESPONSE_NOT_READY);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_NOT_READY_PEER);
#else
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    assert_false(spdm_context->encap_context.response_not_ready);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * Test 55: the Requester delivers an encapsulated ERROR(ResponseNotReady), and the Integrator's
 * handler returns an error when told of it, as in Test 35. The Requester then sends
 * GET_ENCAPSULATED_REQUEST.
 * Expected behavior: libspdm does not reissue the deferred request with RESPOND_IF_READY.
 * GET_ENCAPSULATED_REQUEST starts a new flow instead, so the handler is consulted again, and its
 * error again ends the flow with ERROR(Unspecified).
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case55(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    spdm_error_response_data_response_not_ready_t encap_error;
    spdm_get_encapsulated_request_request_t get_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9E;
    m_case_id = spdm_test_context->case_id;

    encap_error.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    encap_error.header.request_response_code = SPDM_ERROR;
    encap_error.header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    encap_error.header.param2 = 0;
    encap_error.extend_error_data.rd_exponent = 1;
    encap_error.extend_error_data.rd_tm = 2;
    encap_error.extend_error_data.request_code = SPDM_GET_DIGESTS;
    encap_error.extend_error_data.token = 0;

    response_size = sizeof(response);
    status = deliver_response_to_get_digests(spdm_context, &encap_error, sizeof(encap_error),
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    get_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    get_request.header.request_response_code = SPDM_GET_ENCAPSULATED_REQUEST;
    get_request.header.param1 = 0;
    get_request.header.param2 = 0;
    m_handler_calls = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context, sizeof(get_request),
                                                       &get_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * Test 36: the Requester delivers an encapsulated ERROR(Busy).
 * Expected behavior: the handler is called with error_code set to Busy and encap_response_status
 * set to LIBSPDM_STATUS_BUSY_PEER, and libspdm terminates the flow in ENCAPSULATED_RESPONSE_ACK.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case36(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    spdm_error_response_t encap_error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC0;
    m_case_id = spdm_test_context->case_id;

    encap_error.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    encap_error.header.request_response_code = SPDM_ERROR;
    encap_error.header.param1 = SPDM_ERROR_CODE_BUSY;
    encap_error.header.param2 = 0;

    response_size = sizeof(response);
    status = deliver_response_to_get_digests(spdm_context, &encap_error, sizeof(encap_error),
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_BUSY);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_BUSY_PEER);

    assert_int_equal(response_size, sizeof(spdm_encapsulated_response_ack_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * Test 37: the Requester delivers a DIGESTS response that cannot be processed, as it reports no
 * provisioned slots.
 * Expected behavior: libspdm responds with ERROR(InvalidResponseCode) and terminates the flow. The
 * handler is called once to be told why, with encap_response_status set to
 * LIBSPDM_STATUS_INVALID_MSG_FIELD and error_code set to 0.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case37(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    spdm_digest_response_t digests;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC0;
    m_case_id = spdm_test_context->case_id;

    digests.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    digests.header.request_response_code = SPDM_DIGESTS;
    digests.header.param1 = 0;
    digests.header.param2 = 0;

    response_size = sizeof(response);
    status = deliver_response_to_get_digests(spdm_context, &digests, sizeof(digests),
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, 0);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_RESPONSE_CODE);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * Test 38: the Requester delivers an encapsulated ERROR(ResponseNotReady) whose SPDMVersion is not
 * the negotiated version.
 * Expected behavior: the response cannot be processed, so libspdm responds with
 * ERROR(InvalidResponseCode) and terminates the flow without retaining the request for
 * RESPOND_IF_READY. The handler is called once to be told why, with encap_response_status set to
 * LIBSPDM_STATUS_INVALID_MSG_FIELD and error_code set to 0, rather than as though the Requester had
 * asked for more time.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case38(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    spdm_error_response_data_response_not_ready_t encap_error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC0;
    m_case_id = spdm_test_context->case_id;

    /* SPDM 1.2 is negotiated. The extended data is valid, so only the version is wrong. */
    encap_error.header.spdm_version = SPDM_MESSAGE_VERSION_11;
    encap_error.header.request_response_code = SPDM_ERROR;
    encap_error.header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    encap_error.header.param2 = 0;
    encap_error.extend_error_data.rd_exponent = 1;
    encap_error.extend_error_data.rd_tm = 2;
    encap_error.extend_error_data.request_code = SPDM_GET_DIGESTS;
    encap_error.extend_error_data.token = 0;

    response_size = sizeof(response);
    status = deliver_response_to_get_digests(spdm_context, &encap_error, sizeof(encap_error),
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, 0);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_RESPONSE_CODE);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    assert_false(spdm_context->encap_context.response_not_ready);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT)
/**
 * Test 10: In the basic mutual authentication flow, the Requester delivers the encapsulated
 * CHALLENGE_AUTH response, whose signature verifies. The Responder must then terminate the
 * encapsulated flow.
 * Expected behavior: the Integrator's handler is called once, with last_request_code set to
 * CHALLENGE and encap_response_status set to LIBSPDM_STATUS_SUCCESS, to be told that the Requester
 * is authenticated. The request that the handler produces and the error that it returns are
 * ignored: ENCAPSULATED_RESPONSE_ACK.Param2 is cleared and the flow is torn down. The certificate
 * chain that the flow recorded is kept.
 **/
static void rsp_encapsulated_response_ack_case10(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_challenge_auth_response_t *challenge_auth;
    uint8_t temp_buf[LIBSPDM_SENDER_BUFFER_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t *ptr;
    size_t sig_size;
    size_t challenge_auth_size;
    size_t deliver_size;
    size_t response_size;
    void *data;
    size_t data_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8A;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;

    /* Basic mutual authentication occurs outside of a session. */
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.request_id = 0xFF;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->encap_context.last_encap_request_header.request_response_code = SPDM_CHALLENGE;
    /* The flow recorded the Requester's certificate chain in slot 0. */
    spdm_context->encap_context.recorded_cert_chain_slot_mask = 1 << 0;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = m_libspdm_use_req_asym_algo;

    if (!libspdm_read_requester_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_req_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_reset_message_mut_c(spdm_context);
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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    /* DELIVER_ENCAPSULATED_RESPONSE carrying the encapsulated CHALLENGE_AUTH. */
    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = spdm_context->encap_context.request_id;
    deliver->header.param2 = 0;

    challenge_auth = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    sig_size = libspdm_get_asym_signature_size(m_libspdm_use_req_asym_algo);
    challenge_auth_size = sizeof(spdm_challenge_auth_response_t) +
                          libspdm_get_hash_size(m_libspdm_use_hash_algo) +
                          SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 + sig_size;
    challenge_auth->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    challenge_auth->header.request_response_code = SPDM_CHALLENGE_AUTH;
    challenge_auth->header.param1 = 0;
    challenge_auth->header.param2 = (1 << 0);

    ptr = (void *)(challenge_auth + 1);
    libspdm_hash_all(m_libspdm_use_hash_algo, data, data_size, ptr);
    ptr += libspdm_get_hash_size(m_libspdm_use_hash_algo);
    libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
    ptr += SPDM_NONCE_SIZE;
    libspdm_write_uint16(ptr, 0);
    ptr += sizeof(uint16_t);
    libspdm_requester_data_sign(
        spdm_context,
        challenge_auth->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_CHALLENGE_AUTH,
            m_libspdm_use_req_asym_algo, m_libspdm_use_req_pqc_asym_algo, m_libspdm_use_hash_algo,
            false, (uint8_t *)challenge_auth, challenge_auth_size - sig_size,
            ptr, &sig_size);

    deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) + challenge_auth_size;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size, temp_buf,
                                                            &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(m_handler_calls, 1);

    /* An SPDM 1.1 ENCAPSULATED_RESPONSE_ACK without a request is the bare message header. */
    assert_int_equal(response_size, sizeof(spdm_message_header_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    /* Param2 cleared: no further encapsulated request is issued. */
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(spdm_response->header.param1, 0);
    /* The flow is torn down. */
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NORMAL);

    /* Mutual authentication succeeded, so the certificate chain is kept. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, data_size);
#else
    assert_int_not_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_non_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    free(data);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT) */

/**
 * Test 11 (DELIVER_ENCAPSULATED_RESPONSE) delivering the KEY_UPDATE_ACK for an encapsulated
 * KEY_UPDATE with the UpdateKey operation.
 * Expected behavior: Responder issues KEY_UPDATE with the VerifyNewKey operation without
 * consulting the Integrator's handler.
 **/
static void rsp_encapsulated_response_ack_case11(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_key_update_response_t *key_update_ack;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    const spdm_key_update_request_t *verify_new_key;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_request_size;
    size_t response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    /* No handler case is defined for this case_id. If libspdm consults the Integrator's handler
     * then its default branch fails the test. */
    spdm_test_context->case_id = 0x8F;
    m_case_id = spdm_test_context->case_id;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = m_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = m_libspdm_use_aead_algo;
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

    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    session_info->encap_context.request_id = 0;

    /* The Responder's outstanding encapsulated request is KEY_UPDATE with UpdateKey. */
    session_info->encap_context.last_encap_request_header.spdm_version = SPDM_MESSAGE_VERSION_11;
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_KEY_UPDATE;
    session_info->encap_context.last_encap_request_header.param1 =
        SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY;
    session_info->encap_context.last_encap_request_header.param2 = 0x5A;

    spdm_request = (void *)temp_buf;
    libspdm_copy_mem(spdm_request, sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t1,
                     m_libspdm_m_deliver_encapsulated_response_request_t1_size);

    key_update_ack = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    key_update_ack->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    key_update_ack->header.request_response_code = SPDM_KEY_UPDATE_ACK;
    key_update_ack->header.param1 = SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY;
    key_update_ack->header.param2 = 0x5A;

    spdm_request_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                        sizeof(spdm_key_update_response_t);
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context, spdm_request_size,
                                                            spdm_request, &response_size,
                                                            response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* Connection version is 1.1, so the ACK header is a bare SPDM message header. */
    assert_int_equal(response_size,
                     sizeof(spdm_message_header_t) + sizeof(spdm_key_update_request_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT);
    /* A new encapsulated request is carried, so the Request ID advances from 0 to 1. */
    assert_int_equal(spdm_response->header.param1, 1);
    assert_int_equal(session_info->encap_context.request_id, 1);

    verify_new_key = (const void *)(response + sizeof(spdm_message_header_t));
    assert_int_equal(verify_new_key->header.request_response_code, SPDM_KEY_UPDATE);
    assert_int_equal(verify_new_key->header.param1, SPDM_KEY_UPDATE_OPERATIONS_VERIFY_NEW_KEY);

    /* The flow continues; it is not torn down. */
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_GENERAL);
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Test 13 (GET_ENCAPSULATED_REQUEST) in two secure sessions, with both flows open at once.
 * Expected behavior: an encapsulated flow in one session does not prevent a flow from being
 * started in another session, and each session tracks its own flow.
 * Skipped if LIBSPDM_MAX_SESSION_COUNT is less than 2, as the case opens two sessions.
 **/
static void rsp_encapsulated_request_case13(void **State)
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

    spdm_test_context = *State;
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
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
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
static void rsp_encapsulated_request_case14(void **State)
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

    spdm_test_context = *State;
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

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Test 12 (Request ID allocation) across a multi-request encapsulated flow.
 * Expected behavior: the first ENCAPSULATED_REQUEST uses Request ID 0. Each
 * ENCAPSULATED_RESPONSE_ACK that carries another encapsulated request increments it. The ACK that
 * terminates the flow reports 0.
 **/
static void rsp_encapsulated_response_ack_case12(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_request_response_t *encap_request_response;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_digest_response_t *digests;
    spdm_encapsulated_response_ack_response_t *ack;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t *digest;
    size_t deliver_size;
    size_t digests_size;
    size_t response_size;
    void *data;
    size_t data_size;
    uint8_t round;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x91;
    m_case_id = spdm_test_context->case_id;
    /* One GET_DIGESTS from GET_ENCAPSULATED_REQUEST, then two more from the ACKs. */
    m_get_digests_rounds = 3;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    libspdm_reset_message_b(spdm_context);

    /* GET_ENCAPSULATED_REQUEST starts the flow. The first request carries Request ID 0. */
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    encap_request_response = (void *)response;
    assert_int_equal(encap_request_response->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    assert_int_equal(encap_request_response->header.param1, 0);
    assert_int_equal(spdm_context->encap_context.request_id, 0);

    /* Two DELIVER_ENCAPSULATED_RESPONSE rounds, each answered with another encapsulated request.
     * The Request ID advances 0 -> 1 -> 2. */
    for (round = 1; round <= 2; round++) {
        digests_size = sizeof(spdm_digest_response_t) +
                       libspdm_get_hash_size(m_libspdm_use_hash_algo);
        deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) + digests_size;

        deliver = (void *)temp_buf;
        libspdm_copy_mem(deliver, sizeof(temp_buf),
                         &m_libspdm_m_deliver_encapsulated_response_request_t1,
                         m_libspdm_m_deliver_encapsulated_response_request_t1_size);
        /* The Requester echoes the Request ID of the request it is answering. */
        deliver->header.param1 = (uint8_t)(round - 1);

        digests = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
        digests->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        digests->header.request_response_code = SPDM_DIGESTS;
        digests->header.param1 = 0;
        digests->header.param2 = (0x01 << 0);
        digest = (void *)(digests + 1);
        libspdm_hash_all(m_libspdm_use_hash_algo, m_libspdm_local_certificate_chain,
                         sizeof(m_libspdm_local_certificate_chain), &digest[0]);

        response_size = sizeof(response);
        status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size,
                                                                temp_buf, &response_size,
                                                                response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        ack = (void *)response;
        assert_int_equal(ack->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
        assert_int_equal(ack->header.param2,
                         SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT);
        assert_int_equal(ack->header.param1, round);
        assert_int_equal(spdm_context->encap_context.request_id, round);
    }

    /* The handler now terminates the flow, so the ACK carries no request and reports 0. */
    deliver = (void *)temp_buf;
    deliver->header.param1 = 2;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size, temp_buf,
                                                            &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    ack = (void *)response;
    assert_int_equal(ack->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(ack->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(ack->header.param1, 0);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    free(data);
}

#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Test 13 (DELIVER_ENCAPSULATED_RESPONSE) in the optimized encapsulated flow, where
 * KEY_EXCHANGE_RSP set MutAuthRequested bit 2 and embedded GET_DIGESTS. The Responder never sent
 * an ENCAPSULATED_REQUEST, so it never provided a Request ID.
 * Expected behavior: DELIVER_ENCAPSULATED_RESPONSE.Param1 of 0 is accepted, the DIGESTS is
 * processed, and the flow ends by designating the Requester's certificate slot.
 **/
static void rsp_encapsulated_response_ack_case13(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_digest_response_t *digests;
    spdm_message_header_t *ack;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t *digest;
    size_t deliver_size;
    size_t response_size;
    uint32_t session_id;
    void *data;
    size_t data_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x92;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    /* This is the state init_encap_state leaves behind for bit 2. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    /* The slot the Responder designated when it set MutAuthRequested. */
    session_info->encap_context.mut_auth_req_slot_id = 3;
    session_info->encap_context.request_id = 0;
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_mut_b(spdm_context);

    deliver = (void *)temp_buf;
    libspdm_copy_mem(deliver, sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t1,
                     m_libspdm_m_deliver_encapsulated_response_request_t1_size);
    /* Request ID 0 is the only legal value, as none was ever handed out. */
    deliver->header.param1 = 0;

    digests = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    digests->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    digests->header.request_response_code = SPDM_DIGESTS;
    digests->header.param1 = 0;
    digests->header.param2 = (0x01 << 0);
    digest = (void *)(digests + 1);
    libspdm_hash_all(m_libspdm_use_hash_algo, m_libspdm_local_certificate_chain,
                     sizeof(m_libspdm_local_certificate_chain), &digest[0]);

    deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                   sizeof(spdm_digest_response_t) +
                   libspdm_get_hash_size(m_libspdm_use_hash_algo);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size,
                                                            temp_buf, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    ack = (void *)response;

    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    /* Session-based mutual authentication must end by designating the Requester's certificate
     * slot. The connection is SPDM 1.1, so the ACK header is a bare message header and the slot
     * byte immediately follows it. */
    assert_int_equal(ack->param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER);
    assert_int_equal(ack->param1, 0);
    assert_int_equal(response_size, sizeof(spdm_message_header_t) + 1);
    assert_int_equal(*((uint8_t *)response + sizeof(spdm_message_header_t)), 3);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    spdm_context->last_spdm_request_session_id_valid = false;
    free(data);
}

#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
/**
 * Test 14 (DELIVER_ENCAPSULATED_RESPONSE) where the Integrator designates a different certificate
 * slot than the one chosen at KEY_EXCHANGE time, via
 * libspdm_set_data(LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID).
 * Expected behavior: the final ENCAPSULATED_RESPONSE_ACK conveys the designated slot. The
 * connection is SPDM 1.2, so the slot byte follows the full 8-byte ACK header. Mutual
 * authentication has succeeded, so the session is not marked to be terminated.
 **/
static void rsp_encapsulated_response_ack_case14(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_digest_response_t *digests;
    spdm_encapsulated_response_ack_response_t *ack;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t *digest;
    size_t deliver_size;
    size_t response_size;
    uint32_t session_id;
    void *data;
    size_t data_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x93;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);

    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    /* The context is shared with earlier tests, so clear any pending termination. */
    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;
    /* KEY_EXCHANGE_RSP designated slot 3; the handler overrides it with slot 5. */
    session_info->encap_context.mut_auth_req_slot_id = 3;
    session_info->peer_used_cert_chain_slot_id = 3;
    session_info->encap_context.request_id = 0;
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_mut_b(spdm_context);

    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = 0;
    deliver->header.param2 = 0;

    digests = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    digests->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    digests->header.request_response_code = SPDM_DIGESTS;
    digests->header.param1 = 0;
    digests->header.param2 = (0x01 << 0);
    digest = (void *)(digests + 1);
    libspdm_hash_all(m_libspdm_use_hash_algo, m_libspdm_local_certificate_chain,
                     sizeof(m_libspdm_local_certificate_chain), &digest[0]);

    deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                   sizeof(spdm_digest_response_t) +
                   libspdm_get_hash_size(m_libspdm_use_hash_algo);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size, temp_buf,
                                                            &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    ack = (void *)response;
    assert_int_equal(ack->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(ack->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER);
    assert_int_equal(ack->header.param1, 0);
    /* SPDM 1.2, so the ACK header is the full structure and the slot byte follows it. */
    assert_int_equal(response_size, sizeof(spdm_encapsulated_response_ack_response_t) + 1);
    assert_int_equal(*((uint8_t *)response + sizeof(spdm_encapsulated_response_ack_response_t)), 5);
    assert_int_equal(session_info->encap_context.mut_auth_req_slot_id, 5);
    /* FINISH verification reads the peer slot, so the designation must reach it too. */
    assert_int_equal(session_info->peer_used_cert_chain_slot_id, 5);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);

    spdm_context->last_spdm_request_session_id_valid = false;
    free(data);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */

/**
 * Test 15 (DELIVER_ENCAPSULATED_RESPONSE) where the Integrator's handler emits an ERROR instead
 * of another encapsulated request.
 * Expected behavior: the Responder propagates that ERROR verbatim, rather than replacing it with
 * ERROR(Unspecified) from the request-legality check, and ends the flow.
 **/
static void rsp_encapsulated_response_ack_case15(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_digest_response_t *digests;
    const spdm_error_response_t *err;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t *digest;
    size_t deliver_size;
    size_t response_size;
    void *data;
    size_t data_size;
    uint8_t attempt;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;

    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    /* attempt 0: the handler sets the ERROR size. attempt 1: it does not, so libspdm must reject
     * the oversized copy rather than perform it. */
    for (attempt = 0; attempt <= 1; attempt++) {
        spdm_test_context->case_id = (attempt == 0) ? 0x95 : 0x96;
        m_case_id = spdm_test_context->case_id;

        set_standard_state(spdm_context);
        spdm_context->connection_info.capability.flags |=
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
        spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
        spdm_context->local_context.local_cert_chain_provision[0] = data;
        spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
        spdm_context->encap_context.request_id = 0;
        spdm_context->encap_context.last_encap_request_header.request_response_code =
            SPDM_GET_DIGESTS;
        libspdm_reset_message_b(spdm_context);

        deliver = (void *)temp_buf;
        libspdm_copy_mem(deliver, sizeof(temp_buf),
                         &m_libspdm_m_deliver_encapsulated_response_request_t1,
                         m_libspdm_m_deliver_encapsulated_response_request_t1_size);
        deliver->header.param1 = 0;

        digests = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
        digests->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        digests->header.request_response_code = SPDM_DIGESTS;
        digests->header.param1 = 0;
        digests->header.param2 = (0x01 << 0);
        digest = (void *)(digests + 1);
        libspdm_hash_all(m_libspdm_use_hash_algo, m_libspdm_local_certificate_chain,
                         sizeof(m_libspdm_local_certificate_chain), &digest[0]);

        deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                       sizeof(spdm_digest_response_t) +
                       libspdm_get_hash_size(m_libspdm_use_hash_algo);

        response_size = sizeof(response);
        status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size,
                                                                temp_buf, &response_size,
                                                                response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

        err = (const void *)response;
        assert_int_equal(response_size, sizeof(spdm_error_response_t));
        assert_int_equal(err->header.request_response_code, SPDM_ERROR);
        if (attempt == 0) {
            /* The Integrator's own error code reaches the Requester. */
            assert_int_equal(err->header.param1, SPDM_ERROR_CODE_INVALID_POLICY);
        } else {
            /* The malformed size is rejected. */
            assert_int_equal(err->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
        }
        /* Either ERROR ends the flow. */
        assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    }

    free(data);
}

#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && (LIBSPDM_RESPOND_IF_READY_SUPPORT)
/**
 * Test 16: after the Requester delivers an encapsulated ERROR(ResponseNotReady), the Responder
 * terminates the flow but must be able to resume it on the next GET_ENCAPSULATED_REQUEST and
 * reissue the outstanding request with RESPOND_IF_READY. When the Requester then delivers the
 * deferred response, it must be handled as the response to the outstanding request.
 * Expected behavior: the flow resumes with its original flow type, RESPOND_IF_READY carries the
 * RequestCode and Token the Requester supplied, and the Integrator's handler is not consulted.
 * m_case_id is deliberately a value the handler does not recognize, so consulting it trips the
 * handler's default assert. The deferred DIGESTS is then dispatched to the GET_DIGESTS processing,
 * the handler is told that GET_DIGESTS has been answered, and the flow continues with the handler's
 * next request under the next Request ID.
 **/
static void rsp_encapsulated_response_ack_case16(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_request_response_t *encap_request_response;
    const spdm_response_if_ready_request_t *respond_if_ready;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_digest_response_t *digests;
    const spdm_message_header_t *ack;
    const spdm_get_certificate_request_t *get_certificate;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    size_t deliver_size;
    size_t hash_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x97;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.peer_provisioned_slot_mask = 0;
    libspdm_reset_message_mut_b(spdm_context);

    /* The state that an encapsulated ResponseNotReady leaves behind: the flow is terminated but
     * the GET_DIGESTS it interrupted is still outstanding. */
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.response_not_ready = true;
    spdm_context->encap_context.response_not_ready_flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->encap_context.response_not_ready_data.request_code = SPDM_GET_DIGESTS;
    spdm_context->encap_context.response_not_ready_data.token = 0x5A;
    spdm_context->encap_context.response_not_ready_data.rd_exponent = 1;
    spdm_context->encap_context.response_not_ready_data.rd_tm = 1;
    spdm_context->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
    spdm_context->encap_context.has_last_encap_request = true;
    spdm_context->encap_context.request_id = 3;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    encap_request_response = (void *)response;
    assert_int_equal(encap_request_response->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_response_if_ready_request_t));

    respond_if_ready = (const void *)(encap_request_response + 1);
    assert_int_equal(respond_if_ready->header.request_response_code, SPDM_RESPOND_IF_READY);
    /* Populated from the ERROR the Requester delivered. */
    assert_int_equal(respond_if_ready->header.param1, SPDM_GET_DIGESTS);
    assert_int_equal(respond_if_ready->header.param2, 0x5A);

    /* The Request ID is unchanged, since the outstanding request is being reissued. */
    assert_int_equal(encap_request_response->header.param1, 3);

    /* The flow resumed with the type it had before, and the outstanding request is preserved so
     * the eventual response is dispatched to it. */
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
    assert_int_equal(spdm_context->encap_context.last_encap_request_header.request_response_code,
                     SPDM_GET_DIGESTS);
    /* The ResponseNotReady has been consumed. */
    assert_false(spdm_context->encap_context.response_not_ready);
    assert_int_equal(m_handler_calls, 0);

    /* The Requester now delivers the DIGESTS that it deferred. It answers the reissued request, so
     * it carries the same Request ID, and it must be dispatched to the GET_DIGESTS that asked for
     * it rather than to the RESPOND_IF_READY that most recently went out. From here on the handler
     * is consulted, so switch to a case it recognizes. */
    spdm_test_context->case_id = 0xA2;
    m_case_id = spdm_test_context->case_id;

    hash_size = libspdm_get_hash_size(m_libspdm_use_hash_algo);
    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = 3;
    deliver->header.param2 = 0;
    digests = (void *)(deliver + 1);
    digests->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    digests->header.request_response_code = SPDM_DIGESTS;
    digests->header.param1 = 0;
    digests->header.param2 = 0x01;
    libspdm_set_mem(digests + 1, hash_size, (uint8_t)0xA5);
    deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                   sizeof(spdm_digest_response_t) + hash_size;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size, deliver,
                                                            &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* The DIGESTS was processed as the response to GET_DIGESTS ... */
    assert_int_equal(spdm_context->connection_info.peer_provisioned_slot_mask, 0x01);
    /* ... and the handler was told so, whereupon it issued GET_CERTIFICATE. */
    assert_int_equal(m_handler_calls, 1);

    ack = (const void *)response;
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    /* The Request ID continues from the one that the reissued request carried. */
    assert_int_equal(ack->param1, 4);
    assert_int_equal(ack->param2, SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT);
    assert_int_equal(response_size,
                     sizeof(spdm_message_header_t) + sizeof(spdm_get_certificate_request_t));
    get_certificate = (const void *)(ack + 1);
    assert_int_equal(get_certificate->header.request_response_code, SPDM_GET_CERTIFICATE);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
    assert_int_equal(spdm_context->encap_context.last_encap_request_header.request_response_code,
                     SPDM_GET_CERTIFICATE);
    assert_int_equal(spdm_context->encap_context.request_id, 4);
}
#endif /* (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && (LIBSPDM_RESPOND_IF_READY_SUPPORT) */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
/**
 * Test 15: LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID is only meaningful while session-based mutual
 * authentication is in progress.
 * Expected behavior: a session that is running some other encapsulated flow, or none at all, is
 * rejected with LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 **/
static void rsp_encapsulated_request_case15(void **State)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    libspdm_data_parameter_t parameter;
    uint32_t session_id;
    uint8_t slot_id;

    spdm_test_context = *State;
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
 **/
static void rsp_encapsulated_request_case16(void **State)
{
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

    spdm_test_context = *State;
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
}

/**
 * Test 17 (GET_ENCAPSULATED_REQUEST) the Responder itself asked for the flow in CHALLENGE_AUTH, so
 * it cannot then report that no request is pending. Only a general flow may be declined
 * with NoPendingRequests.
 * Expected behavior: Responder generates ERROR(Unspecified) and tears the flow down.
 **/
static void rsp_encapsulated_request_case17(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    spdm_error_response_t *spdm_response_requester;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *State;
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

/* Deliver an encapsulated ERROR for an outstanding request of the given code, so that the
 * response-processing dispatch arm for that code is exercised. */
static void deliver_encap_error(libspdm_context_t *spdm_context, uint8_t last_request_code,
                                uint8_t error_code, size_t encap_size,
                                uint8_t *response, size_t *response_size)
{
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_error_response_t *encap_error;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_return_t status;

    /* This flow occurs outside of a session, and an earlier test in this group leaves a session
     * behind. */
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->encap_context.request_id = 0xFF;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->encap_context.last_encap_request_header.request_response_code = last_request_code;
    spdm_context->encap_context.has_last_encap_request = true;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_register_encap_flow_handler(spdm_context, encap_flow_handler);

    spdm_request = (void *)temp_buf;
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    spdm_request->header.param1 = 0xFF;
    spdm_request->header.param2 = 0;
    encap_error = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    encap_error->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    encap_error->header.request_response_code = SPDM_ERROR;
    encap_error->header.param1 = error_code;
    encap_error->header.param2 = 0;

    m_observed_error_code = 0;
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(spdm_deliver_encapsulated_response_request_t) + encap_size,
        spdm_request, response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
}

#if LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT
/**
 * Test 18 (DELIVER_ENCAPSULATED_RESPONSE) the Requester declines an encapsulated
 * GET_ENDPOINT_INFO with an ERROR, so the response is routed to the endpoint information
 * processing function.
 * Expected behavior: the handler learns the ErrorCode and the flow is torn down.
 **/
static void rsp_encapsulated_response_ack_case18(void **State)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA0;
    m_case_id = spdm_test_context->case_id;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    /* No payload buffer is provided, as the Requester declines with an ERROR and the endpoint
     * information is never delivered. */
    spdm_context->encap_context.payload_buffer = NULL;
    spdm_context->encap_context.payload_buffer_max_size = 0;
    spdm_context->encap_context.payload_buffer_size = 0;

    response_size = sizeof(response);
    deliver_encap_error(spdm_context, SPDM_GET_ENDPOINT_INFO,
                        SPDM_ERROR_CODE_UNSUPPORTED_REQUEST, sizeof(spdm_error_response_t),
                        response, &response_size);

    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}
#endif /* LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
/**
 * Test 19 (DELIVER_ENCAPSULATED_RESPONSE) the Requester declines an encapsulated SEND_EVENT with
 * an ERROR, so the response is routed to the event acknowledgement processing function.
 * Expected behavior: the handler learns the ErrorCode and the flow is torn down.
 **/
static void rsp_encapsulated_response_ack_case19(void **State)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA1;
    m_case_id = spdm_test_context->case_id;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;

    response_size = sizeof(response);
    deliver_encap_error(spdm_context, SPDM_SEND_EVENT,
                        SPDM_ERROR_CODE_UNSUPPORTED_REQUEST, sizeof(spdm_error_response_t),
                        response, &response_size);

    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */

/**
 * Test 22 (DELIVER_ENCAPSULATED_RESPONSE) the Integrator's handler fails.
 * Expected behavior: Responder returns ERROR(Unspecified) and tears the flow down.
 **/
static void rsp_encapsulated_response_ack_case22(void **State)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9E;
    m_case_id = spdm_test_context->case_id;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;

    /* A last request code of zero means no encapsulated response is processed, so the handler is
     * consulted directly. */
    response_size = sizeof(response);
    deliver_encap_error(spdm_context, 0, 0, sizeof(spdm_error_response_t),
                        response, &response_size);

    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}

/**
 * Test 23 (DELIVER_ENCAPSULATED_RESPONSE) the Integrator's handler produces a request that is not
 * legal for the flow in progress.
 * Expected behavior: Responder does not send it and returns ERROR(Unspecified).
 **/
static void rsp_encapsulated_response_ack_case23(void **State)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9B;
    m_case_id = spdm_test_context->case_id;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
    /* KEY_UPDATE is only legal within a session, and this flow is outside of one. */
    m_legality_request_code = SPDM_KEY_UPDATE;

    response_size = sizeof(response);
    deliver_encap_error(spdm_context, 0, 0, sizeof(spdm_error_response_t),
                        response, &response_size);

    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
}

/**
 * Test 25 (DELIVER_ENCAPSULATED_RESPONSE) the Request ID is at its maximum value and the flow
 * continues with another encapsulated request.
 * Expected behavior: the Request ID wraps to 1 rather than to 0, since Param1 of 0 is reserved for
 * an ENCAPSULATED_RESPONSE_ACK that carries no request.
 **/
static void rsp_encapsulated_response_ack_case25(void **State)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9B;
    m_case_id = spdm_test_context->case_id;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    /* GET_DIGESTS is legal in this flow, so the request is carried in the acknowledgement. */
    m_legality_request_code = SPDM_GET_DIGESTS;

    /* The helper delivers with Param1 of 0xFF, which is also the outstanding Request ID. */
    response_size = sizeof(response);
    deliver_encap_error(spdm_context, 0, 0, sizeof(spdm_error_response_t),
                        response, &response_size);

    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_response_ack_response_t) +
                     sizeof(spdm_message_header_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT);
    assert_int_equal(spdm_response->header.param1, 1);
    assert_int_equal(spdm_context->encap_context.request_id, 1);
}

/**
 * Test 18 (GET_ENCAPSULATED_REQUEST) the Integrator's handler produces no request but does not
 * terminate the flow, so the Responder has nothing to encapsulate.
 * Expected behavior: the flow is torn down and ENCAPSULATED_REQUEST carries no request.
 **/
static void rsp_encapsulated_request_case18(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_encapsulated_request_response_t *spdm_response;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *State;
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
static void rsp_encapsulated_request_case19(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *State;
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
static void rsp_encapsulated_request_case20(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_test_context = *State;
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
static void rsp_encapsulated_request_case21(void **State)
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

    spdm_test_context = *State;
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
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = m_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = m_libspdm_use_aead_algo;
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
static void rsp_encapsulated_request_case27(void **State)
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

    spdm_test_context = *State;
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
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = m_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = m_libspdm_use_aead_algo;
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
static void rsp_encapsulated_request_case28(void **State)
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

    spdm_test_context = *State;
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
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = m_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = m_libspdm_use_aead_algo;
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

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/* Deliver the portion of the Requester's certificate chain that starts at offset, in either the
 * regular or the SPDM 1.4 large certificate chain form of CERTIFICATE, and have the Responder
 * process it. */
static libspdm_return_t deliver_certificate_portion(
    libspdm_context_t *spdm_context, uint8_t spdm_version, uint8_t request_id,
    bool use_large_cert_chain, const uint8_t *cert_chain, size_t cert_chain_size,
    size_t offset, size_t portion_length, size_t *response_size, void *response)
{
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_deliver_encapsulated_response_request_t *deliver;
    size_t header_size;
    size_t deliver_size;

    deliver = (void *)temp_buf;
    deliver->header.spdm_version = spdm_version;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = request_id;
    deliver->header.param2 = 0;

    if (use_large_cert_chain) {
        spdm_certificate_large_response_t *certificate = (void *)(deliver + 1);

        certificate->header.spdm_version = spdm_version;
        certificate->header.request_response_code = SPDM_CERTIFICATE;
        certificate->header.param1 = SPDM_CERTIFICATE_RESPONSE_LARGE_CERT_CHAIN;
        certificate->header.param2 = 0;
        certificate->portion_length = 0;
        certificate->remainder_length = 0;
        certificate->large_portion_length = (uint32_t)portion_length;
        certificate->large_remainder_length = (uint32_t)(cert_chain_size - offset - portion_length);
        header_size = sizeof(spdm_certificate_large_response_t);
    } else {
        spdm_certificate_response_t *certificate = (void *)(deliver + 1);

        certificate->header.spdm_version = spdm_version;
        certificate->header.request_response_code = SPDM_CERTIFICATE;
        certificate->header.param1 = 0;
        certificate->header.param2 = 0;
        certificate->portion_length = (uint16_t)portion_length;
        certificate->remainder_length = (uint16_t)(cert_chain_size - offset - portion_length);
        header_size = sizeof(spdm_certificate_response_t);
    }

    deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) + header_size;
    libspdm_copy_mem(temp_buf + deliver_size, sizeof(temp_buf) - deliver_size,
                     cert_chain + offset, portion_length);
    deliver_size += portion_length;

    return libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size, deliver,
                                                          response_size, response);
}

/* Provision the root certificate of the Requester's certificate chain, which the Responder must
 * trust in order to accept the chain, and return the chain itself. */
static bool provision_requester_root_cert(libspdm_context_t *spdm_context, void **cert_chain,
                                          size_t *cert_chain_size)
{
    void *hash;
    size_t hash_size;
    const uint8_t *root_cert;
    size_t root_cert_size;

    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, cert_chain,
                                                         cert_chain_size, &hash, &hash_size)) {
        assert_true(false);
        return false;
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t *)*cert_chain + sizeof(spdm_cert_chain_t) + hash_size,
            *cert_chain_size - sizeof(spdm_cert_chain_t) - hash_size, 0,
            &root_cert, &root_cert_size)) {
        return false;
    }
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;

    return true;
}

/* Have the Requester ask for the first encapsulated request, which the handler makes a
 * GET_CERTIFICATE for slot 0, and then return its certificate chain in as many portions as it
 * takes. The response to the last portion is left in response. */
static void deliver_requester_cert_chain(libspdm_context_t *spdm_context, const void *cert_chain,
                                         size_t cert_chain_size, size_t *response_size,
                                         void *response)
{
    libspdm_return_t status;
    const spdm_encapsulated_request_response_t *encap_request_response;
    const spdm_message_header_t *ack;
    size_t buffer_size;
    size_t offset;
    size_t portion_length;
    uint8_t request_id;

    buffer_size = *response_size;
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    encap_request_response = response;
    assert_int_equal(encap_request_response->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    request_id = encap_request_response->header.param1;

    offset = 0;
    while (offset < cert_chain_size) {
        portion_length = LIBSPDM_MIN(LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN, cert_chain_size - offset);
        *response_size = buffer_size;
        status = deliver_certificate_portion(spdm_context, SPDM_MESSAGE_VERSION_11, request_id,
                                             false, cert_chain, cert_chain_size, offset,
                                             portion_length, response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        offset += portion_length;
        if (offset < cert_chain_size) {
            ack = response;
            assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
            request_id = ack->param1;
        }
    }
}

/**
 * Test 31 (DELIVER_ENCAPSULATED_RESPONSE) the Requester's certificate chain does not fit in one
 * CERTIFICATE response, so it is delivered in several portions.
 * Expected behavior: the Integrator's handler starts the retrieval with GET_CERTIFICATE. After
 * each portion that leaves a remainder, ENCAPSULATED_RESPONSE_ACK carries the next GET_CERTIFICATE
 * with its offset advanced past what has been received, and the handler is not consulted. Once the
 * last portion arrives the handler is told that GET_CERTIFICATE has been answered, and the whole
 * chain is in the Integrator's buffer.
 **/
static void rsp_encapsulated_response_ack_case31(void **State)
{
    libspdm_return_t status;
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_encapsulated_request_response_t *encap_request_response;
    const spdm_message_header_t *ack;
    const spdm_get_certificate_request_t *get_certificate;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    size_t offset;
    size_t portion_length;
    size_t payload_size;
    uint8_t request_id;
    uint16_t expected_length;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    /* The chain must not fit in one CERTIFICATE response of the size this test delivers. */
    assert_true(cert_chain_size > LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    /* The context is shared with earlier tests, so clear whatever slot 0 holds. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    /* The Requester starts a flow, and the handler asks for its certificate chain. */
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       m_libspdm_encapsulated_request_t1_size,
                                                       &m_libspdm_encapsulated_request_t1,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_handler_calls, 1);
    encap_request_response = (const void *)response;
    assert_int_equal(encap_request_response->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_get_certificate_request_t));
    request_id = encap_request_response->header.param1;
    get_certificate = (const void *)(encap_request_response + 1);
    assert_int_equal(get_certificate->header.request_response_code, SPDM_GET_CERTIFICATE);
    assert_int_equal(get_certificate->header.param1, 0);
    assert_int_equal(get_certificate->offset, 0);
    /* As much of the chain as one DELIVER_ENCAPSULATED_RESPONSE can carry. */
    expected_length = (uint16_t)(spdm_context->local_context.capability.max_spdm_msg_size -
                                 sizeof(spdm_deliver_encapsulated_response_request_t) -
                                 sizeof(spdm_certificate_response_t));
    assert_int_equal(get_certificate->length, expected_length);

    /* The Requester returns the chain in portions smaller than what was asked for, as it may. */
    offset = 0;
    while (offset < cert_chain_size) {
        portion_length = LIBSPDM_MIN(LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN, cert_chain_size - offset);

        response_size = sizeof(response);
        status = deliver_certificate_portion(spdm_context, SPDM_MESSAGE_VERSION_11, request_id,
                                             false, cert_chain, cert_chain_size,
                                             offset, portion_length, &response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        offset += portion_length;

        ack = (const void *)response;
        assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
        if (offset < cert_chain_size) {
            /* More of the chain remains, so libspdm requests it itself. */
            assert_int_equal(m_handler_calls, 1);
            request_id++;
            assert_int_equal(ack->param1, request_id);
            assert_int_equal(ack->param2,
                             SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT);
            assert_int_equal(response_size,
                             sizeof(spdm_message_header_t) +
                             sizeof(spdm_get_certificate_request_t));
            get_certificate = (const void *)(ack + 1);
            assert_int_equal(get_certificate->header.request_response_code, SPDM_GET_CERTIFICATE);
            assert_int_equal(get_certificate->header.param1, 0);
            assert_int_equal(get_certificate->offset, offset);
            assert_int_equal(get_certificate->length, expected_length);
            assert_int_equal(spdm_context->encap_context.flow_type,
                             LIBSPDM_ENCAP_FLOW_GENERAL);
        } else {
            /* The whole chain has arrived, so the handler is consulted, and it ends the flow. */
            assert_int_equal(m_handler_calls, 2);
            assert_int_equal(ack->param1, 0);
            assert_int_equal(ack->param2,
                             SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
            assert_int_equal(response_size, sizeof(spdm_message_header_t));
            assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
        }
    }

    /* The Integrator's buffer holds the whole chain. */
    status = libspdm_get_encap_payload_size(spdm_context, NULL, &payload_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(payload_size, cert_chain_size);
    assert_memory_equal(m_libspdm_local_certificate_chain, cert_chain, cert_chain_size);

    /* libspdm recorded the chain in slot 0, and the flow ended normally, so the chain is kept. */
    assert_int_equal(spdm_context->encap_context.recorded_cert_chain_slot_mask, 1 << 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size,
                     cert_chain_size);
#else
    assert_int_not_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size,
                         0);
    assert_non_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
}

/**
 * Test 32 (DELIVER_ENCAPSULATED_RESPONSE) the same retrieval over SPDM 1.4 from a Requester that
 * supports large responses, so that the large certificate chain form of GET_CERTIFICATE and
 * CERTIFICATE is used.
 * Expected behavior: every GET_CERTIFICATE, including those that libspdm issues itself, is in the
 * large form with its offset and length in the 32-bit fields, each CERTIFICATE portion is accepted
 * in the large form, and the whole chain is in the Integrator's buffer once the last portion
 * arrives.
 **/
static void rsp_encapsulated_response_ack_case32(void **State)
{
    libspdm_return_t status;
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_get_encapsulated_request_request_t get_encapsulated_request;
    const spdm_encapsulated_request_response_t *encap_request_response;
    const spdm_encapsulated_response_ack_response_t *ack;
    const spdm_get_certificate_large_request_t *get_certificate;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    size_t offset;
    size_t portion_length;
    size_t payload_size;
    uint8_t request_id;
    uint32_t expected_length;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA4;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;
    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->connection_info.peer_cert_info[0] = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    /* The chain must not fit in one CERTIFICATE response of the size this test delivers. */
    assert_true(cert_chain_size > LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    get_encapsulated_request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    get_encapsulated_request.header.request_response_code = SPDM_GET_ENCAPSULATED_REQUEST;
    get_encapsulated_request.header.param1 = 0;
    get_encapsulated_request.header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_request(spdm_context,
                                                       sizeof(get_encapsulated_request),
                                                       &get_encapsulated_request,
                                                       &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_handler_calls, 1);
    encap_request_response = (const void *)response;
    assert_int_equal(encap_request_response->header.request_response_code,
                     SPDM_ENCAPSULATED_REQUEST);
    assert_int_equal(response_size,
                     sizeof(spdm_encapsulated_request_response_t) +
                     sizeof(spdm_get_certificate_large_request_t));
    request_id = encap_request_response->header.param1;
    get_certificate = (const void *)(encap_request_response + 1);
    assert_int_equal(get_certificate->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(get_certificate->header.request_response_code, SPDM_GET_CERTIFICATE);
    assert_int_equal(get_certificate->header.param1, SPDM_GET_CERTIFICATE_REQUEST_LARGE_CERT_CHAIN);
    /* The 16-bit fields are unused in the large form. */
    assert_int_equal(get_certificate->offset, 0);
    assert_int_equal(get_certificate->length, 0);
    assert_int_equal(get_certificate->large_offset, 0);
    expected_length = spdm_context->local_context.capability.max_spdm_msg_size -
                      sizeof(spdm_deliver_encapsulated_response_request_t) -
                      sizeof(spdm_certificate_large_response_t);
    assert_int_equal(get_certificate->large_length, expected_length);

    offset = 0;
    while (offset < cert_chain_size) {
        portion_length = LIBSPDM_MIN(LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN, cert_chain_size - offset);

        response_size = sizeof(response);
        status = deliver_certificate_portion(spdm_context, SPDM_MESSAGE_VERSION_14, request_id,
                                             true, cert_chain, cert_chain_size,
                                             offset, portion_length, &response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        offset += portion_length;

        ack = (const void *)response;
        assert_int_equal(ack->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
        assert_int_equal(ack->ack_request_id, request_id);
        if (offset < cert_chain_size) {
            assert_int_equal(m_handler_calls, 1);
            request_id++;
            assert_int_equal(ack->header.param1, request_id);
            assert_int_equal(ack->header.param2,
                             SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT);
            assert_int_equal(response_size,
                             sizeof(spdm_encapsulated_response_ack_response_t) +
                             sizeof(spdm_get_certificate_large_request_t));
            get_certificate = (const void *)(ack + 1);
            assert_int_equal(get_certificate->header.request_response_code, SPDM_GET_CERTIFICATE);
            assert_int_equal(get_certificate->header.param1,
                             SPDM_GET_CERTIFICATE_REQUEST_LARGE_CERT_CHAIN);
            assert_int_equal(get_certificate->offset, 0);
            assert_int_equal(get_certificate->length, 0);
            assert_int_equal(get_certificate->large_offset, offset);
            assert_int_equal(get_certificate->large_length, expected_length);
            assert_int_equal(spdm_context->encap_context.flow_type,
                             LIBSPDM_ENCAP_FLOW_GENERAL);
        } else {
            assert_int_equal(m_handler_calls, 2);
            assert_int_equal(ack->header.param1, 0);
            assert_int_equal(ack->header.param2,
                             SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
            assert_int_equal(response_size, sizeof(spdm_encapsulated_response_ack_response_t));
            assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
        }
    }

    status = libspdm_get_encap_payload_size(spdm_context, NULL, &payload_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(payload_size, cert_chain_size);
    assert_memory_equal(m_libspdm_local_certificate_chain, cert_chain, cert_chain_size);

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

/**
 * Test 49 (DELIVER_ENCAPSULATED_RESPONSE) a general flow records the Requester's certificate chain
 * in slot 0 and ends. A basic mutual authentication flow then starts, and the Requester answers
 * its encapsulated GET_DIGESTS with ERROR(Unspecified).
 * Expected behavior: mutual authentication has failed, so libspdm discards the certificate chains
 * that the basic flow recorded. That is none of them, so the chain in slot 0 is kept.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case49(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);

    /* The context is shared with earlier tests, so clear whatever slot 0 holds. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    /* A general flow records the chain in slot 0 and ends normally. */
    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(spdm_context->encap_context.recorded_cert_chain_slot_mask, 1 << 0);

    /* CHALLENGE_AUTH starts a basic flow, and the Requester declines its GET_DIGESTS. */
    libspdm_start_encap_flow(&spdm_context->encap_context, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
    m_case_id = 0xC0;
    response_size = sizeof(response);
    deliver_encap_error(spdm_context, SPDM_GET_DIGESTS, SPDM_ERROR_CODE_UNSPECIFIED,
                        sizeof(spdm_error_response_t), response, &response_size);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The chain that the general flow recorded is kept. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size,
                     cert_chain_size);
#else
    assert_int_not_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_non_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 39 (DELIVER_ENCAPSULATED_RESPONSE) the Requester's certificate chain is valid, but root
 * certificates are provisioned and none of them anchors it.
 * Expected behavior: an untrusted root is a warning rather than an error, so libspdm records the
 * chain and tells the Integrator's handler, with encap_response_status set to
 * LIBSPDM_STATUS_VERIF_NO_AUTHORITY. The handler then decides whether to accept the chain.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case39(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_message_header_t *ack;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    /* A provisioned root certificate that does not anchor the Requester's chain. libspdm stops
     * once its hash does not match the chain's RootHash, so it need not be a valid certificate. */
    static const uint8_t untrusted_root[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    spdm_context->local_context.peer_root_cert_provision_size[0] = sizeof(untrusted_root);
    spdm_context->local_context.peer_root_cert_provision[0] = untrusted_root;

    /* The context is shared with earlier tests, so clear whatever slot 0 holds. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    /* The handler was told, and then ended the flow. */
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_VERIF_NO_AUTHORITY);
    assert_int_equal(m_observed_error_code, 0);
    ack = (const void *)response;
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size,
                     cert_chain_size);
#else
    assert_int_not_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size,
                         0);
    assert_non_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * Test 40 (DELIVER_ENCAPSULATED_RESPONSE) the Requester's certificate chain fails verification, as
 * its RootHash does not match its root certificate.
 * Expected behavior: libspdm responds with ERROR(InvalidResponseCode) and terminates the flow
 * without recording the chain. The Integrator's handler is told why, with encap_response_status
 * set to LIBSPDM_STATUS_VERIF_FAIL.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case40(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    ((uint8_t *)cert_chain)[sizeof(spdm_cert_chain_t)] ^= 0xFF;

    /* The context is shared with earlier tests, so clear whatever slot 0 holds. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_INVALID_RESPONSE_CODE);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_VERIF_FAIL);
    assert_int_equal(m_observed_error_code, 0);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * Test 48 (DELIVER_ENCAPSULATED_RESPONSE) the Requester's certificate chain is valid, but no root
 * certificate is provisioned, so nothing anchors it.
 * Expected behavior: an unanchored chain is a warning rather than an error, so libspdm records the
 * chain and tells the Integrator's handler, with encap_response_status set to
 * LIBSPDM_STATUS_VERIF_NO_AUTHORITY. The handler then decides whether to accept the chain.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case48(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_message_header_t *ack;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    /* Withdraw the root certificate, so that nothing anchors the chain. */
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;

    /* The context is shared with earlier tests, so clear whatever slot 0 holds. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    /* The handler was told, and then ended the flow. */
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_VERIF_NO_AUTHORITY);
    assert_int_equal(m_observed_error_code, 0);
    ack = (const void *)response;
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size,
                     cert_chain_size);
#else
    assert_int_not_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size,
                         0);
    assert_non_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    free(cert_chain);
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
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
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */

/**
 * Test 41 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication the Integrator
 * retrieves the Requester's certificate chain, and its handler then returns an error.
 * Expected behavior: libspdm ends the flow with ERROR(Unspecified). Mutual authentication has
 * failed, so libspdm discards the certificate chain that the flow recorded and marks the session to
 * be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case41(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC2;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);

    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The chain was discarded, so no later session can verify a signature against it. */
    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    /* The session ends once libspdm_build_response has encoded the ERROR with its keys. */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);
    assert_non_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));

    end_session_mut_auth(spdm_context, session_id);
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 56 (DELIVER_ENCAPSULATED_RESPONSE) in the basic mutual authentication flow the Integrator
 * retrieves the Requester's certificate chain, and its handler then ends the flow without issuing
 * CHALLENGE.
 * Expected behavior: the Requester has not been authenticated, so the flow fails. libspdm responds
 * with ERROR(Unspecified) and discards the certificate chain that the flow recorded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case56(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC6;
    m_case_id = spdm_test_context->case_id;
    m_illegal_request_after_cert_chain = false;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    libspdm_start_encap_flow(&spdm_context->encap_context, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The chain was discarded, so no later CHALLENGE_AUTH or FINISH can be verified against it. */
    assert_int_equal(spdm_context->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 42 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication the Integrator
 * retrieves the Requester's certificate chain and then asks for its digests, and the Requester
 * answers with a DIGESTS response that cannot be processed, as it reports no provisioned slots.
 * Expected behavior: libspdm responds with ERROR(InvalidResponseCode) and ends the flow. Mutual
 * authentication has failed, so libspdm discards the certificate chain that the flow had already
 * recorded and marks the session to be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case42(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_message_header_t *ack;
    const spdm_error_response_t *error;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_digest_response_t *digests;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC4;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);

    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    /* The chain is retrieved and recorded, and the handler then asks for the digests. */
    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);
    ack = (const void *)response;
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(ack->param2, SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT);
    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 1 << 0);

    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = ack->param1;
    deliver->header.param2 = 0;
    digests = (void *)(deliver + 1);
    digests->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    digests->header.request_response_code = SPDM_DIGESTS;
    digests->header.param1 = 0;
    digests->header.param2 = 0;

    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(*deliver) + sizeof(*digests), deliver, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_INVALID_RESPONSE_CODE);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The chain that the flow recorded was discarded, and the session ends. */
    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    end_session_mut_auth(spdm_context, session_id);
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 57 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication the Integrator
 * retrieves the Requester's certificate chain, and its handler then produces an encapsulated
 * KEY_UPDATE, which is not legal in that flow.
 * Expected behavior: libspdm ends the flow with ERROR(Unspecified). Mutual authentication has
 * failed, so libspdm discards the certificate chain that the flow recorded and marks the session to
 * be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case57(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC6;
    m_case_id = spdm_test_context->case_id;
    m_illegal_request_after_cert_chain = true;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);

    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    m_illegal_request_after_cert_chain = false;
    end_session_mut_auth(spdm_context, session_id);
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 58 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication the Integrator
 * retrieves the Requester's certificate chain and then asks for its digests, and the Requester
 * answers with an encapsulated ERROR whose ErrorCode is the reserved value 0x00.
 * Expected behavior: libspdm responds with ERROR(InvalidResponseCode) and ends the flow. Mutual
 * authentication has failed, so libspdm discards the certificate chain that the flow recorded and
 * marks the session to be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case58(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_message_header_t *ack;
    const spdm_error_response_t *error;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_error_response_t *encap_error;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC4;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);

    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    /* The chain is retrieved and recorded, and the handler then asks for the digests. */
    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);
    ack = (const void *)response;
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 1 << 0);

    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = ack->param1;
    deliver->header.param2 = 0;
    encap_error = (void *)(deliver + 1);
    encap_error->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    encap_error->header.request_response_code = SPDM_ERROR;
    encap_error->header.param1 = 0;
    encap_error->header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(*deliver) + sizeof(*encap_error), deliver, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_INVALID_RESPONSE_CODE);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    end_session_mut_auth(spdm_context, session_id);
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 26 (GET_ENCAPSULATED_REQUEST) in session-based mutual authentication the Integrator's
 * handler returns an error when asked for the first encapsulated request.
 * Expected behavior: libspdm ends the flow with ERROR(Unspecified). Mutual authentication has
 * failed, so libspdm marks the session to be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_request_case26(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *State;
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
}

/**
 * Test 43 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication the Integrator
 * retrieves the Requester's certificate chain and rejects it with ERROR(InvalidPolicy).
 * Expected behavior: libspdm sends that ERROR and ends the flow. Mutual authentication has failed,
 * so libspdm discards the certificate chain that the flow recorded and marks the session to be
 * terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case43(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC1;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);

    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    /* The Integrator's ERROR is what the Requester receives, and it ends the flow. */
    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_INVALID_POLICY);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The chain was discarded, so no later session can verify a signature against it. */
    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    /* The session ends once libspdm_build_response has encoded the ERROR with its keys. */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);
    assert_non_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));

    end_session_mut_auth(spdm_context, session_id);
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 50 (DELIVER_ENCAPSULATED_RESPONSE) in basic mutual authentication the Integrator retrieves
 * the Requester's certificate chain and rejects it with ERROR(InvalidPolicy).
 * Expected behavior: libspdm sends that ERROR and ends the flow. Mutual authentication has failed,
 * so libspdm discards the certificate chain that the flow recorded. There is no session to
 * terminate.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case50(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    bool result;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC5;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    /* The context is shared with earlier tests, so clear any pending termination. */
    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;

    /* CHALLENGE_AUTH has started a basic flow outside of a session. */
    libspdm_start_encap_flow(&spdm_context->encap_context, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    /* The Integrator's ERROR is what the Requester receives, and it ends the flow. */
    error = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    assert_int_equal(error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error->header.param1, SPDM_ERROR_CODE_INVALID_POLICY);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The chain was discarded, so no later CHALLENGE_AUTH or FINISH can be verified against it. */
    assert_int_equal(spdm_context->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 24 (GET_ENCAPSULATED_REQUEST) in session-based mutual authentication the Integrator rejects
 * the Requester with ERROR(InvalidPolicy) instead of issuing the first encapsulated request.
 * Expected behavior: libspdm sends that ERROR and ends the flow. Mutual authentication has failed,
 * so libspdm marks the session to be terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_request_case24(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *State;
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
}

/**
 * Test 25 (GET_ENCAPSULATED_REQUEST) in session-based mutual authentication the Integrator's handler
 * produces no request but does not terminate the flow.
 * Expected behavior: KEY_EXCHANGE_RSP requested mutual authentication, so the flow cannot end
 * without a request. libspdm responds with ERROR(Unspecified) and marks the session to be
 * terminated once the ERROR has been encoded.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_request_case25(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *State;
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
}

/**
 * Test 44 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication the Requester
 * answers the encapsulated GET_DIGESTS with ERROR(Unspecified).
 * Expected behavior: the handler is told, with encap_response_status set to
 * LIBSPDM_STATUS_ERROR_PEER. Mutual authentication cannot complete, so instead of a final
 * ENCAPSULATED_RESPONSE_ACK that designates a certificate slot, libspdm responds with
 * ERROR(Unspecified) and marks the session to be terminated.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case44(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_error_response_t *encap_error;
    const spdm_error_response_t *error;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC0;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;

    /* MutAuthRequested bit 2 implies the encapsulated GET_DIGESTS. */
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS);
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;

    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = 0;
    deliver->header.param2 = 0;
    encap_error = (void *)(deliver + 1);
    encap_error->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    encap_error->header.request_response_code = SPDM_ERROR;
    encap_error->header.param1 = SPDM_ERROR_CODE_UNSPECIFIED;
    encap_error->header.param2 = 0;

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    m_handler_calls = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(*deliver) + sizeof(*encap_error), deliver, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);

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
}

/**
 * Test 45 (DELIVER_ENCAPSULATED_RESPONSE) in basic mutual authentication the Requester answers an
 * encapsulated request with ERROR(Unspecified) after the flow has recorded a certificate chain.
 * Expected behavior: the handler is told of the ERROR once. libspdm acknowledges the ERROR as
 * before, but discards the chain, as the Requester is not authenticated. The flow belongs to no
 * session, so none is terminated.
 * Skipped if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case45(void **State)
{
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_encapsulated_response_ack_response_t *spdm_response;
    spdm_error_response_t encap_error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC0;
    m_case_id = spdm_test_context->case_id;
    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;

    /* Slot 2 holds the chain that this flow recorded. */
    spdm_context->encap_context.recorded_cert_chain_slot_mask = 1 << 2;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[2].buffer_size = 0x10;
#else
    spdm_context->connection_info.peer_used_cert_chain[2].buffer_hash_size =
        libspdm_get_hash_size(m_libspdm_use_hash_algo);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    encap_error.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    encap_error.header.request_response_code = SPDM_ERROR;
    encap_error.header.param1 = SPDM_ERROR_CODE_UNSPECIFIED;
    encap_error.header.param2 = 0;

    response_size = sizeof(response);
    status = deliver_response_to_get_digests(spdm_context, &encap_error, sizeof(encap_error),
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);

    spdm_response = (const void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(spdm_response->header.param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    assert_int_equal(spdm_context->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[2].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[2].buffer_hash_size, 0);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);
#else
    skip();
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * Test 46 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication with the handshake
 * in the clear, the Requester answers the encapsulated GET_DIGESTS with ERROR(ResponseNotReady)
 * after the flow has recorded a certificate chain.
 * Expected behavior: DSP0274 allows no encapsulated request but GET_DIGESTS and GET_CERTIFICATE in
 * this phase of the session, so the request cannot be reissued with RESPOND_IF_READY and the flow
 * fails. libspdm responds with an ENCAPSULATED_RESPONSE_ACK whose Param2 is zero, as DSP0274
 * requires after ResponseNotReady, discards the chain and marks the session to be terminated. The
 * handler is told LIBSPDM_STATUS_ERROR_PEER, as the flow does not resume.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case46(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_error_response_data_response_not_ready_t *encap_error;
    const spdm_message_header_t *ack;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC0;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    /* MutAuthRequested bit 2 implies the encapsulated GET_DIGESTS. With the handshake in the
     * clear the Requester's messages arrive outside of the session. */
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS);
    spdm_context->last_spdm_request_session_id_valid = false;
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;

    /* Slot 0 holds the chain that this flow recorded. */
    session_info->encap_context.recorded_cert_chain_slot_mask = 1 << 0;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0x10;
#else
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(m_libspdm_use_hash_algo);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = 0;
    deliver->header.param2 = 0;
    encap_error = (void *)(deliver + 1);
    encap_error->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    encap_error->header.request_response_code = SPDM_ERROR;
    encap_error->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    encap_error->header.param2 = 0;
    encap_error->extend_error_data.rd_exponent = 1;
    encap_error->extend_error_data.rd_tm = 2;
    encap_error->extend_error_data.request_code = SPDM_GET_DIGESTS;
    encap_error->extend_error_data.token = 0;

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    m_handler_calls = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(*deliver) + sizeof(*encap_error), deliver, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_RESPONSE_NOT_READY);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);

    /* SPDM 1.1 has no ack_request_id, so the ENCAPSULATED_RESPONSE_ACK is a bare header. */
    ack = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_message_header_t));
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(ack->param1, 0);
    assert_int_equal(ack->param2, SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    assert_false(session_info->encap_context.response_not_ready);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    end_session_mut_auth(spdm_context, session_id);
    spdm_context->connection_info.capability.flags &=
        ~(uint32_t)SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags &=
        ~(uint32_t)SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 47 (DELIVER_ENCAPSULATED_RESPONSE) in session-based mutual authentication both endpoints
 * have set HANDSHAKE_IN_THE_CLEAR_CAP, but the Requester delivers ERROR(ResponseNotReady) for the
 * encapsulated GET_DIGESTS inside the session, after the flow has recorded a certificate chain.
 * Expected behavior: the channel that the ERROR arrives on makes no difference, so the flow fails
 * as in Test 46. libspdm responds with an ENCAPSULATED_RESPONSE_ACK whose Param2 is zero, retains
 * no request, discards the chain and marks the session to be terminated. The handler is told
 * LIBSPDM_STATUS_ERROR_PEER.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case47(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_error_response_data_response_not_ready_t *encap_error;
    const spdm_message_header_t *ack;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC0;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    /* MutAuthRequested bit 2 implies the encapsulated GET_DIGESTS. start_session_mut_auth
     * delivers the next message inside the session. */
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS);
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;

    /* Slot 0 holds the chain that this flow recorded. */
    session_info->encap_context.recorded_cert_chain_slot_mask = 1 << 0;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0x10;
#else
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(m_libspdm_use_hash_algo);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = 0;
    deliver->header.param2 = 0;
    encap_error = (void *)(deliver + 1);
    encap_error->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    encap_error->header.request_response_code = SPDM_ERROR;
    encap_error->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    encap_error->header.param2 = 0;
    encap_error->extend_error_data.rd_exponent = 1;
    encap_error->extend_error_data.rd_tm = 2;
    encap_error->extend_error_data.request_code = SPDM_GET_DIGESTS;
    encap_error->extend_error_data.token = 0;

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    m_handler_calls = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(*deliver) + sizeof(*encap_error), deliver, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_RESPONSE_NOT_READY);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);

    /* SPDM 1.1 has no ack_request_id, so the ENCAPSULATED_RESPONSE_ACK is a bare header. */
    ack = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_message_header_t));
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(ack->param1, 0);
    assert_int_equal(ack->param2, SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    assert_false(session_info->encap_context.response_not_ready);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    assert_int_equal(session_info->encap_context.recorded_cert_chain_slot_mask, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    end_session_mut_auth(spdm_context, session_id);
    spdm_context->connection_info.capability.flags &=
        ~(uint32_t)SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags &=
        ~(uint32_t)SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 22 (GET_ENCAPSULATED_REQUEST and DELIVER_ENCAPSULATED_RESPONSE) the Responder advertises
 * ENCAP_CAP but the Integrator has not registered an encapsulated flow handler.
 * Expected behavior: both requests are refused with ERROR(Unspecified). libspdm must not call
 * through the unregistered handler, which an assertion alone does not prevent in a release build.
 **/
static void rsp_encapsulated_request_case22(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    spdm_deliver_encapsulated_response_request_t *spdm_request;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *State;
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
 **/
static void rsp_encapsulated_request_case23(void **State)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    size_t data_size;
    void *data;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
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
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

/**
 * Test 33 (DELIVER_ENCAPSULATED_RESPONSE) in the optimized encapsulated flow, where
 * KEY_EXCHANGE_RSP set MutAuthRequested bit 2 and the Integrator ends the flow as soon as the
 * Requester answers the implicit GET_DIGESTS, as it can when it already holds the Requester's
 * certificate chain.
 * Expected behavior: the flow has moved past its first message, so the mutual authentication
 * enforcement accepts FINISH rather than insisting on DELIVER_ENCAPSULATED_RESPONSE. Mutual
 * authentication has succeeded, so the session is not marked to be terminated.
 * Skipped unless LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT and LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
 * are enabled.
 **/
static void rsp_encapsulated_response_ack_case33(void **State)
{
#if (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_digest_response_t *digests;
    spdm_message_header_t *ack;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t *digest;
    size_t deliver_size;
    size_t response_size;
    uint32_t session_id;
    uint8_t error_code;
    void *data;
    size_t data_size;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x92;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    /* The context is shared with earlier tests, so clear any pending termination. */
    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS;
    /* This is the state init_encap_state leaves behind for bit 2. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    session_info->encap_context.request_id = 0;
    session_info->encap_context.has_last_encap_request = false;
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_mut_b(spdm_context);

    deliver = (void *)temp_buf;
    libspdm_copy_mem(deliver, sizeof(temp_buf),
                     &m_libspdm_m_deliver_encapsulated_response_request_t1,
                     m_libspdm_m_deliver_encapsulated_response_request_t1_size);
    /* Request ID 0 is the only legal value, as none was ever handed out. */
    deliver->header.param1 = 0;

    digests = (void *)(temp_buf + sizeof(spdm_deliver_encapsulated_response_request_t));
    digests->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    digests->header.request_response_code = SPDM_DIGESTS;
    digests->header.param1 = 0;
    digests->header.param2 = (0x01 << 0);
    digest = (void *)(digests + 1);
    libspdm_hash_all(m_libspdm_use_hash_algo, m_libspdm_local_certificate_chain,
                     sizeof(m_libspdm_local_certificate_chain), &digest[0]);

    deliver_size = sizeof(spdm_deliver_encapsulated_response_request_t) +
                   sizeof(spdm_digest_response_t) +
                   libspdm_get_hash_size(m_libspdm_use_hash_algo);

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(spdm_context, deliver_size,
                                                            temp_buf, &response_size,
                                                            response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    ack = (void *)response;
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(ack->param2,
                     SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);

    /* The flow has ended, so the Requester proceeds to FINISH. */
    error_code = 0;
    assert_false(libspdm_is_request_unexpected_for_mut_auth_encap(spdm_context, &session_id,
                                                                  SPDM_FINISH, &error_code));
    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);

    spdm_context->last_spdm_request_session_id_valid = false;
    free(data);
#else
    skip();
#endif
}

/**
 * Test 34 (DELIVER_ENCAPSULATED_RESPONSE) in the optimized encapsulated flow, where the Requester
 * answers the implicit GET_DIGESTS with an encapsulated ERROR(ResponseNotReady).
 * Expected behavior: DSP0274 allows no encapsulated request but GET_DIGESTS and GET_CERTIFICATE
 * during session-based mutual authentication, so the implicit GET_DIGESTS cannot be reissued with
 * RESPOND_IF_READY and the flow fails. libspdm responds with an ENCAPSULATED_RESPONSE_ACK whose
 * Param2 is zero, as DSP0274 requires after ResponseNotReady, and marks the session to be
 * terminated. The handler is told LIBSPDM_STATUS_ERROR_PEER, as the flow does not resume.
 * Skipped unless LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT and LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
 * are enabled.
 **/
static void rsp_encapsulated_response_ack_case34(void **State)
{
#if (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_deliver_encapsulated_response_request_t *deliver;
    spdm_error_response_data_response_not_ready_t *not_ready;
    const spdm_message_header_t *ack;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x92;
    m_case_id = spdm_test_context->case_id;
    m_handler_calls = 0;
    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS;
    /* This is the state init_encap_state leaves behind for bit 2. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    session_info->encap_context.request_id = 0;
    session_info->encap_context.has_last_encap_request = false;
    session_info->encap_context.last_encap_request_header.request_response_code = SPDM_GET_DIGESTS;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    session_info->encap_context.response_not_ready = false;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    /* The Requester defers the implicit GET_DIGESTS. */
    deliver = (void *)temp_buf;
    deliver->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    deliver->header.request_response_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
    deliver->header.param1 = 0;
    deliver->header.param2 = 0;
    not_ready = (void *)(deliver + 1);
    not_ready->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    not_ready->header.request_response_code = SPDM_ERROR;
    not_ready->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    not_ready->header.param2 = 0;
    not_ready->extend_error_data.rd_exponent = 1;
    not_ready->extend_error_data.request_code = SPDM_GET_DIGESTS;
    not_ready->extend_error_data.token = 0x5A;
    not_ready->extend_error_data.rd_tm = 2;

    response_size = sizeof(response);
    status = libspdm_get_response_encapsulated_response_ack(
        spdm_context, sizeof(*deliver) + sizeof(*not_ready), temp_buf, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* The handler is told of the ResponseNotReady, but not LIBSPDM_STATUS_NOT_READY_PEER, as the
     * flow does not resume. */
    assert_int_equal(m_handler_calls, 1);
    assert_int_equal(m_observed_error_code, SPDM_ERROR_CODE_RESPONSE_NOT_READY);
    assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_ERROR_PEER);

    /* SPDM 1.1 has no ack_request_id, so the ENCAPSULATED_RESPONSE_ACK is a bare header. */
    ack = (const void *)response;
    assert_int_equal(response_size, sizeof(spdm_message_header_t));
    assert_int_equal(ack->request_response_code, SPDM_ENCAPSULATED_RESPONSE_ACK);
    assert_int_equal(ack->param1, 0);
    assert_int_equal(ack->param2, SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_NONE);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    assert_false(session_info->encap_context.response_not_ready);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    spdm_context->session_id_to_terminate = INVALID_SESSION_ID;
    spdm_context->last_spdm_request_session_id_valid = false;
#else
    skip();
#endif
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
/* What slot 0 holds before a test retrieves the Requester's certificate chain into it. */
typedef enum {
    SLOT0_EMPTY,
    SLOT0_SAME_CERT_CHAIN,
    SLOT0_OTHER_CERT_CHAIN,
} slot0_content_t;

/* A certificate chain that differs from the Requester's. */
static uint8_t m_other_cert_chain[0x40];

/* Record content in slot 0 for the Requester's certificate chain cert_chain. */
static void set_slot0(libspdm_context_t *spdm_context, slot0_content_t content,
                      const void *cert_chain, size_t cert_chain_size)
{
    libspdm_peer_used_cert_chain_t *slot0;
#if !LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    bool result;
#endif /* !LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    slot0 = &spdm_context->connection_info.peer_used_cert_chain[0];

    /* The context is shared with earlier tests, so clear whatever slot 0 holds. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    slot0->buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    slot0->buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    if (content == SLOT0_EMPTY) {
        return;
    }
    if (content == SLOT0_OTHER_CERT_CHAIN) {
        libspdm_set_mem(m_other_cert_chain, sizeof(m_other_cert_chain), 0x5A);
        cert_chain = m_other_cert_chain;
        cert_chain_size = sizeof(m_other_cert_chain);
    }

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(slot0->buffer, sizeof(slot0->buffer), cert_chain, cert_chain_size);
    slot0->buffer_size = cert_chain_size;
#else
    result = libspdm_hash_all(spdm_context->connection_info.algorithm.base_hash_algo,
                              cert_chain, cert_chain_size, slot0->buffer_hash);
    assert_true(result);
    slot0->buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
}

/* Check that slot 0 holds cert_chain. */
static void assert_slot0_holds(libspdm_context_t *spdm_context, const void *cert_chain,
                               size_t cert_chain_size)
{
    const libspdm_peer_used_cert_chain_t *slot0;
#if !LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    uint8_t cert_chain_hash[LIBSPDM_MAX_HASH_SIZE];
    bool result;
#endif /* !LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    slot0 = &spdm_context->connection_info.peer_used_cert_chain[0];

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(slot0->buffer_size, cert_chain_size);
    assert_memory_equal(slot0->buffer, cert_chain, cert_chain_size);
#else
    result = libspdm_hash_all(spdm_context->connection_info.algorithm.base_hash_algo,
                              cert_chain, cert_chain_size, cert_chain_hash);
    assert_true(result);
    assert_int_equal(slot0->buffer_hash_size,
                     libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo));
    assert_memory_equal(slot0->buffer_hash, cert_chain_hash, slot0->buffer_hash_size);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
}

/* Have the Integrator retrieve the Requester's certificate chain into slot 0, in the flow whose
 * encapsulated context is encap_context, after slot 0 has been given slot0_content. If recorded is
 * true then check that libspdm records the chain. Otherwise check that the chain is not recorded,
 * that slot 0 still holds what it did, and that the flow ends with ERROR(Unspecified) after its
 * handler is told LIBSPDM_STATUS_INVALID_STATE_LOCAL. */
static void retrieve_cert_chain_during_mut_auth(libspdm_context_t *spdm_context,
                                                const libspdm_encap_context_t *encap_context,
                                                slot0_content_t slot0_content, bool recorded)
{
    bool result;
    const spdm_error_response_t *error;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    libspdm_reset_message_mut_b(spdm_context);
    result = provision_requester_root_cert(spdm_context, &cert_chain, &cert_chain_size);
    assert_true(result);
    set_slot0(spdm_context, slot0_content, cert_chain, cert_chain_size);

    m_observed_error_code = 0;
    m_observed_encap_response_status = LIBSPDM_STATUS_SUCCESS;
    response_size = sizeof(response);
    deliver_requester_cert_chain(spdm_context, cert_chain, cert_chain_size, &response_size,
                                 response);

    if (recorded) {
        assert_int_equal(((const spdm_message_header_t *)response)->request_response_code,
                         SPDM_ENCAPSULATED_RESPONSE_ACK);
        assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(encap_context->recorded_cert_chain_slot_mask, 1 << 0);
        assert_slot0_holds(spdm_context, cert_chain, cert_chain_size);
    } else {
        error = (const void *)response;
        assert_int_equal(response_size, sizeof(spdm_error_response_t));
        assert_int_equal(error->header.request_response_code, SPDM_ERROR);
        assert_int_equal(error->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
        assert_int_equal(m_observed_encap_response_status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
        assert_int_equal(m_observed_error_code, 0);
        assert_int_equal(encap_context->flow_type, LIBSPDM_ENCAP_FLOW_NONE);

        /* The chain was not recorded, so slot 0 still holds the other chain. */
        assert_int_equal(slot0_content, SLOT0_OTHER_CERT_CHAIN);
        assert_int_equal(encap_context->recorded_cert_chain_slot_mask, 0);
        assert_slot0_holds(spdm_context, m_other_cert_chain, sizeof(m_other_cert_chain));
    }

    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    free(cert_chain);
}

#if (LIBSPDM_MAX_SESSION_COUNT) >= 2
/* Start a second session, in session_info[1], whose handshake is in progress. */
static libspdm_session_info_t *start_other_session(libspdm_context_t *spdm_context,
                                                   uint32_t session_id,
                                                   uint8_t mut_auth_requested)
{
    libspdm_session_info_t *session_info;

    session_info = &spdm_context->session_info[1];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = mut_auth_requested;
    if ((mut_auth_requested ==
         SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST) ||
        (mut_auth_requested == SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS)) {
        libspdm_start_encap_flow(&session_info->encap_context, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);
    }

    return session_info;
}
#endif /* (LIBSPDM_MAX_SESSION_COUNT) >= 2 */
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */

/**
 * Test 51 (DELIVER_ENCAPSULATED_RESPONSE) a session has requested mutual authentication with
 * MutAuthRequested bit 0, so its FINISH is yet to be verified against a recorded certificate
 * chain. Meanwhile the Integrator retrieves the Requester's certificate chain into slot 0, which
 * holds a different certificate chain, in a general flow outside of the session.
 * Expected behavior: libspdm does not replace the recorded chain while the session's mutual
 * authentication is in progress. It ends the general flow with ERROR(Unspecified), and the handler
 * is told LIBSPDM_STATUS_INVALID_STATE_LOCAL. The session is unaffected.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case51(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(spdm_context, session_id,
                                          SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED);
    /* MutAuthRequested bit 0 involves no encapsulated flow, and the general flow is outside of the
     * session. */
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->last_spdm_request_session_id_valid = false;

    retrieve_cert_chain_during_mut_auth(spdm_context, &spdm_context->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, false);

    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 52 (DELIVER_ENCAPSULATED_RESPONSE) a basic mutual authentication flow is in progress outside
 * of a session, so its CHALLENGE_AUTH is yet to be verified against a recorded certificate chain.
 * Meanwhile the Integrator retrieves the Requester's certificate chain into slot 0, which holds a
 * different certificate chain, in a general flow inside an established session.
 * Expected behavior: libspdm does not replace the recorded chain while the basic flow is in
 * progress. It ends the general flow with ERROR(Unspecified), and the handler is told
 * LIBSPDM_STATUS_INVALID_STATE_LOCAL. The basic flow is unaffected.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case52(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA5;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    libspdm_start_encap_flow(&spdm_context->encap_context, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
    /* An established session that requested no mutual authentication, with the general flow
     * inside it. */
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(spdm_context, session_id, 0);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;

    retrieve_cert_chain_during_mut_auth(spdm_context, &session_info->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, false);

    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 53 (DELIVER_ENCAPSULATED_RESPONSE) a session has requested mutual authentication with
 * MutAuthRequested bit 1, and its session-based flow has ended, so its FINISH is yet to be verified
 * against a recorded certificate chain. Meanwhile the Integrator retrieves the Requester's
 * certificate chain into slot 0, which holds a different certificate chain, in a general flow
 * inside that session.
 * Expected behavior: only the session-based flow can replace a recorded certificate chain while
 * the session's mutual authentication is in progress, so libspdm does not record the chain. It
 * ends the general flow with ERROR(Unspecified), and the handler is told
 * LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case53(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA5;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;

    retrieve_cert_chain_during_mut_auth(spdm_context, &session_info->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, false);

    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 54 (DELIVER_ENCAPSULATED_RESPONSE) the Requester answered a basic mutual authentication
 * flow's encapsulated request with ResponseNotReady, so libspdm has suspended the flow until the
 * Requester returns. Meanwhile the Integrator retrieves the Requester's certificate chain into
 * slot 0, which holds a different certificate chain, in a general flow inside an established
 * session.
 * Expected behavior: the suspended basic flow is still in progress, so libspdm does not replace the
 * recorded chain. It ends the general flow with ERROR(Unspecified), and the handler is told
 * LIBSPDM_STATUS_INVALID_STATE_LOCAL. The basic flow remains suspended.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP, LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT or
 * LIBSPDM_RESPOND_IF_READY_SUPPORT is not set.
 **/
static void rsp_encapsulated_response_ack_case54(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && \
    (LIBSPDM_RESPOND_IF_READY_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA5;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    spdm_context->encap_context.response_not_ready = true;
    spdm_context->encap_context.response_not_ready_flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(spdm_context, session_id, 0);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;

    retrieve_cert_chain_during_mut_auth(spdm_context, &session_info->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, false);

    assert_true(spdm_context->encap_context.response_not_ready);

    spdm_context->encap_context.response_not_ready = false;
    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (...) */
}

/**
 * Test 59 (DELIVER_ENCAPSULATED_RESPONSE) a session has requested mutual authentication with
 * MutAuthRequested bit 0, as in Test 51, but slot 0 already holds the certificate chain that the
 * Integrator then retrieves in a general flow outside of the session.
 * Expected behavior: recording the chain does not change what the session's FINISH is verified
 * against, so libspdm records it, and the general flow continues.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case59(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(spdm_context, session_id,
                                          SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->last_spdm_request_session_id_valid = false;

    retrieve_cert_chain_during_mut_auth(spdm_context, &spdm_context->encap_context,
                                        SLOT0_SAME_CERT_CHAIN, true);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 60 (DELIVER_ENCAPSULATED_RESPONSE) a session requested mutual authentication with
 * MutAuthRequested bit 1, but its handshake never progressed, for example because its
 * KEY_EXCHANGE_RSP was lost. The Requester then establishes another session that also requests
 * mutual authentication with MutAuthRequested bit 1, and in that session's flow the Integrator
 * retrieves the Requester's certificate chain into slot 0, which holds no certificate chain.
 * Expected behavior: recording the chain changes no certificate chain that the first session could
 * be verified against, so libspdm records it, and the second session's flow continues.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set, or if LIBSPDM_MAX_SESSION_COUNT is less than 2, as the case opens two sessions.
 **/
static void rsp_encapsulated_response_ack_case60(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && \
    (LIBSPDM_MAX_SESSION_COUNT) >= 2
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t other_session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC6;
    m_case_id = spdm_test_context->case_id;
    m_illegal_request_after_cert_chain = false;

    set_standard_state(spdm_context);
    other_session_id = 0xFFFFFFFE;
    start_other_session(spdm_context, other_session_id,
                        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    retrieve_cert_chain_during_mut_auth(spdm_context, &session_info->encap_context,
                                        SLOT0_EMPTY, true);

    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);

    libspdm_free_session_id(spdm_context, other_session_id);
    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (...) */
}

/**
 * Test 61 (DELIVER_ENCAPSULATED_RESPONSE) as in Test 60, but slot 0 holds a different certificate
 * chain, which the first session's FINISH could still be verified against.
 * Expected behavior: libspdm does not replace the recorded chain while the first session's mutual
 * authentication is in progress, even in the second session's own session-based flow. It ends that
 * flow with ERROR(Unspecified) after its handler is told LIBSPDM_STATUS_INVALID_STATE_LOCAL. Mutual
 * authentication in the second session has failed, so libspdm marks that session to be terminated.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set, or if LIBSPDM_MAX_SESSION_COUNT is less than 2, as the case opens two sessions.
 **/
static void rsp_encapsulated_response_ack_case61(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && \
    (LIBSPDM_MAX_SESSION_COUNT) >= 2
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t other_session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC6;
    m_case_id = spdm_test_context->case_id;
    m_illegal_request_after_cert_chain = false;

    set_standard_state(spdm_context);
    other_session_id = 0xFFFFFFFE;
    start_other_session(spdm_context, other_session_id,
                        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    retrieve_cert_chain_during_mut_auth(spdm_context, &session_info->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, false);

    assert_int_equal(spdm_context->session_id_to_terminate, session_id);

    libspdm_free_session_id(spdm_context, other_session_id);
    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (...) */
}

/**
 * Test 62 (DELIVER_ENCAPSULATED_RESPONSE) a basic mutual authentication flow is in progress outside
 * of a session. Meanwhile a session requests mutual authentication with MutAuthRequested bit 1, and
 * in that session's flow the Integrator retrieves the Requester's certificate chain into slot 0,
 * which holds a different certificate chain.
 * Expected behavior: libspdm does not replace the recorded chain while the basic flow is in
 * progress. It ends the session-based flow with ERROR(Unspecified) after its handler is told
 * LIBSPDM_STATUS_INVALID_STATE_LOCAL, and marks the session to be terminated. The basic flow is
 * unaffected.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case62(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC6;
    m_case_id = spdm_test_context->case_id;
    m_illegal_request_after_cert_chain = false;

    set_standard_state(spdm_context);
    libspdm_start_encap_flow(&spdm_context->encap_context, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);

    retrieve_cert_chain_during_mut_auth(spdm_context, &session_info->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, false);

    assert_int_equal(spdm_context->session_id_to_terminate, session_id);
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 63 (DELIVER_ENCAPSULATED_RESPONSE) a session has requested mutual authentication with
 * MutAuthRequested bit 1, and its handshake is in progress. Meanwhile, in a basic mutual
 * authentication flow outside of the session, the Integrator retrieves the Requester's certificate
 * chain into slot 0, which holds a different certificate chain.
 * Expected behavior: libspdm does not replace the recorded chain while the session's mutual
 * authentication is in progress. It ends the basic flow with ERROR(Unspecified) after its handler is
 * told LIBSPDM_STATUS_INVALID_STATE_LOCAL. The session is unaffected.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case63(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC6;
    m_case_id = spdm_test_context->case_id;
    m_illegal_request_after_cert_chain = false;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);
    spdm_context->last_spdm_request_session_id_valid = false;
    libspdm_start_encap_flow(&spdm_context->encap_context, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

    retrieve_cert_chain_during_mut_auth(spdm_context, &spdm_context->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, false);

    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);
    assert_int_equal(session_info->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 64 (DELIVER_ENCAPSULATED_RESPONSE) a session that requested mutual authentication with
 * MutAuthRequested bit 1 has been established, so its mutual authentication is complete. The
 * Integrator then retrieves the Requester's certificate chain into slot 0, which holds a different
 * certificate chain, in a general flow outside of the session.
 * Expected behavior: no mutual authentication is in progress, so libspdm replaces the recorded
 * chain, and the general flow continues.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case64(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(
        spdm_context, session_id, SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->last_spdm_request_session_id_valid = false;

    retrieve_cert_chain_during_mut_auth(spdm_context, &spdm_context->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, true);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/**
 * Test 65 (DELIVER_ENCAPSULATED_RESPONSE) the handshake of a session that requested no mutual
 * authentication is in progress. Meanwhile the Integrator retrieves the Requester's certificate
 * chain into slot 0, which holds a different certificate chain, in a general flow outside of the
 * session.
 * Expected behavior: the session's FINISH is not verified against a certificate chain, so no mutual
 * authentication is in progress. libspdm replaces the recorded chain, and the general flow
 * continues.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT is not
 * set.
 **/
static void rsp_encapsulated_response_ack_case65(void **State)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA3;
    m_case_id = spdm_test_context->case_id;

    set_standard_state(spdm_context);
    session_id = 0xFFFFFFFF;
    session_info = start_session_mut_auth(spdm_context, session_id, 0);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->last_spdm_request_session_id_valid = false;

    retrieve_cert_chain_during_mut_auth(spdm_context, &spdm_context->encap_context,
                                        SLOT0_OTHER_CERT_CHAIN, true);

    end_session_mut_auth(spdm_context, session_id);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) */
}

/* Discard the certificate chain that a test recorded in slot 0, and the root certificate that it
 * provisioned, even when the test fails. The leaf public key must be freed while the algorithms
 * it was created with still apply, as later tests change them. */
static int discard_slot0_teardown(void **State)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *State;
    spdm_context = spdm_test_context->spdm_context;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

    return 0;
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
        /*Success Case: Responder processes DIGESTS encapsulated response*/
        cmocka_unit_test(rsp_encapsulated_response_ack_case1),
        /*Success Case: Responder processes CERTIFICATE encapsulated response*/
        cmocka_unit_test(rsp_encapsulated_response_ack_case2),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        /* Success Case: Responder processes KEY_UPDATE_ACK encapsulated response */
        cmocka_unit_test(rsp_encapsulated_response_ack_case3),
        /* No pending request header (no encapsulated response to process) */
        cmocka_unit_test(rsp_encapsulated_response_ack_case4),
        /*response_state : LIBSPDM_RESPONSE_STATE_NORMAL */
        cmocka_unit_test(rsp_encapsulated_response_ack_case5),
        /*response_state : LIBSPDM_RESPONSE_STATE_NEED_RESYNC */
        cmocka_unit_test(rsp_encapsulated_response_ack_case6),
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
        /*spdm_request->header.param1 != spdm_context->encap_context.request_id */
        cmocka_unit_test(rsp_encapsulated_response_ack_case7),
        /* The handler ends basic mutual authentication before CHALLENGE */
        cmocka_unit_test(rsp_encapsulated_response_ack_case8),
#endif
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /*When the Requester delivers an encapsulated ERROR message with a ResponseNotReady error code*/
        cmocka_unit_test(rsp_encapsulated_response_ack_case9),
        /* An encapsulated ERROR other than ResponseNotReady reaches the handler */
        cmocka_unit_test(rsp_encapsulated_response_ack_case17),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        /* A handler error after ResponseNotReady ends the flow without resuming it */
        cmocka_unit_test(rsp_encapsulated_response_ack_case35),
        /* GET_ENCAPSULATED_REQUEST after that starts a new flow */
        cmocka_unit_test(rsp_encapsulated_response_ack_case55),
        /* An encapsulated ERROR(Busy) reaches the handler as LIBSPDM_STATUS_BUSY_PEER */
        cmocka_unit_test(rsp_encapsulated_response_ack_case36),
        /* The handler is told when an encapsulated response cannot be processed */
        cmocka_unit_test(rsp_encapsulated_response_ack_case37),
        /* An encapsulated ERROR of another SPDM version cannot be processed either */
        cmocka_unit_test(rsp_encapsulated_response_ack_case38),
        /* An untrusted root reaches the handler as LIBSPDM_STATUS_VERIF_NO_AUTHORITY */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case39, discard_slot0_teardown),
        /* A certificate chain that fails verification is reported and not recorded */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case40, discard_slot0_teardown),
        /* An unanchored chain reaches the handler as LIBSPDM_STATUS_VERIF_NO_AUTHORITY */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case48, discard_slot0_teardown),
        #if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_CHALLENGE_SUPPORT)
        /* Basic mut auth reports success, then terminates once CHALLENGE_AUTH is delivered */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case10, discard_slot0_teardown),
#endif
        /* Success Case: Responder issues VerifyNewKey after the UpdateKey acknowledgement,
         * without consulting the Integrator */
        cmocka_unit_test(rsp_encapsulated_response_ack_case11),
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* Request ID starts at 0 and increments for each ACK that carries a request */
        cmocka_unit_test(rsp_encapsulated_response_ack_case12),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* Optimized flow: DELIVER_ENCAPSULATED_RESPONSE with Request ID 0 ends the flow */
        cmocka_unit_test(rsp_encapsulated_response_ack_case13),
        /* Integrator terminates the flow with its own ERROR from the ACK path */
        cmocka_unit_test(rsp_encapsulated_response_ack_case15),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
#if (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && (LIBSPDM_RESPOND_IF_READY_SUPPORT)
        /* Resume after ResponseNotReady, reissue with RESPOND_IF_READY, then get the response */
        cmocka_unit_test(rsp_encapsulated_response_ack_case16),
#endif /* (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && (LIBSPDM_RESPOND_IF_READY_SUPPORT) */
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
        /* LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID designates the slot in the final ACK */
        cmocka_unit_test(rsp_encapsulated_response_ack_case14),
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */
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
#if LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT
        /* An encapsulated ERROR is routed to the endpoint information processing function */
        cmocka_unit_test(rsp_encapsulated_response_ack_case18),
#endif /* LIBSPDM_SEND_GET_ENDPOINT_INFO_SUPPORT */
#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
        /* An encapsulated ERROR is routed to the event acknowledgement processing function */
        cmocka_unit_test(rsp_encapsulated_response_ack_case19),
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */
        /* The Integrator's handler fails on the acknowledgement path */
        cmocka_unit_test(rsp_encapsulated_response_ack_case22),
        /* The Integrator's handler produces an illegal request on the acknowledgement path */
        cmocka_unit_test(rsp_encapsulated_response_ack_case23),
        /* The Request ID wraps to 1 rather than 0 */
        cmocka_unit_test(rsp_encapsulated_response_ack_case25),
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
        /* A certificate chain delivered in several portions without consulting the handler */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case31, discard_slot0_teardown),
        /* The same over SPDM 1.4 in the large certificate chain form */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case32, discard_slot0_teardown),
        /* The encapsulated DIGESTS transcript window of a session flow */
        cmocka_unit_test(rsp_encapsulated_request_case23),
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        /* A failed basic flow keeps the chain that an earlier general flow recorded */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case49, discard_slot0_teardown),
        /* Optimized flow: FINISH is accepted once the implicit GET_DIGESTS is answered */
        cmocka_unit_test(rsp_encapsulated_response_ack_case33),
        /* Optimized flow: ResponseNotReady for the implicit GET_DIGESTS fails the flow */
        cmocka_unit_test(rsp_encapsulated_response_ack_case34),
        /* Session mutual auth: a handler error ends the session and discards the chain */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case41, discard_slot0_teardown),
        /* The handler ends basic mutual authentication after the certificate chain is recorded */
        cmocka_unit_test(rsp_encapsulated_response_ack_case56),
        /* Session mutual auth: a malformed response discards the chain and ends the session */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case42, discard_slot0_teardown),
        /* An illegal request after the certificate chain fails session-based mutual
         * authentication */
        cmocka_unit_test(rsp_encapsulated_response_ack_case57),
        /* ErrorCode 0x00 after the certificate chain fails session-based mutual authentication */
        cmocka_unit_test(rsp_encapsulated_response_ack_case58),
        /* A handler error on the first request fails session-based mutual authentication */
        cmocka_unit_test(rsp_encapsulated_request_case26),
        /* Session mutual auth: the Integrator rejects the chain, which ends the session */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case43, discard_slot0_teardown),
        /* Basic mut auth: a policy ERROR from the handler discards the recorded chain */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case50, discard_slot0_teardown),
        /* Session mutual auth: the Integrator rejects the Requester before any request */
        cmocka_unit_test(rsp_encapsulated_request_case24),
        /* Session mutual auth: the flow cannot end without a request */
        cmocka_unit_test(rsp_encapsulated_request_case25),
        /* Session mutual auth: an encapsulated ERROR from the Requester ends the session */
        cmocka_unit_test(rsp_encapsulated_response_ack_case44),
        /* Basic mutual auth: a failed flow discards the chain it recorded */
        cmocka_unit_test(rsp_encapsulated_response_ack_case45),
        /* Session mutual auth in the clear: ResponseNotReady cannot be resumed, so it fails */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case46, discard_slot0_teardown),
        /* The same when ResponseNotReady arrives inside the session */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case47, discard_slot0_teardown),
        /* No chain is recorded from another flow during session mutual auth */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case51, discard_slot0_teardown),
        /* Nor during a basic flow */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case52, discard_slot0_teardown),
        /* Nor from a general flow in the session whose mutual auth is in progress */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case53, discard_slot0_teardown),
        /* Nor while ResponseNotReady has suspended a basic flow */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case54, discard_slot0_teardown),
        /* The same certificate chain can be recorded while mutual authentication is in progress */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case59, discard_slot0_teardown),
        /* A handshake that never progressed does not stop another session's flow */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case60, discard_slot0_teardown),
        /* Nor can another session's own flow replace a recorded certificate chain */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case61, discard_slot0_teardown),
        /* A session's flow cannot replace one while a basic flow is in progress */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case62, discard_slot0_teardown),
        /* A basic flow cannot replace one while a session's handshake is in progress */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case63, discard_slot0_teardown),
        /* An established session's mutual authentication is no longer in progress */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case64, discard_slot0_teardown),
        /* A handshake without mutual authentication is not mutual authentication in progress */
        cmocka_unit_test_teardown(rsp_encapsulated_response_ack_case65, discard_slot0_teardown),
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
