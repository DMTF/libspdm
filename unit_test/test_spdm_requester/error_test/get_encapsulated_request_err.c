/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP

/* The encapsulated request that the Responder sends. It is legal in the general flow, but not in
 * mutual authentication, and libspdm has no handler of its own for it. */
#define ENCAP_REQUEST_CODE SPDM_RESPOND_IF_READY

static uint32_t m_session_id = 0xFFFFFFFF;

/* The encapsulated request that the Responder sends in the test cases that vary it. */
static uint8_t m_encap_request_code;

/* The code and Param1 of the last request, and whether it was a secured message. The Responder
 * answers in kind. */
static uint8_t m_last_request_code;
static uint8_t m_last_request_param1;
static bool m_last_request_secured;

/* The number of DELIVER_ENCAPSULATED_RESPONSE requests, and the RequestResponseCode and Param1 of
 * the encapsulated responses that the first of them delivered. */
static size_t m_deliver_count;
static uint8_t m_delivered_code[4];
static uint8_t m_delivered_param1[4];

static void set_standard_state(libspdm_context_t *spdm_context)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

    libspdm_register_get_encap_response_func(spdm_context, NULL);
}

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/* Adds an established session to the standard state. */
static void set_session_state(libspdm_context_t *spdm_context)
{
    libspdm_session_info_t *session_info;

    set_standard_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, m_session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

/* The Requester's certificate chain in slot 0 in basic mutual authentication. Its content does not
 * matter, as the Responder does not verify the Requester's responses. */
static uint8_t m_basic_mut_auth_cert_chain[1];

/* Adds to the standard state what the Requester needs to answer GET_DIGESTS, GET_CERTIFICATE and
 * CHALLENGE for slot 0 in basic mutual authentication. */
static void set_basic_mut_auth_state(libspdm_context_t *spdm_context)
{
    uint8_t slot_id;

    set_standard_state(spdm_context);
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    /* The Requester has a certificate chain in slot 0 only. */
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        spdm_context->local_context.local_cert_chain_provision[slot_id] = NULL;
        spdm_context->local_context.local_cert_chain_provision_size[slot_id] = 0;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = m_basic_mut_auth_cert_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] =
        sizeof(m_basic_mut_auth_cert_chain);

    m_deliver_count = 0;
}

static void clear_basic_mut_auth_state(libspdm_context_t *spdm_context)
{
    spdm_context->local_context.local_cert_chain_provision[0] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[0] = 0;
}

#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
/* Adds to the basic mutual authentication state a session in the handshake phase, in which the
 * Responder conducts session-based mutual authentication. */
static void set_session_mut_auth_state(libspdm_context_t *spdm_context)
{
    libspdm_session_info_t *session_info;

    set_basic_mut_auth_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, m_session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

/* Writes a GET_CERTIFICATE request for the whole of the Requester's certificate chain in slot 0,
 * and returns its size. */
static size_t write_get_certificate_request(void *spdm_request, uint8_t spdm_version)
{
    spdm_get_certificate_request_t *spdm_get_certificate;

    spdm_get_certificate = spdm_request;
    spdm_get_certificate->header.spdm_version = spdm_version;
    spdm_get_certificate->header.request_response_code = SPDM_GET_CERTIFICATE;
    spdm_get_certificate->header.param1 = 0;
    spdm_get_certificate->header.param2 = 0;
    spdm_get_certificate->offset = 0;
    spdm_get_certificate->length = (uint16_t)sizeof(m_basic_mut_auth_cert_chain);

    return sizeof(spdm_get_certificate_request_t);
}

/* Writes a CHALLENGE request for slot 0 without a measurement summary hash, and returns its
 * size. */
static size_t write_challenge_request(void *spdm_request, uint8_t spdm_version)
{
    spdm_challenge_request_t *spdm_challenge;

    spdm_challenge = spdm_request;
    spdm_challenge->header.spdm_version = spdm_version;
    spdm_challenge->header.request_response_code = SPDM_CHALLENGE;
    spdm_challenge->header.param1 = 0;
    spdm_challenge->header.param2 = SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH;
    libspdm_set_mem(spdm_challenge->nonce, sizeof(spdm_challenge->nonce), 0xA5);
    libspdm_set_mem(spdm_challenge + 1, SPDM_REQ_CONTEXT_SIZE, 0x5A);

    return sizeof(spdm_challenge_request_t) + SPDM_REQ_CONTEXT_SIZE;
}

/* Fails to process the encapsulated request. */
static libspdm_return_t get_encap_response_fail(void *spdm_context, size_t spdm_request_size,
                                                void *spdm_request, size_t *spdm_response_size,
                                                void *spdm_response)
{
    return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
}

/* Answers the encapsulated request, and then makes the next acquisition of the receiver buffer
 * fail. */
static libspdm_return_t get_encap_response_fail_receiver_buffer(
    void *spdm_context, size_t spdm_request_size, void *spdm_request,
    size_t *spdm_response_size, void *spdm_response)
{
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);

    return libspdm_generate_encap_error_response(
        spdm_context, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST, ENCAP_REQUEST_CODE,
        spdm_response_size, spdm_response);
}

/* Answers the encapsulated request, and then makes the next acquisition of the sender buffer
 * fail. */
static libspdm_return_t get_encap_response_fail_sender_buffer(
    void *spdm_context, size_t spdm_request_size, void *spdm_request,
    size_t *spdm_response_size, void *spdm_response)
{
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);

    return libspdm_generate_encap_error_response(
        spdm_context, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST, ENCAP_REQUEST_CODE,
        spdm_response_size, spdm_response);
}

/* Answers the encapsulated request with ERROR(InvalidPolicy). */
static libspdm_return_t get_encap_response_invalid_policy(
    void *spdm_context, size_t spdm_request_size, void *spdm_request,
    size_t *spdm_response_size, void *spdm_response)
{
    return libspdm_generate_encap_error_response(
        spdm_context, SPDM_ERROR_CODE_INVALID_POLICY, 0, spdm_response_size, spdm_response);
}

/* Writes an ERROR message with ErrorCode=ResponseNotReady for request_code, and returns its
 * size. */
static size_t write_not_ready_response(void *spdm_response, uint8_t spdm_version,
                                       uint8_t request_code)
{
    spdm_error_response_t *spdm_error;
    spdm_error_data_response_not_ready_t *not_ready;

    spdm_error = spdm_response;
    spdm_error->header.spdm_version = spdm_version;
    spdm_error->header.request_response_code = SPDM_ERROR;
    spdm_error->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    spdm_error->header.param2 = 0;
    not_ready = (void *)(spdm_error + 1);
    not_ready->rd_exponent = 1;
    not_ready->request_code = request_code;
    not_ready->token = 0;
    not_ready->rd_tm = 2;

    return sizeof(spdm_error_response_t) + sizeof(spdm_error_data_response_not_ready_t);
}

/* One context both encodes and decodes each secured message, so this undoes the increment of the
 * sequence number by the encode. */
static void rewind_sequence_number(void *spdm_context, bool is_request)
{
    libspdm_session_info_t *session_info;
    libspdm_secured_message_context_t *secured_message_context;

    session_info = libspdm_get_session_info_via_session_id(spdm_context, m_session_id);
    assert_non_null(session_info);
    secured_message_context = session_info->secured_message_context;

    if (libspdm_secured_message_get_session_state(secured_message_context) ==
        LIBSPDM_SESSION_STATE_HANDSHAKING) {
        if (is_request) {
            secured_message_context->handshake_secret.request_handshake_sequence_number--;
        } else {
            secured_message_context->handshake_secret.response_handshake_sequence_number--;
        }
    } else if (is_request) {
        secured_message_context->application_secret.request_data_sequence_number--;
    } else {
        secured_message_context->application_secret.response_data_sequence_number--;
    }
}

/* Decodes a secured request and returns its SPDM message. */
static const spdm_message_header_t *decode_secured_request(void *spdm_context,
                                                           size_t request_size,
                                                           const void *request)
{
    static uint8_t transport_message[LIBSPDM_SENDER_BUFFER_SIZE];
    static uint8_t message_buffer[LIBSPDM_SENDER_BUFFER_SIZE];
    uint32_t *message_session_id;
    bool is_app_message;
    void *message;
    size_t message_size;
    libspdm_return_t status;

    rewind_sequence_number(spdm_context, true);

    libspdm_copy_mem(transport_message, sizeof(transport_message), request, request_size);
    message = message_buffer;
    message_size = sizeof(message_buffer);
    status = libspdm_transport_test_decode_message(spdm_context, &message_session_id,
                                                   &is_app_message, true, request_size,
                                                   transport_message, &message_size, &message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    return message;
}

/* Encodes a secured response. The secured message is written where spdm_response is, so the
 * plaintext is first copied to the scratch buffer. */
static void encode_secured_response(void *spdm_context, size_t spdm_response_size,
                                    const void *spdm_response, size_t *response_size,
                                    void **response)
{
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *message;

    libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);
    message = scratch_buffer + LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    libspdm_copy_mem(message, scratch_buffer_size - LIBSPDM_TEST_TRANSPORT_HEADER_SIZE,
                     spdm_response, spdm_response_size);
    libspdm_transport_test_encode_message(spdm_context, &m_session_id, false, false,
                                          spdm_response_size, message, response_size, response);

    rewind_sequence_number(spdm_context, false);
}

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;
    const spdm_message_header_t *spdm_request;
    const spdm_message_header_t *encapsulated_response;

    m_last_request_secured = (((const libspdm_test_message_header_t *)request)->message_type ==
                              LIBSPDM_TEST_MESSAGE_TYPE_SECURED_TEST);
    if (m_last_request_secured) {
        spdm_request = decode_secured_request(spdm_context, request_size, request);
    } else {
        spdm_request = (const void *)((const uint8_t *)request +
                                      sizeof(libspdm_test_message_header_t));
    }
    m_last_request_code = spdm_request->request_response_code;
    m_last_request_param1 = spdm_request->param1;

    if (m_last_request_code == SPDM_DELIVER_ENCAPSULATED_RESPONSE) {
        encapsulated_response = (const void *)(
            (const uint8_t *)spdm_request + sizeof(spdm_deliver_encapsulated_response_request_t));
        if (m_deliver_count < LIBSPDM_ARRAY_SIZE(m_delivered_code)) {
            m_delivered_code[m_deliver_count] = encapsulated_response->request_response_code;
            m_delivered_param1[m_deliver_count] = encapsulated_response->param1;
        }
        m_deliver_count++;
    }

    spdm_test_context = libspdm_get_test_context();
    if ((spdm_test_context->case_id == 0x8) &&
        (m_last_request_code == SPDM_DELIVER_ENCAPSULATED_RESPONSE)) {
        /* {ERROR} The transport fails to send DELIVER_ENCAPSULATED_RESPONSE. */
        return LIBSPDM_STATUS_SEND_FAIL;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

/* Answers GET_ENCAPSULATED_REQUEST with an ENCAPSULATED_REQUEST that carries a request with ID 1,
 * and DELIVER_ENCAPSULATED_RESPONSE with an ENCAPSULATED_RESPONSE_ACK that carries no request.
 * Each test case alters one of these responses. */
static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;
    spdm_encapsulated_request_response_t *spdm_encapsulated_request_response;
    spdm_encapsulated_response_ack_response_t *spdm_encapsulated_response_ack_response;
    spdm_message_header_t *encapsulated_request;
    uint8_t *spdm_response;
    size_t spdm_response_size;
    size_t transport_header_size;
    uint8_t spdm_version;

    spdm_test_context = libspdm_get_test_context();
    spdm_version = libspdm_get_connection_version(spdm_context);

    transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    spdm_response = (uint8_t *)*response + transport_header_size;

    if (m_last_request_code == SPDM_GET_ENCAPSULATED_REQUEST) {
        spdm_encapsulated_request_response = (void *)spdm_response;
        spdm_encapsulated_request_response->header.spdm_version = spdm_version;
        spdm_encapsulated_request_response->header.request_response_code =
            SPDM_ENCAPSULATED_REQUEST;
        spdm_encapsulated_request_response->header.param1 = 1;
        spdm_encapsulated_request_response->header.param2 = 0;
        encapsulated_request = (void *)(spdm_encapsulated_request_response + 1);
        encapsulated_request->spdm_version = spdm_version;
        encapsulated_request->request_response_code = ENCAP_REQUEST_CODE;
        encapsulated_request->param1 = 0;
        encapsulated_request->param2 = 0;
        spdm_response_size = sizeof(spdm_encapsulated_request_response_t) +
                             sizeof(spdm_message_header_t);

        switch (spdm_test_context->case_id) {
        case 0x4:
            /* {ERROR} The transport fails to receive ENCAPSULATED_REQUEST. */
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        case 0x5:
            /* {ERROR} SPDMVersion does not match the request. */
            spdm_encapsulated_request_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
            break;
        case 0x6:
            /* {ERROR} The response code does not match the request. */
            spdm_encapsulated_request_response->header.request_response_code =
                SPDM_ENCAPSULATED_RESPONSE_ACK;
            break;
        case 0x13:
            /* {ERROR} The Responder is not ready. */
            spdm_response_size = write_not_ready_response(spdm_response, spdm_version,
                                                          SPDM_GET_ENCAPSULATED_REQUEST);
            break;
        case 0x15:
            /* {ERROR} The ERROR message ends before Param1. */
            spdm_encapsulated_request_response->header.request_response_code = SPDM_ERROR;
            spdm_response_size = offsetof(spdm_message_header_t, param1);
            break;
        case 0x1A:
            /* {ERROR} Basic mutual authentication does not allow the encapsulated request. */
            break;
        case 0x1B:
        case 0x1D:
        case 0x1E:
        case 0x21:
            encapsulated_request->request_response_code = SPDM_GET_DIGESTS;
            break;
        case 0x1C:
        case 0x1F:
        case 0x23:
            spdm_response_size = sizeof(spdm_encapsulated_request_response_t) +
                                 write_challenge_request(encapsulated_request, spdm_version);
            break;
        case 0x20:
            /* {ERROR} The Responder has no encapsulated request, although basic mutual
             * authentication ends with CHALLENGE. */
            spdm_encapsulated_request_response->header.request_response_code = SPDM_ERROR;
            spdm_encapsulated_request_response->header.param1 =
                SPDM_ERROR_CODE_NO_PENDING_REQUESTS;
            spdm_response_size = sizeof(spdm_error_response_t);
            break;
        case 0x22:
            spdm_response_size = sizeof(spdm_encapsulated_request_response_t) +
                                 write_get_certificate_request(encapsulated_request,
                                                               spdm_version);
            break;
        case 0x24:
            encapsulated_request->request_response_code = m_encap_request_code;
            break;
        case 0x25:
            /* {ERROR} The encapsulated GET_DIGESTS ends before Param2. */
            encapsulated_request->request_response_code = SPDM_GET_DIGESTS;
            spdm_response_size = sizeof(spdm_encapsulated_request_response_t) +
                                 offsetof(spdm_message_header_t, param2);
            break;
        default:
            break;
        }
    } else {
        assert_int_equal(m_last_request_code, SPDM_DELIVER_ENCAPSULATED_RESPONSE);

        spdm_encapsulated_response_ack_response = (void *)spdm_response;
        spdm_encapsulated_response_ack_response->header.spdm_version = spdm_version;
        spdm_encapsulated_response_ack_response->header.request_response_code =
            SPDM_ENCAPSULATED_RESPONSE_ACK;
        spdm_encapsulated_response_ack_response->header.param1 = 2;
        spdm_encapsulated_response_ack_response->header.param2 =
            SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT;
        spdm_encapsulated_response_ack_response->ack_request_id = m_last_request_param1;
        libspdm_zero_mem(spdm_encapsulated_response_ack_response->reserved,
                         sizeof(spdm_encapsulated_response_ack_response->reserved));
        spdm_response_size = sizeof(spdm_encapsulated_response_ack_response_t);

        switch (spdm_test_context->case_id) {
        case 0xA:
            /* {ERROR} The transport fails to receive ENCAPSULATED_RESPONSE_ACK. */
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        case 0xB:
            /* {ERROR} SPDMVersion does not match the request. */
            spdm_encapsulated_response_ack_response->header.spdm_version =
                SPDM_MESSAGE_VERSION_12;
            break;
        case 0xC:
            /* {ERROR} The response ends before AckRequestID. */
            spdm_response_size = sizeof(spdm_message_header_t);
            break;
        case 0xD:
            /* {ERROR} AckRequestID does not match the request ID of the encapsulated request. */
            spdm_encapsulated_response_ack_response->ack_request_id = 2;
            break;
        case 0xE:
        /* {ERROR} Slot 8 does not exist. */
        case 0xF:
            spdm_encapsulated_response_ack_response->header.param2 =
                SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER;
            *(uint8_t *)(spdm_encapsulated_response_ack_response + 1) =
                (spdm_test_context->case_id == 0xE) ? SPDM_MAX_SLOT_COUNT : 1;
            spdm_response_size = sizeof(spdm_encapsulated_response_ack_response_t) +
                                 sizeof(uint8_t);
            break;
        case 0x10:
            /* {ERROR} The slot number is missing. */
            spdm_encapsulated_response_ack_response->header.param2 =
                SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER;
            break;
        case 0x11:
            /* {ERROR} Reserved payload type. */
            spdm_encapsulated_response_ack_response->header.param2 =
                SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER + 1;
            break;
        case 0x12:
        case 0x1A:
            /* The ACK carries another encapsulated request. */
            spdm_encapsulated_response_ack_response->header.param2 =
                SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT;
            encapsulated_request = (void *)(spdm_encapsulated_response_ack_response + 1);
            encapsulated_request->spdm_version = spdm_version;
            encapsulated_request->request_response_code = ENCAP_REQUEST_CODE;
            encapsulated_request->param1 = 0;
            encapsulated_request->param2 = 0;
            spdm_response_size = sizeof(spdm_encapsulated_response_ack_response_t) +
                                 sizeof(spdm_message_header_t);
            break;
        case 0x1B:
        case 0x1C:
        case 0x21:
            if (m_deliver_count == 1) {
                /* {ERROR} The ACK carries GET_DIGESTS, which basic mutual authentication allows
                 * only as its first request. */
                spdm_encapsulated_response_ack_response->header.param2 =
                    SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT;
                encapsulated_request = (void *)(spdm_encapsulated_response_ack_response + 1);
                encapsulated_request->spdm_version = spdm_version;
                encapsulated_request->request_response_code = SPDM_GET_DIGESTS;
                encapsulated_request->param1 = 0;
                encapsulated_request->param2 = 0;
                spdm_response_size = sizeof(spdm_encapsulated_response_ack_response_t) +
                                     sizeof(spdm_message_header_t);
            }
            break;
        case 0x1D:
            /* {ERROR} The ACK ends basic mutual authentication before CHALLENGE. */
            break;
        case 0x24:
            if (spdm_version < SPDM_MESSAGE_VERSION_12) {
                /* In SPDM 1.1 the response ends before AckRequestID. */
                spdm_response_size = sizeof(spdm_message_header_t);
            }
            break;
        case 0x1F:
            /* {ERROR} The ACK designates a slot for the Requester, which only session-based
             * mutual authentication does. */
            spdm_encapsulated_response_ack_response->header.param2 =
                SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER;
            *(uint8_t *)(spdm_encapsulated_response_ack_response + 1) = 0;
            spdm_response_size = sizeof(spdm_encapsulated_response_ack_response_t) +
                                 sizeof(uint8_t);
            break;
        case 0x22:
            /* The ACK ends session-based mutual authentication by designating slot 0 for the
             * Requester. */
            spdm_encapsulated_response_ack_response->header.param2 =
                SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER;
            *(uint8_t *)(spdm_encapsulated_response_ack_response + 1) = 0;
            spdm_response_size = sizeof(spdm_encapsulated_response_ack_response_t) +
                                 sizeof(uint8_t);
            break;
        case 0x14:
            /* {ERROR} The Responder is not ready. */
            spdm_response_size = write_not_ready_response(spdm_response, spdm_version,
                                                          SPDM_DELIVER_ENCAPSULATED_RESPONSE);
            break;
        case 0x16:
            /* {ERROR} The ERROR message ends before Param1. */
            spdm_encapsulated_response_ack_response->header.request_response_code = SPDM_ERROR;
            spdm_response_size = offsetof(spdm_message_header_t, param1);
            break;
        default:
            break;
        }
    }

    if (m_last_request_secured) {
        encode_secured_response(spdm_context, spdm_response_size, spdm_response, response_size,
                                response);
        if ((spdm_test_context->case_id == 0x23) &&
            (m_last_request_code == SPDM_DELIVER_ENCAPSULATED_RESPONSE)) {
            /* {ERROR} The first encrypted byte of ENCAPSULATED_RESPONSE_ACK is corrupted. */
            ((uint8_t *)*response)[sizeof(libspdm_test_message_header_t) +
                                   sizeof(spdm_secured_message_a_data_header1_t) +
                                   LIBSPDM_TEST_SEQUENCE_NUMBER_COUNT +
                                   sizeof(spdm_secured_message_a_data_header2_t)] ^= 0xFF;
        }
    } else {
        libspdm_transport_test_encode_message(spdm_context, NULL, false, false,
                                              spdm_response_size, spdm_response, response_size,
                                              response);
    }

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Test 1: The Responder does not support ENCAP_CAP.
 * Expected Behavior: Returns LIBSPDM_STATUS_UNSUPPORTED_CAP without sending a request.
 **/
static void req_get_encapsulated_request_err_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;

    set_standard_state(spdm_context);

    /* {ERROR} Responder does not support encapsulated requests. */
    spdm_context->connection_info.capability.flags = 0;

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
}

/**
 * Test 2: The Requester cannot acquire the sender buffer for GET_ENCAPSULATED_REQUEST.
 * Expected Behavior: Returns LIBSPDM_STATUS_ACQUIRE_FAIL.
 **/
static void req_get_encapsulated_request_err_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;

    set_standard_state(spdm_context);

    /* {ERROR} Acquiring the sender buffer fails. */
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);

    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
}

/**
 * Test 3: GET_ENCAPSULATED_REQUEST is sent but the Requester cannot acquire the receiver buffer.
 * Expected Behavior: Returns LIBSPDM_STATUS_ACQUIRE_FAIL.
 **/
static void req_get_encapsulated_request_err_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;

    set_standard_state(spdm_context);

    /* {ERROR} Acquiring the receiver buffer fails. */
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);

    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
}

/**
 * Test 4: The transport fails to receive ENCAPSULATED_REQUEST.
 * Expected Behavior: Returns LIBSPDM_STATUS_RECEIVE_FAIL.
 **/
static void req_get_encapsulated_request_err_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
}

/**
 * Test 5: Responder returns ENCAPSULATED_REQUEST with SPDMVersion 1.2 in response to a 1.3
 *         GET_ENCAPSULATED_REQUEST.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 6: Responder returns ENCAPSULATED_RESPONSE_ACK in response to GET_ENCAPSULATED_REQUEST.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 7: The Integrator's handler for the encapsulated request returns an error.
 * Expected Behavior: Returns the handler's status without sending DELIVER_ENCAPSULATED_RESPONSE.
 **/
static void req_get_encapsulated_request_err_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;

    set_standard_state(spdm_context);

    /* {ERROR} The handler fails. */
    libspdm_register_get_encap_response_func(spdm_context, get_encap_response_fail);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(m_last_request_code, SPDM_GET_ENCAPSULATED_REQUEST);

    libspdm_register_get_encap_response_func(spdm_context, NULL);
}

/**
 * Test 8: The transport fails to send DELIVER_ENCAPSULATED_RESPONSE.
 * Expected Behavior: Returns LIBSPDM_STATUS_SEND_FAIL.
 **/
static void req_get_encapsulated_request_err_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SEND_FAIL);
}

/**
 * Test 9: DELIVER_ENCAPSULATED_RESPONSE is sent but the Requester cannot acquire the receiver
 *         buffer for ENCAPSULATED_RESPONSE_ACK.
 * Expected Behavior: Returns LIBSPDM_STATUS_ACQUIRE_FAIL.
 **/
static void req_get_encapsulated_request_err_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;

    set_standard_state(spdm_context);

    /* {ERROR} The handler makes the next acquisition of the receiver buffer fail. */
    libspdm_register_get_encap_response_func(spdm_context,
                                             get_encap_response_fail_receiver_buffer);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);

    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
    assert_int_equal(m_last_request_code, SPDM_DELIVER_ENCAPSULATED_RESPONSE);

    libspdm_register_get_encap_response_func(spdm_context, NULL);
}

/**
 * Test 10: The transport fails to receive ENCAPSULATED_RESPONSE_ACK.
 * Expected Behavior: Returns LIBSPDM_STATUS_RECEIVE_FAIL.
 **/
static void req_get_encapsulated_request_err_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
}

/**
 * Test 11: Responder returns ENCAPSULATED_RESPONSE_ACK with SPDMVersion 1.2 in response to a 1.3
 *          DELIVER_ENCAPSULATED_RESPONSE.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 12: Responder returns only the SPDM message header of ENCAPSULATED_RESPONSE_ACK, which
 *          since SPDM 1.2 also carries AckRequestID.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_SIZE.
 **/
static void req_get_encapsulated_request_err_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
}

/**
 * Test 13: Responder returns an AckRequestID that differs from the request ID of the encapsulated
 *          request.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case13(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xD;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 14: ENCAPSULATED_RESPONSE_ACK reports slot 8 for the Requester's key. DSP0274 limits slots
 *          to 0 through 7.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case14(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xE;

    set_standard_state(spdm_context);

    req_slot_id = 0;
    status = libspdm_encapsulated_request(spdm_context, NULL, LIBSPDM_ENCAP_FLOW_GENERAL,
                                          &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 15: In an SPDM 1.3 connection where the Requester has multiple asymmetric keys,
 *          ENCAPSULATED_RESPONSE_ACK reports a slot whose key the Requester does not allow for key
 *          exchange.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case15(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xF;

    set_standard_state(spdm_context);
    spdm_context->connection_info.multi_key_conn_req = true;
    /* {ERROR} The key in slot 1 cannot be used for key exchange. */
    spdm_context->local_context.local_key_usage_bit_mask[1] =
        SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;

    req_slot_id = 0;
    status = libspdm_encapsulated_request(spdm_context, NULL, LIBSPDM_ENCAP_FLOW_GENERAL,
                                          &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->local_context.local_key_usage_bit_mask[1] = 0;
}

/**
 * Test 16: ENCAPSULATED_RESPONSE_ACK reports that it carries the Requester's slot number, but the
 *          slot number is missing.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_SIZE.
 **/
static void req_get_encapsulated_request_err_case16(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x10;

    set_standard_state(spdm_context);

    req_slot_id = 0;
    status = libspdm_encapsulated_request(spdm_context, NULL, LIBSPDM_ENCAP_FLOW_GENERAL,
                                          &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
}

/**
 * Test 17: ENCAPSULATED_RESPONSE_ACK has a reserved payload type.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case17(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x11;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 18: ENCAPSULATED_RESPONSE_ACK carries another encapsulated request, but the Requester
 *          cannot acquire the sender buffer to answer it.
 * Expected Behavior: Returns LIBSPDM_STATUS_ACQUIRE_FAIL.
 **/
static void req_get_encapsulated_request_err_case18(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x12;

    set_standard_state(spdm_context);

    /* {ERROR} The handler makes the next acquisition of the sender buffer fail. */
    libspdm_register_get_encap_response_func(spdm_context,
                                             get_encap_response_fail_sender_buffer);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);

    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
    assert_int_equal(m_last_request_code, SPDM_DELIVER_ENCAPSULATED_RESPONSE);

    libspdm_register_get_encap_response_func(spdm_context, NULL);
}

/**
 * Test 19: The Responder returns an ERROR message with ErrorCode=ResponseNotReady to
 *          GET_ENCAPSULATED_REQUEST, and RESPOND_IF_READY support is compiled out.
 * Expected Behavior: Returns LIBSPDM_STATUS_NOT_READY_PEER.
 *                    Skipped when RESPOND_IF_READY support is compiled in.
 **/
static void req_get_encapsulated_request_err_case19(void **state)
{
    #if !(LIBSPDM_RESPOND_IF_READY_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x13;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_NOT_READY_PEER);
    assert_int_equal(m_last_request_code, SPDM_GET_ENCAPSULATED_REQUEST);
    #else
    skip();
    #endif /* !(LIBSPDM_RESPOND_IF_READY_SUPPORT) */
}

/**
 * Test 20: The Responder returns an ERROR message with ErrorCode=ResponseNotReady to
 *          DELIVER_ENCAPSULATED_RESPONSE, and RESPOND_IF_READY support is compiled out.
 * Expected Behavior: Returns LIBSPDM_STATUS_NOT_READY_PEER.
 *                    Skipped when RESPOND_IF_READY support is compiled in.
 **/
static void req_get_encapsulated_request_err_case20(void **state)
{
    #if !(LIBSPDM_RESPOND_IF_READY_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x14;

    set_standard_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_NOT_READY_PEER);
    assert_int_equal(m_last_request_code, SPDM_DELIVER_ENCAPSULATED_RESPONSE);
    #else
    skip();
    #endif /* !(LIBSPDM_RESPOND_IF_READY_SUPPORT) */
}

/**
 * Test 21: In a session, the Responder returns an ERROR message to GET_ENCAPSULATED_REQUEST that
 *          ends before Param1. Outside a session the test transport pads messages to four bytes.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_SIZE.
 *                    Skipped when CHUNK_CAP support is compiled in, as libspdm then rejects the
 *                    message before libspdm_encapsulated_request processes it.
 **/
static void req_get_encapsulated_request_err_case21(void **state)
{
    #if !(LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x15;

    set_session_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, &m_session_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
    assert_int_equal(m_last_request_code, SPDM_GET_ENCAPSULATED_REQUEST);

    libspdm_free_session_id(spdm_context, m_session_id);
    #else
    skip();
    #endif /* !(LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP) */
}

/**
 * Test 22: In a session, the Responder returns an ERROR message to DELIVER_ENCAPSULATED_RESPONSE
 *          that ends before Param1. Outside a session the test transport pads messages to four
 *          bytes.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_SIZE.
 *                    Skipped when CHUNK_CAP support is compiled in, as libspdm then rejects the
 *                    message before libspdm_encapsulated_request processes it.
 **/
static void req_get_encapsulated_request_err_case22(void **state)
{
    #if !(LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x16;

    set_session_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, &m_session_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
    assert_int_equal(m_last_request_code, SPDM_DELIVER_ENCAPSULATED_RESPONSE);

    libspdm_free_session_id(spdm_context, m_session_id);
    #else
    skip();
    #endif /* !(LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP) */
}

/**
 * Test 23: ENCAPSULATED_RESPONSE_ACK designates slot 1 for the Requester, but the Requester has no
 *          certificate chain provisioned in slot 1.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case23(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xF;

    set_standard_state(spdm_context);
    spdm_context->local_context.local_cert_chain_provision[1] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[1] = 0;

    req_slot_id = 0;
    status = libspdm_encapsulated_request(spdm_context, NULL, LIBSPDM_ENCAP_FLOW_GENERAL,
                                          &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 24: ENCAPSULATED_RESPONSE_ACK designates slot 1 for the Requester, and the Requester has a
 *          certificate chain provisioned in slot 1.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS and the designated slot 1.
 **/
static void req_get_encapsulated_request_err_case24(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;
    static uint8_t cert_chain[1];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xF;

    set_standard_state(spdm_context);
    spdm_context->local_context.local_cert_chain_provision[1] = cert_chain;
    spdm_context->local_context.local_cert_chain_provision_size[1] = sizeof(cert_chain);

    req_slot_id = 0;
    status = libspdm_encapsulated_request(spdm_context, NULL, LIBSPDM_ENCAP_FLOW_GENERAL,
                                          &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(req_slot_id, 1);

    spdm_context->local_context.local_cert_chain_provision[1] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[1] = 0;
}

/**
 * Test 25: ENCAPSULATED_REQUEST is issued with an invalid session ID.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 **/
static void req_get_encapsulated_request_err_case25(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t invalid_session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x19;

    set_standard_state(spdm_context);

    invalid_session_id = 0xFFFFFFFF;
    status = libspdm_send_receive_encap_request(spdm_context, &invalid_session_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
}

/**
 * Test 26: In basic mutual authentication, the Responder encapsulates a request that the flow does
 *          not allow, and its ENCAPSULATED_RESPONSE_ACK carries another request.
 * Expected Behavior: The Requester answers the first request with ERROR(UnexpectedRequest) without
 *                    consulting the Integrator's handler, does not answer the second, and returns
 *                    LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case26(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1A;

    set_basic_mut_auth_state(spdm_context);
    /* The handler fails the flow if it is consulted. */
    libspdm_register_get_encap_response_func(spdm_context, get_encap_response_fail);

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[0], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    libspdm_register_get_encap_response_func(spdm_context, NULL);
    clear_basic_mut_auth_state(spdm_context);
}

/**
 * Test 27: In basic mutual authentication, the Responder sends GET_DIGESTS, and then GET_DIGESTS
 *          again.
 * Expected Behavior: The Requester answers the first GET_DIGESTS with DIGESTS and the second with
 *                    ERROR(UnexpectedRequest), and returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 *                    Skipped when CERT_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case27(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1B;

    set_basic_mut_auth_state(spdm_context);

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_deliver_count, 2);
    assert_int_equal(m_delivered_code[0], SPDM_DIGESTS);
    assert_int_equal(m_delivered_code[1], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[1], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */
}

/**
 * Test 28: In basic mutual authentication, the Responder sends CHALLENGE, and then GET_DIGESTS.
 * Expected Behavior: The Requester answers CHALLENGE with CHALLENGE_AUTH and GET_DIGESTS with
 *                    ERROR(UnexpectedRequest), and returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 *                    Skipped when MUT_AUTH_CAP or CHAL_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case28(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1C;

    set_basic_mut_auth_state(spdm_context);

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_deliver_count, 2);
    assert_int_equal(m_delivered_code[0], SPDM_CHALLENGE_AUTH);
    assert_int_equal(m_delivered_code[1], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[1], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP) */
}

/**
 * Test 29: In basic mutual authentication, the Responder sends GET_DIGESTS, and then ends the flow.
 * Expected Behavior: The Requester answers GET_DIGESTS with DIGESTS, and returns
 *                    LIBSPDM_STATUS_INVALID_MSG_FIELD, as the flow ends with CHALLENGE.
 *                    Skipped when CERT_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case29(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1D;

    set_basic_mut_auth_state(spdm_context);

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_DIGESTS);

    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */
}

/**
 * Test 30: In basic mutual authentication, the Responder sends GET_DIGESTS, which the Requester
 *          does not support, and then ends the flow.
 * Expected Behavior: The Requester answers GET_DIGESTS with an ERROR, and returns
 *                    LIBSPDM_STATUS_SUCCESS, as the Responder can end the flow after an ERROR.
 **/
static void req_get_encapsulated_request_err_case30(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1E;

    set_basic_mut_auth_state(spdm_context);
    spdm_context->local_context.capability.flags &= ~SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);

    clear_basic_mut_auth_state(spdm_context);
}

/**
 * Test 31: In basic mutual authentication, the Responder sends CHALLENGE, and then designates a
 *          slot for the Requester in ENCAPSULATED_RESPONSE_ACK.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 **/
static void req_get_encapsulated_request_err_case31(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1F;

    set_basic_mut_auth_state(spdm_context);

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    clear_basic_mut_auth_state(spdm_context);
}

/**
 * Test 32: In basic mutual authentication, the Responder answers GET_ENCAPSULATED_REQUEST with
 *          ERROR(NoPendingRequests).
 * Expected Behavior: Returns LIBSPDM_STATUS_ERROR_PEER, as the flow ends with CHALLENGE.
 **/
static void req_get_encapsulated_request_err_case32(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x20;

    set_standard_state(spdm_context);

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_ERROR_PEER);
    assert_int_equal(m_last_request_code, SPDM_GET_ENCAPSULATED_REQUEST);
}

/**
 * Test 33: In basic mutual authentication, the Responder sends GET_DIGESTS, which the Requester
 *          does not support, and then retries GET_DIGESTS after the ERROR.
 * Expected Behavior: The Requester answers the retried GET_DIGESTS with ERROR(UnexpectedRequest)
 *                    and returns LIBSPDM_STATUS_INVALID_MSG_FIELD, as the flow allows GET_DIGESTS
 *                    only as its first request, whatever the response to that request was.
 **/
static void req_get_encapsulated_request_err_case33(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x21;

    set_basic_mut_auth_state(spdm_context);
    spdm_context->local_context.capability.flags &= ~SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;

    status = libspdm_encapsulated_request(
        spdm_context, NULL, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_deliver_count, 2);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_delivered_code[1], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[1], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    clear_basic_mut_auth_state(spdm_context);
}

/**
 * Test 34: In session-based mutual authentication, the Responder encapsulates a request that the
 *          flow does not allow, and its ENCAPSULATED_RESPONSE_ACK carries another request. DSP0274
 *          allows only GET_DIGESTS and GET_CERTIFICATE in this flow, and the Requester shall
 *          terminate the session if it receives other requests.
 * Expected Behavior: The Requester answers the first request with ERROR(UnexpectedRequest) without
 *                    consulting the Integrator's handler, does not answer the second, returns
 *                    LIBSPDM_STATUS_INVALID_MSG_FIELD, and frees the session.
 *                    Skipped when KEY_EX_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case34(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1A;

    set_session_mut_auth_state(spdm_context);
    /* The handler fails the flow if it is consulted. */
    libspdm_register_get_encap_response_func(spdm_context, get_encap_response_fail);

    req_slot_id = 0;
    status = libspdm_encapsulated_request(
        spdm_context, &m_session_id, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH, &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_true(m_last_request_secured);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[0], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    libspdm_register_get_encap_response_func(spdm_context, NULL);
    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */
}

/**
 * Test 35: In session-based mutual authentication, the Responder sends GET_CERTIFICATE, and then
 *          designates slot 0 for the Requester in ENCAPSULATED_RESPONSE_ACK.
 * Expected Behavior: The Requester answers GET_CERTIFICATE with CERTIFICATE, returns
 *                    LIBSPDM_STATUS_SUCCESS, and keeps the session.
 *                    Skipped when KEY_EX_CAP or CERT_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case35(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x22;

    set_session_mut_auth_state(spdm_context);

    req_slot_id = 0;
    status = libspdm_encapsulated_request(
        spdm_context, &m_session_id, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH, &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_CERTIFICATE);
    assert_non_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    libspdm_free_session_id(spdm_context, m_session_id);
    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP) */
}

/**
 * Test 36: In session-based mutual authentication, the Responder encapsulates a request that the
 *          flow does not allow, and the transport then fails to receive ENCAPSULATED_RESPONSE_ACK.
 * Expected Behavior: The Requester answers the request with ERROR(UnexpectedRequest), returns
 *                    LIBSPDM_STATUS_RECEIVE_FAIL, and frees the session all the same.
 *                    Skipped when KEY_EX_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case36(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;

    set_session_mut_auth_state(spdm_context);

    req_slot_id = 0;
    status = libspdm_encapsulated_request(
        spdm_context, &m_session_id, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH, &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[0], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */
}

/**
 * Test 37: In session-based mutual authentication, the Responder encapsulates CHALLENGE, which the
 *          flow does not allow, and the Requester then cannot decrypt ENCAPSULATED_RESPONSE_ACK.
 * Expected Behavior: The Requester answers CHALLENGE with ERROR(UnexpectedRequest), frees the
 *                    session once, when it cannot decrypt the response, and returns
 *                    LIBSPDM_STATUS_CRYPTO_ERROR.
 *                    Skipped when KEY_EX_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case37(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t req_slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x23;

    set_session_mut_auth_state(spdm_context);

    req_slot_id = 0;
    status = libspdm_encapsulated_request(
        spdm_context, &m_session_id, LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH, &req_slot_id);
    assert_int_equal(status, LIBSPDM_STATUS_CRYPTO_ERROR);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[0], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */
}

/**
 * Test 38: In the general flow, the Responder sends CHALLENGE, which only basic mutual
 *          authentication allows, and then GET_DIGESTS. The Requester supports both requests.
 * Expected Behavior: The Requester answers CHALLENGE with ERROR(UnexpectedRequest) and GET_DIGESTS
 *                    with DIGESTS, and returns LIBSPDM_STATUS_SUCCESS. Unlike mutual
 *                    authentication, which the Requester shall terminate, the general flow ends
 *                    only with an ENCAPSULATED_RESPONSE_ACK that carries no request.
 *                    Skipped when CERT_CAP support is compiled out.
 **/
static void req_get_encapsulated_request_err_case38(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1C;

    set_basic_mut_auth_state(spdm_context);

    status = libspdm_send_receive_encap_request(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_deliver_count, 2);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[0], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(m_delivered_code[1], SPDM_DIGESTS);

    clear_basic_mut_auth_state(spdm_context);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */
}

/* Runs the general flow once for each possible request code of the encapsulated request, and checks
 * that only the legal requests reach a handler, whether libspdm's or the Integrator's. DSP0274
 * lists the requests that can be encapsulated, of which CHALLENGE belongs to basic mutual
 * authentication only. RESPOND_IF_READY is legal as well, since the Responder sends it after the
 * Requester has answered with ResponseNotReady. */
static void check_general_flow_requests(libspdm_context_t *spdm_context,
                                        const uint32_t *session_id)
{
    const struct {
        uint8_t request_code;
        bool requires_session;
    } legal_request[] = {
        { SPDM_GET_DIGESTS, false },
        { SPDM_GET_CERTIFICATE, false },
        { SPDM_GET_ENDPOINT_INFO, false },
        { SPDM_RESPOND_IF_READY, false },
        { SPDM_GET_SUPPORTED_EVENT_TYPES, true },
        { SPDM_SUBSCRIBE_EVENT_TYPES, true },
        { SPDM_SEND_EVENT, true },
        { SPDM_KEY_UPDATE, true },
        { SPDM_END_SESSION, true },
    };
    libspdm_return_t status;
    uint16_t request_code;
    size_t index;
    uint8_t error_code;

    libspdm_register_get_encap_response_func(spdm_context, get_encap_response_invalid_policy);

    for (request_code = 0; request_code <= UINT8_MAX; request_code++) {
        error_code = SPDM_ERROR_CODE_UNEXPECTED_REQUEST;
        for (index = 0; index < LIBSPDM_ARRAY_SIZE(legal_request); index++) {
            if (request_code != legal_request[index].request_code) {
                continue;
            }
            if (!legal_request[index].requires_session || (session_id != NULL)) {
                error_code = 0;
            } else if (libspdm_get_connection_version(spdm_context) >= SPDM_MESSAGE_VERSION_12) {
                error_code = SPDM_ERROR_CODE_SESSION_REQUIRED;
            } else {
                error_code = SPDM_ERROR_CODE_UNSPECIFIED;
            }
        }

        m_encap_request_code = (uint8_t)request_code;
        m_deliver_count = 0;

        status = libspdm_send_receive_encap_request(spdm_context, session_id);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(m_deliver_count, 1);
        assert_int_equal(m_delivered_code[0], SPDM_ERROR);
        if (error_code != 0) {
            assert_int_equal(m_delivered_param1[0], error_code);
        } else {
            /* The Requester supports none of the legal requests, so libspdm's handlers answer with
             * UnsupportedRequest. */
            assert_true((m_delivered_param1[0] == SPDM_ERROR_CODE_UNSUPPORTED_REQUEST) ||
                        (m_delivered_param1[0] == SPDM_ERROR_CODE_INVALID_POLICY));
        }
    }

    libspdm_register_get_encap_response_func(spdm_context, NULL);
}

/**
 * Test 39: In the general flow outside a session, the Responder encapsulates each possible request
 *          code in turn.
 * Expected Behavior: The Requester processes the legal requests. It answers those that require a
 *                    session with ERROR(SessionRequired) and all others with
 *                    ERROR(UnexpectedRequest), without consulting the Integrator's handler.
 **/
static void req_get_encapsulated_request_err_case39(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x24;

    set_standard_state(spdm_context);
    check_general_flow_requests(spdm_context, NULL);

    /* SPDM 1.2 is the first version that defines SessionRequired. */
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    check_general_flow_requests(spdm_context, NULL);
}

/**
 * Test 40: In the general flow within a session, the Responder encapsulates each possible request
 *          code in turn.
 * Expected Behavior: The Requester processes the legal requests, answers all others with
 *                    ERROR(UnexpectedRequest) without consulting the Integrator's handler, and
 *                    keeps the session.
 *                    Skipped when both KEY_EX_CAP and PSK_CAP support are compiled out.
 **/
static void req_get_encapsulated_request_err_case40(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x24;

    set_session_state(spdm_context);

    check_general_flow_requests(spdm_context, &m_session_id);
    assert_true(m_last_request_secured);
    assert_non_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    libspdm_free_session_id(spdm_context, m_session_id);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 41: In the general flow of SPDM 1.1 outside a session, the Responder encapsulates each
 *          possible request code in turn.
 * Expected Behavior: The Requester behaves as in test 39, except that it answers the requests that
 *                    require a session with ERROR(Unspecified), as SPDM 1.1 does not define
 *                    SessionRequired.
 **/
static void req_get_encapsulated_request_err_case41(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x24;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    check_general_flow_requests(spdm_context, NULL);
}

/**
 * Test 42: In the general flow within a session, the Responder encapsulates a GET_DIGESTS request
 *          that ends before Param2. Outside a session the test transport pads messages to four
 *          bytes.
 * Expected Behavior: The Requester answers with ERROR(UnexpectedRequest), as it does for any
 *                    request that it cannot identify, and returns LIBSPDM_STATUS_SUCCESS.
 *                    Skipped when both KEY_EX_CAP and PSK_CAP support are compiled out.
 **/
static void req_get_encapsulated_request_err_case42(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x25;

    set_session_state(spdm_context);
    m_deliver_count = 0;

    status = libspdm_send_receive_encap_request(spdm_context, &m_session_id);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_deliver_count, 1);
    assert_int_equal(m_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_delivered_param1[0], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    libspdm_free_session_id(spdm_context, m_session_id);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

int libspdm_req_get_encapsulated_request_error_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_get_encapsulated_request_err_case1),
        cmocka_unit_test(req_get_encapsulated_request_err_case2),
        cmocka_unit_test(req_get_encapsulated_request_err_case3),
        cmocka_unit_test(req_get_encapsulated_request_err_case4),
        cmocka_unit_test(req_get_encapsulated_request_err_case5),
        cmocka_unit_test(req_get_encapsulated_request_err_case6),
        cmocka_unit_test(req_get_encapsulated_request_err_case7),
        cmocka_unit_test(req_get_encapsulated_request_err_case8),
        cmocka_unit_test(req_get_encapsulated_request_err_case9),
        cmocka_unit_test(req_get_encapsulated_request_err_case10),
        cmocka_unit_test(req_get_encapsulated_request_err_case11),
        cmocka_unit_test(req_get_encapsulated_request_err_case12),
        cmocka_unit_test(req_get_encapsulated_request_err_case13),
        cmocka_unit_test(req_get_encapsulated_request_err_case14),
        cmocka_unit_test(req_get_encapsulated_request_err_case15),
        cmocka_unit_test(req_get_encapsulated_request_err_case16),
        cmocka_unit_test(req_get_encapsulated_request_err_case17),
        cmocka_unit_test(req_get_encapsulated_request_err_case18),
        cmocka_unit_test(req_get_encapsulated_request_err_case19),
        cmocka_unit_test(req_get_encapsulated_request_err_case20),
        cmocka_unit_test(req_get_encapsulated_request_err_case21),
        cmocka_unit_test(req_get_encapsulated_request_err_case22),
        cmocka_unit_test(req_get_encapsulated_request_err_case23),
        cmocka_unit_test(req_get_encapsulated_request_err_case24),
        cmocka_unit_test(req_get_encapsulated_request_err_case25),
        cmocka_unit_test(req_get_encapsulated_request_err_case26),
        cmocka_unit_test(req_get_encapsulated_request_err_case27),
        cmocka_unit_test(req_get_encapsulated_request_err_case28),
        cmocka_unit_test(req_get_encapsulated_request_err_case29),
        cmocka_unit_test(req_get_encapsulated_request_err_case30),
        cmocka_unit_test(req_get_encapsulated_request_err_case31),
        cmocka_unit_test(req_get_encapsulated_request_err_case32),
        cmocka_unit_test(req_get_encapsulated_request_err_case33),
        cmocka_unit_test(req_get_encapsulated_request_err_case34),
        cmocka_unit_test(req_get_encapsulated_request_err_case35),
        cmocka_unit_test(req_get_encapsulated_request_err_case36),
        cmocka_unit_test(req_get_encapsulated_request_err_case37),
        cmocka_unit_test(req_get_encapsulated_request_err_case38),
        cmocka_unit_test(req_get_encapsulated_request_err_case39),
        cmocka_unit_test(req_get_encapsulated_request_err_case40),
        cmocka_unit_test(req_get_encapsulated_request_err_case41),
        cmocka_unit_test(req_get_encapsulated_request_err_case42),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
