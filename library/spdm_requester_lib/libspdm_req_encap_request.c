/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP

void libspdm_register_get_encap_response_func(void *spdm_context,
                                              const libspdm_get_encap_response_func
                                              get_encap_response_func)
{
    libspdm_context_t *context;

    context = spdm_context;
    context->get_encap_response_func = (void *)get_encap_response_func;
}

/**
 * Return the GET_ENCAP_RESPONSE function via request code.
 *
 * @param  request_response_code         The SPDM request code.
 *
 * @return GET_ENCAP_RESPONSE function according to the request code.
 **/
static libspdm_get_encap_response_func
libspdm_get_encap_response_func_via_request_code(uint8_t request_response_code)
{
    typedef struct {
        uint8_t request_response_code;
        libspdm_get_encap_response_func get_encap_response_func;
    } libspdm_get_encap_response_struct_t;

    size_t index;

    const libspdm_get_encap_response_struct_t get_encap_response_struct[] = {
        #if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
        { SPDM_GET_DIGESTS, libspdm_get_encap_response_digest },
        { SPDM_GET_CERTIFICATE, libspdm_get_encap_response_certificate },
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */

        #if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
        #if LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP
        { SPDM_CHALLENGE, libspdm_get_encap_response_challenge_auth },
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP */
        #endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */

        #if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
        { SPDM_KEY_UPDATE, libspdm_get_encap_response_key_update },
        #endif /* ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) */

        #if LIBSPDM_EVENT_RECIPIENT_SUPPORT
        { SPDM_SEND_EVENT, libspdm_get_encap_response_event_ack },
        #endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */

        #if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
        { SPDM_GET_SUPPORTED_EVENT_TYPES, libspdm_get_encap_supported_event_types },
        { SPDM_SUBSCRIBE_EVENT_TYPES, libspdm_get_encap_subscribe_event_types_ack },
        #endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */

        #if LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP
        { SPDM_GET_ENDPOINT_INFO, libspdm_get_encap_response_endpoint_info },
        #endif /* LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP */
    };

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(get_encap_response_struct); index++) {
        if (request_response_code == get_encap_response_struct[index].request_response_code) {
            return get_encap_response_struct[index].get_encap_response_func;
        }
    }
    return NULL;
}

/**
 * This function processes encapsulated request.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  encap_request_size   Size, in bytes, of the request data buffer.
 * @param  encap_request        A pointer to a destination buffer to store the request.
 * @param  encap_response_size  Size, in bytes, of the response data buffer.
 * @param  encap_response       A pointer to a destination buffer to store the response.
 **/
static libspdm_return_t libspdm_process_encapsulated_request(libspdm_context_t *spdm_context,
                                                             libspdm_session_info_t *session_info,
                                                             size_t encap_request_size,
                                                             void *encap_request,
                                                             size_t *encap_response_size,
                                                             void *encap_response)
{
    libspdm_get_encap_response_func get_encap_response_func;
    spdm_message_header_t *spdm_requester;

    spdm_requester = encap_request;

    libspdm_reset_message_buffer_via_encap_request_code(
        spdm_context, session_info, spdm_requester->request_response_code);

    get_encap_response_func = libspdm_get_encap_response_func_via_request_code(
        spdm_requester->request_response_code);
    if (get_encap_response_func == NULL) {
        get_encap_response_func =
            (libspdm_get_encap_response_func)spdm_context->get_encap_response_func;
    }
    if (get_encap_response_func != NULL) {
        return get_encap_response_func(
            spdm_context, encap_request_size, encap_request,
            encap_response_size, encap_response);
    } else {
        return libspdm_generate_encap_error_response(
            spdm_context, SPDM_ERROR_CODE_UNEXPECTED_REQUEST,
            0, encap_response_size, encap_response);
    }
}

/**
 * Determine whether the Responder can send an encapsulated request at this point of basic mutual
 * authentication. The flow allows only GET_DIGESTS, GET_CERTIFICATE and CHALLENGE, in that order,
 * and ends with CHALLENGE. Either of the first two can be omitted, and GET_CERTIFICATE can be
 * repeated to retrieve a certificate chain in portions.
 *
 * @param  last_request_code  The previous encapsulated request of the flow, or 0 if there is none.
 * @param  request_code       The encapsulated request.
 *
 * @retval true   The request is legal.
 * @retval false  The request is not legal.
 **/
static bool libspdm_is_basic_mut_auth_request_legal(uint8_t last_request_code,
                                                    uint8_t request_code)
{
    switch (request_code) {
    case SPDM_GET_DIGESTS:
        return last_request_code == 0;
    case SPDM_GET_CERTIFICATE:
    case SPDM_CHALLENGE:
        return (last_request_code == 0) || (last_request_code == SPDM_GET_DIGESTS) ||
               (last_request_code == SPDM_GET_CERTIFICATE);
    default:
        return false;
    }
}

/**
 * Determine whether the Responder can send an encapsulated request in session-based mutual
 * authentication. The flow allows only GET_DIGESTS and GET_CERTIFICATE.
 *
 * @param  request_code  The encapsulated request.
 *
 * @retval true   The request is legal.
 * @retval false  The request is not legal.
 **/
static bool libspdm_is_session_mut_auth_request_legal(uint8_t request_code)
{
    return (request_code == SPDM_GET_DIGESTS) || (request_code == SPDM_GET_CERTIFICATE);
}

/**
 * Determine whether the Responder can send an encapsulated request in the general flow, which is
 * the flow outside of mutual authentication.
 *
 * @param  spdm_version  The negotiated SPDM version.
 * @param  in_session    Whether the flow is within a session.
 * @param  request_code  The encapsulated request.
 *
 * @return 0 if the request is legal, or else the ErrorCode with which the Requester answers it.
 **/
static uint8_t libspdm_get_general_request_error_code(uint8_t spdm_version, bool in_session,
                                                      uint8_t request_code)
{
    switch (request_code) {
    case SPDM_GET_DIGESTS:
    case SPDM_GET_CERTIFICATE:
    case SPDM_GET_ENDPOINT_INFO:
    case SPDM_RESPOND_IF_READY:
        return 0;
    case SPDM_GET_SUPPORTED_EVENT_TYPES:
    case SPDM_SUBSCRIBE_EVENT_TYPES:
    case SPDM_SEND_EVENT:
    case SPDM_KEY_UPDATE:
    case SPDM_END_SESSION:
        if (in_session) {
            return 0;
        } else if (spdm_version >= SPDM_MESSAGE_VERSION_12) {
            return SPDM_ERROR_CODE_SESSION_REQUIRED;
        } else {
            return SPDM_ERROR_CODE_UNSPECIFIED;
        }
    default:
        return SPDM_ERROR_CODE_UNEXPECTED_REQUEST;
    }
}

/**
 * Exchanges encapsulated requests and responses until the flow ends, as
 * libspdm_encapsulated_request describes.
 *
 * If the Responder sends an encapsulated request that session-based mutual authentication does
 * not allow then terminate_session is set to true, whether or not the Requester can then deliver
 * its ERROR message and receive the Responder's reply.
 *
 * @param  spdm_context        A pointer to the SPDM context.
 * @param  session_id          The session of the flow, or NULL if the flow is outside a session.
 * @param  flow_type           The type of the encapsulated flow.
 * @param  req_slot_id_param   The slot that the Responder designates for the Requester.
 * @param  terminate_session   Whether the Requester must terminate the session.
 **/
static libspdm_return_t libspdm_process_encapsulated_flow(libspdm_context_t *spdm_context,
                                                          const uint32_t *session_id,
                                                          libspdm_encap_flow_type_t flow_type,
                                                          uint8_t *req_slot_id_param,
                                                          bool *terminate_session)
{
    libspdm_return_t status;
    uint8_t *spdm_request;
    size_t spdm_request_size;
    spdm_get_encapsulated_request_request_t
    *spdm_get_encapsulated_request_request;
    spdm_deliver_encapsulated_response_request_t
    *spdm_deliver_encapsulated_response_request;
    uint8_t *spdm_response;
    size_t spdm_response_size;
    spdm_encapsulated_request_response_t *libspdm_encapsulated_request_response;
    spdm_encapsulated_response_ack_response_t
    *spdm_encapsulated_response_ack_response;
    libspdm_session_info_t *session_info;
    uint8_t request_id;
    void *encapsulated_request;
    size_t encapsulated_request_size;
    void *encapsulated_response;
    size_t encapsulated_response_size;
    size_t ack_header_size;
    uint8_t request_code;
    uint8_t last_request_code;
    uint8_t encap_error_code;
    bool terminate_flow;
    bool encap_error_delivered;

    uint8_t *message;
    size_t message_size;
    size_t transport_header_size;

    #if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
    spdm_get_digest_request_t *get_digests;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */

    if (!libspdm_is_encap_supported(spdm_context)) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    if (session_id != NULL) {
        session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
        if (session_info == NULL) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        LIBSPDM_ASSERT((flow_type == LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH) ||
                       (flow_type == LIBSPDM_ENCAP_FLOW_GENERAL));
    } else {
        session_info = NULL;
        LIBSPDM_ASSERT((flow_type == LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH) ||
                       (flow_type == LIBSPDM_ENCAP_FLOW_GENERAL));
    }

    last_request_code = 0;
    encap_error_delivered = false;

    /* Cache */
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_reset_message_mut_c(spdm_context);

    if (session_id == NULL) {
        spdm_context->last_spdm_request_session_id_valid = false;
        spdm_context->last_spdm_request_session_id = 0;
    } else {
        spdm_context->last_spdm_request_session_id_valid = true;
        spdm_context->last_spdm_request_session_id = *session_id;
    }

    if ((flow_type == LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH) && (session_info != NULL) &&
        (session_info->mut_auth_requested ==
         SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS)) {
#if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
        get_digests = (void *)spdm_context->last_spdm_request;
        get_digests->header.spdm_version = libspdm_get_connection_version (spdm_context);
        get_digests->header.request_response_code = SPDM_GET_DIGESTS;
        get_digests->header.param1 = 0;
        get_digests->header.param2 = 0;
        spdm_context->last_spdm_request_size = sizeof(spdm_get_digest_request_t);
        encapsulated_request = (void *)spdm_context->last_spdm_request;
        encapsulated_request_size = spdm_context->last_spdm_request_size;
        request_id = 0;
#else /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
#endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */
    } else {
        transport_header_size = spdm_context->local_context.capability.transport_header_size;
        status = libspdm_acquire_sender_buffer (spdm_context, &message_size, (void **)&message);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        LIBSPDM_ASSERT (message_size >= transport_header_size +
                        spdm_context->local_context.capability.transport_tail_size);
        spdm_request = (void *)(message + transport_header_size);
        spdm_request_size = message_size - transport_header_size -
                            spdm_context->local_context.capability.transport_tail_size;

        spdm_context->crypto_request = true;
        spdm_get_encapsulated_request_request = (void *)spdm_request;
        spdm_get_encapsulated_request_request->header.spdm_version =
            libspdm_get_connection_version (spdm_context);
        spdm_get_encapsulated_request_request->header
        .request_response_code = SPDM_GET_ENCAPSULATED_REQUEST;
        spdm_get_encapsulated_request_request->header.param1 = 0;
        spdm_get_encapsulated_request_request->header.param2 = 0;
        spdm_request_size = sizeof(spdm_get_encapsulated_request_request_t);
        libspdm_reset_message_buffer_via_request_code
            (spdm_context, session_info,
            spdm_get_encapsulated_request_request->header.request_response_code);
        status = libspdm_send_spdm_request(spdm_context, session_id, spdm_request_size,
                                           spdm_request);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            libspdm_release_sender_buffer (spdm_context);
            return status;
        }
        libspdm_release_sender_buffer (spdm_context);
        spdm_get_encapsulated_request_request = (void *)spdm_context->last_spdm_request;

        /* receive */

        status = libspdm_acquire_receiver_buffer (spdm_context, &message_size, (void **)&message);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        LIBSPDM_ASSERT (message_size >= transport_header_size);
        spdm_response = (void *)(message);
        spdm_response_size = message_size;

        status = libspdm_receive_spdm_response(
            spdm_context, session_id, &spdm_response_size,
            (void **)&spdm_response);
        libspdm_encapsulated_request_response = (void *)spdm_response;
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            libspdm_release_receiver_buffer (spdm_context);
            return status;
        }
        if (spdm_response_size < sizeof(spdm_message_header_t)) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_SIZE;
        }
        if (libspdm_encapsulated_request_response->header.request_response_code == SPDM_ERROR) {
            const uint8_t error_code = libspdm_encapsulated_request_response->header.param1;

            if (flow_type == LIBSPDM_ENCAP_FLOW_GENERAL) {
                /* Responder can send NoPendingRequests or UnexpectedRequest if it has no
                 * encapsulated request for the Requester. */
                if ((libspdm_get_connection_version(spdm_context) >= SPDM_MESSAGE_VERSION_13) &&
                    (error_code == SPDM_ERROR_CODE_NO_PENDING_REQUESTS)) {
                    libspdm_release_receiver_buffer (spdm_context);
                    return LIBSPDM_STATUS_SUCCESS;
                }
                if ((libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_13) &&
                    (error_code == SPDM_ERROR_CODE_UNEXPECTED_REQUEST)) {
                    libspdm_release_receiver_buffer (spdm_context);
                    return LIBSPDM_STATUS_SUCCESS;
                }
            }
            status = libspdm_handle_error_response_main(
                spdm_context, session_id,
                &spdm_response_size, (void **)&spdm_response,
                SPDM_GET_ENCAPSULATED_REQUEST, SPDM_ENCAPSULATED_REQUEST);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                libspdm_release_receiver_buffer (spdm_context);
                return status;
            }
            libspdm_encapsulated_request_response = (void *)spdm_response;
        }
        if (libspdm_encapsulated_request_response->header.spdm_version !=
            spdm_get_encapsulated_request_request->header.spdm_version) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }

        if (libspdm_encapsulated_request_response->header.request_response_code !=
            SPDM_ENCAPSULATED_REQUEST) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
        if (spdm_response_size <= sizeof(spdm_encapsulated_request_response_t)) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_SIZE;
        }

        request_id = libspdm_encapsulated_request_response->header.param1;

        encapsulated_request = (void *)(libspdm_encapsulated_request_response + 1);
        encapsulated_request_size =
            spdm_response_size - sizeof(spdm_encapsulated_request_response_t);

        libspdm_copy_mem (spdm_context->last_spdm_request,
                          libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                          encapsulated_request,
                          encapsulated_request_size);
        spdm_context->last_spdm_request_size = encapsulated_request_size;
        encapsulated_request = (void *)spdm_context->last_spdm_request;

        libspdm_release_receiver_buffer (spdm_context);
    }

    while (true) {
        /* Process request. */
        transport_header_size = spdm_context->local_context.capability.transport_header_size;
        status = libspdm_acquire_sender_buffer (spdm_context, &message_size, (void **)&message);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        LIBSPDM_ASSERT (message_size >= transport_header_size +
                        spdm_context->local_context.capability.transport_tail_size);
        spdm_request = (void *)(message + transport_header_size);
        spdm_request_size = message_size - transport_header_size -
                            spdm_context->local_context.capability.transport_tail_size;

        spdm_context->crypto_request = true;
        spdm_deliver_encapsulated_response_request = (void *)spdm_request;
        spdm_deliver_encapsulated_response_request->header.spdm_version =
            libspdm_get_connection_version (spdm_context);
        spdm_deliver_encapsulated_response_request->header.request_response_code =
            SPDM_DELIVER_ENCAPSULATED_RESPONSE;
        spdm_deliver_encapsulated_response_request->header.param1 = request_id;
        spdm_deliver_encapsulated_response_request->header.param2 = 0;
        encapsulated_response = (void *)(spdm_deliver_encapsulated_response_request + 1);
        encapsulated_response_size =
            spdm_request_size - sizeof(spdm_deliver_encapsulated_response_request_t);

        request_code = 0;
        if (encapsulated_request_size >= sizeof(spdm_message_header_t)) {
            request_code = ((spdm_message_header_t *)encapsulated_request)->request_response_code;
        }
        /* A request that the flow does not allow is answered with an ERROR. Mutual authentication
         * then ends, whereas only the Responder can end the general flow. */
        encap_error_code = 0;
        switch (flow_type) {
        case LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH:
            terminate_flow = !libspdm_is_basic_mut_auth_request_legal(last_request_code,
                                                                      request_code);
            last_request_code = request_code;
            break;
        case LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH:
            /* The session ends as well. */
            terminate_flow = !libspdm_is_session_mut_auth_request_legal(request_code);
            *terminate_session = terminate_flow;
            break;
        case LIBSPDM_ENCAP_FLOW_GENERAL:
        default:
            terminate_flow = false;
            encap_error_code = libspdm_get_general_request_error_code(
                libspdm_get_connection_version(spdm_context), session_id != NULL, request_code);
            break;
        }
        if (terminate_flow) {
            encap_error_code = SPDM_ERROR_CODE_UNEXPECTED_REQUEST;
        }

        if (encap_error_code != 0) {
            status = libspdm_generate_encap_error_response(
                spdm_context, encap_error_code, 0,
                &encapsulated_response_size, encapsulated_response);
        } else {
            status = libspdm_process_encapsulated_request(
                spdm_context, session_info, encapsulated_request_size,
                encapsulated_request, &encapsulated_response_size,
                encapsulated_response);
        }
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            libspdm_release_sender_buffer (spdm_context);
            return status;
        }
        encap_error_delivered =
            (encapsulated_response_size >= sizeof(spdm_message_header_t)) &&
            (((spdm_message_header_t *)encapsulated_response)->request_response_code ==
             SPDM_ERROR);

        spdm_request_size =
            sizeof(spdm_deliver_encapsulated_response_request_t) + encapsulated_response_size;
        status = libspdm_send_spdm_request(
            spdm_context, session_id, spdm_request_size,
            spdm_request);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            libspdm_release_sender_buffer (spdm_context);
            return status;
        }
        libspdm_release_sender_buffer (spdm_context);
        spdm_deliver_encapsulated_response_request = (void *)spdm_context->last_spdm_request;

        /* Receive. */
        status = libspdm_acquire_receiver_buffer (spdm_context, &message_size, (void **)&message);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        LIBSPDM_ASSERT (message_size >= transport_header_size);
        spdm_response = (void *)(message);
        spdm_response_size = message_size;

        status = libspdm_receive_spdm_response(
            spdm_context, session_id, &spdm_response_size,
            (void **)&spdm_response);
        spdm_encapsulated_response_ack_response = (void *)spdm_response;
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            libspdm_release_receiver_buffer (spdm_context);
            return status;
        }
        if (terminate_flow) {
            /* The flow has ended, whatever the Responder sent. */
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
        if (spdm_response_size < sizeof(spdm_message_header_t)) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_SIZE;
        }
        if (spdm_encapsulated_response_ack_response->header.request_response_code == SPDM_ERROR) {
            status = libspdm_handle_error_response_main(
                spdm_context, session_id,
                &spdm_response_size, (void **)&spdm_response,
                SPDM_DELIVER_ENCAPSULATED_RESPONSE,
                SPDM_ENCAPSULATED_RESPONSE_ACK);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                libspdm_release_receiver_buffer (spdm_context);
                return status;
            }
            spdm_encapsulated_response_ack_response = (void *)spdm_response;
        } else if (spdm_encapsulated_response_ack_response->header.request_response_code !=
                   SPDM_ENCAPSULATED_RESPONSE_ACK) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
        if (spdm_encapsulated_response_ack_response->header.spdm_version !=
            spdm_deliver_encapsulated_response_request->header.spdm_version) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
        if (spdm_encapsulated_response_ack_response->header.spdm_version >=
            SPDM_MESSAGE_VERSION_12) {
            ack_header_size = sizeof(spdm_encapsulated_response_ack_response_t);
        } else {
            ack_header_size = sizeof(spdm_message_header_t);
        }
        if (spdm_response_size < ack_header_size) {
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_SIZE;
        }

        if (spdm_encapsulated_response_ack_response->header.spdm_version >=
            SPDM_MESSAGE_VERSION_12) {
            if (spdm_encapsulated_response_ack_response->ack_request_id !=
                spdm_deliver_encapsulated_response_request->header.param1) {
                libspdm_release_receiver_buffer (spdm_context);
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;
            }
        }

        switch (spdm_encapsulated_response_ack_response->header.param2) {
        case SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT:
            libspdm_release_receiver_buffer (spdm_context);
            /* Basic mutual authentication ends with CHALLENGE. Before then the Responder can only
             * end the flow in response to an ERROR from the Requester. */
            if ((flow_type == LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH) &&
                (last_request_code != SPDM_CHALLENGE) && !encap_error_delivered) {
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;
            }
            return LIBSPDM_STATUS_SUCCESS;
        case SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT:
            break;
        case SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER:
            /* Only session-based mutual authentication designates the Requester's slot. */
            if (flow_type == LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH) {
                libspdm_release_receiver_buffer (spdm_context);
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;
            }
            if (spdm_response_size >= ack_header_size + sizeof(uint8_t)) {
                if ((req_slot_id_param != NULL) && (*req_slot_id_param == 0)) {
                    *req_slot_id_param =
                        *((uint8_t *)spdm_encapsulated_response_ack_response + ack_header_size);
                    /* 0xFF or 0xF slot is not allowed. */
                    if (*req_slot_id_param >= SPDM_MAX_SLOT_COUNT) {
                        libspdm_release_receiver_buffer (spdm_context);
                        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
                    }
                    /* The Responder shall not designate a slot that is not provisioned. */
                    if (spdm_context->local_context.local_cert_chain_provision[
                            *req_slot_id_param] == NULL) {
                        libspdm_release_receiver_buffer (spdm_context);
                        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
                    }

                    if ((spdm_encapsulated_response_ack_response->header.spdm_version >=
                         SPDM_MESSAGE_VERSION_13) &&
                        spdm_context->connection_info.multi_key_conn_req) {
                        if ((spdm_context->local_context.local_key_usage_bit_mask[*req_slot_id_param
                             ] & SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE) == 0) {
                            libspdm_release_receiver_buffer (spdm_context);
                            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
                        }
                    }
                }
                libspdm_release_receiver_buffer (spdm_context);
                return LIBSPDM_STATUS_SUCCESS;
            } else {
                libspdm_release_receiver_buffer (spdm_context);
                return LIBSPDM_STATUS_INVALID_MSG_SIZE;
            }
            break;
        default:
            libspdm_release_receiver_buffer (spdm_context);
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
        request_id = spdm_encapsulated_response_ack_response->header.param1;

        encapsulated_request =
            ((uint8_t *)spdm_encapsulated_response_ack_response + ack_header_size);
        encapsulated_request_size = spdm_response_size - ack_header_size;

        libspdm_copy_mem (spdm_context->last_spdm_request,
                          libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                          encapsulated_request,
                          encapsulated_request_size);
        spdm_context->last_spdm_request_size = encapsulated_request_size;
        encapsulated_request = (void *)spdm_context->last_spdm_request;

        libspdm_release_receiver_buffer (spdm_context);
    }

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_encapsulated_request(libspdm_context_t *spdm_context,
                                              const uint32_t *session_id,
                                              libspdm_encap_flow_type_t flow_type,
                                              uint8_t *req_slot_id_param)
{
    libspdm_return_t status;
    bool terminate_session;

    terminate_session = false;
    status = libspdm_process_encapsulated_flow(spdm_context, session_id, flow_type,
                                               req_slot_id_param, &terminate_session);

    /* Sending or receiving can have freed the session already. */
    if (terminate_session &&
        (libspdm_get_session_info_via_session_id(spdm_context, *session_id) != NULL)) {
        libspdm_free_session_id(spdm_context, *session_id);
    }

    return status;
}

libspdm_return_t libspdm_send_receive_encap_request(void *spdm_context, const uint32_t *session_id)
{
    return libspdm_encapsulated_request(spdm_context, session_id, LIBSPDM_ENCAP_FLOW_GENERAL, NULL);
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
