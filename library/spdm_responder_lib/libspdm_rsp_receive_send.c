/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_secured_message_lib.h"

libspdm_get_spdm_response_func libspdm_get_response_func_via_request_code(uint8_t request_code)
{
    switch (request_code) {
    case SPDM_GET_VERSION: return libspdm_get_response_version;
    case SPDM_GET_CAPABILITIES: return libspdm_get_response_capabilities;
    case SPDM_NEGOTIATE_ALGORITHMS: return libspdm_get_response_algorithms;

    #if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
    case SPDM_GET_DIGESTS: return libspdm_get_response_digests;
    case SPDM_GET_CERTIFICATE: return libspdm_get_response_certificate;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */

    #if LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP
    case SPDM_CHALLENGE: return libspdm_get_response_challenge_auth;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    case SPDM_GET_MEASUREMENTS: return libspdm_get_response_measurements;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_MEL_CAP
    case SPDM_GET_MEASUREMENT_EXTENSION_LOG: return libspdm_get_response_measurement_extension_log;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEL_CAP */

    #if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    case SPDM_KEY_EXCHANGE: return libspdm_get_response_key_exchange;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
    case SPDM_PSK_EXCHANGE: return libspdm_get_response_psk_exchange;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    case SPDM_GET_ENCAPSULATED_REQUEST: return libspdm_get_response_encapsulated_request;
    case SPDM_DELIVER_ENCAPSULATED_RESPONSE: return libspdm_get_response_encapsulated_response_ack;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    case SPDM_RESPOND_IF_READY: return libspdm_get_response_respond_if_ready;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    #if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    case SPDM_FINISH: return libspdm_get_response_finish;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
    case SPDM_PSK_FINISH: return libspdm_get_response_psk_finish;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP*/

    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    case SPDM_END_SESSION: return libspdm_get_response_end_session;
    #if LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP
    case SPDM_HEARTBEAT: return libspdm_get_response_heartbeat;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP */
    case SPDM_KEY_UPDATE: return libspdm_get_response_key_update;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP || LIBSPDM_ENABLE_CAPABILITY_PSK_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP
    case SPDM_GET_ENDPOINT_INFO: return libspdm_get_response_endpoint_info;
    #endif /*LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_CSR_CAP
    case SPDM_GET_CSR: return libspdm_get_response_csr;
    #endif /*LIBSPDM_ENABLE_CAPABILITY_CSR_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP
    case SPDM_SET_CERTIFICATE: return libspdm_get_response_set_certificate;
    #endif /*LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
    case SPDM_GET_KEY_PAIR_INFO: return libspdm_get_response_key_pair_info;
    #endif /*LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
    case SPDM_SET_KEY_PAIR_INFO: return libspdm_get_response_set_key_pair_info_ack;
    #endif /*LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP*/

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    case SPDM_CHUNK_GET: return libspdm_get_response_chunk_get;
    case SPDM_CHUNK_SEND: return libspdm_get_response_chunk_send;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    #if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
    case SPDM_GET_SUPPORTED_EVENT_TYPES: return libspdm_get_response_supported_event_types;
    case SPDM_SUBSCRIBE_EVENT_TYPES: return libspdm_get_response_subscribe_event_types_ack;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */

    #if LIBSPDM_EVENT_RECIPIENT_SUPPORT
    case SPDM_SEND_EVENT: return libspdm_get_response_event_ack;
    #endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */

    #if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES
    case SPDM_VENDOR_DEFINED_REQUEST: return libspdm_get_vendor_defined_response;
    #endif /*LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES*/

    default: return NULL;
    }
}

/**
 * Return the GET_SPDM_RESPONSE function via last request.
 *
 * @param  spdm_context                  The SPDM context for the device.
 *
 * @return GET_SPDM_RESPONSE function according to the last request.
 **/
static libspdm_get_spdm_response_func libspdm_get_response_func_via_last_request(
    libspdm_context_t *spdm_context)
{
    spdm_message_header_t *spdm_request;

    spdm_request = (void *)spdm_context->last_spdm_request;
    return libspdm_get_response_func_via_request_code(spdm_request->request_response_code);
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * Return whether a request would interrupt a chunk transfer that is in progress. Only the chunk
 * messages of that transfer and GET_VERSION may be received during one.
 *
 * @param  spdm_context       The SPDM context for the device.
 * @param  get_response_func  The GET_SPDM_RESPONSE function of the request.
 **/
static bool libspdm_request_interrupts_chunk_transfer(
    const libspdm_context_t *spdm_context, libspdm_get_spdm_response_func get_response_func)
{
    if (get_response_func == libspdm_get_response_version) {
        return false;
    }
    if (spdm_context->chunk_context.get.chunk_in_use &&
        (get_response_func != libspdm_get_response_chunk_get)) {
        return true;
    }
    if (spdm_context->chunk_context.send.chunk_in_use &&
        (get_response_func != libspdm_get_response_chunk_send)) {
        return true;
    }
    return false;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

libspdm_return_t libspdm_process_request(void *spdm_context, uint32_t **session_id,
                                         bool *is_app_message,
                                         size_t request_size, void *request)
{
    libspdm_context_t *context;
    void *temp_session_context;
    libspdm_return_t status;
    libspdm_session_info_t *session_info;
    uint32_t *message_session_id;
    uint8_t *decoded_message_ptr;
    size_t decoded_message_size;
    uint8_t *backup_decoded_message_ptr;
    size_t backup_decoded_message_size;
    bool result;
    bool reset_key_update;

    context = spdm_context;
    size_t transport_header_size;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;

    if (request == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (request_size == 0) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmReceiveRequest[.] ...\n"));

    message_session_id = NULL;
    context->last_spdm_request_session_id_valid = false;
    context->last_spdm_request_size =
        libspdm_get_scratch_buffer_last_spdm_request_capacity(context);

    /* always use scratch buffer for the request.
     * if it is secured message, this scratch buffer will be used.
     * if it is normal message, the request ptr will point to receiver buffer. */
    transport_header_size = context->local_context.capability.transport_header_size;
    libspdm_get_scratch_buffer (context, (void **)&scratch_buffer, &scratch_buffer_size);
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    decoded_message_ptr = scratch_buffer +
                          libspdm_get_scratch_buffer_secure_message_offset() +
                          transport_header_size;
    decoded_message_size = libspdm_get_scratch_buffer_secure_message_capacity(context) -
                           transport_header_size;
    #else
    decoded_message_ptr = scratch_buffer + transport_header_size;
    decoded_message_size = scratch_buffer_size - transport_header_size;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    backup_decoded_message_ptr = decoded_message_ptr;
    backup_decoded_message_size = decoded_message_size;

    status = context->transport_decode_message(
        context, &message_session_id, is_app_message, true,
        request_size, request, &decoded_message_size,
        (void **)&decoded_message_ptr);

    reset_key_update = false;
    temp_session_context = NULL;

    if (status == LIBSPDM_STATUS_SESSION_TRY_DISCARD_KEY_UPDATE) {
        /* Failed to decode, but have backup keys. Try rolling back before aborting.
         * message_session_id must be valid for libspdm to have attempted decryption. */
        if (message_session_id == NULL) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        temp_session_context = libspdm_get_secured_message_context_via_session_id(
            context, libspdm_read_uint32((const uint8_t *)message_session_id));
        if (temp_session_context == NULL) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }

        result = libspdm_activate_update_session_data_key(
            temp_session_context, LIBSPDM_KEY_UPDATE_ACTION_REQUESTER, false);
        if (!result) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        libspdm_trigger_key_update_callback(
            context, libspdm_read_uint32((const uint8_t *)message_session_id),
            LIBSPDM_KEY_UPDATE_OPERATION_DISCARD_UPDATE,
            LIBSPDM_KEY_UPDATE_ACTION_REQUESTER);

        /* Retry decoding message with backup Requester key.
         * Must reset some of the parameters in case they were modified */
        message_session_id = NULL;
        decoded_message_ptr = backup_decoded_message_ptr;
        decoded_message_size = backup_decoded_message_size;
        status = context->transport_decode_message(
            context, &message_session_id, is_app_message, true,
            request_size, request, &decoded_message_size,
            (void **)&decoded_message_ptr);

        reset_key_update = true;
    }

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "transport_decode_message : %x\n", status));
        if (context->last_spdm_error.error_code != 0) {
            /* If the SPDM error code is Non-Zero, the Responder must send the error message back to the Requester.
             * In this case, return SUCCESS and let caller invoke libspdm_build_response() to send an ERROR message.*/
            *session_id = &context->last_spdm_error.session_id;
            *is_app_message = false;
            return LIBSPDM_STATUS_SUCCESS;
        }
        return status;
    }

    /* Handle special case for bi-directional communication:
     * If the Requester returns RESPONSE_NOT_READY error to KEY_UPDATE, the Responder needs
     * to activate backup key to parse the error. Then later the Requester will return SUCCESS,
     * the Responder needs new key. So restore the environment by
     * libspdm_create_update_session_data_key() again.*/
    if (reset_key_update) {
        /* temp_session_context and message_session_id must necessarily
         * be valid for the code to reach here. */
        if (temp_session_context == NULL || message_session_id == NULL) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        result = libspdm_create_update_session_data_key(
            temp_session_context, LIBSPDM_KEY_UPDATE_ACTION_REQUESTER);
        if (!result) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        libspdm_trigger_key_update_callback(
            context, libspdm_read_uint32((const uint8_t *)message_session_id),
            LIBSPDM_KEY_UPDATE_OPERATION_CREATE_UPDATE,
            LIBSPDM_KEY_UPDATE_ACTION_REQUESTER);
    }

    /*
     * decoded_message may contain padding zeros due to transport layer alignment requirements.
     * trim the decoded_message size to the maximum data_transfer_size.
     */
    decoded_message_size = LIBSPDM_MIN(decoded_message_size,
                                       context->local_context.capability.data_transfer_size);

    context->last_spdm_request_size = decoded_message_size;
    libspdm_copy_mem (context->last_spdm_request,
                      libspdm_get_scratch_buffer_last_spdm_request_capacity(context),
                      decoded_message_ptr,
                      decoded_message_size);
    libspdm_zero_mem (decoded_message_ptr, decoded_message_size);

    if (!(*is_app_message)) {
        /* Check for minimal SPDM message size. */
        if (context->last_spdm_request_size < sizeof(spdm_message_header_t)) {
            return LIBSPDM_STATUS_UNSUPPORTED_CAP;
        }
    }

    *session_id = message_session_id;

    if (message_session_id != NULL) {
        session_info = libspdm_get_session_info_via_session_id(context,
                                                               libspdm_read_uint32(
                                                                   (const uint8_t *)message_session_id));
        if (session_info == NULL) {
            return LIBSPDM_STATUS_UNSUPPORTED_CAP;
        }
        context->last_spdm_request_session_id = libspdm_read_uint32((const uint8_t *)message_session_id);
        context->last_spdm_request_session_id_valid = true;
        /* message_session_id points into the received message and may be misaligned.
         * Return the aligned copy instead. */
        *session_id = &context->last_spdm_request_session_id;
    }

    if (*is_app_message) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmReceiveRequest[%x] app msg, size (0x%zx): \n",
                       (message_session_id != NULL) ? libspdm_read_uint32((const uint8_t *)message_session_id) : 0,
                       context->last_spdm_request_size));
    } else {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmReceiveRequest[%x] msg %s(0x%x), size (0x%zx): \n",
                       (message_session_id != NULL) ? libspdm_read_uint32((const uint8_t *)message_session_id) : 0,
                       libspdm_get_code_str(((spdm_message_header_t *)context->last_spdm_request)->
                                            request_response_code),
                       ((spdm_message_header_t *)context->last_spdm_request)->request_response_code,
                       context->last_spdm_request_size));
    }
    LIBSPDM_INTERNAL_DUMP_HEX((uint8_t *)context->last_spdm_request,
                              context->last_spdm_request_size);

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Notify the session state to a session APP.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    The session_id of a session.
 * @param  session_state                 The state of a session.
 **/
static void libspdm_trigger_session_state_callback(libspdm_context_t *spdm_context,
                                                   uint32_t session_id,
                                                   libspdm_session_state_t session_state)
{
    if (spdm_context->spdm_session_state_callback != NULL) {
        ((libspdm_session_state_callback_func)
         spdm_context->spdm_session_state_callback)(spdm_context, session_id, session_state);
    }
}

void libspdm_set_session_state(libspdm_context_t *spdm_context,
                               uint32_t session_id,
                               libspdm_session_state_t session_state)
{
    libspdm_session_info_t *session_info;
    libspdm_session_state_t old_session_state;

    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    if (session_info == NULL) {
        return;
    }

    old_session_state = libspdm_secured_message_get_session_state(
        session_info->secured_message_context);
    if (old_session_state != session_state) {
        libspdm_secured_message_set_session_state(
            session_info->secured_message_context, session_state);
        libspdm_trigger_session_state_callback(
            spdm_context, session_info->session_id, session_state);
    }
}

libspdm_return_t libspdm_terminate_session(
    void *spdm_context, uint32_t session_id)
{
    libspdm_session_info_t *session_info;

    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    if (session_info == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    libspdm_set_session_state(spdm_context, session_id, LIBSPDM_SESSION_STATE_NOT_STARTED);
    libspdm_free_session_id(spdm_context, session_id);
    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Notify the connection state to an SPDM context register.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  connection_state              Indicate the SPDM connection state.
 **/
static void libspdm_trigger_connection_state_callback(libspdm_context_t *spdm_context,
                                                      libspdm_connection_state_t connection_state)
{
    if (spdm_context->spdm_connection_state_callback != NULL) {
        ((libspdm_connection_state_callback_func)
         spdm_context->spdm_connection_state_callback)(spdm_context, connection_state);
    }
}

void libspdm_set_connection_state(libspdm_context_t *spdm_context,
                                  libspdm_connection_state_t connection_state)
{
    if (spdm_context->connection_info.connection_state != connection_state) {
        spdm_context->connection_info.connection_state = connection_state;
        libspdm_trigger_connection_state_callback(spdm_context, connection_state);
    }
}

void libspdm_trigger_key_update_callback(void *spdm_context, uint32_t session_id,
                                         libspdm_key_update_operation_t key_update_op,
                                         libspdm_key_update_action_t key_update_action)
{
    libspdm_context_t *context;

    context = spdm_context;
    if (context->spdm_key_update_callback != NULL) {
        ((libspdm_key_update_callback_func)
         context->spdm_key_update_callback)(context, session_id, key_update_op, key_update_action);
    }
}

bool libspdm_is_request_unexpected_for_mut_auth_encap(libspdm_context_t *spdm_context,
                                                      const uint32_t *session_id,
                                                      uint8_t request_code,
                                                      uint8_t *error_code)
{
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    /* During session-based mutual authentication, enforce that the Requester sends
     * the next request required by the mut_auth_requested bits, before the flow
     * advances (while response_state is still NORMAL).
     *
     * This keys off session_info->mut_auth_requested rather than the encapsulated
     * context's flow_type. MUT_AUTH_REQUESTED (bit 0) has no encapsulated flow, so its
     * flow_type is never set, and it is legal without ENCAP_CAP. */
    libspdm_session_info_t *mut_auth_session_info = NULL;

    if (session_id != NULL) {
        mut_auth_session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
    } else if ((spdm_context->latest_session_id != INVALID_SESSION_ID) &&
               libspdm_is_capabilities_flag_supported(
                   spdm_context, false,
                   SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
                   SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP)) {
        /* With handshake in the clear the session's handshake messages, including the
         * encapsulated flow, are sent outside of a session, so the enforcement below
         * applies to the channel outside of a session. */
        mut_auth_session_info = libspdm_get_session_info_via_session_id(
            spdm_context, spdm_context->latest_session_id);
    }

    if ((mut_auth_session_info != NULL) &&
        (spdm_context->response_state == LIBSPDM_RESPONSE_STATE_NORMAL)) {
        libspdm_session_state_t session_state;
        uint8_t expected_code = 0;
        uint8_t reject_error_code = SPDM_ERROR_CODE_UNEXPECTED_REQUEST;
        bool encap_flow_started = false;

        #if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
        /* This only constrains the first request after KEY_EXCHANGE_RSP. Once the
         * encapsulated flow has issued a request the messages that advance it are governed
         * by the per-channel enforcement below. */
        encap_flow_started = mut_auth_session_info->encap_context.has_last_encap_request;
        #endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

        session_state = libspdm_secured_message_get_session_state(
            mut_auth_session_info->secured_message_context);
        if ((session_state == LIBSPDM_SESSION_STATE_HANDSHAKING) && !encap_flow_started) {
            switch (mut_auth_session_info->mut_auth_requested) {
            case SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED:
                expected_code = SPDM_FINISH;
                break;
            case SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST:
                expected_code = SPDM_GET_ENCAPSULATED_REQUEST;
                break;
            case SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS:
                expected_code = SPDM_DELIVER_ENCAPSULATED_RESPONSE;
                /* The optimized flow has already started, as the encapsulated request
                 * accompanied KEY_EXCHANGE_RSP, so any other request is in flight rather
                 * than unexpected. */
                reject_error_code = SPDM_ERROR_CODE_REQUEST_IN_FLIGHT;
                break;
            default:
                break;
            }
        }
        /* Outside of a session GET_VERSION is also legal, as it resets the connection.
         * The chunk transfer messages are also legal, as they deliver the response that
         * started the flow. */
        if ((expected_code != 0) && (request_code != expected_code) &&
            (request_code != SPDM_CHUNK_GET) && (request_code != SPDM_CHUNK_SEND) &&
            ((session_id != NULL) || (request_code != SPDM_GET_VERSION))) {
            *error_code = reject_error_code;
            return true;
        }
    }

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    /* During basic mutual authentication, once the Responder has signaled mutual
     * authentication in its CHALLENGE_AUTH response, the next request from the Requester
     * must be GET_ENCAPSULATED_REQUEST, until the flow has issued an encapsulated request.
     * GET_VERSION is excluded because it resets the connection, and the chunk transfer
     * messages are excluded because a large CHALLENGE_AUTH is delivered by CHUNK_GET. */
    if ((session_id == NULL) &&
        (spdm_context->encap_context.flow_type == LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH) &&
        !spdm_context->encap_context.has_last_encap_request &&
        (request_code != SPDM_GET_ENCAPSULATED_REQUEST) && (request_code != SPDM_CHUNK_GET) &&
        (request_code != SPDM_CHUNK_SEND) && (request_code != SPDM_GET_VERSION)) {
        *error_code = SPDM_ERROR_CODE_UNEXPECTED_REQUEST;
        return true;
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    /* An encapsulated flow is tracked per channel, so a flow in one secure session does
     * not block requests in another session or outside of a session. While a flow is in
     * progress on this channel only the messages that advance it, or that reset the
     * connection, are legal. */
    {
        const libspdm_encap_context_t *channel_encap_context =
            libspdm_get_encap_context_via_last_request(spdm_context);

        if ((channel_encap_context != NULL) &&
            (channel_encap_context->flow_type != LIBSPDM_ENCAP_FLOW_NONE)) {
            switch (request_code) {
            case SPDM_GET_ENCAPSULATED_REQUEST:
            case SPDM_DELIVER_ENCAPSULATED_RESPONSE:
            case SPDM_GET_VERSION:
            case SPDM_CHUNK_GET:
            case SPDM_CHUNK_SEND:
                break;
            default:
                *error_code = SPDM_ERROR_CODE_REQUEST_IN_FLIGHT;
                return true;
            }
        }
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
        else if ((channel_encap_context != NULL) && channel_encap_context->response_not_ready) {
            /* The flow was terminated by an encapsulated ERROR(ResponseNotReady), but the
             * encapsulated request is still outstanding. The Requester must return to the
             * flow so the Responder can reissue it with RESPOND_IF_READY. GET_VERSION is
             * also allowed outside of a session, as it resets the connection. */
            if ((request_code != SPDM_GET_ENCAPSULATED_REQUEST) &&
                ((session_id != NULL) || (request_code != SPDM_GET_VERSION))) {
                *error_code = SPDM_ERROR_CODE_REQUEST_IN_FLIGHT;
                return true;
            }
        }
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

    return false;
}

void libspdm_reset_transcripts_via_request(libspdm_context_t *spdm_context,
                                           const uint32_t *session_id, uint8_t request_code)
{
    void *session_info;

    switch (request_code) {
    case SPDM_CHUNK_SEND:
    case SPDM_CHUNK_GET:
    case SPDM_RESPOND_IF_READY:
        /* These transfer or repeat another request, which has its own rules. */
        return;
    case SPDM_GET_ENCAPSULATED_REQUEST:
    case SPDM_DELIVER_ENCAPSULATED_RESPONSE:
        /* The session of the flow can differ from the session of the message, so the handlers of
         * these requests reset the transcripts. */
        return;
    default:
        break;
    }

    session_info = NULL;
    if (session_id != NULL) {
        session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
    } else if (request_code == SPDM_FINISH) {
        /* FINISH belongs to the session even if the handshake is in the clear. */
        session_info = libspdm_get_session_info_via_session_id(spdm_context,
                                                               spdm_context->latest_session_id);
    }
    libspdm_reset_message_buffer_via_request_code(spdm_context, session_info, request_code);
}

libspdm_return_t libspdm_build_response(void *spdm_context, const uint32_t *session_id,
                                        bool is_app_message,
                                        size_t *response_size,
                                        void **response)
{
    libspdm_context_t *context;
    uint8_t *my_response;
    size_t my_response_size;
    libspdm_return_t status;
    libspdm_get_spdm_response_func get_response_func;
    libspdm_session_info_t *session_info;
    spdm_message_header_t *spdm_request;
    spdm_message_header_t *spdm_response;
    size_t transport_header_size;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t request_response_code;
    uint32_t actual_size;
    bool is_large_response;

    #if LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP
    bool result;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP */

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    uint8_t *large_buffer;
    size_t large_buffer_size;
    libspdm_chunk_info_t *get_info;
    size_t chunk_send_ack_response_header_size;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    context = spdm_context;
    status = LIBSPDM_STATUS_UNSUPPORTED_CAP;

    /* For secure message, set up my_response to scratch buffer
     * For non-secure message, set up my_response to sender buffer*/
    transport_header_size = context->local_context.capability.transport_header_size;
    if (session_id != NULL) {
        libspdm_get_scratch_buffer (context, (void **)&scratch_buffer, &scratch_buffer_size);
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        my_response = scratch_buffer + libspdm_get_scratch_buffer_secure_message_offset() +
                      transport_header_size;
        my_response_size = libspdm_get_scratch_buffer_secure_message_capacity(context) -
                           transport_header_size -
                           context->local_context.capability.transport_tail_size;
        #else
        my_response = scratch_buffer + transport_header_size;
        my_response_size = scratch_buffer_size - transport_header_size -
                           context->local_context.capability.transport_tail_size;
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    } else {
        my_response = (uint8_t *)*response + transport_header_size;
        my_response_size = *response_size - transport_header_size -
                           context->local_context.capability.transport_tail_size;
    }
    libspdm_zero_mem(my_response, my_response_size);

    spdm_response = (void *)my_response;

    if (context->last_spdm_error.error_code != 0) {
        /* Error in libspdm_process_request(), so send the error message directly. */
        switch (context->last_spdm_error.error_code) {
        case SPDM_ERROR_CODE_DECRYPT_ERROR:
            /* session ID is valid. Use it to encrypt the error message.*/
            if ((context->handle_error_return_policy &
                 LIBSPDM_DATA_HANDLE_ERROR_RETURN_POLICY_DROP_ON_DECRYPT_ERROR) == 0) {
                status = libspdm_generate_error_response(
                    context, SPDM_ERROR_CODE_DECRYPT_ERROR, 0,
                    &my_response_size, my_response);
            } else {
                /**
                 * just ignore this message
                 * return UNSUPPORTED and clear response_size to continue the dispatch without send response
                 **/
                *response_size = 0;
                status = LIBSPDM_STATUS_UNSUPPORTED_CAP;
            }
            break;
        case SPDM_ERROR_CODE_INVALID_SESSION:
            /**
             * don't use session ID, because libspdm doesn't know which session ID to use.
             * just ignore this message
             * return UNSUPPORTED and clear response_size to continue the dispatch without send response
             **/
            *response_size = 0;
            status = LIBSPDM_STATUS_UNSUPPORTED_CAP;
            break;
        default:
            LIBSPDM_ASSERT(false);
            status = LIBSPDM_STATUS_UNSUPPORTED_CAP;
        }

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            if ((session_id != NULL) &&
                (context->last_spdm_error.error_code == SPDM_ERROR_CODE_DECRYPT_ERROR)) {
                libspdm_free_session_id(context, *session_id);
            }
            return status;
        }

        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmSendResponse[%x]: msg %s(0x%x), size (0x%zx): \n",
                       (session_id != NULL) ? *session_id : 0,
                       libspdm_get_code_str(spdm_response->request_response_code),
                       spdm_response->request_response_code, my_response_size));
        LIBSPDM_INTERNAL_DUMP_HEX(my_response, my_response_size);

        status = context->transport_encode_message(
            context, session_id, false, false,
            my_response_size, my_response, response_size, response);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            if ((session_id != NULL) &&
                ((status == LIBSPDM_STATUS_SEQUENCE_NUMBER_OVERFLOW) ||
                 (status == LIBSPDM_STATUS_CRYPTO_ERROR))) {
                libspdm_free_session_id(context, *session_id);
            }
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "transport_encode_message : %x\n", status));
            return status;
        }

        if ((session_id != NULL) &&
            (context->last_spdm_error.error_code == SPDM_ERROR_CODE_DECRYPT_ERROR)) {
            libspdm_free_session_id(context, *session_id);
        }

        libspdm_zero_mem(&context->last_spdm_error, sizeof(context->last_spdm_error));
        return LIBSPDM_STATUS_SUCCESS;
    }

    if (session_id != NULL) {
        session_info = libspdm_get_session_info_via_session_id(context, *session_id);
        if (session_info == NULL) {
            return LIBSPDM_STATUS_UNSUPPORTED_CAP;
        }
    }

    if (*response == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if ((response_size == NULL) || (*response_size == 0)) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmSendResponse[%x] ...\n",
                   (session_id != NULL) ? *session_id : 0));

    spdm_request = (void *)context->last_spdm_request;
    if (context->last_spdm_request_size == 0) {
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    get_response_func = NULL;
    if (!is_app_message) {
        get_response_func = libspdm_get_response_func_via_last_request(context);

        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        /* Per DSP0274: The chunked transfer shall not be interrupted by any commands
         * that are not part of the chunk transfer sequence, with the exception of
         * GET_VERSION. The Responder shall return ErrorCode=UnexpectedRequest if an
         * unexpected command is received during the chunked transfer. These error codes
         * shall not interrupt the chunk transfer sequence. */
        if (libspdm_request_interrupts_chunk_transfer(context, get_response_func)) {
            status = libspdm_generate_error_response(
                context, SPDM_ERROR_CODE_UNEXPECTED_REQUEST, 0,
                &my_response_size, my_response);
            goto response_dispatched;
        }
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

        if (get_response_func != NULL) {
            uint8_t reject_error_code = 0;

            if (libspdm_is_request_unexpected_for_mut_auth_encap(
                    context, session_id, spdm_request->request_response_code, &reject_error_code)) {
                status = libspdm_generate_error_response(
                    context, reject_error_code, 0, &my_response_size, my_response);
            } else {
                libspdm_reset_transcripts_via_request(
                    context, session_id, spdm_request->request_response_code);
                status = get_response_func(
                    context,
                    context->last_spdm_request_size,
                    context->last_spdm_request,
                    &my_response_size, my_response);
            }
        } else {
            libspdm_reset_transcripts_via_request(
                context, session_id, spdm_request->request_response_code);
        }
    }
    if (is_app_message || (get_response_func == NULL)) {
        if (context->get_response_func != NULL) {
            status = ((libspdm_get_response_func) context->get_response_func)(
                context, session_id, is_app_message,
                context->last_spdm_request_size,
                context->last_spdm_request,
                &my_response_size, my_response);
        } else {
            status = LIBSPDM_STATUS_UNSUPPORTED_CAP;
        }
    }

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
response_dispatched:
    if (libspdm_get_connection_version(context) < SPDM_MESSAGE_VERSION_14) {
        chunk_send_ack_response_header_size = sizeof(spdm_chunk_send_ack_response_t);
    } else {
        chunk_send_ack_response_header_size = sizeof(spdm_chunk_send_ack_response_14_t);
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    if (status == LIBSPDM_STATUS_SUCCESS) {
        LIBSPDM_ASSERT (my_response_size <= context->local_context.capability.max_spdm_msg_size);
        /* large SPDM message is the SPDM message whose size is greater than the DataTransferSize of the receiving
         * SPDM endpoint or greater than the transmit buffer size of the sending SPDM endpoint */
        is_large_response =
            ((context->connection_info.capability.data_transfer_size != 0) &&
             (my_response_size > context->connection_info.capability.data_transfer_size)) ||
            ((context->local_context.capability.sender_data_transfer_size != 0) &&
             (my_response_size > context->local_context.capability.sender_data_transfer_size));

        /* The response is too large if it is larger than the Requester's MaxSPDMmsgSize, or if it
         * is a large SPDM message and the endpoints cannot transfer it in chunks. */
        if (((context->connection_info.capability.max_spdm_msg_size != 0) &&
             (my_response_size > context->connection_info.capability.max_spdm_msg_size)) ||
            (is_large_response &&
             !libspdm_is_capabilities_flag_supported(
                 context, false, SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP,
                 SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP))) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "response size (0x%zx) is too large\n",
                           my_response_size));
            if (libspdm_get_connection_version(context) >= SPDM_MESSAGE_VERSION_12) {
                actual_size = (uint32_t)my_response_size;
                status = libspdm_generate_extended_error_response(
                    context, SPDM_ERROR_CODE_RESPONSE_TOO_LARGE, 0, sizeof(uint32_t),
                    (uint8_t *)&actual_size, &my_response_size, my_response);
            } else {
                /* ResponseTooLarge is not defined before SPDM 1.2. */
                status = libspdm_generate_error_response(
                    context, SPDM_ERROR_CODE_UNSPECIFIED, 0, &my_response_size, my_response);
            }
        } else if (is_large_response) {
            #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP

            get_info = &context->chunk_context.get;

            /* Saving multiple large responses is not an expected use case.
             * Therefore, if the requester did not perform chunk_get requests for
             * previous large responses, they will be lost. */
            if (get_info->chunk_in_use) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                               "Warning: Overwriting previous unrequested chunk_get info.\n"));
            }

            libspdm_get_scratch_buffer(context, (void **)&scratch_buffer, &scratch_buffer_size);

            /* The first section of the scratch
             * buffer may be used for other purposes. Use only after that section. */
            large_buffer = (uint8_t *)scratch_buffer +
                           libspdm_get_scratch_buffer_large_message_offset(spdm_context);
            large_buffer_size = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);

            get_info->chunk_in_use = true;
            get_info->session_id_valid = context->last_spdm_request_session_id_valid;
            get_info->session_id = context->last_spdm_request_session_id;
            /* Increment chunk_handle here as opposed to end of chunk_get handler
             * in case requester never issues chunk_get. */
            get_info->chunk_handle++;
            get_info->chunk_seq_no = 0;
            get_info->chunk_bytes_transferred = 0;
            get_info->large_message_capacity = large_buffer_size;

            libspdm_zero_mem(large_buffer, large_buffer_size);

            /* It's possible that the large response that was to be sent to the requester was
             * a CHUNK_SEND_ACK + non-chunk response. In this case, to prevent chunking within
             * chunking, only send back the actual response, by saving only non-chunk portion
             * in the scratch buffer, used to respond to the next CHUNK_GET request. */
            if (((spdm_message_header_t *)my_response)
                ->request_response_code == SPDM_CHUNK_SEND_ACK) {
                libspdm_copy_mem(large_buffer, large_buffer_size,
                                 my_response + chunk_send_ack_response_header_size,
                                 my_response_size - chunk_send_ack_response_header_size);
                get_info->large_message = large_buffer;
                get_info->large_message_size =
                    my_response_size - chunk_send_ack_response_header_size;
            } else {
                libspdm_copy_mem(large_buffer, large_buffer_size, my_response, my_response_size);

                get_info->large_message = large_buffer;
                get_info->large_message_size = my_response_size;
            }
            if (is_app_message) {
                get_info->large_message_code = 0;
            } else {
                get_info->large_message_code =
                    ((spdm_message_header_t *)get_info->large_message)->request_response_code;
            }

            status = libspdm_generate_extended_error_response(context,
                                                              SPDM_ERROR_CODE_LARGE_RESPONSE, 0,
                                                              sizeof(uint8_t),
                                                              &get_info->chunk_handle,
                                                              &my_response_size, my_response);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                goto done;
            }
            #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
        }
    }

    /* if return the status: Responder drop the response
     * just ignore this message
     * return UNSUPPORTED and clear response_size to continue the dispatch without send response.*/
    if ((my_response_size == 0) && (status == LIBSPDM_STATUS_UNSUPPORTED_CAP)) {
        *response_size = 0;
        status = LIBSPDM_STATUS_UNSUPPORTED_CAP;
        goto done;
    }

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        status = libspdm_generate_error_response(
            context, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST,
            spdm_request->request_response_code, &my_response_size, my_response);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            goto done;
        }
    }

    if (is_app_message) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmSendResponse[%x]: app msg, size (0x%zx): \n",
                       (session_id != NULL) ? *session_id : 0, my_response_size));
    } else {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmSendResponse[%x]: msg %s(0x%x), size (0x%zx): \n",
                       (session_id != NULL) ? *session_id : 0,
                       libspdm_get_code_str(spdm_response->request_response_code),
                       spdm_response->request_response_code,
                       my_response_size));
    }
    LIBSPDM_INTERNAL_DUMP_HEX(my_response, my_response_size);

    status = context->transport_encode_message(
        context, session_id, is_app_message, false,
        my_response_size, my_response, response_size, response);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        if ((session_id != NULL) &&
            ((status == LIBSPDM_STATUS_SEQUENCE_NUMBER_OVERFLOW) ||
             (status == LIBSPDM_STATUS_CRYPTO_ERROR))) {
            libspdm_free_session_id(context, *session_id);
        }
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "transport_encode_message : %x\n", status));
        goto done;
    }

    if (is_app_message) {
        /* Application data has no request response code, and 0 matches none of the cases below. */
        request_response_code = 0;
    } else {
        request_response_code = spdm_response->request_response_code;
    }

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    switch (request_response_code) {
    case SPDM_CHUNK_SEND_ACK:
        if (my_response_size > chunk_send_ack_response_header_size) {
            request_response_code =
                ((spdm_message_header_t *)(my_response + chunk_send_ack_response_header_size))
                ->request_response_code;
        }
        break;
    case SPDM_CHUNK_RESPONSE:
        if ((spdm_response->param1 & SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK) != 0) {
            request_response_code = context->chunk_context.get.large_message_code;
        }
        break;
    default:
        break;
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    if (session_id != NULL) {
        switch (request_response_code) {
        case SPDM_FINISH_RSP:
            if (!libspdm_is_capabilities_flag_supported(
                    context, false,
                    SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP)) {
                libspdm_set_session_state(
                    context, *session_id,
                    LIBSPDM_SESSION_STATE_ESTABLISHED);
            }
            break;
        case SPDM_PSK_FINISH_RSP:
            libspdm_set_session_state(context, *session_id, LIBSPDM_SESSION_STATE_ESTABLISHED);
            break;
        case SPDM_END_SESSION_ACK:
            #if LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP
            if ((session_info->heartbeat_period != 0) &&
                libspdm_is_capabilities_flag_supported(
                    context, false,
                    SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP,
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP)) {
                result = libspdm_stop_watchdog(spdm_context, *session_id);
                if (!result) {
                    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "libspdm_stop_watchdog error\n"));
                    /* No need to return error for internal watchdog error. */
                }
            }
            #endif /* LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP */
            libspdm_terminate_session(context, *session_id);
            break;
        default:
            #if LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP
            if ((session_info->heartbeat_period != 0) &&
                libspdm_is_capabilities_flag_supported(
                    context, false,
                    SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP,
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP)) {
                /* reset watchdog in any session messages. */
                result = libspdm_reset_watchdog(spdm_context, *session_id);
                if (!result) {
                    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "libspdm_reset_watchdog error\n"));
                    /* No need to return error for internal watchdog error. */
                }
            }
            #endif /* LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP */
            break;
        }
    } else {
        switch (request_response_code) {
        case SPDM_FINISH_RSP:
            if (libspdm_is_capabilities_flag_supported(
                    context, false,
                    SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP)) {
                libspdm_set_session_state(
                    context,
                    context->latest_session_id,
                    LIBSPDM_SESSION_STATE_ESTABLISHED);
            }
            break;
        default:
            /* No session state update needed */
            break;
        }
    }

    status = LIBSPDM_STATUS_SUCCESS;
done:
    if (context->session_id_to_terminate != INVALID_SESSION_ID) {
        /* The response has been encoded, with the session's keys if it is in the session, so the
         * session can now end. */
        libspdm_terminate_session(context, context->session_id_to_terminate);
        context->session_id_to_terminate = INVALID_SESSION_ID;
    }
    if (session_id != NULL) {
        /* clean plain text in scratch buffer */
        libspdm_zero_mem (my_response, my_response_size);
    }
    libspdm_zero_mem (context->last_spdm_request,
                      libspdm_get_scratch_buffer_last_spdm_request_capacity(context));
    context->last_spdm_request_size = 0;
    context->last_spdm_request_session_id_valid = false;
    return status;
}

void libspdm_register_get_response_func(void *context, libspdm_get_response_func get_response_func)
{
    libspdm_context_t *spdm_context;

    spdm_context = context;
    spdm_context->get_response_func = (void *)get_response_func;
}

void libspdm_register_session_state_callback_func(
    void *spdm_context,
    libspdm_session_state_callback_func spdm_session_state_callback)
{
    libspdm_context_t *context;

    LIBSPDM_ASSERT(spdm_context != NULL);

    context = spdm_context;

    context->spdm_session_state_callback = (void *)spdm_session_state_callback;
}

void libspdm_register_connection_state_callback_func(
    void *spdm_context,
    libspdm_connection_state_callback_func spdm_connection_state_callback)
{
    libspdm_context_t *context;

    LIBSPDM_ASSERT(spdm_context != NULL);

    context = spdm_context;
    context->spdm_connection_state_callback = (void *)spdm_connection_state_callback;
}

void libspdm_register_key_update_callback_func(
    void *spdm_context, libspdm_key_update_callback_func spdm_key_update_callback)
{
    libspdm_context_t *context;

    LIBSPDM_ASSERT(spdm_context != NULL);

    context = spdm_context;
    context->spdm_key_update_callback = (void *)spdm_key_update_callback;
}
