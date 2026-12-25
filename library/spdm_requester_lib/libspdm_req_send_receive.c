/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

libspdm_return_t libspdm_send_request(void *spdm_context, const uint32_t *session_id,
                                      bool is_app_message,
                                      size_t request_size, void *request)
{
    libspdm_context_t *context;
    libspdm_return_t status;
    uint8_t *message;
    size_t message_size;
    uint64_t timeout;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    size_t transport_header_size;
    uint8_t *sender_buffer;
    size_t sender_buffer_size;

    context = spdm_context;

    if (is_app_message) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_send_spdm_request[%x] app msg, size (0x%zx): \n",
                       (session_id != NULL) ? *session_id : 0x0, request_size));
    } else {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_send_spdm_request[%x] msg %s(0x%x), size (0x%zx): \n",
                       (session_id != NULL) ? *session_id : 0x0,
                       libspdm_get_code_str(((spdm_message_header_t *)request)->
                                            request_response_code),
                       ((spdm_message_header_t *)request)->request_response_code, request_size));
    }
    LIBSPDM_INTERNAL_DUMP_HEX(request, request_size);

    transport_header_size = context->local_context.capability.transport_header_size;
    libspdm_get_scratch_buffer(context, (void **)&scratch_buffer, &scratch_buffer_size);
    libspdm_get_sender_buffer(context, (void **)&sender_buffer, &sender_buffer_size);

    /* This is a problem because original code assumes request is in the sender buffer,
     * when it can really be using the scratch space for chunking.
     * Did not want to modify all request handlers to pass this information,
     * so just making the determination here by examining scratch/sender buffers.
     * This may be something that should be refactored in the future. */
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* If message is in the scratch buffer then sender_buffer can/will be NULL, so first check for
     * NULLness before performing pointer arithmetic with it. */
    if ((sender_buffer != NULL) && ((uint8_t *)request >= sender_buffer) &&
        ((uint8_t *)request < (sender_buffer + sender_buffer_size))) {
        message = sender_buffer;
        message_size = sender_buffer_size;
    } else {
        if ((uint8_t *)request >=
            scratch_buffer + libspdm_get_scratch_buffer_sender_receiver_offset(spdm_context)
            && (uint8_t *)request <
            scratch_buffer + libspdm_get_scratch_buffer_sender_receiver_offset(spdm_context)
            + libspdm_get_scratch_buffer_sender_receiver_capacity(spdm_context)) {
            message = scratch_buffer +
                      libspdm_get_scratch_buffer_sender_receiver_offset(spdm_context);
            message_size = libspdm_get_scratch_buffer_sender_receiver_capacity(spdm_context);
        } else if ((uint8_t *)request >=
                   scratch_buffer +
                   libspdm_get_scratch_buffer_large_sender_receiver_offset(spdm_context)
                   && (uint8_t *)request <
                   scratch_buffer +
                   libspdm_get_scratch_buffer_large_sender_receiver_offset(spdm_context) +
                   libspdm_get_scratch_buffer_large_sender_receiver_capacity(spdm_context)) {
            message = scratch_buffer +
                      libspdm_get_scratch_buffer_large_sender_receiver_offset(spdm_context);
            message_size = libspdm_get_scratch_buffer_large_sender_receiver_capacity(spdm_context);
        }
    }
    #else /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    message = sender_buffer;
    message_size = sender_buffer_size;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    if (session_id != NULL) {
        /* For a secured message, copy the message from the sender buffer to the scratch buffer.
         * transport_message is always in sender buffer. */

        libspdm_copy_mem (scratch_buffer + transport_header_size,
                          scratch_buffer_size - transport_header_size,
                          request, request_size);
        request = scratch_buffer + transport_header_size;
    }

    /* backup it to last_spdm_request, because the caller wants to compare it with response */
    if (((const spdm_message_header_t *)request)->request_response_code != SPDM_RESPOND_IF_READY
        && ((const spdm_message_header_t *)request)->request_response_code != SPDM_CHUNK_GET
        && ((const spdm_message_header_t *)request)->request_response_code != SPDM_CHUNK_SEND) {
        libspdm_copy_mem (context->last_spdm_request,
                          libspdm_get_scratch_buffer_last_spdm_request_capacity(context),
                          request,
                          request_size);
        context->last_spdm_request_size = request_size;
    }

    status = context->transport_encode_message(
        context, session_id, is_app_message, true, request_size,
        request, &message_size, (void **)&message);
    if (session_id != NULL) {
        /* clean up secure message which was copied to scratch buffer */
        libspdm_zero_mem(request, request_size);
    }
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "transport_encode_message status - %x\n", status));
        if ((session_id != NULL) &&
            ((status == LIBSPDM_STATUS_SEQUENCE_NUMBER_OVERFLOW) ||
             (status == LIBSPDM_STATUS_CRYPTO_ERROR))) {
            libspdm_free_session_id(context, *session_id);
        }
        return status;
    }

    #if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if (context->async_context.running) {
        /* From here on the transport can have sent the message, or a part of it. */
        context->async_context.exchange_open = true;
    }
    #endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

    timeout = context->local_context.capability.rtt;
    status = context->send_message(context, message_size, message, timeout);

    #if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if ((status == LIBSPDM_STATUS_SEND_PENDING) && context->async_context.running) {
        /* The message is encoded once. libspdm_async_continue gives the same message to
         * libspdm_device_send_message_func again. */
        context->async_context.send_pending = true;
        context->async_context.send_message_size = message_size;
        context->async_context.send_message = message;
        #if LIBSPDM_ENABLE_MSG_LOG
        context->async_context.send_msg_log_size_valid = false;
        #endif /* LIBSPDM_ENABLE_MSG_LOG */
        return LIBSPDM_STATUS_SUCCESS;
    }
    #endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "libspdm_send_spdm_request[%x] status - %x\n",
                       (session_id != NULL) ? *session_id : 0x0, status));
    }

    return status;
}

/**
 * This function returns the timeout that libspdm_receive_response passes to
 * libspdm_device_receive_message_func.
 **/
uint64_t libspdm_get_response_timeout(const libspdm_context_t *spdm_context)
{
    if (spdm_context->crypto_request) {
        return spdm_context->local_context.capability.rtt +
               ((uint64_t)1 << spdm_context->connection_info.capability.ct_exponent);
    } else {
        return spdm_context->local_context.capability.rtt +
               spdm_context->local_context.capability.st1;
    }
}

/**
 * This function does what libspdm_receive_response does with the transport message that it
 * received.
 **/
libspdm_return_t libspdm_decode_response(void *spdm_context, const uint32_t *session_id,
                                         bool is_app_message,
                                         size_t message_size, void *message,
                                         size_t *response_size,
                                         void **response)
{
    libspdm_context_t *context;
    void *temp_session_context;
    libspdm_return_t status;
    uint32_t *message_session_id;
    uint32_t message_id;
    bool is_message_app_message;
    size_t transport_header_size;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    void *backup_response;
    size_t backup_response_size;
    bool reset_key_update;
    bool result;

    context = spdm_context;

    /*
     * The storage transport encoding, defined by DSP0286, does not indicate
     * in the transport data whether the message is in a secure session. This is
     * different to most other transport encodings, which includes session
     * information in the encoding.
     *
     * As such, if the message is in a secure session (session_id != NULL), set
     * message_session_id to be non-NULL to indicate to the lower layer
     * that the message is in a secure session.
     */
    if (session_id != NULL) {
        message_session_id = &message_id;
        message_id = *session_id;
    } else {
        message_session_id = NULL;
    }
    is_message_app_message = false;

    /* always use scratch buffer for the response.
     * if it is secured message, this scratch buffer will be used.
     * if it is normal message, the response ptr will point to receiver buffer. */
    transport_header_size = context->local_context.capability.transport_header_size;
    libspdm_get_scratch_buffer (context, (void **)&scratch_buffer, &scratch_buffer_size);
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    *response = scratch_buffer + libspdm_get_scratch_buffer_secure_message_offset() +
                transport_header_size;
    *response_size = libspdm_get_scratch_buffer_secure_message_capacity(context) -
                     transport_header_size;
    #else
    *response = scratch_buffer + transport_header_size;
    *response_size = scratch_buffer_size - transport_header_size;
    #endif

    backup_response = *response;
    backup_response_size = *response_size;

    status = context->transport_decode_message(
        context, &message_session_id, &is_message_app_message,
        false, message_size, message, response_size, response);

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
            temp_session_context, LIBSPDM_KEY_UPDATE_ACTION_RESPONDER, false);
        if (!result) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }

        /* Retry decoding message with backup Requester key.
         * Must reset some of the parameters in case they were modified */
        if (session_id != NULL) {
            libspdm_write_uint32((uint8_t *)message_session_id, *session_id);
        } else {
            message_session_id = NULL;
        }
        is_message_app_message = false;
        *response = backup_response;
        *response_size = backup_response_size;
        status = context->transport_decode_message(
            context, &message_session_id, &is_message_app_message,
            false, message_size, message, response_size, response);

        reset_key_update = true;
    }

    /*
     * decoded_message may contain padding zeros due to transport layer alignment requirements.
     * trim the decoded_message size to the maximum data_transfer_size.
     */
    *response_size = LIBSPDM_MIN(*response_size, context->local_context.capability.data_transfer_size);

    if (session_id != NULL) {
        if (message_session_id == NULL) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                           "libspdm_receive_spdm_response[%x] GetSessionId - NULL\n",
                           (session_id != NULL) ? *session_id : 0x0));
            goto error;
        }
        if (libspdm_read_uint32((const uint8_t *)message_session_id) != *session_id) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                           "libspdm_receive_spdm_response[%x] GetSessionId - %x\n",
                           (session_id != NULL) ? *session_id : 0x0,
                           libspdm_read_uint32((const uint8_t *)message_session_id)));
            goto error;
        }
    } else {
        if (message_session_id != NULL) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                           "libspdm_receive_spdm_response[%x] GetSessionId - %x\n",
                           (session_id != NULL) ? *session_id : 0x0,
                           libspdm_read_uint32((const uint8_t *)message_session_id)));
            goto error;
        }
    }

    if ((is_app_message && !is_message_app_message) ||
        (!is_app_message && is_message_app_message)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_receive_spdm_response[%x] app_message mismatch\n",
                       (session_id != NULL) ? *session_id : 0x0));
        goto error;
    }

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        if ((session_id != NULL) &&
            (context->last_spdm_error.error_code == SPDM_ERROR_CODE_DECRYPT_ERROR)) {
            libspdm_free_session_id(context, *session_id);
        }
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_receive_spdm_response[%x] status - %x\n",
                       (session_id != NULL) ? *session_id : 0x0, status));
    } else if (is_app_message) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_receive_spdm_response[%x] app msg, size (0x%zx): \n",
                       (session_id != NULL) ? *session_id : 0x0, *response_size));
        LIBSPDM_INTERNAL_DUMP_HEX(*response, *response_size);
    } else {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_receive_spdm_response[%x] msg %s(0x%x), size (0x%zx): \n",
                       (session_id != NULL) ? *session_id : 0x0,
                       libspdm_get_code_str(((spdm_message_header_t *)*response)->
                                            request_response_code),
                       ((spdm_message_header_t *)*response)->request_response_code,
                       *response_size));
        LIBSPDM_INTERNAL_DUMP_HEX(*response, *response_size);
    }

    /* Handle special case:
     * If the Responder returns RESPONSE_NOT_READY error to KEY_UPDATE, the Requester needs
     * to activate backup key to parse the error. Then later the Responder will return SUCCESS,
     * the Requester needs new key. So restore the environment by
     * libspdm_create_update_session_data_key() again.*/
    if (reset_key_update) {
        /* temp_session_context and message_session_id must necessarily
         * be valid for the code to reach here. */
        if (temp_session_context == NULL || message_session_id == NULL) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        result = libspdm_create_update_session_data_key(
            temp_session_context, LIBSPDM_KEY_UPDATE_ACTION_RESPONDER);
        if (!result) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
    }

    return status;

error:
    if (context->last_spdm_error.error_code == SPDM_ERROR_CODE_DECRYPT_ERROR) {
        return LIBSPDM_STATUS_SESSION_MSG_ERROR;
    } else {
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }
}

libspdm_return_t libspdm_receive_response(void *spdm_context, const uint32_t *session_id,
                                          bool is_app_message,
                                          size_t *response_size,
                                          void **response)
{
    libspdm_context_t *context;
    libspdm_return_t status;
    uint8_t *message;
    size_t message_size;
    uint64_t timeout;

    context = spdm_context;

    timeout = libspdm_get_response_timeout(context);

    message = *response;
    message_size = *response_size;
    status = context->receive_message(context, &message_size, (void **)&message, timeout);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_receive_spdm_response[%x] status - %x\n",
                       (session_id != NULL) ? *session_id : 0x0, status));
        return status;
    }

    return libspdm_decode_response(context, session_id, is_app_message, message_size, message,
                                   response_size, response);
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * This function builds CHUNK_SEND for the next chunk of the large SPDM request in
 * chunk_context.send. The request is in the scratch buffer. It does not send it.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  request_size  On output, the size in bytes of the request.
 * @param  request       On output, a pointer to the request.
 **/
void libspdm_chunk_send_build_request(libspdm_context_t *spdm_context,
                                      size_t *request_size, void **request)
{
    spdm_chunk_send_request_t *spdm_request;
    spdm_chunk_send_request_14_t *spdm_request_14;
    size_t spdm_request_size;
    uint8_t *message;
    size_t message_size;
    size_t transport_header_size;

    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;

    uint8_t *chunk_ptr;
    size_t copy_size;
    libspdm_chunk_info_t *send_info;
    uint32_t min_data_transfer_size;

    min_data_transfer_size = LIBSPDM_MIN(
        spdm_context->connection_info.capability.data_transfer_size,
        spdm_context->local_context.capability.sender_data_transfer_size);

    /* now acquire the sender buffer */
    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);

    /* Temporary send/receive buffers for chunking are in the scratch space */
    message = scratch_buffer + libspdm_get_scratch_buffer_sender_receiver_offset(spdm_context);
    message_size = libspdm_get_scratch_buffer_sender_receiver_capacity(spdm_context);

    send_info = &spdm_context->chunk_context.send;

    LIBSPDM_ASSERT(send_info->large_message_capacity >= transport_header_size);
    spdm_request = (spdm_chunk_send_request_t *)((uint8_t *)message + transport_header_size);
    spdm_request_size = message_size - transport_header_size;

    spdm_request->header.spdm_version = libspdm_get_connection_version(spdm_context);
    spdm_request->header.request_response_code = SPDM_CHUNK_SEND;
    spdm_request->header.param1 = 0;
    spdm_request->header.param2 = send_info->chunk_handle;

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        spdm_request->chunk_seq_no = (uint16_t) send_info->chunk_seq_no;
        spdm_request->reserved = 0;
        chunk_ptr = (uint8_t *)(spdm_request + 1);
    } else {
        spdm_request_14 = (spdm_chunk_send_request_14_t *)spdm_request;
        spdm_request_14->chunk_seq_no = send_info->chunk_seq_no;
        chunk_ptr = (uint8_t *)(spdm_request_14 + 1);
    }

    LIBSPDM_ASSERT(sizeof(spdm_chunk_send_request_t) == sizeof(spdm_chunk_send_request_14_t));
    if ((min_data_transfer_size - sizeof(spdm_chunk_send_request_t)) <
        (send_info->large_message_size - send_info->chunk_bytes_transferred)) {
        copy_size = min_data_transfer_size - sizeof(spdm_chunk_send_request_t);
    } else {
        copy_size = (send_info->large_message_size - send_info->chunk_bytes_transferred);
    }

    if (send_info->chunk_seq_no == 0) {
        libspdm_write_uint32((uint8_t *)(spdm_request + 1),
                             (uint32_t)send_info->large_message_size);
        chunk_ptr += sizeof(uint32_t);
        copy_size -= sizeof(uint32_t);
    }

    spdm_request->chunk_size = (uint32_t)copy_size;

    libspdm_copy_mem(
        chunk_ptr, spdm_request_size - ((uint8_t *)spdm_request - (uint8_t *)message),
        (uint8_t *)send_info->large_message + send_info->chunk_bytes_transferred, copy_size);

    send_info->chunk_bytes_transferred += copy_size;
    if (send_info->chunk_bytes_transferred >= send_info->large_message_size) {
        spdm_request->header.param1 |= SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
    }

    spdm_request_size = (chunk_ptr + copy_size) - (uint8_t *)spdm_request;

    *request_size = spdm_request_size;
    *request = spdm_request;
}

/**
 * This function validates the response to CHUNK_SEND. It does not receive it.
 *
 * @param  spdm_context    A pointer to the SPDM context.
 * @param  response_size   The size in bytes of the response.
 * @param  response        A pointer to the response.
 * @param  response_ready  On output, true if the large SPDM request needs no further CHUNK_SEND:
 *                         its response, or the ERROR that ended it, is in chunk_context.send,
 *                         where libspdm_receive_spdm_response takes it. false if a further
 *                         CHUNK_SEND follows.
 **/
libspdm_return_t libspdm_chunk_send_process_response(libspdm_context_t *spdm_context,
                                                     size_t response_size, void *response,
                                                     bool *response_ready)
{
    libspdm_return_t status;

    spdm_chunk_send_ack_response_t *spdm_response;
    spdm_chunk_send_ack_response_14_t *spdm_response_14;
    size_t response_header_size;
    uint8_t *chunk_ptr;
    libspdm_chunk_info_t *send_info;
    spdm_error_response_t *spdm_error;

    send_info = &spdm_context->chunk_context.send;
    status = LIBSPDM_STATUS_SUCCESS;
    *response_ready = true;

    spdm_response = (void *)(response);

    if (response_size < sizeof(spdm_message_header_t)) {
        status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
        goto done;
    }

    if (spdm_response->header.request_response_code == SPDM_ERROR
        && spdm_response->header.param1 != SPDM_ERROR_CODE_LARGE_RESPONSE) {
        status = libspdm_handle_simple_error_response(spdm_context,
                                                      spdm_response->header.param1);
        goto done;
    }

    if (spdm_response->header.spdm_version != libspdm_get_connection_version(spdm_context)) {
        status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        goto done;
    }

    if (spdm_response->header.request_response_code == SPDM_ERROR
        && spdm_response->header.param1 == SPDM_ERROR_CODE_LARGE_RESPONSE) {

        /* It is possible that the CHUNK_SEND_ACK + chunk response is larger
         * than the DATA_TRANSFER_SIZE. In this case an ERROR_LARGE_RESPONSE
         * is returned directly in the response buffer rather than part of
         * the CHUNK_SEND_ACK. Store this error response in scratch buffer
         * to be handled when reading response. Also note that in this case
         * of large response, the CHUNK_SEND_ACK portion is not sent.
         * Only the response portion that requires the CHUNK_GET is sent */
        if (response_size < send_info->large_message_capacity) {
            libspdm_copy_mem(
                send_info->large_message, send_info->large_message_capacity,
                spdm_response, response_size);
            send_info->large_message_size = response_size;
            goto done;
        } else {
            status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
            goto done;
        }
    } else {
        if (spdm_response->header.request_response_code != SPDM_CHUNK_SEND_ACK) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }

        if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
            response_header_size = sizeof(spdm_chunk_send_ack_response_t);
        } else {
            response_header_size = sizeof(spdm_chunk_send_ack_response_14_t);
            spdm_response_14 = (spdm_chunk_send_ack_response_14_t *)spdm_response;
        }

        if (response_size < response_header_size) {
            status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
            goto done;
        }
        if (spdm_response->header.param1
            & SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED) {

            spdm_error = (spdm_error_response_t *)((uint8_t *)spdm_response + response_header_size);
            if (response_size < (response_header_size +
                                 sizeof(spdm_error_response_t))) {
                status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
                goto done;
            }
            if ((spdm_error->header.spdm_version !=
                 libspdm_get_connection_version(spdm_context)) ||
                (spdm_error->header.request_response_code != SPDM_ERROR)) {
                status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
                goto done;
            }
            if (spdm_error->header.param1 == SPDM_ERROR_CODE_LARGE_RESPONSE) {
                status = LIBSPDM_STATUS_ERROR_PEER;
                goto done;
            }

            /* Store the error response in scratch buffer to be read by
             * libspdm_receive_spdm_response and returned to its caller
             * and handled in the error response handling flow */
            libspdm_copy_mem(
                send_info->large_message,
                send_info->large_message_capacity,
                (uint8_t *)spdm_response + response_header_size,
                response_size - response_header_size);

            send_info->large_message_size =
                (response_size - response_header_size);
            status = LIBSPDM_STATUS_SUCCESS;
            goto done;
        }
        if (spdm_response->header.param2 != send_info->chunk_handle) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
        if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
            if (send_info->chunk_seq_no != spdm_response->chunk_seq_no) {
                status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
                goto done;
            }
        } else {
            if (send_info->chunk_seq_no != spdm_response_14->chunk_seq_no) {
                status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
                goto done;
            }
        }

        chunk_ptr = (uint8_t *)spdm_response + response_header_size;
        send_info->chunk_seq_no++;

        if (send_info->chunk_bytes_transferred >= send_info->large_message_size) {
            /* All bytes have been transferred. Store response in scratch buffer
             * to be read by libspdm_receive_spdm_response */
            libspdm_copy_mem(
                send_info->large_message, send_info->large_message_capacity,
                chunk_ptr, response_size - response_header_size);
            send_info->large_message_size =
                (response_size - response_header_size);
            goto done;
        }
    }

    /* A further CHUNK_SEND follows. */
    *response_ready = false;

done:
    return status;
}

/**
 * This function ends the CHUNK_SEND transfer in chunk_context.send. The next large SPDM request
 * has the next handle.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
void libspdm_large_request_reset(libspdm_context_t *spdm_context)
{
    libspdm_chunk_info_t *send_info;

    send_info = &spdm_context->chunk_context.send;

    libspdm_zero_mem(send_info->large_message, send_info->large_message_capacity);
    send_info->chunk_in_use = false;
    send_info->chunk_handle++; /* Implicit wrap-around*/
    send_info->chunk_seq_no = 0;
    send_info->chunk_bytes_transferred = 0;
    send_info->large_message = NULL;
    send_info->large_message_size = 0;
    send_info->large_message_capacity = 0;
}

static libspdm_return_t libspdm_handle_large_request(
    libspdm_context_t *spdm_context,
    const uint32_t *session_id,
    size_t request_size, void *request)
{
    libspdm_return_t status;

    spdm_chunk_send_request_t *spdm_request;
    size_t spdm_request_size;
    uint8_t *message;
    size_t message_size;
    void *response;
    size_t response_size;

    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;

    libspdm_chunk_info_t *send_info;
    uint32_t min_data_transfer_size;
    uint64_t max_chunk_data_transfer_size;
    bool response_ready;

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_12) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    /* Fail if requester or responder does not support chunk cap */
    if (!libspdm_is_capabilities_flag_supported(
            spdm_context, true,
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP)) {
        return LIBSPDM_STATUS_ERROR_PEER;
    }

    /* Fail if exceed max chunks */
    min_data_transfer_size = LIBSPDM_MIN(
        spdm_context->connection_info.capability.data_transfer_size,
        spdm_context->local_context.capability.sender_data_transfer_size);

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        /* chunk seq no wrap not considered in spdm 1.4+ */

        max_chunk_data_transfer_size =
            ((uint64_t) min_data_transfer_size - sizeof(spdm_chunk_send_request_t)) * 65536 -
            sizeof(uint32_t);
        /* max_spdm_msg_size is already checked in caller */

        if (request_size > max_chunk_data_transfer_size) {
            return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
        }
    }

    libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);

    /* Temporary send/receive buffers for chunking are in the scratch space */
    message = scratch_buffer + libspdm_get_scratch_buffer_sender_receiver_offset(spdm_context);
    message_size = libspdm_get_scratch_buffer_sender_receiver_capacity(spdm_context);

    send_info = &spdm_context->chunk_context.send;
    send_info->chunk_in_use = true;

    /* The first section of the scratch
     * buffer may be used for other purposes. Use only after that section. */
    send_info->large_message = scratch_buffer +
                               libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    send_info->large_message_capacity =
        libspdm_get_scratch_buffer_large_message_capacity(spdm_context);

    libspdm_zero_mem(send_info->large_message, send_info->large_message_capacity);
    libspdm_copy_mem(send_info->large_message, send_info->large_message_capacity,
                     request, request_size);

    send_info->large_message_size = request_size;
    send_info->chunk_bytes_transferred = 0;
    send_info->chunk_seq_no = 0;
    request = NULL; /* Invalidate to prevent accidental use. */
    request_size = 0;

    do {
        libspdm_chunk_send_build_request(spdm_context, &spdm_request_size,
                                         (void **)&spdm_request);
        status = libspdm_send_request(
            spdm_context, session_id, false,
            spdm_request_size, spdm_request);

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            break;
        }

        #if LIBSPDM_ENABLE_ASYNC_REQUESTER
        if (spdm_context->async_context.running) {
            /* The Integrator waits for CHUNK_SEND_ACK. libspdm_async_process_message processes
             * it and sends the next CHUNK_SEND. */
            return status;
        }
        #endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

        response = message;
        response_size = message_size;

        libspdm_zero_mem(response, response_size);

        status = libspdm_receive_response(
            spdm_context, session_id, false,
            &response_size, &response);

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            break;
        }

        status = libspdm_chunk_send_process_response(spdm_context, response_size, response,
                                                     &response_ready);

    } while (LIBSPDM_STATUS_IS_SUCCESS(status)
             && !response_ready);

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        libspdm_large_request_reset(spdm_context);
    }

    return status;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

libspdm_return_t libspdm_send_spdm_request(libspdm_context_t *spdm_context,
                                           const uint32_t *session_id,
                                           size_t request_size, void *request)
{
    libspdm_session_info_t *session_info;
    libspdm_session_state_t session_state;
    libspdm_return_t status;
    #if LIBSPDM_ENABLE_MSG_LOG
    size_t msg_log_size;
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    /* If chunking is not supported then message must fit in both the send buffer and the receive
     * buffer. */
    if (!libspdm_is_capabilities_flag_supported(
            spdm_context, true,
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP)) {
        if ((spdm_context->connection_info.capability.data_transfer_size != 0) &&
            (request_size > spdm_context->connection_info.capability.data_transfer_size)) {
            return LIBSPDM_STATUS_PEER_BUFFER_TOO_SMALL;
        }
        if ((spdm_context->local_context.capability.sender_data_transfer_size != 0) &&
            (request_size > spdm_context->local_context.capability.sender_data_transfer_size)) {
            return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
        }
    }

    if ((session_id != NULL) &&
        libspdm_is_capabilities_flag_supported(
            spdm_context, true,
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP)) {
        session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
        if (session_info == NULL) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        session_state = libspdm_secured_message_get_session_state(
            session_info->secured_message_context);
        if ((session_state == LIBSPDM_SESSION_STATE_HANDSHAKING) && !session_info->use_psk) {
            session_id = NULL;
        }
    }

    if ((spdm_context->connection_info.capability.max_spdm_msg_size != 0) &&
        (request_size > spdm_context->connection_info.capability.max_spdm_msg_size)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "request_size > rsp max_spdm_msg_size\n"));
        return LIBSPDM_STATUS_PEER_BUFFER_TOO_SMALL;
    }
    LIBSPDM_ASSERT (request_size <= spdm_context->local_context.capability.max_spdm_msg_size);

    #if LIBSPDM_ENABLE_MSG_LOG
    /* First save the size of the message log buffer. If there is an error it will be reverted. */
    msg_log_size = libspdm_get_msg_log_size(spdm_context);
    libspdm_append_msg_log(spdm_context, request, request_size);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    /* large SPDM message is the SPDM message whose size is greater than the DataTransferSize of the receiving
     * SPDM endpoint or greater than the transmit buffer size of the sending SPDM endpoint */
    if (((const spdm_message_header_t *)request)->request_response_code != SPDM_GET_VERSION
        && ((const spdm_message_header_t *)request)->request_response_code != SPDM_GET_CAPABILITIES
        && ((spdm_context->connection_info.capability.data_transfer_size != 0 &&
             request_size > spdm_context->connection_info.capability.data_transfer_size) ||
            (spdm_context->local_context.capability.sender_data_transfer_size != 0 &&
             request_size > spdm_context->local_context.capability.sender_data_transfer_size))) {

        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        /* libspdm_send_request is not called with the original request in this flow.
         * This leads to the last_spdm_request field not having the original request value.
         * The caller assumes the request has been copied to last_spdm_request,
         * so that it can compare last_spdm_request's fields with response fields
         * Therefore the request must be copied to last_spdm_request here. */

        if (((const spdm_message_header_t *)request)->request_response_code != SPDM_RESPOND_IF_READY
            && ((const spdm_message_header_t *)request)->request_response_code != SPDM_CHUNK_GET
            && ((const spdm_message_header_t *)request)->request_response_code != SPDM_CHUNK_SEND) {
            libspdm_copy_mem(
                spdm_context->last_spdm_request,
                libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                request, request_size);
            spdm_context->last_spdm_request_size = request_size;
        }

        status = libspdm_handle_large_request(
            spdm_context, session_id, request_size, request);
        #else  /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP*/
        status = LIBSPDM_STATUS_BUFFER_TOO_SMALL;
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP*/
    } else {
        status = libspdm_send_request(spdm_context, session_id, false, request_size, request);
    }

    #if LIBSPDM_ENABLE_MSG_LOG
    /* If there is an error in sending the request then revert the request in the message log. */
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        spdm_context->msg_log.buffer_size = msg_log_size;
    }
    #if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if (spdm_context->async_context.running && spdm_context->async_context.send_pending) {
        /* If the pending send fails later the request is reverted then. */
        spdm_context->async_context.send_msg_log_size_valid = true;
        spdm_context->async_context.send_msg_log_size = msg_log_size;
    }
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if (spdm_context->async_context.running && spdm_context->chunk_context.send.chunk_in_use) {
        /* If a later CHUNK_SEND fails the large SPDM request is reverted then. */
        spdm_context->async_context.large_request_msg_log_size = msg_log_size;
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    #endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    return status;
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * This function copies the response to a large SPDM request from chunk_context.send, where
 * libspdm_handle_large_request stored it, and ends the CHUNK_SEND transfer.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  response_size      On input, the size in bytes of the response buffer.
 *                            On output, the size in bytes of the response.
 * @param  response           A pointer to the response buffer.
 * @param  response_capacity  On output, the capacity that libspdm_handle_error_large_response
 *                            gets if the response is ERROR(LargeResponse).
 **/
void libspdm_large_request_get_response(libspdm_context_t *spdm_context,
                                        size_t *response_size, void *response,
                                        size_t *response_capacity)
{
    libspdm_chunk_info_t *send_info;

    send_info = &spdm_context->chunk_context.send;

    libspdm_copy_mem(response, *response_size,
                     send_info->large_message, send_info->large_message_size);
    *response_size = send_info->large_message_size;
    *response_capacity = send_info->large_message_capacity;

    /* This response may either be an actual response or ERROR_LARGE_RESPONSE,
     * the latter which should be handled in the large response handler. */
    libspdm_zero_mem(send_info->large_message, send_info->large_message_capacity);
    send_info->chunk_in_use = false;
    send_info->chunk_handle++; /* Implicit wrap-around*/
    send_info->chunk_seq_no = 0;
    send_info->chunk_bytes_transferred = 0;
    send_info->large_message = NULL;
    send_info->large_message_size = 0;
    send_info->large_message_capacity = 0;
}

/**
 * This function tells if a response is ERROR(LargeResponse) that
 * libspdm_handle_error_large_response handles. ERROR(LargeResponse) in answer to CHUNK_GET is
 * not.
 *
 * @param  spdm_context    A pointer to the SPDM context.
 * @param  response_size   The size in bytes of the response.
 * @param  spdm_response   A pointer to the response.
 * @param  large_response  On output, true if the response is received with CHUNK_GET.
 **/
libspdm_return_t libspdm_check_error_large_response(
    const libspdm_context_t *spdm_context, size_t response_size,
    const spdm_message_header_t *spdm_response, bool *large_response)
{
    libspdm_return_t status;

    status = LIBSPDM_STATUS_SUCCESS;
    *large_response = false;

    if (response_size < sizeof(spdm_message_header_t)) {
        status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
        goto receive_done;
    }

    if (spdm_response->request_response_code == SPDM_ERROR
        && spdm_response->param1 == SPDM_ERROR_CODE_LARGE_RESPONSE
        && !spdm_context->chunk_context.get.chunk_in_use) {
        *large_response = true;
    }

receive_done:
    return status;
}

/**
 * This function validates a response that was received with CHUNK_GET.
 *
 * @param  response_size  The size in bytes of the response.
 * @param  spdm_response  A pointer to the response.
 **/
libspdm_return_t libspdm_validate_large_response(
    size_t response_size, const spdm_message_header_t *spdm_response)
{
    libspdm_return_t status;

    status = LIBSPDM_STATUS_SUCCESS;

    if (response_size < sizeof(spdm_message_header_t)) {
        status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
        goto receive_done;
    }

    /* Per the spec, SPDM_VERSION shall not be chunked
     * and should be an unexpected error. */
    if (spdm_response->request_response_code == SPDM_VERSION) {
        status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        goto receive_done;
    }

    /* Per the spec, SPDM_CAPABILITIES shall not be chunked unless
     * the response includes Supported Algorithms. */
    if (spdm_response->request_response_code == SPDM_CAPABILITIES) {
        if ((spdm_response->param1 &
             SPDM_CAPABILITIES_RESPONSE_PARAM1_SUPPORTED_ALGORITHMS) == 0) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto receive_done;
        }
    }

receive_done:
    return status;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

libspdm_return_t libspdm_receive_spdm_response(libspdm_context_t *spdm_context,
                                               const uint32_t *session_id,
                                               size_t *response_size,
                                               void **response)
{
    libspdm_return_t status;
    libspdm_session_info_t *session_info;
    libspdm_session_state_t session_state;

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    spdm_message_header_t *spdm_response;
    size_t response_capacity;
    libspdm_chunk_info_t *send_info;
    bool response_from_chunk = false;
    bool large_response;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    if ((session_id != NULL) &&
        libspdm_is_capabilities_flag_supported(
            spdm_context, true,
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP)) {
        session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
        if (session_info == NULL) {
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
        session_state = libspdm_secured_message_get_session_state(
            session_info->secured_message_context);
        if ((session_state == LIBSPDM_SESSION_STATE_HANDSHAKING) && !session_info->use_psk) {
            session_id = NULL;
        }
    }

    #if !(LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP)
    status = libspdm_receive_response(spdm_context, session_id, false, response_size, response);
    #else /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    send_info = &spdm_context->chunk_context.send;
    if (send_info->chunk_in_use) {
        libspdm_large_request_get_response(spdm_context, response_size, *response,
                                           &response_capacity);
        response_from_chunk = true;
        status = LIBSPDM_STATUS_SUCCESS;
    } else {
        response_capacity = *response_size;
        status = libspdm_receive_response(spdm_context, session_id, false, response_size, response);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            goto receive_done;
        }
    }

    spdm_response = (spdm_message_header_t *)(*response);

    status = libspdm_check_error_large_response(spdm_context, *response_size, spdm_response,
                                                &large_response);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        goto receive_done;
    }

    if (large_response) {
        status = libspdm_handle_error_large_response(
            spdm_context, session_id,
            response_size, (void *)spdm_response, response_capacity, response_from_chunk);

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            goto receive_done;
        }

        status = libspdm_validate_large_response(*response_size, spdm_response);
    }

receive_done:
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    return status;
}
