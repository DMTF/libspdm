/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP

libspdm_return_t libspdm_get_response_chunk_send(libspdm_context_t *spdm_context,
                                                 size_t request_size,
                                                 const void *request,
                                                 size_t *response_size,
                                                 void *response)
{
    const spdm_chunk_send_request_t *spdm_request;
    const spdm_chunk_send_request_14_t *spdm_request_14;
    spdm_chunk_send_ack_response_t *spdm_response;
    spdm_chunk_send_ack_response_14_t *spdm_response_14;
    size_t response_header_size;
    libspdm_chunk_info_t *send_info;
    libspdm_return_t status = LIBSPDM_STATUS_SUCCESS;
    const uint8_t *chunk;
    uint32_t large_message_size;
    uint32_t calc_max_chunk_size;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t* chunk_response;
    size_t chunk_response_size;
    uint64_t max_chunk_data_transfer_size;
    uint32_t chunk_seq_no;

    spdm_request = (const spdm_chunk_send_request_t*) request;

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_12) {
        return libspdm_generate_error_response(spdm_context,
                                               SPDM_ERROR_CODE_UNSUPPORTED_REQUEST,
                                               SPDM_CHUNK_SEND,
                                               response_size, response);
    }

    if (!libspdm_is_capabilities_flag_supported(
            spdm_context, false, SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP)) {
        return libspdm_generate_error_response(
            spdm_context,
            SPDM_ERROR_CODE_UNSUPPORTED_REQUEST, SPDM_CHUNK_SEND,
            response_size, response);
    }

    /*chunk mechanism can be used for normal or encap state*/
    if (spdm_context->response_state != LIBSPDM_RESPONSE_STATE_NORMAL) {
        return libspdm_responder_handle_response_state(
            spdm_context,
            spdm_request->header.request_response_code,
            response_size, response);
    }

    if (spdm_context->connection_info.connection_state <
        LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES) {
        libspdm_generate_error_response(
            spdm_context, SPDM_ERROR_CODE_UNEXPECTED_REQUEST, 0,
            response_size, response);
        return LIBSPDM_STATUS_SUCCESS;
    }

    LIBSPDM_ASSERT(sizeof(spdm_chunk_send_request_t) == sizeof(spdm_chunk_send_request_14_t));
    if (request_size < sizeof(spdm_chunk_send_request_t)) {
        libspdm_generate_error_response(
            spdm_context, SPDM_ERROR_CODE_INVALID_REQUEST, 0,
            response_size, response);
        return LIBSPDM_STATUS_SUCCESS;
    }

    if (spdm_request->header.spdm_version < SPDM_MESSAGE_VERSION_12) {
        return libspdm_generate_error_response(
            spdm_context, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST, SPDM_CHUNK_SEND,
            response_size, response);
    }

    if (spdm_request->header.spdm_version
        != libspdm_get_connection_version(spdm_context)) {
        return libspdm_generate_error_response(
            spdm_context, SPDM_ERROR_CODE_VERSION_MISMATCH, 0,
            response_size, response);
    }

    if (spdm_context->chunk_context.get.chunk_in_use) {
        /* Specification does not support simultaneous chunk send and chunk get. */
        return libspdm_generate_error_response(
            spdm_context, SPDM_ERROR_CODE_UNEXPECTED_REQUEST, 0,
            response_size, response);
    }

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        chunk_seq_no = spdm_request->chunk_seq_no;
    } else {
        spdm_request_14 = (const spdm_chunk_send_request_14_t *) spdm_request;
        chunk_seq_no = spdm_request_14->chunk_seq_no;
    }

    send_info = &spdm_context->chunk_context.send;

    if (send_info->chunk_in_use && !libspdm_chunk_is_same_session(spdm_context, send_info)) {
        /* Another session owns the transfer. Leave it untouched. */
        return libspdm_generate_error_response(
            spdm_context, SPDM_ERROR_CODE_UNEXPECTED_REQUEST, 0,
            response_size, response);
    }

    if (!send_info->chunk_in_use) {

        if (request_size < sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t)) {
            libspdm_generate_error_response(
                spdm_context, SPDM_ERROR_CODE_INVALID_REQUEST, 0,
                response_size, response);
            return LIBSPDM_STATUS_SUCCESS;
        }

        large_message_size = libspdm_read_uint32((const uint8_t *)(spdm_request + 1));
        chunk = (((const uint8_t*) (spdm_request + 1)) + sizeof(uint32_t));
        calc_max_chunk_size =
            (uint32_t)request_size - (sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t));

        if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
            max_chunk_data_transfer_size =
                ((uint64_t) spdm_context->local_context.capability.data_transfer_size
                 - sizeof(spdm_chunk_send_request_t)) * 65536 - sizeof(uint32_t);
        } else {
            /* chunk seq no wrap not considered in spdm 1.4+ */
            max_chunk_data_transfer_size = UINT64_MAX;
        }

        if (chunk_seq_no != 0
            || (spdm_request->chunk_size
                < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12
                - sizeof(spdm_chunk_send_request_t)
                - sizeof(uint32_t))
            || spdm_request->chunk_size > calc_max_chunk_size
            || spdm_request->chunk_size >= large_message_size
            || (uint32_t)request_size > spdm_context->local_context.capability.data_transfer_size
            || large_message_size > spdm_context->local_context.capability.max_spdm_msg_size
            || large_message_size > max_chunk_data_transfer_size
            || large_message_size <= SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12
            || (spdm_request->header.param1 & SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK)
            ) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        } else {
            libspdm_get_scratch_buffer(spdm_context, (void**) &scratch_buffer,
                                       &scratch_buffer_size);

            send_info->chunk_in_use = true;
            send_info->session_id_valid = spdm_context->last_spdm_request_session_id_valid;
            send_info->session_id = spdm_context->last_spdm_request_session_id;
            send_info->chunk_handle = spdm_request->header.param2;
            send_info->chunk_seq_no = chunk_seq_no;
            send_info->large_message = scratch_buffer +
                                       libspdm_get_scratch_buffer_large_message_offset(spdm_context);
            send_info->large_message_capacity =
                libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
            send_info->large_message_size = large_message_size;
            send_info->chunk_bytes_transferred = spdm_request->chunk_size;

            libspdm_copy_mem(
                send_info->large_message, send_info->large_message_capacity,
                chunk, spdm_request->chunk_size);
        }
    } else {

        chunk = (const uint8_t*) (spdm_request + 1);
        calc_max_chunk_size =
            (uint32_t)request_size - sizeof(spdm_chunk_send_request_t);

        if (chunk_seq_no != send_info->chunk_seq_no + 1) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }

        if (spdm_request->header.param2 != send_info->chunk_handle
            || spdm_request->chunk_size > calc_max_chunk_size
            || spdm_request->chunk_size + send_info->chunk_bytes_transferred
            > send_info->large_message_size) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        } else if ((spdm_request->header.param1 & SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK)
                   && (spdm_request->chunk_size + send_info->chunk_bytes_transferred
                       != send_info->large_message_size)) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        } else if (!(spdm_request->header.param1 & SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK)
                   && ((spdm_request->chunk_size + send_info->chunk_bytes_transferred
                        >= send_info->large_message_size)
                       || (spdm_request->chunk_size
                           < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12
                           - sizeof(spdm_chunk_send_request_t))
                       || ((uint32_t) request_size
                           > spdm_context->local_context.capability.data_transfer_size))) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        } else if (chunk_seq_no == 0) {
            /* Chunk seq no wrapped */
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        } else {

            libspdm_copy_mem(
                (uint8_t*)send_info->large_message + send_info->chunk_bytes_transferred,
                send_info->large_message_size - send_info->chunk_bytes_transferred,
                chunk, spdm_request->chunk_size);

            send_info->chunk_seq_no = chunk_seq_no;
            send_info->chunk_bytes_transferred += spdm_request->chunk_size;
            if (spdm_request->header.param1 & SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK) {
                send_info->chunk_in_use= false;
            }
        }
    }

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        response_header_size = sizeof(spdm_chunk_send_ack_response_t);
    } else {
        response_header_size = sizeof(spdm_chunk_send_ack_response_14_t);
    }
    LIBSPDM_ASSERT(*response_size >= response_header_size);
    libspdm_zero_mem(response, *response_size);
    spdm_response = response;

    spdm_response->header.spdm_version = spdm_request->header.spdm_version;
    spdm_response->header.request_response_code = SPDM_CHUNK_SEND_ACK;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = spdm_request->header.param2; /* handle */

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        spdm_response->chunk_seq_no = (uint16_t) chunk_seq_no;
    } else {
        spdm_response_14 = response;
        spdm_response_14->chunk_seq_no = chunk_seq_no;
    }

    chunk_response = (uint8_t*) spdm_response + response_header_size;
    chunk_response_size = *response_size - response_header_size;

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        /* Set the EARLY_ERROR_DETECTED bit here, because one of the CHUNK_SEND requests failed.
         * If there is an error after all chunks have been sent by the requester correctly,
         * the responder reflects the error in the ChunkSendAck.ResponseToLargeRequest buffer,
         * and not in the EARLY_ERROR_DETECTED bit. */

        spdm_response->header.param1
            |= SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED;

        libspdm_generate_error_response(
            spdm_context, SPDM_ERROR_CODE_INVALID_REQUEST, 0,
            &chunk_response_size, chunk_response);

        *response_size = response_header_size + chunk_response_size;

        /* Return success so that libspdm_build_response() does not overwrite the
         * CHUNK_SEND_ACK with EarlyErrorDetected with a generic error. */
        status = LIBSPDM_STATUS_SUCCESS;

        if (send_info->large_message != NULL) {
            libspdm_zero_mem(send_info->large_message, send_info->large_message_capacity);
        }

        send_info->chunk_in_use = false;
        send_info->chunk_handle = 0;
        send_info->chunk_seq_no = 0;
        send_info->chunk_bytes_transferred = 0;
        send_info->large_message = NULL;
        send_info->large_message_size = 0;
        send_info->large_message_capacity = 0;
    } else if (send_info->chunk_bytes_transferred == send_info->large_message_size) {
        uint8_t opcode;
        uint8_t reject_error_code = 0;

        opcode = ((spdm_message_header_t*)send_info->large_message)->request_response_code;
        libspdm_get_spdm_response_func response_func =
            libspdm_get_response_func_via_request_code(opcode);

        if ((response_func == NULL) ||
            (opcode == SPDM_CHUNK_SEND) || (opcode == SPDM_CHUNK_GET)) {
            status = LIBSPDM_STATUS_SUCCESS;
            libspdm_generate_error_response(
                spdm_context, SPDM_ERROR_CODE_INVALID_REQUEST, 0,
                &chunk_response_size, chunk_response);
        } else if ((opcode == SPDM_GET_VERSION) &&
                   !spdm_context->last_spdm_request_session_id_valid) {
            /* GET_VERSION is never a large SPDM message, and outside of a session its handler
             * would reset the context, which zeroes the large message that holds the request.
             * The ERROR is the response to a GET_VERSION, so its SPDMVersion is 0x10. Within a
             * session the handler rejects GET_VERSION before it resets anything. */
            status = LIBSPDM_STATUS_SUCCESS;
            libspdm_generate_error_response(
                spdm_context, SPDM_ERROR_CODE_INVALID_REQUEST, 0,
                &chunk_response_size, chunk_response);
            ((spdm_error_response_t *)chunk_response)->header.spdm_version =
                SPDM_MESSAGE_VERSION_10;
        } else if (libspdm_is_request_unexpected_for_mut_auth_encap(
                       spdm_context,
                       spdm_context->last_spdm_request_session_id_valid ?
                       &spdm_context->last_spdm_request_session_id : NULL,
                       opcode, &reject_error_code)) {
            /* libspdm_build_response() saw CHUNK_SEND, so the ordering checks are applied
             * here to the assembled request. */
            status = LIBSPDM_STATUS_SUCCESS;
            libspdm_generate_error_response(
                spdm_context, reject_error_code, 0,
                &chunk_response_size, chunk_response);
        } else {
            status = response_func(
                spdm_context,
                send_info->large_message_size, send_info->large_message,
                &chunk_response_size, chunk_response);
        }

        send_info->chunk_in_use = false;
        send_info->chunk_handle = 0;
        send_info->chunk_seq_no = 0;
        send_info->chunk_bytes_transferred = 0;
        if (send_info->large_message != NULL) {
            libspdm_zero_mem(send_info->large_message, send_info->large_message_capacity);
        }
        send_info->large_message = NULL;
        send_info->large_message_size = 0;
        send_info->large_message_capacity = 0;

        *response_size = response_header_size + chunk_response_size;
    } else {
        *response_size = response_header_size;
    }

    return status;
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
