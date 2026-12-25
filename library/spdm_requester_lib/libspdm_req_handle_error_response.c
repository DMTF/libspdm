/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * This function builds RESPOND_IF_READY in the sender buffer. It does not send it.
 * On success the sender buffer is still acquired. The caller sends the request and then
 * releases the sender buffer.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  request_size  On output, the size in bytes of the request.
 * @param  request       On output, a pointer to the request.
 **/
libspdm_return_t libspdm_respond_if_ready_build_request(libspdm_context_t *spdm_context,
                                                        size_t *request_size,
                                                        void **request)
{
    libspdm_return_t status;
    spdm_response_if_ready_request_t *spdm_request;
    size_t spdm_request_size;
    uint8_t *message;
    size_t message_size;
    size_t transport_header_size;

    /* now acquire the sender buffer */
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

    LIBSPDM_ASSERT (spdm_request_size >= sizeof(spdm_response_if_ready_request_t));
    spdm_request->header.spdm_version = libspdm_get_connection_version (spdm_context);
    spdm_request->header.request_response_code = SPDM_RESPOND_IF_READY;
    spdm_request->header.param1 = spdm_context->error_data.request_code;
    spdm_request->header.param2 = spdm_context->error_data.token;
    spdm_request_size = sizeof(spdm_response_if_ready_request_t);

    *request_size = spdm_request_size;
    *request = spdm_request;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * This function validates the response to RESPOND_IF_READY. It does not receive it.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  response_size           The size in bytes of the response.
 * @param  response                The SPDM response message.
 * @param  expected_response_code  Indicate the expected response code.
 **/
libspdm_return_t libspdm_respond_if_ready_process_response(
    libspdm_context_t *spdm_context, size_t *response_size, void **response,
    uint8_t expected_response_code)
{
    libspdm_return_t status;
    spdm_response_if_ready_request_t *spdm_request;
    spdm_message_header_t *spdm_response;

    spdm_request = (void *)spdm_context->last_spdm_request;
    spdm_response = (void *)(*response);
    if (*response_size < sizeof(spdm_message_header_t)) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }
    if (spdm_response->spdm_version != spdm_request->header.spdm_version) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    if (spdm_response->request_response_code == SPDM_ERROR) {
        status = libspdm_handle_simple_error_response(spdm_context, spdm_response->param1);
        return status;
    }
    if (spdm_response->request_response_code != expected_response_code) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * This function sends RESPOND_IF_READY and receives an expected SPDM response.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  response_size           The size of the response.
 *                                 On input, it means the size in bytes of response data buffer.
 *                                 On output, it means the size in bytes of copied response data
 *                                 buffer if LIBSPDM_STATUS_SUCCESS is returned.
 * @param  response                The SPDM response message.
 * @param  expected_response_code  Indicate the expected response code.
 **/
static libspdm_return_t libspdm_requester_respond_if_ready(libspdm_context_t *spdm_context,
                                                           const uint32_t *session_id,
                                                           size_t *response_size,
                                                           void **response,
                                                           uint8_t expected_response_code)
{
    libspdm_return_t status;
    spdm_response_if_ready_request_t *spdm_request;
    size_t spdm_request_size;

    /* the response might be in response buffer in normal SPDM message
     * or it is in scratch buffer in case of secure SPDM message
     * the response buffer is in acquired state, so release it*/
    libspdm_release_receiver_buffer (spdm_context);

    status = libspdm_respond_if_ready_build_request(spdm_context, &spdm_request_size,
                                                    (void **)&spdm_request);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }
    status = libspdm_send_spdm_request(spdm_context, session_id, spdm_request_size, spdm_request);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        libspdm_release_sender_buffer (spdm_context);
        /* need acquire response buffer, so that the caller can release it */
        status = libspdm_acquire_receiver_buffer (spdm_context, response_size, response);
        return status;
    }
    libspdm_release_sender_buffer (spdm_context);

    /* receive
     * do not release response buffer in case of error, because caller will release it*/

    status = libspdm_acquire_receiver_buffer (spdm_context, response_size, response);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }
    LIBSPDM_ASSERT (*response_size >=
                    spdm_context->local_context.capability.transport_header_size);

    status = libspdm_receive_spdm_response(spdm_context, session_id,
                                           response_size, response);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

    return libspdm_respond_if_ready_process_response(spdm_context, response_size, response,
                                                     expected_response_code);
}

#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

libspdm_return_t libspdm_handle_simple_error_response(libspdm_context_t *spdm_context,
                                                      uint8_t error_code)
{
    spdm_set_certificate_request_t *last_spdm_request;

    if (error_code == SPDM_ERROR_CODE_RESPONSE_NOT_READY) {
        return LIBSPDM_STATUS_NOT_READY_PEER;
    }

    if (error_code == SPDM_ERROR_CODE_BUSY) {
        return LIBSPDM_STATUS_BUSY_PEER;
    }

    last_spdm_request = (void *)spdm_context->last_spdm_request;
    if ((last_spdm_request->header.request_response_code == SPDM_SET_CERTIFICATE) ||
        (last_spdm_request->header.request_response_code == SPDM_GET_CSR)) {

        if (error_code == SPDM_ERROR_CODE_RESET_REQUIRED) {
            if ((libspdm_get_connection_version(spdm_context) >= SPDM_MESSAGE_VERSION_13) &&
                !libspdm_is_capabilities_flag_supported(
                    spdm_context, true, 0,
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP)) {
                return LIBSPDM_STATUS_ERROR_PEER;
            }
            /* CERT_INSTALL_RESET_CAP for a 1.2 Responder is not checked because it was not defined
             * in SPDM 1.2.0. */
            return LIBSPDM_STATUS_RESET_REQUIRED_PEER;
        }
    }

    if (last_spdm_request->header.request_response_code == SPDM_SET_KEY_PAIR_INFO) {
        if (error_code == SPDM_ERROR_CODE_RESET_REQUIRED) {
            if ((libspdm_get_connection_version(spdm_context) >= SPDM_MESSAGE_VERSION_14) &&
                !libspdm_is_capabilities_flag_supported(
                    spdm_context, true, 0,
                    SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_RESET_CAP)) {
                return LIBSPDM_STATUS_ERROR_PEER;
            }
            return LIBSPDM_STATUS_RESET_REQUIRED_PEER;
        }
    }

    if (error_code == SPDM_ERROR_CODE_REQUEST_RESYNCH) {
        spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
        return LIBSPDM_STATUS_RESYNCH_PEER;
    }

    return LIBSPDM_STATUS_ERROR_PEER;
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * This function handles RESPONSE_NOT_READY error code.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  response_size           The size of the response.
 *                                 On input, it means the size in bytes of response data buffer.
 *                                 On output, it means the size in bytes of copied response data
 *                                 buffer if LIBSPDM_STATUS_SUCCESS is returned.
 * @param  response                The SPDM response message.
 * @param  original_request_code   Indicate the original request code.
 * @param  expected_response_code  Indicate the expected response code.
 **/
static libspdm_return_t libspdm_handle_response_not_ready(libspdm_context_t *spdm_context,
                                                          const uint32_t *session_id,
                                                          size_t *response_size,
                                                          void **response,
                                                          uint8_t original_request_code,
                                                          uint8_t expected_response_code)
{
    spdm_error_response_t *spdm_response;
    spdm_error_data_response_not_ready_t *extend_error_data;

    if (*response_size < sizeof(spdm_error_response_t) +
        sizeof(spdm_error_data_response_not_ready_t)) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    spdm_response = *response;
    extend_error_data = (spdm_error_data_response_not_ready_t *)(spdm_response + 1);
    LIBSPDM_ASSERT(spdm_response->header.request_response_code == SPDM_ERROR);
    LIBSPDM_ASSERT(spdm_response->header.param1 == SPDM_ERROR_CODE_RESPONSE_NOT_READY);

    if (extend_error_data->request_code != original_request_code) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    if (extend_error_data->rd_tm <= 1) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    if (extend_error_data->rd_exponent > LIBSPDM_MAX_RDT_EXPONENT) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    spdm_context->error_data.rd_exponent = extend_error_data->rd_exponent;
    spdm_context->error_data.request_code = extend_error_data->request_code;
    spdm_context->error_data.token = extend_error_data->token;
    spdm_context->error_data.rd_tm = extend_error_data->rd_tm;

    #if LIBSPDM_ENABLE_ASYNC_REQUESTER
    if (spdm_context->async_context.running) {
        /* The Integrator waits. libspdm_async_continue sends RESPOND_IF_READY. */
        spdm_context->async_context.pending = LIBSPDM_ASYNC_PENDING_RESPOND_IF_READY;
        spdm_context->async_context.expected_response_code = expected_response_code;
        spdm_context->async_context.respond_if_ready_due = true;
        spdm_context->async_context.response_deferred = true;
        return LIBSPDM_STATUS_NOT_READY_PEER;
    }
    #endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

    libspdm_sleep((uint64_t)1 << extend_error_data->rd_exponent);

    return libspdm_requester_respond_if_ready(spdm_context, session_id,
                                              response_size, response,
                                              expected_response_code);
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/* What libspdm_handle_error_large_response keeps from one CHUNK_GET to the next: its parameters
 * response_capacity and response_from_chunk, and its local variables that are used for more
 * than one CHUNK_GET. */
typedef struct {
    size_t response_capacity;
    bool response_from_chunk;

    uint8_t chunk_handle;
    uint32_t chunk_seq_no;
    uint8_t *large_response;
    size_t large_response_size;
    size_t large_response_size_so_far;
    bool is_last_chunk;
} libspdm_large_response_progress_t;

/**
 * This function checks ERROR(LargeResponse) and the state for CHUNK_GET, and starts the progress
 * of the large SPDM response. It does not build or send a request.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  inout_response_size  The size in bytes of ERROR(LargeResponse).
 * @param  inout_response       A pointer to ERROR(LargeResponse).
 * @param  progress             On output, the progress of the large SPDM response.
 *
 * The other parameters are those of libspdm_handle_error_large_response.
 **/
static libspdm_return_t libspdm_large_response_begin(
    libspdm_context_t *spdm_context, size_t *inout_response_size, void *inout_response,
    size_t response_capacity, bool response_from_chunk,
    libspdm_large_response_progress_t *progress)
{
    uint8_t chunk_handle;
    spdm_error_response_t* error_response;
    spdm_error_data_large_response_t* extend_error_data;

    uint8_t* scratch_buffer;
    size_t scratch_buffer_size;
    uint32_t chunk_seq_no;
    uint8_t* large_response;
    size_t large_response_capacity;
    size_t large_response_size;
    size_t large_response_size_so_far;
    bool is_last_chunk;

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_12) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    /* Fail if requester or responder does not support chunk cap. The Responder's negotiated
     * capability flags are only known once the CAPABILITIES response has been processed
     * (connection state AFTER_CAPABILITIES). A CAPABILITIES response that carries the Supported
     * Algorithms Block can itself be chunked, in which case this handler runs while the state is
     * still AFTER_VERSION; skip the check then, since the Responder returning
     * ERROR_LARGE_RESPONSE already implies it supports chunking. */
    if (spdm_context->connection_info.connection_state >= LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES) {
        if (!libspdm_is_capabilities_flag_supported(
                spdm_context, true,
                SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP,
                SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP)) {
            return LIBSPDM_STATUS_ERROR_PEER;
        }
    }

    if (*inout_response_size < sizeof(spdm_error_response_t) +
        sizeof(spdm_error_data_large_response_t)) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    error_response = inout_response;
    extend_error_data =
        (spdm_error_data_large_response_t*)(error_response + 1);
    chunk_handle = extend_error_data->handle;

    libspdm_get_scratch_buffer(spdm_context, (void**)&scratch_buffer, &scratch_buffer_size);

    /* The first section of the scratch
     * buffer may be used for other purposes. Use only after that section. */
    large_response = scratch_buffer + libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_response_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);

    libspdm_zero_mem(large_response, large_response_capacity);
    large_response_size = 0;
    large_response_size_so_far = 0;
    chunk_seq_no = 0;
    is_last_chunk = false;

    /* Mark that a CHUNK_GET transfer is in progress so that the response to a CHUNK_GET is not
     * itself dispatched back into this handler by libspdm_receive_spdm_response. Per spec the
     * response to CHUNK_GET must be CHUNK_RESPONSE; a nested ERROR_LARGE_RESPONSE would otherwise
     * cause unbounded recursion. */
    spdm_context->chunk_context.get.chunk_in_use = true;

    progress->response_capacity = response_capacity;
    progress->response_from_chunk = response_from_chunk;
    progress->chunk_handle = chunk_handle;
    progress->chunk_seq_no = chunk_seq_no;
    progress->large_response = large_response;
    progress->large_response_size = large_response_size;
    progress->large_response_size_so_far = large_response_size_so_far;
    progress->is_last_chunk = is_last_chunk;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * This function builds CHUNK_GET for the next chunk of the large SPDM response. The request is
 * in the scratch buffer. It does not send it.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  progress      The progress of the large SPDM response.
 * @param  request_size  On output, the size in bytes of the request.
 * @param  request       On output, a pointer to the request.
 **/
static libspdm_return_t libspdm_chunk_get_build_request(
    libspdm_context_t *spdm_context, const libspdm_large_response_progress_t *progress,
    size_t *request_size, void **request)
{
    libspdm_return_t status;
    uint8_t chunk_handle;

    spdm_chunk_get_request_t* spdm_request;
    spdm_chunk_get_request_14_t* spdm_request_14;
    size_t spdm_request_size;
    uint8_t* message;
    size_t message_size;
    size_t transport_header_size;

    uint8_t* scratch_buffer;
    size_t scratch_buffer_size;
    uint32_t chunk_seq_no;
    size_t large_response_size_so_far;

    chunk_handle = progress->chunk_handle;
    chunk_seq_no = progress->chunk_seq_no;
    large_response_size_so_far = progress->large_response_size_so_far;

    /* now acquire the sender buffer */
    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    libspdm_get_scratch_buffer(spdm_context, (void**)&scratch_buffer, &scratch_buffer_size);

    /* Temporary send/receive buffers for chunking are in the scratch space */
    message = scratch_buffer + libspdm_get_scratch_buffer_sender_receiver_offset(spdm_context);
    message_size = libspdm_get_scratch_buffer_sender_receiver_capacity(spdm_context);

    LIBSPDM_ASSERT(message_size >= transport_header_size);

    spdm_request = (spdm_chunk_get_request_t*)(void*) (message + transport_header_size);
    spdm_request_size = message_size - transport_header_size;
    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        LIBSPDM_ASSERT(spdm_request_size >= sizeof(spdm_chunk_get_request_t));
        spdm_request->header.spdm_version = libspdm_get_connection_version(spdm_context);
        spdm_request->header.request_response_code = SPDM_CHUNK_GET;
        spdm_request->header.param1 = 0;
        spdm_request->header.param2 = chunk_handle;
        spdm_request->chunk_seq_no = (uint16_t) chunk_seq_no;
        spdm_request_size = sizeof(spdm_chunk_get_request_t);

        if ((uint16_t) chunk_seq_no == 0 && large_response_size_so_far != 0) {
            /* chunk_seq_no wrapped */
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
    } else {
        LIBSPDM_ASSERT(spdm_request_size >= sizeof(spdm_chunk_get_request_14_t));
        spdm_request_14 = (spdm_chunk_get_request_14_t*)spdm_request;
        spdm_request_14->header.spdm_version = libspdm_get_connection_version(spdm_context);
        spdm_request_14->header.request_response_code = SPDM_CHUNK_GET;
        spdm_request_14->header.param1 = 0;
        spdm_request_14->header.param2 = chunk_handle;
        spdm_request_14->chunk_seq_no = chunk_seq_no;
        spdm_request_size = sizeof(spdm_chunk_get_request_14_t);
    }


    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                   "CHUNK_GET Handle %d SeqNo %d\n", chunk_handle, chunk_seq_no));

    *request_size = spdm_request_size;
    *request = spdm_request;

    status = LIBSPDM_STATUS_SUCCESS;

done:
    return status;
}

/**
 * This function validates CHUNK_RESPONSE and adds its chunk to the large SPDM response. It does
 * not receive it.
 *
 * @param  spdm_context   A pointer to the SPDM context.
 * @param  progress       The progress of the large SPDM response. On success the chunk is added
 *                        to it. On error it is not changed.
 * @param  response_size  The size in bytes of the response.
 * @param  response       A pointer to the response.
 **/
static libspdm_return_t libspdm_chunk_get_process_response(
    libspdm_context_t *spdm_context, libspdm_large_response_progress_t *progress,
    size_t response_size, void *response)
{
    libspdm_return_t status;
    uint8_t chunk_handle;
    spdm_chunk_response_response_t* spdm_response;
    spdm_chunk_response_response_14_t* spdm_response_14;
    uint32_t chunk_seq_no;
    uint8_t* chunk_ptr;
    uint8_t* large_response;
    size_t large_response_size;
    size_t large_response_size_so_far;
    uint64_t max_chunk_data_transfer_size;
    size_t min_large_response_size;
    bool is_last_chunk;
    bool response_from_chunk;

    response_from_chunk = progress->response_from_chunk;
    chunk_handle = progress->chunk_handle;
    chunk_seq_no = progress->chunk_seq_no;
    large_response = progress->large_response;
    large_response_size = progress->large_response_size;
    large_response_size_so_far = progress->large_response_size_so_far;

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        /* chunk seq no wrap not considered in spdm 1.4+ */
        max_chunk_data_transfer_size =
            ((uint64_t) spdm_context->local_context.capability.data_transfer_size
             - sizeof(spdm_chunk_response_response_t)) * 65536 - sizeof(uint32_t);
    }

    spdm_response = (void*) (response);
    if (spdm_response->header.request_response_code == SPDM_ERROR) {
        status = libspdm_handle_simple_error_response(spdm_context,
                                                      spdm_response->header.param1);
        goto done;
    }
    if (spdm_response->header.spdm_version != libspdm_get_connection_version(spdm_context)) {
        status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        goto done;
    }
    if (spdm_response->header.request_response_code != SPDM_CHUNK_RESPONSE) {
        status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        goto done;
    }
    if (spdm_response->header.param2 != chunk_handle) {
        status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
        goto done;
    }

    LIBSPDM_ASSERT(sizeof(spdm_chunk_response_response_t) == sizeof(spdm_chunk_response_response_14_t));
    if (chunk_seq_no == 0) {

        if (response_size
            < (sizeof(spdm_chunk_response_response_t) + sizeof(uint32_t))) {
            status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
            goto done;
        }
        if (response_size < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12) {
            status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
            goto done;
        }

        if (spdm_response->chunk_size
            < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12
            - sizeof(spdm_chunk_response_response_t)
            - sizeof(uint32_t)) {
            status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
            goto done;
        }

        large_response_size = libspdm_read_uint32((const uint8_t *)(spdm_response + 1));
        chunk_ptr = (uint8_t *)(spdm_response + 1) + sizeof(uint32_t);

        if (spdm_response->chunk_size > large_response_size) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
        if (large_response_size > spdm_context->local_context.capability.max_spdm_msg_size) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
        if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14
            && large_response_size > max_chunk_data_transfer_size) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
        if (response_from_chunk) {
            /* If the Responder's DataTransferSize is approximately equal to MinDataTransferSize
            * then Responder may chunk a message whose size is less than MinDataTransferSize. */
            if (libspdm_get_connection_version(spdm_context) >= SPDM_MESSAGE_VERSION_14){
                min_large_response_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12 -
                                          sizeof(spdm_chunk_send_ack_response_14_t);
            } else {
                min_large_response_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12 -
                                          sizeof(spdm_chunk_send_ack_response_t);
            }
        } else {
            min_large_response_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;
        }
        if (large_response_size <= min_large_response_size) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
    } else {
        if (response_size < sizeof(spdm_chunk_response_response_t)) {
            status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
            goto done;
        }
        if (spdm_response->chunk_size + large_response_size_so_far > large_response_size) {
            status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
            goto done;
        }

        if (!(spdm_response->header.param1 & SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK)) {
            if (response_size < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12) {
                status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
                goto done;
            }
            if (spdm_response->chunk_size
                < SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12
                - sizeof(spdm_chunk_response_response_t)) {
                status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
                goto done;
            }
        }

        chunk_ptr = (uint8_t*) (spdm_response + 1);
    }
    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_14) {
        if (spdm_response->chunk_seq_no != (uint16_t) chunk_seq_no) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
    } else {
        spdm_response_14 = (spdm_chunk_response_response_14_t*)spdm_response;
        if (spdm_response_14->chunk_seq_no != chunk_seq_no) {
            status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
            goto done;
        }
    }

    if (spdm_response->chunk_size >
        response_size - (size_t)(chunk_ptr - (uint8_t *)spdm_response)) {
        status = LIBSPDM_STATUS_INVALID_MSG_SIZE;
        goto done;
    }

    libspdm_copy_mem(large_response + large_response_size_so_far,
                     large_response_size - large_response_size_so_far,
                     chunk_ptr, spdm_response->chunk_size);

    large_response_size_so_far += spdm_response->chunk_size;
    is_last_chunk =
        (spdm_response->header.param1 & SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK) != 0;

    chunk_seq_no++;

    progress->chunk_seq_no = chunk_seq_no;
    progress->large_response_size = large_response_size;
    progress->large_response_size_so_far = large_response_size_so_far;
    progress->is_last_chunk = is_last_chunk;

    status = LIBSPDM_STATUS_SUCCESS;

done:
    return status;
}

/**
 * This function checks after the last CHUNK_RESPONSE that the large SPDM response is complete,
 * and copies it to the response buffer.
 *
 * @param  progress             The progress of the large SPDM response.
 * @param  inout_response_size  On output, the size in bytes of the large SPDM response.
 * @param  inout_response       A pointer to the response buffer.
 **/
static libspdm_return_t libspdm_large_response_complete(
    const libspdm_large_response_progress_t *progress, size_t *inout_response_size,
    void *inout_response)
{
    libspdm_return_t status;
    uint8_t* large_response;
    size_t large_response_size;
    size_t large_response_size_so_far;
    bool is_last_chunk;
    size_t response_capacity;

    response_capacity = progress->response_capacity;
    large_response = progress->large_response;
    large_response_size = progress->large_response_size;
    large_response_size_so_far = progress->large_response_size_so_far;
    is_last_chunk = progress->is_last_chunk;

    status = LIBSPDM_STATUS_SUCCESS;

    if (!is_last_chunk || (large_response_size_so_far != large_response_size)) {
        status = LIBSPDM_STATUS_INVALID_MSG_FIELD;
    } else if (large_response_size <= response_capacity) {
        libspdm_copy_mem(inout_response, response_capacity,
                         large_response, large_response_size);
        *inout_response_size = large_response_size;

        LIBSPDM_INTERNAL_DUMP_HEX(large_response, large_response_size);
        libspdm_zero_mem(large_response, large_response_size);
    }

    return status;
}

libspdm_return_t libspdm_handle_error_large_response(
    libspdm_context_t *spdm_context,
    const uint32_t *session_id,
    size_t *inout_response_size,
    void *inout_response,
    size_t response_capacity,
    bool response_from_chunk)
{
    libspdm_return_t status;

    spdm_chunk_get_request_t* spdm_request;
    size_t spdm_request_size;
    uint8_t* message;
    size_t message_size;

    uint8_t* scratch_buffer;
    size_t scratch_buffer_size;
    libspdm_large_response_progress_t progress;

    status = libspdm_large_response_begin(spdm_context, inout_response_size, inout_response,
                                          response_capacity, response_from_chunk, &progress);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

    libspdm_get_scratch_buffer(spdm_context, (void**)&scratch_buffer, &scratch_buffer_size);

    /* Temporary send/receive buffers for chunking are in the scratch space */
    message = scratch_buffer + libspdm_get_scratch_buffer_sender_receiver_offset(spdm_context);
    message_size = libspdm_get_scratch_buffer_sender_receiver_capacity(spdm_context);

    do {
        status = libspdm_chunk_get_build_request(spdm_context, &progress, &spdm_request_size,
                                                 (void **)&spdm_request);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            break;
        }

        status = libspdm_send_spdm_request(spdm_context, session_id,
                                           spdm_request_size, spdm_request);

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            break;
        }

        libspdm_zero_mem(message, message_size);
        void* response = message;
        size_t response_size = message_size;

        status = libspdm_receive_spdm_response(
            spdm_context, session_id,
            &response_size, &response);

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            break;
        }

        status = libspdm_chunk_get_process_response(spdm_context, &progress, response_size,
                                                    response);

    } while (LIBSPDM_STATUS_IS_SUCCESS(status)
             && progress.large_response_size_so_far < progress.large_response_size
             && !progress.is_last_chunk);


    if (LIBSPDM_STATUS_IS_SUCCESS(status)) {
        status = libspdm_large_response_complete(&progress, inout_response_size,
                                                 inout_response);
    }

    spdm_context->chunk_context.get.chunk_in_use = false;

    return status;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

libspdm_return_t libspdm_handle_error_response_main(
    libspdm_context_t *spdm_context, const uint32_t *session_id,
    size_t *response_size, void **response,
    uint8_t original_request_code, uint8_t expected_response_code)
{
    spdm_message_header_t *spdm_response;

    spdm_response = *response;
    LIBSPDM_ASSERT(spdm_response->request_response_code == SPDM_ERROR);

    if ((spdm_response->param1 == SPDM_ERROR_CODE_DECRYPT_ERROR) && (session_id != NULL)) {
        libspdm_free_session_id(spdm_context, *session_id);
        return LIBSPDM_STATUS_SESSION_MSG_ERROR;
    } else if (spdm_response->param1 == SPDM_ERROR_CODE_RESPONSE_NOT_READY) {
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        return libspdm_handle_response_not_ready(spdm_context, session_id,
                                                 response_size, response,
                                                 original_request_code,
                                                 expected_response_code);
        #else
        return LIBSPDM_STATUS_NOT_READY_PEER;
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    } else {
        return libspdm_handle_simple_error_response(spdm_context, spdm_response->param1);
    }
}
