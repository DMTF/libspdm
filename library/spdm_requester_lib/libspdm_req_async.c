/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_ENABLE_ASYNC_REQUESTER

/**
 * This function fills wait for no running operation.
 *
 * @param  wait  On output, LIBSPDM_ASYNC_WAIT_NONE.
 **/
static void libspdm_async_wait_none(libspdm_async_wait_t *wait)
{
    wait->kind = LIBSPDM_ASYNC_WAIT_NONE;
    wait->time_us = 0;
}

/**
 * This function fills wait with what the Integrator waits for, from the state of the operation.
 * Every function that has a wait output calls it before it returns.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  wait          On output, LIBSPDM_ASYNC_WAIT_NONE if no operation is running, or what
 *                       the running operation waits for and the time for it.
 **/
static void libspdm_async_get_wait(const libspdm_context_t *spdm_context,
                                   libspdm_async_wait_t *wait)
{
    libspdm_async_wait_none(wait);

    if (!spdm_context->async_context.running) {
        return;
    }

    if (spdm_context->async_context.send_pending) {
        /* The timeout that libspdm_device_send_message_func gets for the message. */
        wait->kind = LIBSPDM_ASYNC_WAIT_SEND;
        wait->time_us = spdm_context->local_context.capability.rtt;
        return;
    }

    wait->kind = LIBSPDM_ASYNC_WAIT_RESPONSE;
    wait->time_us = libspdm_get_response_timeout(spdm_context);
}

/**
 * This function is called when a send is not pending any more: it is complete, it failed, or
 * the operation ends. The sender buffer, which stays acquired while a send is pending, is
 * released.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
static void libspdm_async_send_done(libspdm_context_t *spdm_context)
{
    if (!spdm_context->async_context.send_pending) {
        return;
    }
    spdm_context->async_context.send_pending = false;
    if (spdm_context->sender_buffer != NULL) {
        libspdm_release_sender_buffer(spdm_context);
    }
}

/**
 * This function starts an asynchronous operation. Only one operation runs in an SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  wait          On output, what the Integrator waits for. If an operation is running,
 *                       it describes that operation.
 *
 * @retval LIBSPDM_STATUS_SUCCESS              The state of the operation is cleared and the
 *                                             operation is marked as running.
 * @retval LIBSPDM_STATUS_INVALID_PARAMETER    spdm_context or wait is NULL.
 * @retval LIBSPDM_STATUS_INVALID_STATE_LOCAL  An operation is running. It is not changed.
 **/
libspdm_return_t libspdm_async_begin(libspdm_context_t *spdm_context, libspdm_async_wait_t *wait)
{
    if (wait == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (spdm_context == NULL) {
        libspdm_async_wait_none(wait);
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    libspdm_async_get_wait(spdm_context, wait);

    if (spdm_context->async_context.running) {
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    libspdm_zero_mem(&spdm_context->async_context, sizeof(spdm_context->async_context));
    spdm_context->async_context.running = true;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * This function is called when the operation ends. If the exchange with the Responder is not
 * complete, the Responder can still hold state for the operation: an outstanding request, or a
 * response that it keeps for RESPOND_IF_READY or for CHUNK_GET. The connection then has to
 * start again with GET_VERSION, which a Requester can send at any time and which clears that
 * state in the Responder.
 *
 * The connection state is set as libspdm_handle_simple_error_response sets it for
 * RequestResynch, so that a request function returns LIBSPDM_STATUS_INVALID_STATE_LOCAL until
 * GET_VERSION.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
static void libspdm_async_check_exchange(libspdm_context_t *spdm_context)
{
    if (!spdm_context->async_context.exchange_open) {
        return;
    }

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
}

/**
 * This function ends the operation.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  status        The result of the operation.
 * @param  wait          On output, LIBSPDM_ASYNC_WAIT_NONE.
 *
 * @return status.
 **/
static libspdm_return_t libspdm_async_end(libspdm_context_t *spdm_context, libspdm_return_t status,
                                          libspdm_async_wait_t *wait)
{
    libspdm_async_check_exchange(spdm_context);
    libspdm_async_send_done(spdm_context);
    spdm_context->async_context.running = false;
    libspdm_async_get_wait(spdm_context, wait);

    return status;
}

/**
 * This function builds and sends the request with this request code. The request becomes the
 * current step of the operation.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  step          The request code, for example SPDM_GET_VERSION.
 * @param  wait          On output, what the Integrator waits for.
 *
 * @retval LIBSPDM_STATUS_SUCCESS  The request was sent, or its send is pending.
 * @return Another status if the request could not be built or sent. The operation has ended.
 **/
libspdm_return_t libspdm_async_start_step(libspdm_context_t *spdm_context, uint8_t step,
                                          libspdm_async_wait_t *wait)
{
    libspdm_return_t status;
    libspdm_async_context_t async_context;
    void *request;
    size_t request_size;

    spdm_context->async_context.step = step;

    switch (step) {
    case SPDM_GET_VERSION:
        /* Building GET_VERSION resets the SPDM context, as in libspdm_try_get_version, and the
         * reset clears async_context. The state of the operation is kept across the reset. */
        libspdm_copy_mem(&async_context, sizeof(async_context),
                         &spdm_context->async_context, sizeof(spdm_context->async_context));
        status = libspdm_get_version_build_request(spdm_context, &request_size, &request);
        libspdm_copy_mem(&spdm_context->async_context, sizeof(spdm_context->async_context),
                         &async_context, sizeof(async_context));
        break;
    case SPDM_GET_CAPABILITIES:
        status = libspdm_get_capabilities_build_request(spdm_context, NULL, &request_size,
                                                        &request);
        break;
    case SPDM_NEGOTIATE_ALGORITHMS:
        status = libspdm_negotiate_algorithms_build_request(spdm_context, &request_size,
                                                            &request);
        break;
    default:
        LIBSPDM_ASSERT(false);
        status = LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        break;
    }
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return libspdm_async_end(spdm_context, status, wait);
    }

    /* Send the request and release the sender buffer, as libspdm_try_<request> does. If the
     * send is pending the sender buffer stays acquired until the send is complete. */
    status = libspdm_send_spdm_request(spdm_context, NULL, request_size, request);
    if (!spdm_context->async_context.send_pending) {
        libspdm_release_sender_buffer(spdm_context);
    }
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return libspdm_async_end(spdm_context, status, wait);
    }

    libspdm_async_get_wait(spdm_context, wait);

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * This function tells whether a message is the answer of the Responder to the request of the
 * current step, after which the Responder keeps nothing for that request.
 *
 * It is if it is the response to the request, or ERROR. It need not be valid. After
 * ERROR(ResponseNotReady) the Responder keeps the response for RESPOND_IF_READY, and after
 * ERROR(LargeResponse) it keeps the large SPDM response for CHUNK_GET.
 *
 * @param  spdm_context   A pointer to the SPDM context.
 * @param  response_size  Size in bytes of the message.
 * @param  response       A pointer to the message.
 *
 * @retval true   The Responder answered the request.
 * @retval false  The message does not show it.
 **/
static bool libspdm_async_is_answer(const libspdm_context_t *spdm_context,
                                    size_t response_size, const void *response)
{
    const spdm_message_header_t *spdm_response;

    if (response_size < sizeof(spdm_message_header_t)) {
        return false;
    }
    spdm_response = response;

    if (spdm_response->request_response_code == SPDM_ERROR) {
        return (spdm_response->param1 != SPDM_ERROR_CODE_RESPONSE_NOT_READY) &&
               (spdm_response->param1 != SPDM_ERROR_CODE_LARGE_RESPONSE);
    }

    switch (spdm_context->async_context.step) {
    case SPDM_GET_VERSION:
        return spdm_response->request_response_code == SPDM_VERSION;
    case SPDM_GET_CAPABILITIES:
        return spdm_response->request_response_code == SPDM_CAPABILITIES;
    case SPDM_NEGOTIATE_ALGORITHMS:
        return spdm_response->request_response_code == SPDM_ALGORITHMS;
    default:
        return false;
    }
}

/**
 * This function validates the response to the request of the current step, with the process
 * half of that request.
 *
 * @param  spdm_context   A pointer to the SPDM context.
 * @param  response_size  Size in bytes of the response.
 * @param  response       A pointer to the response.
 * @param  next_step      On output, the request code of the request that follows in the
 *                        operation, or 0 if this was its last response.
 *
 * @return The status of the process half.
 **/
static libspdm_return_t libspdm_async_process_response(libspdm_context_t *spdm_context,
                                                       size_t response_size, void *response,
                                                       uint8_t *next_step)
{
    /* The sequence of libspdm_init_connection. */
    switch (spdm_context->async_context.step) {
    case SPDM_GET_VERSION:
        *next_step = spdm_context->async_context.get_version_only ? 0 : SPDM_GET_CAPABILITIES;
        return libspdm_get_version_process_response(spdm_context, response_size, response,
                                                    NULL, NULL);
    case SPDM_GET_CAPABILITIES:
        *next_step = SPDM_NEGOTIATE_ALGORITHMS;
        return libspdm_get_capabilities_process_response(spdm_context, response_size, response,
                                                         NULL, NULL);
    case SPDM_NEGOTIATE_ALGORITHMS:
        *next_step = 0;
        return libspdm_negotiate_algorithms_process_response(spdm_context, response_size,
                                                             response);
    default:
        LIBSPDM_ASSERT(false);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }
}

libspdm_return_t libspdm_async_process_message(void *spdm_context,
                                               size_t message_size, const void *message,
                                               libspdm_async_wait_t *wait)
{
    libspdm_context_t *context;
    libspdm_return_t status;
    void *buffer;
    size_t buffer_size;
    void *transport_message;
    void *response;
    size_t response_size;
    uint8_t next_step;
    bool response_complete;

    context = spdm_context;

    if (wait == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (context == NULL) {
        libspdm_async_wait_none(wait);
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    libspdm_async_get_wait(context, wait);

    if ((message == NULL) || (message_size == 0)) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (!context->async_context.running || context->async_context.send_pending) {
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    /* The receiver buffer is acquired while the message is processed, as in a synchronous
     * function. */
    status = libspdm_acquire_receiver_buffer(context, &buffer_size, &buffer);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return libspdm_async_end(context, status, wait);
    }

    next_step = 0;
    response_complete = false;
    #if !LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    buffer_size = LIBSPDM_MIN(buffer_size,
                              libspdm_get_scratch_buffer_async_message_capacity(context));
    #endif /* !LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    if (message_size > buffer_size) {
        status = LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    } else {
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        /* buffer is in the scratch buffer. The message is copied to it, where a synchronous
         * function has the message that libspdm_device_receive_message_func received. */
        libspdm_zero_mem(buffer, buffer_size);
        libspdm_copy_mem(buffer, buffer_size, message, message_size);
        transport_message = buffer;
        #else
        /* buffer is the receiver buffer of the Integrator. libspdm never writes to it, and
         * message is only read. The message is copied to the scratch buffer and processed
         * there, so that nothing is read beyond message_size or written to the Integrator's
         * memory. */
        transport_message = (uint8_t *)context->scratch_buffer +
                            libspdm_get_scratch_buffer_async_message_offset(context);
        libspdm_zero_mem(transport_message,
                         libspdm_get_scratch_buffer_async_message_capacity(context));
        libspdm_copy_mem(transport_message,
                         libspdm_get_scratch_buffer_async_message_capacity(context),
                         message, message_size);
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

        /* What libspdm_receive_response does after it has received the message. */
        status = libspdm_decode_response(context, NULL, false, message_size, transport_message,
                                         &response_size, &response);
        if (!LIBSPDM_STATUS_IS_ERROR(status)) {
            /* A message that cannot be decoded does not show that the Responder answered the
             * request. */
            response_complete = libspdm_async_is_answer(context, response_size, response);
            status = libspdm_async_process_response(context, response_size, response,
                                                    &next_step);
        }
    }

    libspdm_release_receiver_buffer(context);

    if (response_complete) {
        /* The Responder answered the request. */
        context->async_context.exchange_open = false;
    }

    if (LIBSPDM_STATUS_IS_ERROR(status) || (next_step == 0)) {
        return libspdm_async_end(context, status, wait);
    }

    return libspdm_async_start_step(context, next_step, wait);
}

/**
 * This function gives the message of a pending send to libspdm_device_send_message_func again.
 *
 * The message is not built or encoded again. If the send fails, the operation ends as it does
 * when the request cannot be sent at once.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  wait          On output, what the Integrator waits for.
 *
 * @retval LIBSPDM_STATUS_SUCCESS  The send is complete, or it is still pending.
 * @return Another status if the send failed. The operation has ended.
 **/
static libspdm_return_t libspdm_async_resume_send(libspdm_context_t *spdm_context,
                                                  libspdm_async_wait_t *wait)
{
    libspdm_async_context_t *async_context;
    libspdm_return_t status;

    async_context = &spdm_context->async_context;

    status = spdm_context->send_message(spdm_context, async_context->send_message_size,
                                        async_context->send_message,
                                        spdm_context->local_context.capability.rtt);
    if (status == LIBSPDM_STATUS_SEND_PENDING) {
        libspdm_async_get_wait(spdm_context, wait);
        return LIBSPDM_STATUS_SUCCESS;
    }

    libspdm_async_send_done(spdm_context);

    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        #if LIBSPDM_ENABLE_MSG_LOG
        /* The same as libspdm_send_spdm_request does when the request cannot be sent. */
        if (async_context->send_msg_log_size_valid) {
            spdm_context->msg_log.buffer_size = async_context->send_msg_log_size;
        }
        #endif /* LIBSPDM_ENABLE_MSG_LOG */
        return libspdm_async_end(spdm_context, status, wait);
    }

    libspdm_async_get_wait(spdm_context, wait);

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_async_continue(void *spdm_context, libspdm_async_wait_t *wait)
{
    libspdm_context_t *context;

    context = spdm_context;

    if (wait == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (context == NULL) {
        libspdm_async_wait_none(wait);
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    libspdm_async_get_wait(context, wait);

    if (context->async_context.running && context->async_context.send_pending) {
        return libspdm_async_resume_send(context, wait);
    }

    return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
}

libspdm_return_t libspdm_async_cancel(void *spdm_context)
{
    libspdm_context_t *context;

    context = spdm_context;

    if (context == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (!context->async_context.running) {
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    libspdm_async_check_exchange(context);
    libspdm_async_send_done(context);
    context->async_context.running = false;

    return LIBSPDM_STATUS_SUCCESS;
}

#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */
