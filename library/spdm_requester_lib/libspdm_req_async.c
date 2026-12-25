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
    wait->deadline_valid = false;
    wait->time_us = 0;
    wait->deadline_us = 0;
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * This function fills the deadline of wait while RESPOND_IF_READY is due.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  wait          On output, deadline_valid is true and deadline_us is WTMax,
 *                       (RDT * RDTM) - RTT, or 0 if that is not positive.
 **/
static void libspdm_async_get_deadline(const libspdm_context_t *spdm_context,
                                       libspdm_async_wait_t *wait)
{
    uint64_t wt_max;

    /* rd_exponent is at most LIBSPDM_MAX_RDT_EXPONENT and rd_tm is one byte. */
    wt_max = ((uint64_t)1 << spdm_context->error_data.rd_exponent) *
             spdm_context->error_data.rd_tm;

    wait->deadline_valid = true;
    if (wt_max > spdm_context->local_context.capability.rtt) {
        wait->deadline_us = wt_max - spdm_context->local_context.capability.rtt;
    }
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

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
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        if (spdm_context->async_context.respond_if_ready_due) {
            /* The message is RESPOND_IF_READY. */
            libspdm_async_get_deadline(spdm_context, wait);
        }
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        return;
    }

    if (spdm_context->async_context.pending == LIBSPDM_ASYNC_PENDING_RESEND) {
        /* The request is sent again after Busy. */
        wait->kind = LIBSPDM_ASYNC_WAIT_TIME;
        wait->time_us = spdm_context->retry_delay_time;
        return;
    }

    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    if (spdm_context->async_context.pending == LIBSPDM_ASYNC_PENDING_RESPOND_IF_READY) {
        /* The time that libspdm_handle_response_not_ready sleeps in a synchronous function. */
        wait->kind = LIBSPDM_ASYNC_WAIT_TIME;
        wait->time_us = (uint64_t)1 << spdm_context->error_data.rd_exponent;
        libspdm_async_get_deadline(spdm_context, wait);
        return;
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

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
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->async_context.respond_if_ready_due = false;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    if (spdm_context->sender_buffer != NULL) {
        libspdm_release_sender_buffer(spdm_context);
    }
}

/**
 * This function starts an asynchronous operation. Only one operation runs in an SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_id    The secure session of the operation, or NULL. It is kept for the
 *                       operation.
 * @param  wait          On output, what the Integrator waits for. If an operation is running,
 *                       it describes that operation.
 *
 * @retval LIBSPDM_STATUS_SUCCESS              The state of the operation is cleared and the
 *                                             operation is marked as running.
 * @retval LIBSPDM_STATUS_INVALID_PARAMETER    spdm_context or wait is NULL.
 * @retval LIBSPDM_STATUS_INVALID_STATE_LOCAL  An operation is running. It is not changed.
 **/
libspdm_return_t libspdm_async_begin(libspdm_context_t *spdm_context, const uint32_t *session_id,
                                     libspdm_async_wait_t *wait)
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
    if (session_id != NULL) {
        spdm_context->async_context.session_id_valid = true;
        spdm_context->async_context.session_id = *session_id;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * The session id of the running operation.
 *
 * @return A pointer to the session id, or NULL if the operation is not in a secure session.
 **/
static const uint32_t *libspdm_async_get_session_id(const libspdm_context_t *spdm_context)
{
    if (!spdm_context->async_context.session_id_valid) {
        return NULL;
    }
    return &spdm_context->async_context.session_id;
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * This function ends the CHUNK_SEND or CHUNK_GET transfer of the operation, if one is active.
 * It leaves chunk_context as libspdm_handle_large_request and
 * libspdm_handle_error_large_response leave it when they return.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
static void libspdm_async_end_chunk_transfer(libspdm_context_t *spdm_context)
{
    if (spdm_context->chunk_context.send.chunk_in_use) {
        /* The large SPDM request was not sent completely. */
        libspdm_large_request_reset(spdm_context);
        #if LIBSPDM_ENABLE_MSG_LOG
        /* The same as libspdm_send_spdm_request does when the request cannot be sent. */
        spdm_context->msg_log.buffer_size =
            spdm_context->async_context.large_request_msg_log_size;
        #endif /* LIBSPDM_ENABLE_MSG_LOG */
    }
    spdm_context->chunk_context.get.chunk_in_use = false;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

/**
 * This function is called when the operation ends. If the exchange with the Responder is not
 * complete, the Responder can still hold state for the operation: an outstanding request, a
 * response that it keeps for RESPOND_IF_READY, a CHUNK_SEND or CHUNK_GET transfer, or the
 * sequence numbers of a secure session. The connection then has to start again with GET_VERSION,
 * which a Requester can send at any time and which clears that state in the Responder.
 *
 * The connection state is set as libspdm_handle_simple_error_response sets it for
 * RequestResynch, so that a request function returns LIBSPDM_STATUS_INVALID_STATE_LOCAL until
 * GET_VERSION. The sessions of the connection are freed: GET_VERSION ends them in the Responder.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
static void libspdm_async_check_exchange(libspdm_context_t *spdm_context)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    size_t index;
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    if (!spdm_context->async_context.exchange_open) {
        return;
    }

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    for (index = 0; index < LIBSPDM_MAX_SESSION_COUNT; index++) {
        if (spdm_context->session_info[index].session_id != INVALID_SESSION_ID) {
            libspdm_free_session_id(spdm_context, spdm_context->session_info[index].session_id);
        }
    }
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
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
libspdm_return_t libspdm_async_end(libspdm_context_t *spdm_context, libspdm_return_t status,
                                   libspdm_async_wait_t *wait)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* Before a session is freed: libspdm_free_session_id clears a chunk transfer that belongs
     * to the session, and the message log is restored from the transfer. */
    libspdm_async_end_chunk_transfer(spdm_context);
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    libspdm_async_check_exchange(spdm_context);
    libspdm_async_send_done(spdm_context);
    spdm_context->async_context.running = false;
    libspdm_async_get_wait(spdm_context, wait);

    return status;
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * This function tells if the request that the operation sent last is GET_CERTIFICATE.
 *
 * libspdm_try_get_large_certificate returns LIBSPDM_STATUS_SEND_FAIL if GET_CERTIFICATE cannot
 * be sent, and LIBSPDM_STATUS_RECEIVE_FAIL if its response cannot be received, whatever the
 * status of the send or of the receive is. The operation returns the same.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @retval true   The request is GET_CERTIFICATE. CHUNK_GET for CERTIFICATE belongs to its
 *                response.
 * @retval false  It is another request, or RESPOND_IF_READY for GET_CERTIFICATE.
 **/
static bool libspdm_async_is_get_certificate(const libspdm_context_t *spdm_context)
{
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    if (spdm_context->async_context.respond_if_ready_sent) {
        return false;
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    return spdm_context->async_context.step == SPDM_GET_CERTIFICATE;
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/**
 * This function tells if the request of the current step has been sent, so that the operation
 * is where the synchronous function receives the response. libspdm_try_get_measurement resets
 * the measurement transcript from there on.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @retval true   The request has been sent. CHUNK_GET belongs to the response.
 * @retval false  The send of the request is pending, or the request is being sent with
 *                CHUNK_SEND.
 **/
static bool libspdm_async_is_request_sent(const libspdm_context_t *spdm_context)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if (spdm_context->chunk_context.get.chunk_in_use) {
        return true;
    }
    if (spdm_context->chunk_context.send.chunk_in_use) {
        return false;
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    return !spdm_context->async_context.send_pending;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

/**
 * This function builds and sends the request that the operation sends next: the request of the
 * current step, or RESPOND_IF_READY for it.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  wait          On output, what the Integrator waits for.
 *
 * @retval LIBSPDM_STATUS_SUCCESS  The request was sent, or its send is pending.
 * @return Another status if the request could not be built or sent. The operation has ended.
 **/
static libspdm_return_t libspdm_async_send_step(libspdm_context_t *spdm_context,
                                                libspdm_async_wait_t *wait)
{
    libspdm_return_t status;
    libspdm_async_context_t async_context;
    void *request;
    size_t request_size;
    uint8_t request_code;

    request_code = spdm_context->async_context.step;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    if (spdm_context->async_context.pending == LIBSPDM_ASYNC_PENDING_RESPOND_IF_READY) {
        request_code = SPDM_RESPOND_IF_READY;
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    switch (request_code) {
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
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case SPDM_GET_DIGESTS:
        status = libspdm_get_digest_build_request(spdm_context,
                                                  libspdm_async_get_session_id(spdm_context),
                                                  &request_size, &request);
        break;
    case SPDM_GET_CERTIFICATE:
        /* The request for the next portion of the certificate chain. */
        status = libspdm_get_certificate_build_request(
            spdm_context, &spdm_context->async_context.get_certificate, &request_size,
            &request);
        break;
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    case SPDM_GET_MEASUREMENTS:
        status = libspdm_get_measurement_build_request(
            spdm_context, libspdm_async_get_session_id(spdm_context),
            spdm_context->async_context.request_attribute,
            spdm_context->async_context.measurement_operation,
            spdm_context->async_context.slot_id_param,
            spdm_context->async_context.requester_context,
            spdm_context->async_context.requester_nonce_in_valid ?
            spdm_context->async_context.requester_nonce_in : NULL,
            spdm_context->async_context.requester_nonce,
            &spdm_context->async_context.session_info, &request_size, &request);
        break;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    case SPDM_RESPOND_IF_READY:
        status = libspdm_respond_if_ready_build_request(spdm_context, &request_size, &request);
        spdm_context->async_context.respond_if_ready_sent = true;
        break;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    default:
        LIBSPDM_ASSERT(false);
        status = LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        break;
    }
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return libspdm_async_end(spdm_context, status, wait);
    }

    /* Send the request and release the sender buffer, as libspdm_try_<request> does. If the
     * send is pending the sender buffer stays acquired until the send is complete. Of a large
     * SPDM request the first CHUNK_SEND is sent. */
    status = libspdm_send_spdm_request(spdm_context, libspdm_async_get_session_id(spdm_context),
                                       request_size, request);
    if (!spdm_context->async_context.send_pending) {
        libspdm_release_sender_buffer(spdm_context);
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        spdm_context->async_context.respond_if_ready_due = false;
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    }
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        if (libspdm_async_is_get_certificate(spdm_context)) {
            /* The same as libspdm_try_get_large_certificate does. */
            status = LIBSPDM_STATUS_SEND_FAIL;
        }
        #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        return libspdm_async_end(spdm_context, status, wait);
    }

    spdm_context->async_context.pending = LIBSPDM_ASYNC_PENDING_RESPONSE;
    libspdm_async_get_wait(spdm_context, wait);

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * This function makes the request with this request code the current step of the operation,
 * with a new count of Busy retries, and sends it.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  step          The request code, for example SPDM_GET_VERSION.
 * @param  wait          On output, what the Integrator waits for.
 *
 * @return The status of libspdm_async_send_step.
 **/
libspdm_return_t libspdm_async_start_step(libspdm_context_t *spdm_context, uint8_t step,
                                          libspdm_async_wait_t *wait)
{
    spdm_context->async_context.step = step;
    spdm_context->async_context.busy_retry_left = spdm_context->retry_times;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_context->async_context.respond_if_ready_sent = false;
    spdm_context->async_context.response_deferred = false;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    return libspdm_async_send_step(spdm_context, wait);
}

/**
 * This function tells whether a message is the answer of the Responder to the request of the
 * current step, after which the Responder keeps nothing for that request.
 *
 * It is if it is the response to the request, or ERROR. It need not be valid. After
 * ERROR(ResponseNotReady) the Responder keeps the response for RESPOND_IF_READY, and after
 * ERROR(LargeResponse) it keeps the large SPDM response for CHUNK_GET.
 * After ResponseNotReady an ERROR is not the answer either, in answer to RESPOND_IF_READY or to
 * the request when it is sent again after Busy: it does not show that the Responder has dropped
 * the response that it keeps.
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
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        if (spdm_context->async_context.response_deferred) {
            return false;
        }
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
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
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case SPDM_GET_DIGESTS:
        return spdm_response->request_response_code == SPDM_DIGESTS;
    case SPDM_GET_CERTIFICATE:
        return spdm_response->request_response_code == SPDM_CERTIFICATE;
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    case SPDM_GET_MEASUREMENTS:
        return spdm_response->request_response_code == SPDM_MEASUREMENTS;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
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
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    if (spdm_context->async_context.respond_if_ready_sent) {
        libspdm_return_t status;

        /* This is the response to RESPOND_IF_READY. */
        status = libspdm_respond_if_ready_process_response(
            spdm_context, &response_size, &response,
            spdm_context->async_context.expected_response_code);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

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
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case SPDM_GET_DIGESTS:
        *next_step = 0;
        return libspdm_get_digest_process_response(
            spdm_context, libspdm_async_get_session_id(spdm_context), response_size, response,
            spdm_context->async_context.slot_mask,
            spdm_context->async_context.total_digest_buffer);
    case SPDM_GET_CERTIFICATE:
        /* GET_CERTIFICATE follows for the next portion of the certificate chain. After the
         * last portion libspdm_async_process_message ends the operation instead. */
        *next_step = SPDM_GET_CERTIFICATE;
        return libspdm_get_certificate_process_response(
            spdm_context, libspdm_async_get_session_id(spdm_context), response_size, response,
            &spdm_context->async_context.get_certificate);
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    case SPDM_GET_MEASUREMENTS:
        *next_step = 0;
        return libspdm_get_measurement_process_response(
            spdm_context, libspdm_async_get_session_id(spdm_context),
            spdm_context->async_context.session_info, response_size, response,
            spdm_context->async_context.request_attribute,
            spdm_context->async_context.measurement_operation,
            spdm_context->async_context.slot_id_param,
            spdm_context->async_context.content_changed,
            spdm_context->async_context.number_of_blocks,
            spdm_context->async_context.measurement_record_length,
            spdm_context->async_context.measurement_record,
            spdm_context->async_context.responder_nonce,
            spdm_context->async_context.opaque_data,
            spdm_context->async_context.opaque_data_size);
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
    default:
        LIBSPDM_ASSERT(false);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * This function does with a response what libspdm_handle_large_request and
 * libspdm_receive_spdm_response do with it for a large SPDM message. It validates
 * CHUNK_SEND_ACK and sends the next CHUNK_SEND. It sends CHUNK_GET for ERROR(LargeResponse),
 * and it validates CHUNK_RESPONSE and sends the next CHUNK_GET.
 *
 * @param  spdm_context   A pointer to the SPDM context.
 * @param  buffer_size    The size in bytes of the receiver buffer.
 * @param  buffer         A pointer to the receiver buffer. The response to a large SPDM request
 *                        and a large SPDM response are copied to it.
 * @param  response_size  On input, the size in bytes of the response that was received.
 *                        On output, the size in bytes of the response to the request of the
 *                        current step, if chunk_sent is false.
 * @param  response       On input, a pointer to the response that was received.
 *                        On output, a pointer to the response to the request of the current
 *                        step, if chunk_sent is false.
 * @param  chunk_sent     On output, true if CHUNK_SEND or CHUNK_GET was sent, or its send is
 *                        pending. The operation waits for the response to it.
 *
 * @return An error status if the response is not accepted or the next request cannot be sent.
 *         A transfer can still be active. libspdm_async_end_chunk_transfer ends it.
 **/
static libspdm_return_t libspdm_async_process_chunk(libspdm_context_t *spdm_context,
                                                    size_t buffer_size, void *buffer,
                                                    size_t *response_size, void **response,
                                                    bool *chunk_sent)
{
    libspdm_return_t status;
    libspdm_large_response_progress_t *progress;
    size_t response_capacity;
    bool response_from_chunk;
    bool response_ready;
    bool large_response;
    void *request;
    size_t request_size;

    progress = &spdm_context->async_context.large_response;
    response_capacity = buffer_size;
    response_from_chunk = false;
    *chunk_sent = false;

    if (spdm_context->chunk_context.send.chunk_in_use) {
        /* The response is that to CHUNK_SEND. */
        status = libspdm_chunk_send_process_response(spdm_context, *response_size, *response,
                                                     &response_ready);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        if (!response_ready) {
            libspdm_chunk_send_build_request(spdm_context, &request_size, &request);
            *chunk_sent = true;
            return libspdm_send_request(spdm_context,
                                        libspdm_async_get_session_id(spdm_context), false,
                                        request_size, request);
        }

        /* The response to the large SPDM request is taken as libspdm_receive_spdm_response
         * takes it. */
        *response = buffer;
        *response_size = buffer_size;
        libspdm_large_request_get_response(spdm_context, response_size, *response,
                                           &response_capacity);
        response_from_chunk = true;
    }

    status = libspdm_check_error_large_response(spdm_context, *response_size, *response,
                                                &large_response);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }

    if (large_response) {
        status = libspdm_large_response_begin(spdm_context, response_size, *response,
                                              response_capacity, response_from_chunk, progress);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    } else if (spdm_context->chunk_context.get.chunk_in_use) {
        /* The response is that to CHUNK_GET. */
        status = libspdm_chunk_get_process_response(spdm_context, progress, *response_size,
                                                    *response);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
        if ((progress->large_response_size_so_far >= progress->large_response_size) ||
            progress->is_last_chunk) {
            /* That was the last CHUNK_RESPONSE. The receiver buffer is not smaller than the
             * largest SPDM message, so the large SPDM response is always copied to it. The
             * buffer has CHUNK_RESPONSE, which is no longer used, and is cleared first. */
            libspdm_zero_mem(buffer, buffer_size);
            *response = buffer;
            status = libspdm_large_response_complete(progress, response_size, buffer);
            libspdm_async_end_chunk_transfer(spdm_context);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                return status;
            }
            return libspdm_validate_large_response(*response_size, *response);
        }
    } else {
        return LIBSPDM_STATUS_SUCCESS;
    }

    status = libspdm_chunk_get_build_request(spdm_context, progress, &request_size, &request);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }
    *chunk_sent = true;

    return libspdm_send_spdm_request(spdm_context, libspdm_async_get_session_id(spdm_context),
                                     request_size, request);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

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
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    bool chunk_sent;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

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
    if (!context->async_context.running || context->async_context.send_pending ||
        (context->async_context.pending != LIBSPDM_ASYNC_PENDING_RESPONSE)) {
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

        /* What libspdm_receive_response does after it has received the message. An operation
         * that takes a session id needs an established session, so the handshake case of
         * libspdm_receive_spdm_response does not occur. */
        status = libspdm_decode_response(context, libspdm_async_get_session_id(context), false,
                                         message_size, transport_message,
                                         &response_size, &response);
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        if (!LIBSPDM_STATUS_IS_ERROR(status)) {
            status = libspdm_async_process_chunk(context, buffer_size, buffer, &response_size,
                                                 &response, &chunk_sent);
            if (!LIBSPDM_STATUS_IS_ERROR(status) && chunk_sent) {
                /* The operation waits for CHUNK_SEND_ACK or CHUNK_RESPONSE. */
                libspdm_release_receiver_buffer(context);
                libspdm_async_get_wait(context, wait);
                return LIBSPDM_STATUS_SUCCESS;
            }
        }
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
        #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        if (LIBSPDM_STATUS_IS_ERROR(status) && libspdm_async_is_get_certificate(context)) {
            /* The same as libspdm_try_get_large_certificate does. */
            status = LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        if (!LIBSPDM_STATUS_IS_ERROR(status)) {
            /* A message that cannot be decoded, or that is not accepted while a transfer is
             * active, does not show that the Responder answered the request. */
            response_complete = libspdm_async_is_answer(context, response_size, response);
            status = libspdm_async_process_response(context, response_size, response,
                                                    &next_step);
        }
    }

    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    if ((context->async_context.step == SPDM_GET_MEASUREMENTS) &&
        (status != LIBSPDM_STATUS_SUCCESS) && (status != LIBSPDM_STATUS_NOT_READY_PEER) &&
        libspdm_async_is_request_sent(context)) {
        /* The same as libspdm_try_get_measurement does when it cannot receive the response or
         * does not accept it. It does not when it cannot send the request, which is the case
         * if CHUNK_SEND fails. */
        libspdm_reset_message_m(context, context->async_context.session_info);
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

    libspdm_release_receiver_buffer(context);

    if (response_complete) {
        /* The Responder answered the request. */
        context->async_context.exchange_open = false;
    }

    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    if ((status == LIBSPDM_STATUS_NOT_READY_PEER) &&
        (context->async_context.pending == LIBSPDM_ASYNC_PENDING_RESPOND_IF_READY)) {
        /* libspdm_handle_response_not_ready validated ResponseNotReady.
         * libspdm_async_continue sends RESPOND_IF_READY. */
        libspdm_async_get_wait(context, wait);
        return LIBSPDM_STATUS_SUCCESS;
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if ((status == LIBSPDM_STATUS_BUSY_PEER) &&
        (context->chunk_context.send.chunk_in_use || context->chunk_context.get.chunk_in_use)) {
        /* Busy in answer to CHUNK_SEND or CHUNK_GET. The Responder can still keep the transfer,
         * and while it does it accepts no request outside the transfer other than GET_VERSION.
         * The request is not sent again: the operation ends while its exchange is not
         * complete. */
        return libspdm_async_end(context, status, wait);
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    if ((status == LIBSPDM_STATUS_BUSY_PEER) && (context->async_context.busy_retry_left != 0)) {
        /* libspdm_async_continue sends the request again. */
        context->async_context.busy_retry_left--;
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        context->async_context.respond_if_ready_sent = false;
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        context->async_context.pending = LIBSPDM_ASYNC_PENDING_RESEND;
        libspdm_async_get_wait(context, wait);
        return LIBSPDM_STATUS_SUCCESS;
    }

    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    if (!LIBSPDM_STATUS_IS_ERROR(status) && (next_step == SPDM_GET_CERTIFICATE) &&
        (context->async_context.get_certificate.remainder_length == 0)) {
        /* That was the last portion. The certificate chain is verified as
         * libspdm_try_get_large_certificate does after its loop, when the receiver buffer is
         * released. */
        next_step = 0;
        status = libspdm_get_certificate_complete(context,
                                                  &context->async_context.get_certificate);
    }
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

    if (LIBSPDM_STATUS_IS_ERROR(status) || (next_step == 0)) {
        return libspdm_async_end(context, status, wait);
    }

    return libspdm_async_start_step(context, next_step, wait);
}

/**
 * This function gives the message of a pending send to libspdm_device_send_message_func again.
 *
 * The message is not built or encoded again. If the send fails, the operation ends as it does
 * when the message cannot be sent at once.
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
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        if (spdm_context->chunk_context.get.chunk_in_use) {
            /* The message is CHUNK_GET. The same as libspdm_async_process_message does when the
             * response to the request of the current step is not received. */
            #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
            if (libspdm_async_is_get_certificate(spdm_context)) {
                status = LIBSPDM_STATUS_RECEIVE_FAIL;
            }
            #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
            #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
            if (async_context->step == SPDM_GET_MEASUREMENTS) {
                libspdm_reset_message_m(spdm_context, async_context->session_info);
            }
            #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
            return libspdm_async_end(spdm_context, status, wait);
        }
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
        #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        if (libspdm_async_is_get_certificate(spdm_context)) {
            /* The same as libspdm_async_send_step does. */
            status = LIBSPDM_STATUS_SEND_FAIL;
        }
        #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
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
    if (context->async_context.running &&
        (context->async_context.pending != LIBSPDM_ASYNC_PENDING_RESPONSE)) {
        /* The request is sent again after Busy, or RESPOND_IF_READY after ResponseNotReady. */
        return libspdm_async_send_step(context, wait);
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

    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    if ((context->async_context.step == SPDM_GET_MEASUREMENTS) &&
        libspdm_async_is_request_sent(context)) {
        /* The same as libspdm_try_get_measurement does when it cannot receive the response.
         * While the request is not sent it is as when the request cannot be sent. */
        libspdm_reset_message_m(context, context->async_context.session_info);
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* Before a session is freed, as in libspdm_async_end. */
    libspdm_async_end_chunk_transfer(context);
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    libspdm_async_check_exchange(context);
    libspdm_async_send_done(context);
    context->async_context.running = false;

    return LIBSPDM_STATUS_SUCCESS;
}

#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */
