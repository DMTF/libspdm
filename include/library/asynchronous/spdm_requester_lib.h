/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef ASYNCHRONOUS_SPDM_REQUESTER_LIB_H
#define ASYNCHRONOUS_SPDM_REQUESTER_LIB_H

/* This file is included by library/spdm_requester_lib.h if LIBSPDM_ENABLE_ASYNC_REQUESTER is
 * set. An Integrator includes that file. */

#ifdef __cplusplus
extern "C" {
#endif

/* Asynchronous Requester operations. libspdm does not wait for a response: it does not call
 * libspdm_device_receive_message_func or libspdm_sleep. The Integrator waits for and receives
 * each response, and passes it to libspdm_async_process_message. libspdm does not wait for the
 * transport either: libspdm_device_send_message_func can return LIBSPDM_STATUS_SEND_PENDING.
 * See doc/internal/async_requester.md. */

/* A large SPDM message is transferred as in a synchronous function: a large SPDM request with
 * CHUNK_SEND, and a large SPDM response with CHUNK_GET. libspdm sends one CHUNK_SEND or CHUNK_GET
 * in a call. The Integrator waits for CHUNK_SEND_ACK or CHUNK_RESPONSE as for any response, and
 * passes it to libspdm_async_process_message. Busy in answer to CHUNK_SEND or CHUNK_GET is not
 * handled as in a synchronous function: the request is not sent again, and the operation ends
 * with LIBSPDM_STATUS_BUSY_PEER while its exchange is not complete. */

/* An operation can end with an error, or be canceled, while its exchange with the Responder is
 * not complete: libspdm gave a request to libspdm_device_send_message_func and has not received
 * the response to it or an ERROR other than ResponseNotReady and LargeResponse, or a CHUNK_SEND
 * or CHUNK_GET transfer has not ended. After ResponseNotReady an ERROR does not complete the
 * exchange. The Responder can then still keep something for the request, and a response can
 * still arrive.
 *
 * libspdm then sets the connection state to LIBSPDM_CONNECTION_STATE_NOT_STARTED and frees each
 * session, so that the next request is GET_VERSION, with libspdm_async_init_connection or
 * libspdm_init_connection.
 *
 * A start function and a synchronous function that check the connection state return an error
 * until then. libspdm_send_data, libspdm_receive_data and libspdm_send_receive_data do not check
 * it: the Integrator does not call them until the connection has started again. */

/* No operation is running. If a call ended one, its return value is the result. */
#define LIBSPDM_ASYNC_WAIT_NONE 0
/* A request was sent. Wait at most time_us for its response, then call
 * libspdm_async_process_message. If no response arrives, call libspdm_async_cancel. */
#define LIBSPDM_ASYNC_WAIT_RESPONSE 1
/* libspdm_device_send_message_func returned LIBSPDM_STATUS_SEND_PENDING. Call
 * libspdm_async_continue when that function can make progress: the transport can take more of
 * the message, or it has reported the result of the send. time_us is the time for the whole send
 * of this message: it is reported again, unchanged, each time the function returns
 * LIBSPDM_STATUS_SEND_PENDING, and counts from the first time. If the send is not complete by
 * then, call libspdm_async_cancel. */
#define LIBSPDM_ASYNC_WAIT_SEND 2
/* Nothing was sent. Wait time_us, then call libspdm_async_continue. */
#define LIBSPDM_ASYNC_WAIT_TIME 3

/* What the Integrator waits for after a call. */
typedef struct {
    /* LIBSPDM_ASYNC_WAIT_* */
    uint8_t kind;
    /* deadline_us is valid: the Responder answered ResponseNotReady, and RESPOND_IF_READY is not
     * sent completely. It is true in the LIBSPDM_ASYNC_WAIT_TIME after ResponseNotReady, and in
     * a LIBSPDM_ASYNC_WAIT_SEND of RESPOND_IF_READY. */
    bool deadline_valid;
    /* Microseconds. */
    uint64_t time_us;
    /* Microseconds, counted from when the Integrator received the ResponseNotReady. It is
     * WTMax, (RDT * RDTM) - RTT, or 0 if that is not positive. RESPOND_IF_READY should be sent
     * completely before it: after it the Responder can have dropped its response.
     * In the LIBSPDM_ASYNC_WAIT_TIME after ResponseNotReady time_us is RDT, counted from the
     * same moment, and RESPOND_IF_READY should not be sent before it. If deadline_us is not
     * larger than that time_us, no time meets both.
     * In a LIBSPDM_ASYNC_WAIT_SEND time_us is the time for the send, and is not counted from
     * the ResponseNotReady. */
    uint64_t deadline_us;
} libspdm_async_wait_t;

/**
 * Start the operation of libspdm_init_connection.
 *
 * It sends GET_VERSION and returns. Only one operation runs in an SPDM context, and no other
 * Requester function is called for that context until it has ended.
 *
 * @param  spdm_context      A pointer to the SPDM context.
 * @param  get_version_only  See libspdm_init_connection.
 * @param  wait              On output, what the Integrator waits for. It must not be NULL.
 *                           libspdm does not use it after this function has returned.
 *
 * @retval LIBSPDM_STATUS_SUCCESS              The operation was started.
 * @retval LIBSPDM_STATUS_INVALID_PARAMETER    spdm_context or wait is NULL.
 * @retval LIBSPDM_STATUS_INVALID_STATE_LOCAL  An operation is running. It is not changed, and
 *                                             wait describes it.
 **/
libspdm_return_t libspdm_async_init_connection(void *spdm_context, bool get_version_only,
                                               libspdm_async_wait_t *wait);

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Start the operation of libspdm_get_digest.
 *
 * slot_mask and total_digest_buffer must remain valid until the operation has ended or is
 * canceled. They hold results only if the operation ended without an error.
 *
 * @param  session_id  The secure session of the operation, or NULL. The session is established
 *                     before the operation starts, with libspdm_start_session.
 * @param  wait        On output, what the Integrator waits for. It must not be NULL. libspdm
 *                     does not use it after this function has returned.
 *
 * The other parameters are those of libspdm_get_digest.
 **/
libspdm_return_t libspdm_async_get_digest(void *spdm_context, const uint32_t *session_id,
                                          uint8_t *slot_mask, void *total_digest_buffer,
                                          libspdm_async_wait_t *wait);

/**
 * Start the operation of libspdm_get_certificate.
 *
 * cert_chain_size and cert_chain must remain valid until the operation has ended or is
 * canceled. cert_chain holds a verified certificate chain only if the operation ended without
 * an error.
 *
 * @param  session_id  The secure session of the operation, or NULL. The session is established
 *                     before the operation starts, with libspdm_start_session.
 * @param  wait        On output, what the Integrator waits for. It must not be NULL. libspdm
 *                     does not use it after this function has returned.
 *
 * The other parameters are those of libspdm_get_certificate.
 **/
libspdm_return_t libspdm_async_get_certificate(void *spdm_context, const uint32_t *session_id,
                                               uint8_t slot_id,
                                               size_t *cert_chain_size,
                                               void *cert_chain,
                                               libspdm_async_wait_t *wait);

/**
 * Start the operation of libspdm_get_certificate_ex.
 *
 * cert_chain_size, cert_chain, trust_anchor and trust_anchor_size must remain valid until the
 * operation has ended or is canceled. cert_chain holds a verified certificate chain only if
 * the operation ended without an error.
 *
 * @param  session_id  The secure session of the operation, or NULL. The session is established
 *                     before the operation starts, with libspdm_start_session.
 * @param  wait        On output, what the Integrator waits for. It must not be NULL. libspdm
 *                     does not use it after this function has returned.
 *
 * The other parameters are those of libspdm_get_certificate_ex.
 **/
libspdm_return_t libspdm_async_get_certificate_ex(void *spdm_context, const uint32_t *session_id,
                                                  uint8_t slot_id,
                                                  uint32_t length,
                                                  size_t *cert_chain_size,
                                                  void *cert_chain,
                                                  const void **trust_anchor,
                                                  size_t *trust_anchor_size,
                                                  libspdm_async_wait_t *wait);
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/**
 * Start the operation of libspdm_get_measurement.
 *
 * The output parameters must remain valid until the operation has ended or is canceled. They
 * hold results only if the operation ended without an error.
 *
 * @param  session_id  The secure session of the operation, or NULL. The session is established
 *                     before the operation starts, with libspdm_start_session.
 * @param  wait        On output, what the Integrator waits for. It must not be NULL. libspdm
 *                     does not use it after this function has returned.
 *
 * The other parameters are those of libspdm_get_measurement.
 **/
libspdm_return_t libspdm_async_get_measurement(void *spdm_context, const uint32_t *session_id,
                                               uint8_t request_attribute,
                                               uint8_t measurement_operation,
                                               uint8_t slot_id,
                                               uint8_t *content_changed,
                                               uint8_t *number_of_blocks,
                                               uint32_t *measurement_record_length,
                                               void *measurement_record,
                                               libspdm_async_wait_t *wait);

/**
 * Start the operation of libspdm_get_measurement_ex.
 *
 * The output parameters must remain valid until the operation has ended or is canceled. They
 * hold results only if the operation ended without an error. requester_nonce_in is copied.
 *
 * @param  session_id  The secure session of the operation, or NULL. The session is established
 *                     before the operation starts, with libspdm_start_session.
 * @param  wait        On output, what the Integrator waits for. It must not be NULL. libspdm
 *                     does not use it after this function has returned.
 *
 * The other parameters are those of libspdm_get_measurement_ex.
 **/
libspdm_return_t libspdm_async_get_measurement_ex(void *spdm_context, const uint32_t *session_id,
                                                  uint8_t request_attribute,
                                                  uint8_t measurement_operation,
                                                  uint8_t slot_id,
                                                  uint8_t *content_changed,
                                                  uint8_t *number_of_blocks,
                                                  uint32_t *measurement_record_length,
                                                  void *measurement_record,
                                                  const void *requester_nonce_in,
                                                  void *requester_nonce,
                                                  void *responder_nonce,
                                                  void *opaque_data,
                                                  size_t *opaque_data_size,
                                                  libspdm_async_wait_t *wait);

/**
 * Start the operation of libspdm_get_measurement_ex2.
 *
 * The output parameters must remain valid until the operation has ended or is canceled. They
 * hold results only if the operation ended without an error. requester_context and
 * requester_nonce_in are copied.
 *
 * @param  session_id  The secure session of the operation, or NULL. The session is established
 *                     before the operation starts, with libspdm_start_session.
 * @param  wait        On output, what the Integrator waits for. It must not be NULL. libspdm
 *                     does not use it after this function has returned.
 *
 * The other parameters are those of libspdm_get_measurement_ex2.
 **/
libspdm_return_t libspdm_async_get_measurement_ex2(void *spdm_context, const uint32_t *session_id,
                                                   uint8_t request_attribute,
                                                   uint8_t measurement_operation,
                                                   uint8_t slot_id,
                                                   const void *requester_context,
                                                   uint8_t *content_changed,
                                                   uint8_t *number_of_blocks,
                                                   uint32_t *measurement_record_length,
                                                   void *measurement_record,
                                                   const void *requester_nonce_in,
                                                   void *requester_nonce,
                                                   void *responder_nonce,
                                                   void *opaque_data,
                                                   size_t *opaque_data_size,
                                                   libspdm_async_wait_t *wait);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

/**
 * Process a message that the Integrator received for the running operation.
 *
 * libspdm validates the response. If the operation has a further request, libspdm sends it.
 * That request can be CHUNK_SEND or CHUNK_GET for a large SPDM message.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message_size  Size in bytes of message.
 * @param  message       The transport message as the Integrator received it. It is not in the
 *                       sender buffer or the receiver buffer. libspdm only reads it, and does not
 *                       use it after this function has returned.
 * @param  wait          On output, what the Integrator waits for. It must not be NULL. libspdm
 *                       does not use it after this function has returned.
 *                       If it is LIBSPDM_ASYNC_WAIT_NONE and an operation was running, the
 *                       operation has ended and the return value is its result, as the synchronous
 *                       function returns it.
 *
 * @retval LIBSPDM_STATUS_INVALID_STATE_LOCAL  No response is awaited, or a send is pending. A
 *                                             running operation is not changed.
 * @retval LIBSPDM_STATUS_INVALID_PARAMETER    spdm_context, message or wait is NULL, or
 *                                             message_size is 0. A running operation is not
 *                                             changed.
 **/
libspdm_return_t libspdm_async_process_message(void *spdm_context,
                                               size_t message_size, const void *message,
                                               libspdm_async_wait_t *wait);

/**
 * Continue the running operation when the send can make progress after a
 * LIBSPDM_ASYNC_WAIT_SEND, or after the time of a LIBSPDM_ASYNC_WAIT_TIME has passed.
 *
 * After LIBSPDM_ASYNC_WAIT_SEND libspdm gives the same message to
 * libspdm_device_send_message_func again. After LIBSPDM_ASYNC_WAIT_TIME libspdm sends the request
 * again, which got Busy, or sends RESPOND_IF_READY after ResponseNotReady.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  wait          On output, what the Integrator waits for. It must not be NULL. libspdm
 *                       does not use it after this function has returned.
 *
 * @retval LIBSPDM_STATUS_INVALID_PARAMETER    spdm_context or wait is NULL.
 * @retval LIBSPDM_STATUS_INVALID_STATE_LOCAL  No LIBSPDM_ASYNC_WAIT_SEND or LIBSPDM_ASYNC_WAIT_TIME
 *                                             is pending. A running operation is not changed.
 **/
libspdm_return_t libspdm_async_continue(void *spdm_context, libspdm_async_wait_t *wait);

/**
 * End the running operation, for example when no response arrived in time.
 *
 * If a send is pending, its sender buffer is released. A CHUNK_SEND or CHUNK_GET transfer of the
 * operation is ended in the Requester, as the synchronous function ends it when it does not
 * receive a response.
 * If the exchange with the Responder is not complete, the connection state is
 * LIBSPDM_CONNECTION_STATE_NOT_STARTED and each session is freed: the next request is
 * GET_VERSION. This is the case while a request or RESPOND_IF_READY is being sent or its
 * response is awaited, from ResponseNotReady until the response to the request is received,
 * also in a wait after Busy, and in a CHUNK_SEND or CHUNK_GET transfer. It is not in the wait
 * after Busy otherwise: a start function can be called again at once.
 * If the operation gets measurements, the measurement transcript is reset, as
 * libspdm_get_measurement_ex2 does when it does not receive MEASUREMENTS. It is kept while the
 * send of GET_MEASUREMENTS or of RESPOND_IF_READY is pending, and while GET_MEASUREMENTS is
 * being sent with CHUNK_SEND.
 * The measurement transcript of a session is freed with the session.
 * The Integrator also drops its own timer and transport notifications for the operation, and
 * discards a response that arrives later.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @retval LIBSPDM_STATUS_SUCCESS              The operation was ended.
 * @retval LIBSPDM_STATUS_INVALID_PARAMETER    spdm_context is NULL.
 * @retval LIBSPDM_STATUS_INVALID_STATE_LOCAL  No operation is running.
 **/
libspdm_return_t libspdm_async_cancel(void *spdm_context);

#ifdef __cplusplus
}
#endif

#endif /* ASYNCHRONOUS_SPDM_REQUESTER_LIB_H */
