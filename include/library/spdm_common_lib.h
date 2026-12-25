/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef SPDM_COMMON_LIB_H
#define SPDM_COMMON_LIB_H

#ifdef __cplusplus
extern "C" {
#endif

#include "internal/libspdm_lib_config.h"
#include "hal/base.h"
#include "library/spdm_secured_message_lib.h"
#include "library/spdm_return_status.h"

#define LIBSPDM_MAJOR_VERSION 0x04
#define LIBSPDM_MINOR_VERSION 0x01
#define LIBSPDM_PATCH_VERSION 0x00
#define LIBSPDM_ALPHA         0xFF

/* Connection: When a host sends messages to a device, they create a connection.
 *             The host can and only can create one connection with one device.
 *             The host may create multiple connections with multiple devices at same time.
 *             A connection can be unique identified by the connected device.
 *             The message exchange in a connection is plain text.*/

/* Session: In one connection with one device, a host may create multiple sessions.
 *          The session starts with KEY_EXCHANGE or PSK_EXCHANGE, and ends with END_SESSION.
 *          A session can be unique identified by a session ID, returned from the device.
 *          The message exchange in a session is cipher text.*/

typedef enum {
    /* SPDM parameter */
    LIBSPDM_DATA_SPDM_VERSION,
    LIBSPDM_DATA_SECURED_MESSAGE_VERSION,

    /* SPDM capability */
    LIBSPDM_DATA_CAPABILITY_FLAGS,
    LIBSPDM_DATA_CAPABILITY_EXT_FLAGS,
    LIBSPDM_DATA_CAPABILITY_CT_EXPONENT,
    LIBSPDM_DATA_CAPABILITY_RTT_US,
    LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
    LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
    LIBSPDM_DATA_CAPABILITY_SENDER_DATA_TRANSFER_SIZE,

    /* SPDM algorithm setting */
    LIBSPDM_DATA_MEASUREMENT_SPEC,
    LIBSPDM_DATA_MEASUREMENT_HASH_ALGO,
    LIBSPDM_DATA_BASE_ASYM_ALGO,
    LIBSPDM_DATA_BASE_HASH_ALGO,
    LIBSPDM_DATA_DHE_NAME_GROUP,
    LIBSPDM_DATA_AEAD_CIPHER_SUITE,
    LIBSPDM_DATA_REQ_BASE_ASYM_ALG,
    LIBSPDM_DATA_KEY_SCHEDULE,
    LIBSPDM_DATA_OTHER_PARAMS_SUPPORT,
    LIBSPDM_DATA_MEL_SPEC,
    LIBSPDM_DATA_PQC_ASYM_ALGO,
    LIBSPDM_DATA_REQ_PQC_ASYM_ALG,
    LIBSPDM_DATA_KEM_ALG,

    /* Connection State */
    LIBSPDM_DATA_CONNECTION_STATE,

    /* response_state */
    LIBSPDM_DATA_RESPONSE_STATE,

    /* Certificate info */
    LIBSPDM_DATA_LOCAL_PUBLIC_CERT_CHAIN,
    LIBSPDM_DATA_PEER_PUBLIC_ROOT_CERT,
    LIBSPDM_DATA_PEER_PUBLIC_KEY,
    LIBSPDM_DATA_LOCAL_PUBLIC_KEY,
    LIBSPDM_DATA_LOCAL_SUPPORTED_SLOT_MASK,
    LIBSPDM_DATA_LOCAL_KEY_PAIR_ID,
    LIBSPDM_DATA_LOCAL_CERT_INFO,
    LIBSPDM_DATA_LOCAL_KEY_USAGE_BIT_MASK,

    LIBSPDM_DATA_HEARTBEAT_PERIOD,

    /* Negotiated result */
    LIBSPDM_DATA_PEER_USED_CERT_CHAIN_BUFFER,
    LIBSPDM_DATA_PEER_SLOT_MASK,
    LIBSPDM_DATA_PEER_PROVISIONED_SLOT_MASK = LIBSPDM_DATA_PEER_SLOT_MASK,
    LIBSPDM_DATA_PEER_SUPPORTED_SLOT_MASK,
    LIBSPDM_DATA_PEER_KEY_PAIR_ID,
    LIBSPDM_DATA_PEER_CERT_INFO,
    LIBSPDM_DATA_PEER_KEY_USAGE_BIT_MASK,

    /* Session-specific information. */
    LIBSPDM_DATA_SESSION_SECURED_MESSAGE_VERSION,
    LIBSPDM_DATA_SESSION_USE_PSK,
    LIBSPDM_DATA_SESSION_MUT_AUTH_REQUESTED,
    LIBSPDM_DATA_SESSION_END_SESSION_ATTRIBUTES,
    LIBSPDM_DATA_SESSION_POLICY,

    /* App context data that can be used by the application
     * during callback functions such libspdm_device_send_message_func. */
    LIBSPDM_DATA_APP_CONTEXT_DATA,

    /**
     * The LIBSPDM_DATA_HANDLE_ERROR_RETURN_POLICY 0x00000001 control to generate SPDM_ERROR_CODE_DECRYPT_ERROR response or drop the request silently.
     * If the 0x00000001 is not set, generate SPDM_ERROR_CODE_DECRYPT_ERROR response.
     * If the 0x00000001 set, drop the request silently.
     **/
    LIBSPDM_DATA_HANDLE_ERROR_RETURN_POLICY,

    /* VCA cached for CACHE_CAP in 1.2 for transcript. */
    LIBSPDM_DATA_VCA_CACHE,

    /* Raw request buffer and size */
    LIBSPDM_DATA_REQUEST_AND_SIZE,

    /* If the context is for a Requester (true) or Responder (false), it only needs to be set by the
     * Integrator in a VCA cache, or before libspdm_check_context() is called.
     * In a normal flow, the value is set via GET_VERSION or VERSION automatically.
     **/
    LIBSPDM_DATA_IS_REQUESTER,

    /* If the Responder replies with a Busy `ERROR` response to a request
     * then the Requester is free to retry sending the request.
     * This value specifies the maximum number of times libspdm will retry
     * sending the request before returning an error.
     * If its value is 0 then libspdm will not send any retry requests.
     **/
    LIBSPDM_DATA_REQUEST_RETRY_TIMES,

    /* If the Responder replies with a Busy `ERROR` response to a request
     * then the Requester is free to retry sending the request.
     * This value specifies the delay time in microseconds between each retry requests.
     * If its value is 0 then libspdm will send retry request immediately.
     **/
    LIBSPDM_DATA_REQUEST_RETRY_DELAY_TIME,

    /* Below two entries are used to limit the number of DHE session and PSK session separately.
     * When set a new value, below rule is applied:
     *     new MaxDheSessionCount <= LIBSPDM_MAX_SESSION_COUNT - current MaxPskSessionCount
     *     new MaxPskSessionCount <= LIBSPDM_MAX_SESSION_COUNT - current MaxDheSessionCount
     * 0 means no limitation for the specific DHE or PSK session, as long as
     *     PskSessionCount + DheSessionCount <= LIBSPDM_MAX_SESSION_COUNT.
     * If these values are modified while there are active sessions then the active sessions
     * aren't terminated.
     * libspdm_set_data and libspdm_get_data return LIBSPDM_STATUS_UNSUPPORTED_CAP for them if
     * neither LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP nor LIBSPDM_ENABLE_CAPABILITY_PSK_CAP is
     * enabled.
     **/
    LIBSPDM_DATA_MAX_DHE_SESSION_COUNT,
    LIBSPDM_DATA_MAX_PSK_SESSION_COUNT,

    LIBSPDM_DATA_SESSION_SEQUENCE_NUMBER_RSP_DIR,
    LIBSPDM_DATA_SESSION_SEQUENCE_NUMBER_REQ_DIR,
    LIBSPDM_DATA_MAX_SPDM_SESSION_SEQUENCE_NUMBER,

    /* For SPDM 1.0 and 1.1, allow signature verification in big, little, or both endians. */
    LIBSPDM_DATA_SPDM_VERSION_10_11_VERIFY_SIGNATURE_ENDIAN,

    LIBSPDM_DATA_SEQUENCE_NUMBER_ENDIAN,
    LIBSPDM_DATA_SESSION_SEQUENCE_NUMBER_ENDIAN,

    LIBSPDM_DATA_MULTI_KEY_CONN_REQ,
    LIBSPDM_DATA_MULTI_KEY_CONN_RSP,

    /* Control responder to use PQC first or traditional first,
     * if both PQC and traditional are supported by both requester and responder. */
    LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST,

    /* The Requester's certificate slot to be used for session-based mutual authentication.
     * It is conveyed to the Requester in the final ENCAPSULATED_RESPONSE_ACK of the flow, and is
     * the slot that FINISH is verified against. */
    LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID,

    /* MAX */
    LIBSPDM_DATA_MAX
} libspdm_data_type_t;

/**
 * It controls to generate SPDM_ERROR_CODE_DECRYPT_ERROR response or drop the request silently.
 * If the 0x1 is not set, generate SPDM_ERROR_CODE_DECRYPT_ERROR response.
 * If the 0x1 set, drop the request silently.
 **/
#define LIBSPDM_DATA_HANDLE_ERROR_RETURN_POLICY_DROP_ON_DECRYPT_ERROR 0x1

#define LIBSPDM_MSG_LOG_STATUS_BUFFER_FULL 1
#define LIBSPDM_MSG_LOG_MODE_ENABLE 1

#define LIBSPDM_INVALID_SESSION_ID 0

typedef enum {
    LIBSPDM_DATA_LOCATION_LOCAL,
    LIBSPDM_DATA_LOCATION_CONNECTION,
    LIBSPDM_DATA_LOCATION_SESSION,
    LIBSPDM_DATA_LOCATION_MAX
} libspdm_data_location_t;

typedef struct {
    libspdm_data_location_t location;
    /* data_type specific:
     *   session_id for the negotiated key.
     *   SlotId for the certificate.
     */
    uint8_t additional_data[4];
} libspdm_data_parameter_t;

typedef enum {
    /* Before GET_VERSION/VERSION */
    LIBSPDM_CONNECTION_STATE_NOT_STARTED,

    /* After GET_VERSION/VERSION */
    LIBSPDM_CONNECTION_STATE_AFTER_VERSION,

    /* After GET_CAPABILITIES/CAPABILITIES */
    LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES,

    /* After NEGOTIATE_ALGORITHMS/ALGORITHMS */
    LIBSPDM_CONNECTION_STATE_NEGOTIATED,

    /* After GET_DIGESTS/DIGESTS */
    LIBSPDM_CONNECTION_STATE_AFTER_DIGESTS,

    /* After GET_CERTIFICATE/CERTIFICATE */
    LIBSPDM_CONNECTION_STATE_AFTER_CERTIFICATE,

    /* After CHALLENGE/CHALLENGE_AUTH, and ENCAP CHALLENGE/CHALLENGE_AUTH if MUT_AUTH is enabled. */
    LIBSPDM_CONNECTION_STATE_AUTHENTICATED,

    /* MAX */
    LIBSPDM_CONNECTION_STATE_MAX
} libspdm_connection_state_t;

typedef enum {
    /* Normal response. */
    LIBSPDM_RESPONSE_STATE_NORMAL,

    /* Other component is busy. */
    LIBSPDM_RESPONSE_STATE_BUSY,

    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* Hardware is not ready. */
    LIBSPDM_RESPONSE_STATE_NOT_READY,
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    /* Firmware Update is done. Need resync. */
    LIBSPDM_RESPONSE_STATE_NEED_RESYNC,

    /* MAX */
    LIBSPDM_RESPONSE_STATE_MAX
} libspdm_response_state_t;

typedef enum {
    /* Endpoint is not in an encapsulated flow.
     * This value is never passed to the Integrator via the encapsulated flow handler. */
    LIBSPDM_ENCAP_FLOW_NONE,

    /* Endpoint is in the basic mutual authentication encapsulated flow.
     * This state is triggered by the Responder via its CHALLENGE_AUTH response. */
    LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH,

    /* Endpoint is in the session-based mutual authentication encapsulated flow.
     * This state is triggered by the Responder via its KEY_EXCHANGE_RSP response. */
    LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH,

    /* Endpoint is in the general encapsulated flow.
     * This state is triggered by the Requester when it sends GET_ENCAPSULATED_REQUEST without an
     * in-band trigger from the Responder. */
    LIBSPDM_ENCAP_FLOW_GENERAL
} libspdm_encap_flow_type_t;

/* These macros apply only if the negotiated SPDM version is 1.0 or 1.1.
 * The default verification mode is big endian only. */
#define LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_ONLY 0
#define LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_LITTLE_ONLY 1
#define LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_OR_LITTLE 2

/* Set the endianness of the AEAD sequence number. These macros apply only if the negotiated
 * SPDM Secured Message version is 1.0 or 1.1.
 * *_LITTLE and *_BIG immediately return an error on decryption failure.
 * *_BOTH tries the opposite endianness on decryption failure.
 * The default is LIBSPDM_DATA_SESSION_SEQ_NUM_ENC_LITTLE_DEC_LITTLE. */
#define LIBSPDM_DATA_SESSION_SEQ_NUM_ENC_LITTLE_DEC_LITTLE 0
#define LIBSPDM_DATA_SESSION_SEQ_NUM_ENC_LITTLE_DEC_BOTH 1
#define LIBSPDM_DATA_SESSION_SEQ_NUM_ENC_BIG_DEC_BIG 2
#define LIBSPDM_DATA_SESSION_SEQ_NUM_ENC_BIG_DEC_BOTH 3

/*
 * +--------------------------+------------------------------------------+---------+
 * | GET_VERSION              | 4                                        | 1       |
 * | VERSION {1.0 ~ 1.4}      | 6 + 2 * 5 = 16                           | 1       |
 * +--------------------------+------------------------------------------+---------+
 * | GET_CAPABILITIES 1.4     | 20                                       | 1       |
 * | CAPABILITIES 1.4         | 20 [+ 30 + 4 * 6] = 74                   | 1       |
 * +--------------------------+------------------------------------------+---------+
 * | NEGOTIATE_ALGORITHMS 1.4 | 32 + 4 * 6 = 56                          | 2       |
 * | ALGORITHMS 1.4           | 36 + 4 * 6 = 60                          | 2       |
 * +--------------------------+------------------------------------------+---------+
 */
#define LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE (300)

/**
 * Set an SPDM context data.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  data_type     Type of the SPDM context data.
 * @param  parameter     Type specific parameter of the SPDM context data.
 * @param  data          A pointer to the SPDM context data.
 * @param  data_size     Size in bytes of the SPDM context data.
 **/
libspdm_return_t libspdm_set_data(void *spdm_context,
                                  libspdm_data_type_t data_type,
                                  const libspdm_data_parameter_t *parameter, const void *data,
                                  size_t data_size);

/**
 * Get an SPDM context data.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  data_type     Type of the SPDM context data.
 * @param  parameter     Type specific parameter of the SPDM context data.
 * @param  data          A pointer to the SPDM context data.
 * @param  data_size     Size in bytes of the SPDM context data.
 *                       On input, it means the size in bytes of data buffer.
 *                       On output, it means the size in bytes of copied data buffer if
 *                       LIBSPDM_STATUS_SUCCESS, and means the size in bytes of desired data buffer
 *                       if LIBSPDM_STATUS_BUFFER_TOO_SMALL.
 **/
libspdm_return_t libspdm_get_data(void *spdm_context,
                                  libspdm_data_type_t data_type,
                                  const libspdm_data_parameter_t *parameter,
                                  void *data, size_t *data_size);

#if LIBSPDM_CHECK_SPDM_CONTEXT
/**
 * Check that the SPDM context is in a valid state.
 *
 * This is typically called after all context data has been populated via the libspdm_set_data
 * function. The function returns on first failure. If LIBSPDM_DEBUG_ENABLE or
 * LIBSPDM_DEBUG_PRINT_ENABLE are enabled then it also prints the failing condition.
 * LIBSPDM_DATA_IS_REQUESTER should be set before calling.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @retval true   The SPDM context is in a valid state.
 * @retval false  The SPDM context is in an invalid state.
 **/
bool libspdm_check_context (void *spdm_context);
#endif /* LIBSPDM_CHECK_SPDM_CONTEXT */

/**
 * Get the last SPDM error struct of an SPDM context.
 *
 * @param  spdm_context     A pointer to the SPDM context.
 * @param  last_spdm_error  Last SPDM error struct of an SPDM context.
 */
void libspdm_get_last_spdm_error_struct(void *spdm_context,
                                        libspdm_error_struct_t *last_spdm_error);

/**
 * Set the last SPDM error struct of an SPDM context.
 *
 * @param  spdm_context     A pointer to the SPDM context.
 * @param  last_spdm_error  Last SPDM error struct of an SPDM context.
 */
void libspdm_set_last_spdm_error_struct(void *spdm_context,
                                        libspdm_error_struct_t *last_spdm_error);

/**
 * Initialize an SPDM context, as well as all secured message contexts,
 * in the specified locations.
 *
 * The size in bytes of the spdm_context can be returned by
 * libspdm_get_context_size_without_secured_context.
 *
 * The size in bytes of a single secured message context can be returned by
 * libspdm_secured_message_get_context_size.
 *
 * @param  spdm_context          A pointer to the SPDM context.
 * @param  secured_contexts      An array of pointers, with each entry containing
 *                               the location of a secured message context.
 * @param  num_secured_contexts  Number of secured message contexts to initialize.
 *                               Currently, only LIBSPDM_MAX_SESSION_COUNT is supported.
 *                               In future releases, lesser values may be supported.
 *                               If neither LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP nor
 *                               LIBSPDM_ENABLE_CAPABILITY_PSK_CAP is enabled then there are no
 *                               sessions, and this must be 0.
 */
libspdm_return_t libspdm_init_context_with_secured_context(void *spdm_context,
                                                           void **secured_contexts,
                                                           size_t num_secured_contexts);

#if LIBSPDM_FIPS_MODE
/**
 * Initialize an libspdm_fips_selftest_context.
 *
 * @param  fips_selftest_context  A pointer to the FIPS self-test context.
 * @param  buffer_size            The buffer size to hold large intermediate results.
 * @param  buffer                 The buffer provided by integrator to
 *                                hold large intermediate results.
 */
libspdm_return_t libspdm_init_fips_selftest_context(void *fips_selftest_context,
                                                    size_t buffer_size,
                                                    void *buffer);

/**
 * Return the size in bytes of the fips_selftest_context.
 *
 * @return the size in bytes of the fips_selftest_context.
 **/
size_t libspdm_get_fips_selftest_context_size(void);

/**
 * Returns the required buffer size for FIPS self-tests.
 *
 * @return  The required buffer size in bytes.
 */
size_t libspdm_get_fips_selftest_buffer_size(void);

/**
 * import fips_selftest_context to spdm_context;
 *
 * @param[in,out]  spdm_context                A pointer to the spdm_context.
 * @param[in]      fips_selftest_context       A pointer to the fips_selftest_context.
 * @param[in]      fips_selftest_context_size  The size of fips_selftest_context.
 *
 * @retval true   import fips_selftest_context successful.
 * @retval false  spdm_context or fips_selftest_context is null, or fips_selftest_context_size is
 *                not the size of the FIPS self-test context.
 */
bool libspdm_import_fips_selftest_context_to_spdm_context(void *spdm_context,
                                                          void *fips_selftest_context,
                                                          size_t fips_selftest_context_size);

/**
 * export fips_selftest_context from spdm_context;
 *
 * @param[in]          spdm_context                A pointer to the spdm_context.
 * @param[in,out]      fips_selftest_context       A pointer to the fips_selftest_context.
 * @param[in]          fips_selftest_context_size  The size of fips_selftest_context.
 *
 * @retval true   export fips_selftest_context successful.
 * @retval false  spdm_context or fips_selftest_context is null, or fips_selftest_context_size is
 *                not the size of the FIPS self-test context.
 */
bool libspdm_export_fips_selftest_context_from_spdm_context(void *spdm_context,
                                                            void *fips_selftest_context,
                                                            size_t fips_selftest_context_size);

#endif /* LIBSPDM_FIPS_MODE */

/**
 * Initialize an SPDM context, as well as secured message contexts.
 * The secured message contexts are appended to the context structure.
 *
 * The total size in bytes of the spdm_context and all secured message
 * contexts can be returned by libspdm_get_context_size().
 *
 * @param  spdm_context         A pointer to the SPDM context.
 */
libspdm_return_t libspdm_init_context(void *spdm_context);

/**
 * Reset an SPDM context.
 *
 * Note that message logging is not reset by this function. To reset the message logger call
 * libspdm_reset_msg_log.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 */
void libspdm_reset_context(void *spdm_context);

/**
 * Free the memory of contexts within the SPDM context.
 * These are typically contexts whose memory has been allocated by the cryptography library.
 * This function does not free the SPDM context itself.
 *
 * @param[in]  spdm_context         A pointer to the SPDM context.
 *
 */
void libspdm_deinit_context(void *spdm_context);

/**
 * Return the size in bytes of the SPDM context. This includes all
 * secured message context data as well.
 *
 * For just the SPDM context size, use libspdm_get_context_size_without_secured_context.
 *
 * @return the size in bytes of the SPDM context and secured message contexts.
 **/
size_t libspdm_get_context_size(void);

/**
 * Return the size in bytes of just the SPDM context, without secured message context.
 *
 * For the complete context size, use libspdm_get_context_size.
 *
 * @return the size in bytes of the SPDM context.
 **/
size_t libspdm_get_context_size_without_secured_context(void);

/**
 * Sends an SPDM transport layer message to a peer endpoint.
 *
 * The message is an SPDM message with transport layer wrapper, or a secured SPDM message with
 * transport layer wrapper. If LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP is not set then it is inside the
 * buffer acquired through libspdm_device_acquire_sender_buffer_func. If
 * LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP is set then it is inside the scratch buffer.
 *
 * For a Requester, the message is a transport layer SPDM request, and its timeout is RTT.
 *
 * For a Responder, the message is a transport layer SPDM response, its timeout is 0, and the
 * Responder should not time out when sending the message.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message_size  Size, in bytes, of the message.
 * @param  message       A pointer to the message to send.
 * @param  timeout       The timeout, in microseconds, to use for the execution of the message.
 *
 * @retval LIBSPDM_STATUS_SUCCESS   The message was successfully sent to the receiving endpoint.
 * @retval LIBSPDM_STATUS_SEND_FAIL Unable to send message to the receiving endpoint.
 * @retval LIBSPDM_STATUS_SEND_PENDING
 *         In an asynchronous Requester operation only: the send is not complete. When the
 *         Integrator calls libspdm_async_continue the function is called again with the same
 *         message, until it returns another value. As after any return value, the function does
 *         not use message after it has returned: a transport that needs the bytes later keeps a
 *         copy of its own.
 **/
typedef libspdm_return_t (*libspdm_device_send_message_func)(void *spdm_context,
                                                             size_t message_size,
                                                             const void *message,
                                                             uint64_t timeout);

/**
 * Receives an SPDM transport layer message from a peer endpoint.
 *
 * The message is an SPDM message with transport layer wrapper or a secured SPDM message with
 * transport layer wrapper. The received message shall be inside the buffer that message points to
 * on input.
 *
 * For a Requester, the message is a transport layer SPDM response, and its timeout is RTT plus
 * either CT or ST1. If LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP is set then the Requester receives
 * the message into the scratch buffer. If LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP is not set then the
 * Requester receives the message into the buffer acquired through
 * libspdm_device_acquire_receiver_buffer_func.
 *
 * For a Responder, the message is a transport layer SPDM request, its timeout is 0, and the
 * Responder should not time out when receiving the message. The Responder receives the message
 * into the buffer acquired through libspdm_device_acquire_receiver_buffer_func.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message_size  On input, the size, in bytes, of the buffer that message points to.
 *                       On output, the size, in bytes, of the received message.
 * @param  message       On input, a pointer to the buffer to receive the message into.
 *                       On output, a pointer to the received message.
 * @param  timeout       The timeout, in microseconds, to use for the execution of the message.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      The message was successfully received from the sending
 *                                     endpoint.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL Unable to receive message from the sending endpoint.
 **/
typedef libspdm_return_t (*libspdm_device_receive_message_func)(void *spdm_context,
                                                                size_t *message_size,
                                                                void **message,
                                                                uint64_t timeout);

/**
 * Registers SPDM device input/output functions.
 *
 * This function must be called after libspdm_init_context, and before any SPDM communication.
 *
 * The Requester calls these functions to send and receive every message.
 * The Responder calls these functions from libspdm_responder_dispatch_message.
 *
 * @param  spdm_context     A pointer to the SPDM context.
 * @param  send_message     The function to send an SPDM transport layer message.
 * @param  receive_message  The function to receive an SPDM transport layer message.
 **/
void libspdm_register_device_io_func(
    void *spdm_context, libspdm_device_send_message_func send_message,
    libspdm_device_receive_message_func receive_message);

/**
 * Acquires a device sender buffer for a transport layer message.
 *
 * libspdm acquires the sender buffer before it builds a message to send, and releases it after the
 * message has been sent. If LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP is set then libspdm builds the
 * message in the scratch buffer instead, but it still acquires and releases the sender buffer.
 *
 * The size of the buffer is the sender_buffer_size given to libspdm_register_device_buffer_func.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  msg_buf_ptr   On output, a pointer to the sender buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The sender buffer has been acquired.
 * @retval LIBSPDM_STATUS_ACQUIRE_FAIL  Unable to acquire sender buffer.
 **/
typedef libspdm_return_t (*libspdm_device_acquire_sender_buffer_func)(
    void *spdm_context, void **msg_buf_ptr);

/**
 * Releases a device sender buffer for a transport layer message.
 *
 * libspdm releases the sender buffer that libspdm_device_acquire_sender_buffer_func returned.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  msg_buf_ptr   A pointer to the sender buffer.
 **/
typedef void (*libspdm_device_release_sender_buffer_func)(
    void *spdm_context, const void *msg_buf_ptr);

/**
 * Acquires a device receiver buffer for a transport layer message.
 *
 * libspdm acquires the receiver buffer before it receives a message, and releases it after it has
 * processed the message. If LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP is set then the Requester receives
 * the message into the scratch buffer instead, but it still acquires and releases the receiver
 * buffer.
 *
 * The size of the buffer is the receiver_buffer_size given to libspdm_register_device_buffer_func.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  msg_buf_ptr   On output, a pointer to the receiver buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The receiver buffer has been acquired.
 * @retval LIBSPDM_STATUS_ACQUIRE_FAIL  Unable to acquire receiver buffer.
 **/
typedef libspdm_return_t (*libspdm_device_acquire_receiver_buffer_func)(
    void *spdm_context, void **msg_buf_ptr);

/**
 * Releases a device receiver buffer for a transport layer message.
 *
 * libspdm releases the receiver buffer that libspdm_device_acquire_receiver_buffer_func returned.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  msg_buf_ptr   A pointer to the receiver buffer.
 **/
typedef void (*libspdm_device_release_receiver_buffer_func)(
    void *spdm_context, const void *msg_buf_ptr);

/**
 * Registers SPDM device buffer management functions.
 *
 * This function must be called after libspdm_init_context, and before any SPDM communication. It
 * should be called after libspdm_register_transport_layer_func, as it uses the transport header and
 * tail sizes given to that function.
 *
 * Each buffer holds one transport layer message. Subtracting transport_header_size and
 * transport_tail_size from each buffer size gives the largest SPDM message that fits in a single
 * transfer. For the receiver buffer this is the DataTransferSize that libspdm reports in
 * GET_CAPABILITIES / CAPABILITIES. For the sender buffer it is the largest SPDM message that
 * libspdm sends in a single transfer. Both values must be greater than or equal to
 * SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12 and less than or equal to max_spdm_msg_size.
 *
 * The sender buffer and the receiver buffer may be the same buffer, as libspdm releases each buffer
 * before it acquires the other. They may also have different sizes, but if the endpoint does not
 * support chunking then max_spdm_msg_size equals the receiver's DataTransferSize, so the sender
 * buffer must not be larger than the receiver buffer.
 *
 * @param  spdm_context             A pointer to the SPDM context.
 * @param  sender_buffer_size       Size in bytes of the sender buffer.
 * @param  receiver_buffer_size     Size in bytes of the receiver buffer.
 * @param  acquire_sender_buffer    The function to acquire transport layer sender buffer.
 * @param  release_sender_buffer    The function to release transport layer sender buffer.
 * @param  acquire_receiver_buffer  The function to acquire transport layer receiver buffer.
 * @param  release_receiver_buffer  The function to release transport layer receiver buffer.
 **/
void libspdm_register_device_buffer_func(
    void *spdm_context,
    uint32_t sender_buffer_size,
    uint32_t receiver_buffer_size,
    libspdm_device_acquire_sender_buffer_func acquire_sender_buffer,
    libspdm_device_release_sender_buffer_func release_sender_buffer,
    libspdm_device_acquire_receiver_buffer_func acquire_receiver_buffer,
    libspdm_device_release_receiver_buffer_func release_receiver_buffer);

/**
 * Encodes an SPDM or APP message to a transport layer message.
 *
 * For a normal SPDM message, it adds the transport layer wrapper.
 * For a secured SPDM message, it encrypts a secured message then adds the transport layer wrapper.
 * For a secured APP message, it encrypts a secured message then adds the transport layer wrapper.
 *
 * The APP message is encoded to a secured message directly in SPDM session.
 * The APP message format is defined by the transport layer.
 * Take MCTP and PLDM as an example: APP message == MCTP header (MCTP_MESSAGE_TYPE_PLDM) + PLDM payload
 *
 * At least transport_header_size bytes precede the message in its buffer, so that headers can be
 * added in place. A normal message is inside the buffer that transport_message points to, and a
 * secured message is inside the scratch buffer. The transport message may start after the
 * beginning of the buffer that transport_message points to on input.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  session_id              Indicates if it is a secured message protected via SPDM session.
 *                                 If session_id is NULL, it is a normal message.
 *                                 If session_id is not NULL, it is a secured message.
 * @param  is_app_message          Indicates if it is an APP message or SPDM message.
 * @param  is_request_message      Indicates if it is a request message.
 * @param  message_size            Size in bytes of the message.
 * @param  message                 A pointer to the message.
 * @param  transport_message_size  On input, the size in bytes of the buffer that transport_message
 *                                 points to. On output, the size in bytes of the transport message.
 * @param  transport_message       On input, a pointer to the buffer for the transport message.
 *                                 On output, a pointer to the transport message.
 **/
typedef libspdm_return_t (*libspdm_transport_encode_message_func)(
    void *spdm_context, const uint32_t *session_id, bool is_app_message,
    bool is_request_message, size_t message_size,
    void *message, size_t *transport_message_size,
    void **transport_message);

/**
 * Decodes an SPDM or APP message from a transport layer message.
 *
 * For a normal SPDM message, it removes the transport layer wrapper.
 * For a secured SPDM message, it removes the transport layer wrapper, then decrypts and verifies a
 * secured message.
 * For a secured APP message, it removes the transport layer wrapper, then decrypts and verifies a
 * secured message.
 *
 * The APP message is decoded from a secured message directly in SPDM session.
 * The APP message format is defined by the transport layer.
 * Take MCTP and PLDM as an example: APP message == MCTP header (MCTP_MESSAGE_TYPE_PLDM) + PLDM payload
 *
 * For a Requester, *session_id points to the session ID on input if the Requester expects a
 * secured message, and is NULL otherwise.
 *
 * For a Responder, *session_id is NULL on input.
 *
 * Transports whose messages do not indicate if they are secured, such as storage, use the input
 * session ID to decode the message.
 *
 * An encrypted message is decrypted into the buffer that message points to on input, which is
 * inside the scratch buffer. A decoded normal message, or a message from a MAC-only session, is
 * inside transport_message.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  session_id              On input, a pointer to the expected session ID, or NULL.
 *                                 On output, a pointer to the message's session ID, or NULL.
 * @param  is_app_message          On output, indicates if it is an APP message or SPDM message.
 * @param  is_request_message      Indicates if it is a request message.
 * @param  transport_message_size  Size in bytes of the transport message.
 * @param  transport_message       A pointer to the received transport message.
 * @param  message_size            On input, the size in bytes of the buffer that message points to.
 *                                 On output, the size in bytes of the decoded message.
 * @param  message                 On input, a pointer to the buffer for a decrypted message.
 *                                 On output, a pointer to the decoded message.
 **/
typedef libspdm_return_t (*libspdm_transport_decode_message_func)(
    void *spdm_context, uint32_t **session_id,
    bool *is_app_message, bool is_request_message,
    size_t transport_message_size, void *transport_message,
    size_t *message_size, void **message);

/**
 * Registers SPDM transport layer encode/decode functions for SPDM or APP messages.
 *
 * This function must be called after libspdm_init_context, and before any SPDM communication.
 * libspdm_register_device_buffer_func should be called after this function, as it uses the
 * transport header and tail sizes. libspdm_set_scratch_buffer must be called after this function,
 * as the size of the scratch buffer depends on the sizes given here.
 *
 * max_spdm_msg_size is reported as MaxSPDMmsgSize in GET_CAPABILITIES / CAPABILITIES, and the SPDM
 * messages that libspdm sends are also limited to it. It must be greater than or equal to the
 * DataTransferSize values that libspdm_register_device_buffer_func calculates. If the endpoint does
 * not support chunking (CHUNK_CAP) then it must be equal to DataTransferSize.
 *
 * transport_tail_size includes any alignment padding that the transport layer adds. If the
 * endpoint supports secure sessions then transport_header_size includes the headers of a secured
 * message, and transport_tail_size includes its random data and MAC.
 *
 * @param  spdm_context              A pointer to the SPDM context.
 * @param  max_spdm_msg_size         The size, in bytes, of the largest SPDM message that this
 *                                   endpoint receives.
 * @param  transport_header_size     The size, in bytes, of the largest header that the transport
 *                                   layer adds before an SPDM message.
 * @param  transport_tail_size       The size, in bytes, of the largest tail that the transport
 *                                   layer adds after an SPDM message.
 * @param  transport_encode_message  The function to encode an SPDM or APP message to a transport
 *                                   layer message.
 * @param  transport_decode_message  The function to decode an SPDM or APP message from a transport
 *                                   layer message.
 **/
void libspdm_register_transport_layer_func(
    void *spdm_context,
    uint32_t max_spdm_msg_size,
    uint32_t transport_header_size,
    uint32_t transport_tail_size,
    libspdm_transport_encode_message_func transport_encode_message,
    libspdm_transport_decode_message_func transport_decode_message);

/**
 * Gets the size of the required scratch buffer.
 *
 * The SPDM Integrator must call libspdm_get_sizeof_required_scratch_buffer to get the size,
 * then allocate enough scratch buffer and call libspdm_set_scratch_buffer().
 *
 * The size depends on the max_spdm_msg_size, transport_header_size, and transport_tail_size given
 * to libspdm_register_transport_layer_func, so this function must be called after that function.
 * It also depends on whether LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP and
 * LIBSPDM_RESPOND_IF_READY_SUPPORT are set.
 * If LIBSPDM_ENABLE_ASYNC_REQUESTER is set and LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP is not, it is
 * larger by max_spdm_msg_size + transport_header_size + transport_tail_size.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @return the size of required scratch buffer.
 **/
size_t libspdm_get_sizeof_required_scratch_buffer (void *spdm_context);

/**
 * Sets the scratch buffer.
 *
 * The size of the scratch buffer must be greater than or equal to the value returned by
 * libspdm_get_sizeof_required_scratch_buffer().
 *
 * This function must be called after libspdm_init_context and
 * libspdm_register_transport_layer_func, and before any SPDM communication.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  scratch_buffer       Buffer address of the scratch buffer.
 * @param  scratch_buffer_size  Size of the scratch buffer.
 *
 **/
void libspdm_set_scratch_buffer (
    void *spdm_context,
    void *scratch_buffer,
    size_t scratch_buffer_size);

/**
 * Gets the scratch buffer.
 *
 * The size excludes the sections that libspdm reserves for its copies of requests, and any space
 * beyond the required size.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  scratch_buffer       On output, the address of the scratch buffer.
 * @param  scratch_buffer_size  On output, the size of the scratch buffer.
 *
 **/
void libspdm_get_scratch_buffer (
    void *spdm_context,
    void **scratch_buffer,
    size_t *scratch_buffer_size);

/**
 * Verify a SPDM cert chain in a slot.
 *
 * This function shall verify:
 *  1) The integrity of the certificate chain. (Root Cert Hash->Root Cert->Cert Chain)
 *  2) The trust anchor. (Root Cert Hash/Root cert matches the trust anchor)
 *
 * The function shall check the negotiated hash algorithm to check root cert hash.
 * The function shall check the negotiated (req) asym algorithm to determine if it is right cert chain.
 *
 * The function returns error if either of above is not satisfied.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  slot_id            The number of slot for the certificate chain.
 * @param  cert_chain_size    Indicate the size in bytes of the certificate chain.
 * @param  cert_chain         A pointer to the buffer storing the certificate chain
 *                            returned from GET_CERTIFICATE. It starts with spdm_cert_chain_t.
 * @param  trust_anchor       A buffer to hold the trust_anchor which is used to validate the peer certificate, if not NULL.
 * @param  trust_anchor_size  A buffer to hold the trust_anchor_size, if not NULL.
 *
 * @retval true   The certificate chain is verified.
 * @retval false  The certificate chain is not verified, and libspdm returns
 *                LIBSPDM_STATUS_VERIF_FAIL.
 **/
typedef bool (*libspdm_verify_spdm_cert_chain_func)(
    void *spdm_context, uint8_t slot_id,
    size_t cert_chain_size, const void *cert_chain,
    const void **trust_anchor,
    size_t *trust_anchor_size);

/**
 * Register SPDM certificate verification functions for SPDM GET_CERTIFICATE in requester or responder.
 * It is called after GET_CERTIFICATE gets a full certificate chain from peer.
 *
 * If it is NOT registered, the default verification in SPDM lib will be used. It verifies:
 *  1) The integrity of the certificate chain, (Root Cert Hash->Root Cert->Cert Chain), according to X.509.
 *  2) The trust anchor, according to LIBSPDM_DATA_PEER_PUBLIC_ROOT_CERT.
 * If it is registered, SPDM lib will use this function to verify the certificate.
 *
 * This function must be called after libspdm_init_context, and before any SPDM communication.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  verify_spdm_cert_chain  The function to verify an SPDM certificate after GET_CERTIFICATE.
 **/
void libspdm_register_verify_spdm_cert_chain_func(
    void *spdm_context,
    const libspdm_verify_spdm_cert_chain_func verify_spdm_cert_chain);

/**
 * This function gets the session info via session ID.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_id    The SPDM session ID.
 *
 * @return session info.
 **/
void *libspdm_get_session_info_via_session_id(void *spdm_context, uint32_t session_id);

/**
 * This function gets the secured message context via session ID.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_id    The SPDM session ID.
 *
 * @return secured message context.
 **/
void *libspdm_get_secured_message_context_via_session_id(void *spdm_context, uint32_t session_id);

/**
 * This function gets the secured message context via session info.
 *
 * @param  spdm_session_info  A pointer to the SPDM session info.
 *
 * @return secured message context.
 **/
void *libspdm_get_secured_message_context_via_session_info(void *spdm_session_info);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
/**
 * This function returns peer certificate chain buffer including spdm_cert_chain_t header.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  slot_id                 The number of slot for the certificate chain.
 * @param  cert_chain_buffer       Certificate chain buffer including spdm_cert_chain_t header.
 * @param  cert_chain_buffer_size  Size in bytes of the certificate chain buffer.
 **/
void libspdm_get_peer_cert_chain_buffer(void *spdm_context,
                                        uint8_t slot_id,
                                        const void **cert_chain_buffer,
                                        size_t *cert_chain_buffer_size);

/**
 * This function returns peer certificate chain data without spdm_cert_chain_t header.
 *
 * If no certificate chain is recorded for the slot then cert_chain_data_size is 0.
 *
 * @param  spdm_context          A pointer to the SPDM context.
 * @param  slot_id               The number of slot for the certificate chain.
 * @param  cert_chain_data       Certificate chain data without spdm_cert_chain_t header.
 * @param  cert_chain_data_size  Size in bytes of the certificate chain data.
 **/
void libspdm_get_peer_cert_chain_data(void *spdm_context,
                                      uint8_t slot_id,
                                      const void **cert_chain_data,
                                      size_t *cert_chain_data_size);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

/**
 * This function returns local used certificate chain buffer including spdm_cert_chain_t header.
 *
 * The slot must hold a local certificate chain.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  slot_id                 The number of slot for the certificate chain.
 * @param  cert_chain_buffer       Certificate chain buffer including spdm_cert_chain_t header.
 * @param  cert_chain_buffer_size  Size in bytes of the certificate chain buffer.
 **/
void libspdm_get_local_cert_chain_buffer(void *spdm_context,
                                         uint8_t slot_id,
                                         const void **cert_chain_buffer,
                                         size_t *cert_chain_buffer_size);

/**
 * This function returns local used certificate chain data without spdm_cert_chain_t header.
 *
 * The slot must hold a local certificate chain.
 *
 * @param  spdm_context          A pointer to the SPDM context.
 * @param  slot_id               The number of slot for the certificate chain.
 * @param  cert_chain_data       Certificate chain data without spdm_cert_chain_t header.
 * @param  cert_chain_data_size  Size in bytes of the certificate chain data.
 *
 * @retval true  Local used certificate chain data without spdm_cert_chain_t header is returned.
 **/
bool libspdm_get_local_cert_chain_data(void *spdm_context,
                                       uint8_t slot_id,
                                       const void **cert_chain_data,
                                       size_t *cert_chain_data_size);

/**
 * This function returns peer public key buffer.
 *
 * @param  spdm_context                 A pointer to the SPDM context.
 * @param  peer_public_key_buffer       Peer public key buffer.
 * @param  peer_public_key_buffer_size  Size in bytes of peer public key buffer.
 *
 * @retval true  Peer public key buffer is returned.
 * @retval false Peer public key buffer is not found.
 **/
bool libspdm_get_peer_public_key_buffer(void *spdm_context,
                                        const void **peer_public_key_buffer,
                                        size_t *peer_public_key_buffer_size);

/**
 * This function returns local public key buffer.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  local_public_key_buffer       Local public key buffer.
 * @param  local_public_key_buffer_size  Size in bytes of local public key buffer.
 *
 * @retval true  Local public key buffer is returned.
 * @retval false Local public key buffer is not found.
 **/
bool libspdm_get_local_public_key_buffer(void *spdm_context,
                                         const void **local_public_key_buffer,
                                         size_t *local_public_key_buffer_size);

/**
 * Returns the version of libspdm.
 *
 * byte3 - libspdm major version
 * byte2 - libspdm minor version
 * byte1 - libspdm patch version
 * byte0 - libspdm alpha
 *         (official release with tag: 0, release candidate with tag: 1, non official release: 0xFF)
 *
 * @return  The version of libspdm.
 **/
uint32_t libspdm_module_version(void);

/**
 * Returns whether libspdm is built in FIPS mode.
 *
 * @retval  true   LIBSPDM_FIPS_MODE is set.
 * @retval  false  LIBSPDM_FIPS_MODE is not set.
 **/
bool libspdm_get_fips_mode(void);

/**
 * Reads a 24-bit value from memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 24-bit value that may be unaligned.
 *
 * @return The 24-bit value read from buffer.
 **/
uint32_t libspdm_read_uint24(const uint8_t *buffer);

/**
 * Writes a 24-bit value to memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 24-bit value that may be unaligned.
 * @param  value   24-bit value to write to buffer.
 **/
void libspdm_write_uint24(uint8_t *buffer, uint32_t value);

/**
 * Reads a 16-bit value from memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 16-bit value that may be unaligned.
 *
 * @return The 16-bit value read from buffer.
 **/
uint16_t libspdm_read_uint16(const uint8_t *buffer);

/**
 * Writes a 16-bit value to memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 16-bit value that may be unaligned.
 * @param  value   16-bit value to write to buffer.
 **/
void libspdm_write_uint16(uint8_t *buffer, uint16_t value);

/**
 * Reads a 32-bit value from memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 32-bit value that may be unaligned.
 *
 * @return The 32-bit value read from buffer.
 **/
uint32_t libspdm_read_uint32(const uint8_t *buffer);

/**
 * Writes a 32-bit value to memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 32-bit value that may be unaligned.
 * @param  value   32-bit value to write to buffer.
 **/
void libspdm_write_uint32(uint8_t *buffer, uint32_t value);

/**
 * Reads a 64-bit value from memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 64-bit value that may be unaligned.
 *
 * @return The 64-bit value read from buffer.
 **/
uint64_t libspdm_read_uint64(const uint8_t *buffer);

/**
 * Writes a 64-bit value to memory that may be unaligned.
 *
 * @param  buffer  The pointer to a 64-bit value that may be unaligned.
 * @param  value   64-bit value to write to buffer.
 **/
void libspdm_write_uint64(uint8_t *buffer, uint64_t value);

#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES

/**
 * Vendor Response Callback Function Pointer.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  session_id         If non-NULL then message is within a secure session.
 *                            If NULL then message is outside a secure session.
 * @param  req_standard_id    Registry or Standards body used for request
 * @param  req_vendor_id_len  Length in bytes of the vendor id field for the request
 * @param  req_vendor_id      Vendor ID assigned by the Registry or Standards Body. Little-endian format
 * @param  req_size           Length of the request
 * @param  req_data           The vendor defined request
 * @param  resp_size          On input, the size in bytes of the resp_data buffer, which is at most
 *                            0xFFFF if the request uses the 2-byte ReqLength field.
 *                            On output, the size in bytes of the response.
 * @param  resp_data          The vendor defined response
 *
 * @retval LIBSPDM_STATUS_SUCCESS           The response is in resp_data.
 * @retval LIBSPDM_STATUS_BUFFER_TOO_SMALL  The response does not fit in resp_data. If the request
 *                                          uses the 2-byte ReqLength field, the SPDM version is
 *                                          1.4 or later, and the response is larger than 0xFFFF
 *                                          bytes, then libspdm sends ERROR(DataTooLarge).
 **/
typedef libspdm_return_t (*libspdm_vendor_response_callback_func)(
    void *spdm_context,
    const uint32_t *session_id,
    uint16_t req_standard_id,
    uint8_t req_vendor_id_len,
    const void *req_vendor_id,
    uint32_t req_size,
    const void *req_data,
    uint32_t *resp_size,
    void *resp_data);

#endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */

#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
/**
 * SPDM Event callback function.
 *
 * When an event is received the library performs basic validation to ensure that SVH ID and SVH
 * VendorIDLen are legal. If the event is of a DMTF event type then the library will ensure that
 * EventTypeId and EventDetailLen are legal. If a SEND_EVENT message contains multiple events then
 * the library will call this function with sequentially-increasing Event Instance ID.
 *
 * @param spdm_context       A pointer to the SPDM context.
 * @param session_id         Secure session ID.
 * @param event_instance_id  Counter that increases by one for each event.
 * @param svh_id             Registry or standards body identifier (SPDM_REGISTRY_ID_*).
 * @param svh_vendor_id_len  Length, in bytes, of the svh_vendor_id field.
 * @param svh_vendor_id      Vendor ID assigned by the Registry or Standards Body. If the value of
 *                           svh_vendor_id_len is 0 then this is NULL.
 * @param event_type_id      Event type identifier. If svh_id is SPDM_REGISTRY_ID_DMTF then this is
 *                           one of the SPDM_DMTF_EVENT_TYPE_* macros.
 * @param event_detail_len   Size, in bytes, of event_detail.
 * @param event_detail       Details of the event.
 **/
typedef libspdm_return_t (*libspdm_process_event_func)(void *spdm_context,
                                                       uint32_t session_id,
                                                       uint32_t event_instance_id,
                                                       uint8_t svh_id,
                                                       uint8_t svh_vendor_id_len,
                                                       const void *svh_vendor_id,
                                                       uint16_t event_type_id,
                                                       uint16_t event_detail_len,
                                                       const void *event_detail);

/**
 * Register callback to process SPDM events.
 *
 * @param spdm_context       A pointer to the SPDM context.
 * @param process_event_func Function that processes individual SPDM events. If NULL then function
 *                           will not be called as events are processed.
 **/
void libspdm_register_event_callback(void *spdm_context,
                                     libspdm_process_event_func process_event_func);
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/**
 * A Callback function to notify integrator measurement log is reset.
 * This is used to support the "Content changed" field in the MEASUREMENTS response.
 *
 * @param spdm_context       A pointer to the SPDM context.
 * @param session_id         A pointer to the session ID.
 *                           If non-NULL then message is within a secure session.
 *                           If NULL then message is outside a secure session.
 **/
typedef void (*libspdm_meas_log_reset_callback_func)(
    void *spdm_context,
    const uint32_t *session_id);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

#ifdef __cplusplus
}
#endif

#endif /* SPDM_COMMON_LIB_H */
