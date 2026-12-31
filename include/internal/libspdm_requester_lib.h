/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef SPDM_REQUESTER_LIB_INTERNAL_H
#define SPDM_REQUESTER_LIB_INTERNAL_H

#include "library/spdm_requester_lib.h"
#include "library/spdm_secured_message_lib.h"
#include "internal/libspdm_common_lib.h"
#include "hal/library/requester/timelib.h"

/**
 * Send an SPDM or an APP request to a device.
 *
 * @param  spdm_context    The SPDM context for the device.
 * @param  session_id      Indicate if the request is a secured message.
 *                         If session_id is NULL, it is a normal message.
 *                         If session_id is NOT NULL, it is a secured message.
 * @param  is_app_message  Indicates if it is an APP message or SPDM message.
 * @param  request_size    Size in bytes of the request data buffer.
 * @param  request         A pointer to a destination buffer to store the request.
 *                         The caller is responsible for having either implicit or explicit ownership
 *                         of the buffer.
 *                         For normal message, request pointer points to transport_message + transport header size
 *                         For secured message, request pointer will point to the scratch buffer + transport header size in spdm_context.
 **/
libspdm_return_t libspdm_send_request(void *spdm_context, const uint32_t *session_id,
                                      bool is_app_message,
                                      size_t request_size, void *request);

/**
 * Receive an SPDM or an APP response from a device.
 *
 * @param  spdm_context    The SPDM context for the device.
 * @param  session_id      Indicate if the response is a secured message.
 *                         If session_id is NULL, it is a normal message.
 *                         If session_id is NOT NULL, it is a secured message.
 * @param  is_app_message  Indicates if it is an APP message or SPDM message.
 * @param  response_size   Size in bytes of the response data buffer.
 * @param  response        A pointer to a destination buffer to store the response.
 *                         The caller is responsible for having either implicit or explicit
 *                         ownership of the buffer.
 *                         For normal message, response pointer still point to original transport_message.
 *                         For secured message, response pointer will point to the scratch buffer in spdm_context.
 **/
libspdm_return_t libspdm_receive_response(void *spdm_context, const uint32_t *session_id,
                                          bool is_app_message,
                                          size_t *response_size, void **response);

/**
 * This function handles simple error code.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  error_code                    Indicate the error code.
 *
 * @retval LIBSPDM_STATUS_NOT_READY_PEER       If the error code is RESPONSE_NOT_READY.
 * @retval LIBSPDM_STATUS_BUSY_PEER            If the error code is BUSY.
 * @retval LIBSPDM_STATUS_RESET_REQUIRED_PEER  If the error code is RESET_REQUIRED for SET_CERTIFICATE, GET_CSR, or SET_KEY_PAIR_INFO,
 *                                             and the Responder supports the reset.
 * @retval LIBSPDM_STATUS_RESYNCH_PEER         If the error code is REQUEST_RESYNCH.
 * @retval LIBSPDM_STATUS_ERROR_PEER           For any other error code.
 **/
libspdm_return_t libspdm_handle_simple_error_response(libspdm_context_t *spdm_context,
                                                      uint8_t error_code);

/**
 * This function handles the error response.
 *
 * The SPDM response code must be SPDM_ERROR.
 * For error code RESPONSE_NOT_READY, this function sends RESPOND_IF_READY and receives an expected SPDM response.
 * For error code BUSY, this function returns LIBSPDM_STATUS_BUSY_PEER.
 * For error code REQUEST_RESYNCH, this function clears connection_state and returns LIBSPDM_STATUS_RESYNCH_PEER.
 * For error code DECRYPT_ERROR, end the session: free session id and session key, return LIBSPDM_STATUS_SESSION_MSG_ERROR.
 * For any other error code, see libspdm_handle_simple_error_response().
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    Indicates if it is a secured message protected via SPDM session.
 *                                       If session_id is NULL, it is a normal message.
 *                                       If session_id is NOT NULL, it is a secured message.
 * @param  response_size                 The size of the response.
 *                                     On input, it means the size in bytes of response data buffer.
 *                                     On output, it means the size in bytes of copied response data buffer if LIBSPDM_STATUS_SUCCESS is returned.
 * @param  response                     The SPDM response message.
 * @param  original_request_code          Indicate the original request code.
 * @param  expected_response_code         Indicate the expected response code.
 *
 * @retval LIBSPDM_STATUS_SUCCESS              The error code is RESPONSE_NOT_READY. The RESPOND_IF_READY is sent and an expected SPDM response is received.
 * @retval LIBSPDM_STATUS_NOT_READY_PEER       The error code is RESPONSE_NOT_READY and LIBSPDM_RESPOND_IF_READY_SUPPORT is 0.
 * @retval LIBSPDM_STATUS_BUSY_PEER            The error code is BUSY.
 * @retval LIBSPDM_STATUS_RESET_REQUIRED_PEER  The error code is RESET_REQUIRED for SET_CERTIFICATE, GET_CSR, or SET_KEY_PAIR_INFO,
 *                                             and the Responder supports the reset.
 * @retval LIBSPDM_STATUS_RESYNCH_PEER         The error code is REQUEST_RESYNCH.
 * @retval LIBSPDM_STATUS_ERROR_PEER           The error code is any other value.
 * @retval LIBSPDM_STATUS_SEND_FAIL            Unable to send RESPOND_IF_READY to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL         Unable to receive the response from the device.
 * @retval LIBSPDM_STATUS_SESSION_MSG_ERROR    The error code is DECRYPT_ERROR and session_id is NOT NULL.
 **/
libspdm_return_t libspdm_handle_error_response_main(
    libspdm_context_t *spdm_context, const uint32_t *session_id,
    size_t *response_size, void **response,
    uint8_t original_request_code, uint8_t expected_response_code);

/**
 * This function handles the error response handling for large responses.
 * Will retrieve the large response in chunks if supported and necessary.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    Indicates if it is a secured message protected via SPDM session.
 *                                       If session_id is NULL, it is a normal message.
 *                                       If session_id is NOT NULL, it is a secured message.
 * @param  inout_response_size           The size of the response.
 *                                       On input, expected to be the size of an error response.
 *                                       On output, the large response size after being retrieved in chunks.
 * @param  inout_response                The error response on input. Large response on output.
 * @param  response_capacity             The maximum capacity of the response buffer.
 * @param  response_from_chunk           Indicates the response message is from chunking mechanism or not.
 *
 * @retval libspdm_return_t              An error value or success.
 **/
libspdm_return_t libspdm_handle_error_large_response(
    libspdm_context_t* spdm_context,
    const uint32_t* session_id,
    size_t* inout_response_size,
    void* inout_response,
    size_t response_capacity,
    bool response_from_chunk);

/**
 * This function sends GET_VERSION and receives VERSION.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The GET_VERSION is sent and the VERSION is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_get_version(libspdm_context_t *spdm_context,
                                     uint8_t *version_number_entry_count,
                                     spdm_version_number_t *version_number_entry);

/**
 * This function sends GET_CAPABILITIES and receives CAPABILITIES.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The GET_CAPABILITIES is sent and the CAPABILITIES is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_get_capabilities(libspdm_context_t *spdm_context);

/**
 * This function sends GET_CAPABILITIES and receives CAPABILITIES.
 *
 * Optionally, if supported_algs is non-NULL, the negotiated SPDM version is >= 1.3,
 * and CHUNK_CAP is set on both requester and responder, this call retrieves the
 * Supported Algorithms block appended to CAPABILITIES (supported_algs_length is in/out).
 *
 * @param  spdm_context                 A pointer to the SPDM context.
 * @param  supported_algs_length        On input, the size of the supported_algs buffer.
 * @param  supported_algs               A pointer to a buffer to store the supported algorithms.
 *                                      If NULL, supported algorithms are not requested.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The GET_CAPABILITIES is sent and the CAPABILITIES is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_get_capabilities_with_supported_algs(libspdm_context_t *spdm_context,
                                                              size_t *supported_algs_length,
                                                              void *supported_algs);

/**
 * This function sends NEGOTIATE_ALGORITHMS and receives ALGORITHMS.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The NEGOTIATE_ALGORITHMS is sent and the ALGORITHMS is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_negotiate_algorithms(libspdm_context_t *spdm_context);

#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
/**
 * This function sends KEY_EXCHANGE and receives KEY_EXCHANGE_RSP for SPDM key exchange.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  measurement_hash_type          measurement_hash_type to the KEY_EXCHANGE request.
 * @param  slot_id                      slot_id to the KEY_EXCHANGE request.
 * @param  session_policy               The policy for the session.
 * @param  session_id                    session_id from the KEY_EXCHANGE_RSP response.
 * @param  heartbeat_period              heartbeat_period from the KEY_EXCHANGE_RSP response.
 * @param  req_slot_id_param               req_slot_id_param from the KEY_EXCHANGE_RSP response.
 * @param  measurement_hash              measurement_hash from the KEY_EXCHANGE_RSP response.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The KEY_EXCHANGE is sent and the KEY_EXCHANGE_RSP is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_send_receive_key_exchange(
    libspdm_context_t *spdm_context, uint8_t measurement_hash_type,
    uint8_t slot_id, uint8_t session_policy, uint32_t *session_id,
    uint8_t *heartbeat_period,
    uint8_t *req_slot_id_param, void *measurement_hash);

/**
 * This function sends KEY_EXCHANGE and receives KEY_EXCHANGE_RSP for SPDM key exchange.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  measurement_hash_type          measurement_hash_type to the KEY_EXCHANGE request.
 * @param  slot_id                      slot_id to the KEY_EXCHANGE request.
 * @param  session_policy               The policy for the session.
 * @param  session_id                    session_id from the KEY_EXCHANGE_RSP response.
 * @param  heartbeat_period              heartbeat_period from the KEY_EXCHANGE_RSP response.
 * @param  req_slot_id_param               req_slot_id_param from the KEY_EXCHANGE_RSP response.
 * @param  measurement_hash              measurement_hash from the KEY_EXCHANGE_RSP response.
 * @param  requester_random_in           A buffer to hold the requester random (32 bytes) as input, if not NULL.
 * @param  requester_random              A buffer to hold the requester random (32 bytes), if not NULL.
 * @param  responder_random              A buffer to hold the responder random (32 bytes), if not NULL.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The KEY_EXCHANGE is sent and the KEY_EXCHANGE_RSP is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_send_receive_key_exchange_ex(
    libspdm_context_t *spdm_context, uint8_t measurement_hash_type,
    uint8_t slot_id, uint8_t session_policy, uint32_t *session_id,
    uint8_t *heartbeat_period,
    uint8_t *req_slot_id_param, void *measurement_hash,
    const void *requester_random_in,
    void *requester_random, void *responder_random,
    const void *requester_opaque_data, size_t requester_opaque_data_size,
    void *responder_opaque_data, size_t *responder_opaque_data_size);

/**
 * This function sends FINISH and receives FINISH_RSP for SPDM finish.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    session_id to the FINISH request.
 * @param  req_slot_id_param               req_slot_id_param to the FINISH request.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The FINISH is sent and the FINISH_RSP is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_send_receive_finish(libspdm_context_t *spdm_context,
                                             uint32_t session_id,
                                             uint8_t req_slot_id_param);

libspdm_return_t libspdm_send_receive_finish_ex(
    libspdm_context_t *spdm_context,
    uint32_t session_id,
    uint8_t req_slot_id_param,
    const void *requester_opaque_data,
    size_t requester_opaque_data_size,
    void *responder_opaque_data,
    size_t *responder_opaque_data_size);
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
/**
 * This function sends PSK_EXCHANGE and receives PSK_EXCHANGE_RSP for SPDM PSK exchange.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  measurement_hash_type          measurement_hash_type to the PSK_EXCHANGE request.
 * @param  session_policy               The policy for the session.
 * @param  session_id                    session_id from the PSK_EXCHANGE_RSP response.
 * @param  heartbeat_period              heartbeat_period from the PSK_EXCHANGE_RSP response.
 * @param  measurement_hash              measurement_hash from the PSK_EXCHANGE_RSP response.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The PSK_EXCHANGE is sent and the PSK_EXCHANGE_RSP is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_send_receive_psk_exchange(libspdm_context_t *spdm_context,
                                                   const void *psk_hint,
                                                   uint16_t psk_hint_size,
                                                   uint8_t measurement_hash_type,
                                                   uint8_t session_policy,
                                                   uint32_t *session_id,
                                                   uint8_t *heartbeat_period,
                                                   void *measurement_hash);

/**
 * This function sends PSK_EXCHANGE and receives PSK_EXCHANGE_RSP for SPDM PSK exchange.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  measurement_hash_type          measurement_hash_type to the PSK_EXCHANGE request.
 * @param  session_policy               The policy for the session.
 * @param  session_id                    session_id from the PSK_EXCHANGE_RSP response.
 * @param  heartbeat_period              heartbeat_period from the PSK_EXCHANGE_RSP response.
 * @param  measurement_hash              measurement_hash from the PSK_EXCHANGE_RSP response.
 * @param  requester_context_in          A buffer to hold the requester context as input, if not NULL.
 * @param  requester_context_in_size     The size of requester_context_in.
 *                                      It must be 32 bytes at least, but not exceed LIBSPDM_PSK_CONTEXT_LENGTH.
 * @param  requester_context             A buffer to hold the requester context, if not NULL.
 * @param  requester_context_size        On input, the size of requester_context buffer.
 *                                      On output, the size of data returned in requester_context buffer.
 *                                      It must be 32 bytes at least.
 * @param  responder_context             A buffer to hold the responder context, if not NULL.
 * @param  responder_context_size        On input, the size of responder_context buffer.
 *                                      On output, the size of data returned in responder_context buffer.
 *                                      It could be 0 if device does not support context.
 **/
libspdm_return_t libspdm_send_receive_psk_exchange_ex(libspdm_context_t *spdm_context,
                                                      const void *psk_hint,
                                                      uint16_t psk_hint_size,
                                                      uint8_t measurement_hash_type,
                                                      uint8_t session_policy,
                                                      uint32_t *session_id,
                                                      uint8_t *heartbeat_period,
                                                      void *measurement_hash,
                                                      const void *requester_context_in,
                                                      size_t requester_context_in_size,
                                                      void *requester_context,
                                                      size_t *requester_context_size,
                                                      void *responder_context,
                                                      size_t *responder_context_size,
                                                      const void *requester_opaque_data,
                                                      size_t requester_opaque_data_size,
                                                      void *responder_opaque_data,
                                                      size_t *responder_opaque_data_size);

/**
 * This function sends PSK_FINISH and receives PSK_FINISH_RSP for SPDM PSK finish.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    session_id to the PSK_FINISH request.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The PSK_FINISH is sent and the PSK_FINISH_RSP is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_send_receive_psk_finish(libspdm_context_t *spdm_context,
                                                 uint32_t session_id);

libspdm_return_t libspdm_send_receive_psk_finish_ex(
    libspdm_context_t *spdm_context,
    uint32_t session_id,
    const void *requester_opaque_data,
    size_t requester_opaque_data_size,
    void *responder_opaque_data,
    size_t *responder_opaque_data_size);
#endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/**
 * This function sends END_SESSION and receives END_SESSION_ACK for SPDM session end.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    session_id to the END_SESSION request.
 * @param  end_session_attributes         end_session_attributes to the END_SESSION request.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The END_SESSION is sent and the END_SESSION_ACK is received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 **/
libspdm_return_t libspdm_send_receive_end_session(libspdm_context_t *spdm_context,
                                                  uint32_t session_id,
                                                  uint8_t end_session_attributes);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
/**
 * This function executes a series of SPDM encapsulated requests and receives SPDM encapsulated responses.
 *
 * This function starts with the first encapsulated request (such as GET_ENCAPSULATED_REQUEST)
 * and ends with last encapsulated response (such as RESPONSE_PAYLOAD_TYPE_ABSENT or RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER).
 *
 * In basic and session-based mutual authentication, if the Responder sends an encapsulated request
 * that the flow does not allow then the Requester answers it with an ERROR message of
 * ErrorCode=UnexpectedRequest and the flow ends. In session-based mutual authentication the
 * Requester then also terminates the session.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    Indicate if the encapsulated request is a secured message.
 *                                     If session_id is NULL, it is a normal message.
 *                                     If session_id is NOT NULL, it is a secured message.
 * @param  mut_auth_requested             The mutual authentication that the Responder requested:
 *                                     0 for none, MutAuthRequested from KEY_EXCHANGE_RSP for
 *                                     session-based mutual authentication, or
 *                                     SPDM_CHALLENGE_AUTH_RESPONSE_ATTRIBUTE_BASIC_MUT_AUTH_REQ
 *                                     for basic mutual authentication.
 * @param  req_slot_id_param               req_slot_id_param from the RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The SPDM Encapsulated requests are sent and the responses are received.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the request to the device.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the response from the device.
 * @retval LIBSPDM_STATUS_INVALID_MSG_FIELD  The Responder sent an invalid message, such as an
 *                                           encapsulated request that the flow does not allow.
 **/
libspdm_return_t libspdm_encapsulated_request(libspdm_context_t *spdm_context,
                                              const uint32_t *session_id,
                                              uint8_t mut_auth_requested,
                                              uint8_t *req_slot_id_param);

#if LIBSPDM_ENABLE_CAPABILITY_CERT_CAP
/**
 * Process the SPDM encapsulated GET_DIGESTS request and return the response.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  request_size                  size in bytes of the request data.
 * @param  request                      A pointer to the request data.
 * @param  response_size                 size in bytes of the response data.
 *                                     On input, it means the size in bytes of response data buffer.
 *                                     On output, it means the size in bytes of copied response data buffer.
 * @param  response                     A pointer to the response data.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The request is processed and the response is returned.
 **/
libspdm_return_t libspdm_get_encap_response_digest(void *spdm_context,
                                                   size_t request_size,
                                                   void *request,
                                                   size_t *response_size,
                                                   void *response);

/**
 * Process the SPDM encapsulated GET_CERTIFICATE request and return the response.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  request_size                  size in bytes of the request data.
 * @param  request                      A pointer to the request data.
 * @param  response_size                 size in bytes of the response data.
 *                                     On input, it means the size in bytes of response data buffer.
 *                                     On output, it means the size in bytes of copied response data buffer.
 * @param  response                     A pointer to the response data.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The request is processed and the response is returned.
 **/
libspdm_return_t libspdm_get_encap_response_certificate(void *spdm_context,
                                                        size_t request_size,
                                                        void *request,
                                                        size_t *response_size,
                                                        void *response);
#endif /* LIBSPDM_ENABLE_CAPABILITY_CERT_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
#if LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP
/**
 * Process the SPDM encapsulated CHALLENGE request and return the response.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  request_size                  size in bytes of the request data.
 * @param  request                      A pointer to the request data.
 * @param  response_size                 size in bytes of the response data.
 *                                     On input, it means the size in bytes of response data buffer.
 *                                     On output, it means the size in bytes of copied response data buffer.
 * @param  response                     A pointer to the response data.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The request is processed and the response is returned.
 **/
libspdm_return_t libspdm_get_encap_response_challenge_auth(
    void *spdm_context, size_t request_size, void *request,
    size_t *response_size, void *response);
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP */
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */

#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
/**
 * Process the SPDM encapsulated KEY_UPDATE request and return the response.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  request_size                  size in bytes of the request data.
 * @param  request                      A pointer to the request data.
 * @param  response_size                 size in bytes of the response data.
 *                                     On input, it means the size in bytes of response data buffer.
 *                                     On output, it means the size in bytes of copied response data buffer.
 * @param  response                     A pointer to the response data.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The request is processed and the response is returned.
 **/
libspdm_return_t libspdm_get_encap_response_key_update(void *spdm_context,
                                                       size_t request_size,
                                                       void *request,
                                                       size_t *response_size,
                                                       void *response);
#endif /* ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) */

#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
libspdm_return_t libspdm_get_encap_response_event_ack(void *spdm_context,
                                                      size_t request_size,
                                                      void *request,
                                                      size_t *response_size,
                                                      void *response);
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */
#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
libspdm_return_t libspdm_get_encap_supported_event_types(void *spdm_context,
                                                         size_t request_size,
                                                         void *request,
                                                         size_t *response_size,
                                                         void *response);

libspdm_return_t libspdm_get_encap_subscribe_event_types_ack(void *spdm_context,
                                                             size_t request_size,
                                                             void *request,
                                                             size_t *response_size,
                                                             void *response);
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */
#if LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP
libspdm_return_t libspdm_get_encap_response_endpoint_info(void *spdm_context,
                                                          size_t request_size,
                                                          void *request,
                                                          size_t *response_size,
                                                          void *response);
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP */
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

/**
 * Send an SPDM request to a device.
 *
 * @param  spdm_context                  The SPDM context for the device.
 * @param  session_id                    Indicate if the request is a secured message.
 *                                     If session_id is NULL, it is a normal message.
 *                                     If session_id is NOT NULL, it is a secured message.
 * @param  request_size                  size in bytes of the request data buffer.
 * @param  request                      A pointer to a destination buffer to store the request.
 *                                     The caller is responsible for having
 *                                     either implicit or explicit ownership of the buffer.
 *                                      For normal message, request pointer points to transport_message + transport header size
 *                                      For secured message, request pointer will point to the scratch buffer + transport header size in spdm_context.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The SPDM request is sent successfully.
 * @retval LIBSPDM_STATUS_SEND_FAIL     Unable to send the SPDM request to the device.
 **/
libspdm_return_t libspdm_send_spdm_request(libspdm_context_t *spdm_context,
                                           const uint32_t *session_id,
                                           size_t request_size, void *request);

/**
 * Receive an SPDM response from a device.
 *
 * @param  spdm_context                  The SPDM context for the device.
 * @param  session_id                    Indicate if the response is a secured message.
 *                                     If session_id is NULL, it is a normal message.
 *                                     If session_id is NOT NULL, it is a secured message.
 * @param  response_size                 size in bytes of the response data buffer.
 * @param  response                     A pointer to a destination buffer to store the response.
 *                                     The caller is responsible for having
 *                                     either implicit or explicit ownership of the buffer.
 *                                      For normal message, response pointer still point to original transport_message.
 *                                      For secured message, response pointer will point to the scratch buffer in spdm_context.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The SPDM response is received successfully.
 * @retval LIBSPDM_STATUS_RECEIVE_FAIL  Unable to receive the SPDM response from the device.
 **/
libspdm_return_t libspdm_receive_spdm_response(libspdm_context_t *spdm_context,
                                               const uint32_t *session_id,
                                               size_t *response_size,
                                               void **response);

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/**
 * This function allocates half of session ID for a requester.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 *
 * @return half of session ID for a requester.
 **/
uint16_t libspdm_allocate_req_session_id(libspdm_context_t *spdm_context, bool use_psk);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

/**
 * Build opaque data supported version.
 *
 * This function should be called in KEY_EXCHANGE/PSK_EXCHANGE request generation.
 *
 * @param  data_out_size  Size in bytes of the data_out.
 *                        On input, it means the size in bytes of data_out buffer.
 *                        On output, it means the size in bytes of copied data_out buffer.
 * @param  data_out       A pointer to the destination buffer to store the opaque data supported version.
 **/
void libspdm_build_opaque_data_supported_version_data(libspdm_context_t *spdm_context,
                                                      size_t *data_out_size,
                                                      void *data_out);

#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
/**
 * This function generates the finish signature based upon TH.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_info  The session info of an SPDM session.
 * @param  signature     The buffer to store the finish signature.
 *
 * @retval true  finish signature is generated.
 * @retval false finish signature is not generated.
 **/
bool libspdm_generate_finish_req_signature(libspdm_context_t *spdm_context,
                                           libspdm_session_info_t *session_info,
                                           uint8_t slot_id,
                                           uint8_t *signature);
#endif

/**
 * This function generates the finish HMAC based upon TH.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  The session info of an SPDM session.
 * @param  hmac                         The buffer to store the finish HMAC.
 *
 * @retval true  finish HMAC is generated.
 * @retval false finish HMAC is not generated.
 **/
bool libspdm_generate_finish_req_hmac(libspdm_context_t *spdm_context,
                                      libspdm_session_info_t *session_info,
                                      void *hmac);

/**
 * This function verifies the finish HMAC based upon TH.
 *
 * @param  spdm_context    A pointer to the SPDM context.
 * @param  session_info    The session info of an SPDM session.
 * @param  hmac_data       The HMAC data buffer.
 * @param  hmac_data_size  Size in bytes of the HMAC data buffer.
 *
 * @retval true  HMAC verification pass.
 * @retval false HMAC verification fail.
 **/
bool libspdm_verify_finish_rsp_hmac(libspdm_context_t *spdm_context,
                                    libspdm_session_info_t *session_info,
                                    const void *hmac_data, size_t hmac_data_size);

/**
 * This function verifies the key exchange HMAC based upon TH.
 *
 * @param  spdm_context    A pointer to the SPDM context.
 * @param  session_info    The session info of an SPDM session.
 * @param  hmac_data       The HMAC data buffer.
 * @param  hmac_data_size  Size in bytes of the HMAC data buffer.
 *
 * @retval true  HMAC verification pass.
 * @retval false HMAC verification fail.
 **/
bool libspdm_verify_key_exchange_rsp_hmac(libspdm_context_t *spdm_context,
                                          libspdm_session_info_t *session_info,
                                          const void *hmac_data,
                                          size_t hmac_data_size);

/**
 * This function verifies the key exchange signature based upon TH.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  The session info of an SPDM session.
 * @param  sign_data                     The signature data buffer.
 * @param  sign_data_size                 size in bytes of the signature data buffer.
 *
 * @retval true  signature verification pass.
 * @retval false signature verification fail.
 **/
bool libspdm_verify_key_exchange_rsp_signature(
    libspdm_context_t *spdm_context, libspdm_session_info_t *session_info,
    const void *sign_data, size_t sign_data_size);

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/**
 * This function verifies the measurement signature based upon l1l2.
 * If session_info is NULL, this function will use M cache of SPDM context,
 * else will use M cache of SPDM session context.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  sign_data                     The signature data buffer.
 * @param  sign_data_size                 size in bytes of the signature data buffer.
 *
 * @retval true  signature verification pass.
 * @retval false signature verification fail.
 **/
bool libspdm_verify_measurement_signature(libspdm_context_t *spdm_context,
                                          libspdm_session_info_t *session_info,
                                          uint8_t slot_id,
                                          const void *sign_data,
                                          size_t sign_data_size);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP*/

/* The timeout that libspdm_receive_response passes to libspdm_device_receive_message_func. */
uint64_t libspdm_get_response_timeout(const libspdm_context_t *spdm_context);

/* What libspdm_receive_response does with the transport message that it received. */
libspdm_return_t libspdm_decode_response(void *spdm_context, const uint32_t *session_id,
                                         bool is_app_message,
                                         size_t message_size, void *message,
                                         size_t *response_size,
                                         void **response);

/* The two halves of each request of the connection. The build half builds the request in the
 * sender buffer and does not send it. The process half validates the response and does not
 * receive it. The synchronous function and the asynchronous operation both call them. */
libspdm_return_t libspdm_get_version_build_request(libspdm_context_t *spdm_context,
                                                   size_t *request_size, void **request);
libspdm_return_t libspdm_get_version_process_response(
    libspdm_context_t *spdm_context, size_t spdm_response_size, void *response,
    uint8_t *version_number_entry_count, spdm_version_number_t *version_number_entry);
libspdm_return_t libspdm_get_capabilities_build_request(libspdm_context_t *spdm_context,
                                                        void *supported_algs,
                                                        size_t *request_size, void **request);
libspdm_return_t libspdm_get_capabilities_process_response(
    libspdm_context_t *spdm_context, size_t spdm_response_size,
    spdm_capabilities_response_t *spdm_response, size_t *supported_algs_length,
    void *supported_algs);
libspdm_return_t libspdm_negotiate_algorithms_build_request(libspdm_context_t *spdm_context,
                                                            size_t *request_size,
                                                            void **request);
libspdm_return_t libspdm_negotiate_algorithms_process_response(
    libspdm_context_t *spdm_context, size_t spdm_response_size, void *response);

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/* The two halves of GET_DIGESTS, as for the requests above. */
libspdm_return_t libspdm_get_digest_build_request(libspdm_context_t *spdm_context,
                                                  const uint32_t *session_id,
                                                  size_t *request_size, void **request);
libspdm_return_t libspdm_get_digest_process_response(
    libspdm_context_t *spdm_context, const uint32_t *session_id, size_t spdm_response_size,
    void *response, uint8_t *slot_mask, void *total_digest_buffer);

/* The two halves of GET_CERTIFICATE for one portion of the certificate chain, and what
 * libspdm_try_get_large_certificate does after the last portion. */
libspdm_return_t libspdm_get_certificate_build_request(
    libspdm_context_t *spdm_context, libspdm_get_certificate_progress_t *progress,
    size_t *request_size, void **request);
libspdm_return_t libspdm_get_certificate_process_response(
    libspdm_context_t *spdm_context, const uint32_t *session_id, size_t spdm_response_size,
    spdm_certificate_large_response_t *spdm_response,
    libspdm_get_certificate_progress_t *progress);
libspdm_return_t libspdm_get_certificate_complete(
    libspdm_context_t *spdm_context, libspdm_get_certificate_progress_t *progress);
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/* The two halves of GET_MEASUREMENTS, as for the requests above. */
libspdm_return_t libspdm_get_measurement_build_request(
    libspdm_context_t *spdm_context, const uint32_t *session_id, uint8_t request_attribute,
    uint8_t measurement_operation, uint8_t slot_id_param, const void *requester_context,
    const void *requester_nonce_in, void *requester_nonce,
    libspdm_session_info_t **session_info_ptr, size_t *request_size, void **request);
libspdm_return_t libspdm_get_measurement_process_response(
    libspdm_context_t *spdm_context, const uint32_t *session_id,
    libspdm_session_info_t *session_info, size_t spdm_response_size,
    spdm_measurements_response_t *spdm_response, uint8_t request_attribute,
    uint8_t measurement_operation, uint8_t slot_id_param, uint8_t *content_changed,
    uint8_t *number_of_blocks, uint32_t *measurement_record_length, void *measurement_record,
    void *responder_nonce, void *opaque_data, size_t *opaque_data_size);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/* The two halves of RESPOND_IF_READY, as for the requests above. */
libspdm_return_t libspdm_respond_if_ready_build_request(libspdm_context_t *spdm_context,
                                                        size_t *request_size,
                                                        void **request);
libspdm_return_t libspdm_respond_if_ready_process_response(
    libspdm_context_t *spdm_context, size_t *response_size, void **response,
    uint8_t expected_response_code);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/* The parts of libspdm_handle_large_request: the two halves of CHUNK_SEND, as for the requests
 * above, and the end of a CHUNK_SEND transfer that failed. */
void libspdm_chunk_send_build_request(libspdm_context_t *spdm_context,
                                      size_t *request_size, void **request);
libspdm_return_t libspdm_chunk_send_process_response(libspdm_context_t *spdm_context,
                                                     size_t response_size, void *response,
                                                     bool *response_ready);
void libspdm_large_request_reset(libspdm_context_t *spdm_context);

/* What libspdm_receive_spdm_response does for a large SPDM message: it takes the response to a
 * large SPDM request, it tells if a response is ERROR(LargeResponse) that is received with
 * CHUNK_GET, and it validates the response that was received with CHUNK_GET. */
void libspdm_large_request_get_response(libspdm_context_t *spdm_context,
                                        size_t *response_size, void *response,
                                        size_t *response_capacity);
libspdm_return_t libspdm_check_error_large_response(
    const libspdm_context_t *spdm_context, size_t response_size,
    const spdm_message_header_t *spdm_response, bool *large_response);
libspdm_return_t libspdm_validate_large_response(
    size_t response_size, const spdm_message_header_t *spdm_response);

/* The parts of libspdm_handle_error_large_response: the start of a CHUNK_GET transfer, the two
 * halves of CHUNK_GET, as for the requests above, and what follows the last CHUNK_RESPONSE. */
libspdm_return_t libspdm_large_response_begin(
    libspdm_context_t *spdm_context, size_t *inout_response_size, void *inout_response,
    size_t response_capacity, bool response_from_chunk,
    libspdm_large_response_progress_t *progress);
libspdm_return_t libspdm_chunk_get_build_request(
    libspdm_context_t *spdm_context, const libspdm_large_response_progress_t *progress,
    size_t *request_size, void **request);
libspdm_return_t libspdm_chunk_get_process_response(
    libspdm_context_t *spdm_context, libspdm_large_response_progress_t *progress,
    size_t response_size, void *response);
libspdm_return_t libspdm_large_response_complete(
    const libspdm_large_response_progress_t *progress, size_t *inout_response_size,
    void *inout_response);
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

#if LIBSPDM_ENABLE_ASYNC_REQUESTER
/* Start an asynchronous operation. session_id is the secure session of the operation, or NULL.
 * On error no operation was started. */
libspdm_return_t libspdm_async_begin(libspdm_context_t *spdm_context, const uint32_t *session_id,
                                     libspdm_async_wait_t *wait);

/* Build and send the request with this request code. It becomes the current step of the
 * operation, with a new count of Busy retries. */
libspdm_return_t libspdm_async_start_step(libspdm_context_t *spdm_context, uint8_t step,
                                          libspdm_async_wait_t *wait);

/* End the operation with this status, which is returned. wait then says that no operation is
 * running. */
libspdm_return_t libspdm_async_end(libspdm_context_t *spdm_context, libspdm_return_t status,
                                   libspdm_async_wait_t *wait);
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

#endif /* SPDM_REQUESTER_LIB_INTERNAL_H */
