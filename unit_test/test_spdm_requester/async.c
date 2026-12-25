/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_ENABLE_ASYNC_REQUESTER

#define LIBSPDM_ASYNC_TEST_RTT 5000
/* The time that the Requester waits for the response to a request of VCA. */
#define LIBSPDM_ASYNC_TEST_RESPONSE_TIMEOUT (LIBSPDM_ASYNC_TEST_RTT + SPDM_ST1_VALUE_US)
#define LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT 2
#define LIBSPDM_ASYNC_TEST_RETRY_TIMES 3
#define LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME 700
#define LIBSPDM_ASYNC_TEST_BUSY_COUNT 2
#define LIBSPDM_ASYNC_TEST_RD_EXPONENT 3
#define LIBSPDM_ASYNC_TEST_RD_TM 2
#define LIBSPDM_ASYNC_TEST_TOKEN 0x5A
#define LIBSPDM_ASYNC_TEST_SESSION_ID 0xFFFFFFFF
#define LIBSPDM_ASYNC_TEST_CT_EXPONENT 12
/* The time that the Requester waits for the response to a request with cryptographic
 * processing. */
#define LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT \
    (LIBSPDM_ASYNC_TEST_RTT + ((uint64_t)1 << LIBSPDM_ASYNC_TEST_CT_EXPONENT))
/* The slots of the mock Responder that have a certificate chain. The digest of a slot is filled
 * with one value, which is this value for the first slot. */
#define LIBSPDM_ASYNC_TEST_SLOT_MASK 0x03
#define LIBSPDM_ASYNC_TEST_SLOT_COUNT 2
#define LIBSPDM_ASYNC_TEST_DIGEST_VALUE 0xD0
/* What a test fills a buffer with that libspdm must not write. */
#define LIBSPDM_ASYNC_TEST_NOT_WRITTEN 0xEE
/* GET_VERSION, GET_CAPABILITIES and NEGOTIATE_ALGORITHMS. */
#define LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT 3
#define LIBSPDM_ASYNC_TEST_LOG_SIZE 0x1000
/* More steps than an operation of these tests takes. An operation that does not end fails. */
#define LIBSPDM_ASYNC_TEST_MAX_STEP_COUNT 0x100
#define LIBSPDM_ASYNC_TEST_MESSAGE_SIZE (LIBSPDM_TEST_TRANSPORT_HEADER_SIZE + \
                                         LIBSPDM_MAX_SPDM_MSG_SIZE + \
                                         LIBSPDM_TEST_TRANSPORT_TAIL_SIZE)
/* The cases of GET_DIGESTS in a secure session are built. */
#define LIBSPDM_ASYNC_TEST_SESSION \
    ((LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && \
     ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)))
/* The largest portion of the certificate chain that the mock Responder returns in one
 * CERTIFICATE. Its certificate chain needs more than two GET_CERTIFICATE. */
#define LIBSPDM_ASYNC_TEST_PORTION_LENGTH 0x200
/* What libspdm_device_send_message_func of these tests returns for a request that it cannot
 * send. It is not LIBSPDM_STATUS_SEND_FAIL. */
#define LIBSPDM_ASYNC_TEST_SEND_STATUS LIBSPDM_STATUS_INVALID_STATE_PEER
/* A message type that the transport layer of the unit tests does not know. */
#define LIBSPDM_ASYNC_TEST_INVALID_MESSAGE_TYPE 0xFF
/* The handle of a large SPDM response of the mock Responder. */
#define LIBSPDM_ASYNC_TEST_CHUNK_HANDLE 0x33
/* The cases of GET_MEASUREMENTS are built. The Requester verifies the signature of MEASUREMENTS
 * with the certificate chain of the mock Responder. */
#define LIBSPDM_ASYNC_TEST_MEASUREMENT \
    ((LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT))
/* The measurement blocks of the mock Responder have the indexes 1 to this number. The value of
 * a measurement block is filled with one value, which is this value plus its index. */
#define LIBSPDM_ASYNC_TEST_BLOCK_COUNT 3
#define LIBSPDM_ASYNC_TEST_BLOCK_VALUE 0xB0
/* What the nonce of GET_MEASUREMENTS and the nonce of MEASUREMENTS are filled with. */
#define LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE 0x3C
#define LIBSPDM_ASYNC_TEST_RESPONDER_NONCE_VALUE 0x5C
/* What the requester context that the Integrator gives for GET_MEASUREMENTS is filled with. */
#define LIBSPDM_ASYNC_TEST_REQUESTER_CONTEXT_VALUE 0x7C
/* What a test puts into the measurement transcript before GET_MEASUREMENTS is sent, in place of
 * an earlier GET_MEASUREMENTS without a signature and its MEASUREMENTS: the size and the value
 * of each byte. */
#define LIBSPDM_ASYNC_TEST_EARLIER_SIZE 0x40
#define LIBSPDM_ASYNC_TEST_EARLIER_VALUE 0xE1
/* The size of the buffer for L1/L2 of the mock Responder. */
#define LIBSPDM_ASYNC_TEST_L1L2_SIZE 0x400

#pragma pack(1)
typedef struct {
    spdm_message_header_t header;
    uint8_t reserved;
    uint8_t version_number_entry_count;
    spdm_version_number_t version_number_entry[1];
} libspdm_async_test_version_response_t;
#pragma pack()

/* How the mock Responder and the mock transport behave. A test case sets it. */
typedef struct {
    /* How often send_message returns LIBSPDM_STATUS_SEND_PENDING for each message. */
    size_t send_pending_count;
    /* The asynchronous operation ends while its exchange with the Responder is not complete.
     * libspdm then requires a new connection, which the synchronous function does not. */
    bool restart;
    /* The request that is answered with Busy, or 0 for each request. */
    uint8_t busy_code;
    /* How often a request is answered with Busy before it is answered. */
    size_t busy_count;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* Each request but GET_VERSION is answered with ResponseNotReady once. */
    bool not_ready;
    /* RDTExponent and RDTM of ResponseNotReady, or 0 for LIBSPDM_ASYNC_TEST_RD_EXPONENT and
     * LIBSPDM_ASYNC_TEST_RD_TM. */
    uint8_t rd_exponent;
    uint8_t rd_tm;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    /* The first GET_CERTIFICATE for a portion after the first one is answered with Busy. */
    bool busy_portion;
    /* The request that send_message cannot send, or 0 for none. */
    uint8_t send_fail_code;
    /* The request whose response has LIBSPDM_ASYNC_TEST_INVALID_MESSAGE_TYPE in its transport
     * message, or 0 for none. */
    uint8_t invalid_message_type_code;
    /* The Integrator verifies the certificate chain with its own function, which does not
     * accept it. */
    bool verify_function;
    /* The length that the Requester asks for in one GET_CERTIFICATE, or 0 for its default. */
    uint32_t length;
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* If not 0, the Requester and the Responder support chunks, and this is the DataTransferSize
     * of the Requester. A CERTIFICATE that is larger is a large SPDM response. */
    uint32_t data_transfer_size;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ASYNC_TEST_MEASUREMENT
    /* The measurement transcript of the Requester and L1/L2 of the mock Responder are not empty
     * when GET_MEASUREMENTS is sent. */
    bool earlier_measurements;
    /* The signature of MEASUREMENTS is not the signature of the Responder. */
    bool wrong_signature;
    /* MEASUREMENTS says that it has one measurement block more than it has. */
    bool wrong_number_of_blocks;
    /* libspdm_device_receive_message_func cannot receive a response. */
    bool receive_fail;
    /* GET_MEASUREMENTS is answered with ERROR(DecryptError). */
    bool decrypt_error;
    /* The connection has SPDM 1.3, in which GET_MEASUREMENTS has a requester context. */
    bool version_13;
    /* GET_MEASUREMENTS is answered with a message that is not MEASUREMENTS and not ERROR. */
    bool other_response;
    /* The function that gets the measurements: 0 for libspdm_get_measurement_ex2, 1 for
     * libspdm_get_measurement, 2 for libspdm_get_measurement_ex. */
    uint8_t measurement_function;
    /* If not 0, the size of the buffer that the Integrator gives for the measurement record. */
    uint32_t record_length;
    #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */
} libspdm_async_test_setting_t;

/* What the mock Responder and the mock transport keep for one Requester context. */
typedef struct {
    /* The message that send_message has returned LIBSPDM_STATUS_SEND_PENDING for. */
    bool send_in_progress;
    size_t send_pending_left;
    size_t send_size;
    uint8_t send_copy[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];

    size_t send_call_count;
    size_t receive_call_count;

    /* The SPDM request that was sent last. */
    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];

    /* Each SPDM request that was sent: its size, then its bytes. */
    size_t request_count;
    size_t log_size;
    uint8_t log[LIBSPDM_ASYNC_TEST_LOG_SIZE];

    /* How often the request that was sent last was answered with Busy. */
    size_t busy_done;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* The request that was answered with ResponseNotReady last. */
    uint8_t not_ready_code;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    #if LIBSPDM_ASYNC_TEST_SESSION
    /* The request that was sent last was a secured message. */
    bool secured;
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */

    /* The sum of the times that the Requester waited for a response: the timeouts that
     * libspdm_device_receive_message_func got, or the times of LIBSPDM_ASYNC_WAIT_RESPONSE. */
    uint64_t response_time_us;

    /* What libspdm told the Integrator to wait for. */
    size_t wait_response_count;
    size_t wait_send_count;
    size_t wait_time_count;
    uint64_t wait_time_us;
    /* How many of these waits had a deadline for RESPOND_IF_READY. */
    size_t wait_send_deadline_count;
    size_t wait_time_deadline_count;

    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    /* The GET_CERTIFICATE that was sent last. RESPOND_IF_READY for it is answered with the
     * portion that it asks for. */
    spdm_get_certificate_request_t get_certificate_request;
    /* A GET_CERTIFICATE was answered with Busy for busy_portion. */
    bool busy_portion_done;
    /* How often libspdm called the function of the Integrator that verifies the certificate
     * chain. */
    size_t verify_call_count;
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

    #if LIBSPDM_ASYNC_TEST_MEASUREMENT
    /* The SPDM context of the Requester. The mock Responder signs MEASUREMENTS with it, as the
     * other tests of signed responses do. */
    libspdm_context_t *spdm_context;
    /* The GET_MEASUREMENTS that was sent last. RESPOND_IF_READY for it is answered with its
     * MEASUREMENTS. */
    spdm_get_measurements_request_t get_measurements_request;
    /* The requester context of the GET_MEASUREMENTS of SPDM 1.3 that was sent last. */
    uint8_t requester_context[SPDM_REQ_CONTEXT_SIZE];
    /* L1/L2 of the mock Responder: each GET_MEASUREMENTS and its MEASUREMENTS since the last
     * signature. */
    size_t l1l2_size;
    uint8_t l1l2[LIBSPDM_ASYNC_TEST_L1L2_SIZE];
    #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */
} libspdm_async_test_state_t;

/* What a synchronous function and its asynchronous operation are compared in. */
typedef struct {
    libspdm_return_t status;
    libspdm_connection_state_t connection_state;
    spdm_version_number_t version;
    libspdm_device_capability_t capability;
    libspdm_device_algorithm_t algorithm;
    size_t request_count;
    size_t log_size;
    uint8_t log[LIBSPDM_ASYNC_TEST_LOG_SIZE];
    uint64_t response_time_us;
    size_t message_a_size;
    uint8_t message_a[LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE];
    #if LIBSPDM_ENABLE_MSG_LOG
    size_t msg_log_size;
    uint8_t msg_log[LIBSPDM_ASYNC_TEST_LOG_SIZE];
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
    /* How often and how long the Requester waited before it sent a request again or sent
     * RESPOND_IF_READY. */
    size_t wait_time_count;
    uint64_t wait_time_us;
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    /* M1/M2 after GET_DIGESTS: its messages, or its hash. */
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    size_t message_b_size;
    uint8_t message_b[LIBSPDM_MAX_MESSAGE_B_BUFFER_SIZE];
    #else
    bool m1m2_hash_valid;
    uint8_t m1m2_hash[LIBSPDM_MAX_HASH_SIZE];
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    /* The Requester has the session of the tests. */
    bool session_found;
    #if LIBSPDM_ASYNC_TEST_SESSION
    /* The sequence numbers of the session, if the Requester has one. */
    uint64_t request_sequence_number;
    uint64_t response_sequence_number;
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
} libspdm_async_test_result_t;

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/* What libspdm_get_digest and libspdm_async_get_digest return. */
typedef struct {
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
} libspdm_async_test_digest_t;

/* What libspdm_get_certificate_ex and libspdm_async_get_certificate_ex return, and what they
 * leave in the SPDM context. */
typedef struct {
    size_t cert_chain_size;
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    const void *trust_anchor;
    size_t trust_anchor_size;
    /* The hash of the certificate chain that the Requester keeps for the slot. It is all zero
     * if the Requester keeps none. */
    uint8_t kept_hash[LIBSPDM_MAX_HASH_SIZE];
} libspdm_async_test_certificate_t;
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ASYNC_TEST_MEASUREMENT
/* What libspdm_get_measurement_ex2 and libspdm_async_get_measurement_ex2 return, and the
 * measurement transcript that they leave in the SPDM context. */
typedef struct {
    uint8_t content_changed;
    uint8_t number_of_blocks;
    uint32_t measurement_record_length;
    uint8_t measurement_record[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    uint8_t requester_nonce[SPDM_NONCE_SIZE];
    uint8_t responder_nonce[SPDM_NONCE_SIZE];
    size_t opaque_data_size;
    uint8_t opaque_data[SPDM_MAX_OPAQUE_DATA_SIZE];
    /* The measurement transcript: if it is empty, and its messages or its hash. */
    bool message_m_empty;
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    size_t message_m_size;
    uint8_t message_m[LIBSPDM_MAX_MESSAGE_M_BUFFER_SIZE];
    #else
    uint8_t l1l2_hash[LIBSPDM_MAX_HASH_SIZE];
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
} libspdm_async_test_measurement_t;
#endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */

/* How often libspdm_sleep was called. The error tests of the asynchronous Requester use it
 * too. */
size_t g_libspdm_async_test_sleep_count;
/* The sum of the times that libspdm_sleep was called with. */
uint64_t g_libspdm_async_test_sleep_time_us;

static libspdm_async_test_setting_t m_setting;
static libspdm_async_test_state_t m_state;
static libspdm_async_test_result_t m_synchronous_result;
static libspdm_async_test_result_t m_async_result;
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static libspdm_async_test_digest_t m_synchronous_digest;
static libspdm_async_test_digest_t m_async_digest;
static libspdm_async_test_certificate_t m_synchronous_certificate;
static libspdm_async_test_certificate_t m_async_certificate;
/* The buffers of an operation that a test case cancels, or that libspdm does not start. */
static libspdm_async_test_certificate_t m_other_certificate;
/* The certificate chain of the mock Responder, which is in slot 0. */
static void *m_cert_chain;
static size_t m_cert_chain_size;
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
#if LIBSPDM_ASYNC_TEST_MEASUREMENT
static libspdm_async_test_measurement_t m_synchronous_measurement;
static libspdm_async_test_measurement_t m_async_measurement;
/* The buffers of an operation that a test case cancels, or that libspdm does not start. */
static libspdm_async_test_measurement_t m_other_measurement;
/* The last L1/L2 that the mock Responder signed, and its signature. A signature can differ each
 * time it is made, and the synchronous function and the asynchronous operation are compared in
 * the messages that they get. */
static size_t m_signed_l1l2_size;
static uint8_t m_signed_l1l2[LIBSPDM_ASYNC_TEST_L1L2_SIZE];
static size_t m_signature_size;
static uint8_t m_signature[LIBSPDM_MAX_ASYM_SIG_SIZE];
/* The requester context and the nonce that the Integrator gives for GET_MEASUREMENTS. */
static uint8_t m_requester_context[SPDM_REQ_CONTEXT_SIZE];
static uint8_t m_requester_nonce_in[SPDM_NONCE_SIZE];
#endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */

/* The SPDM response, with room for the transport header before it. */
static uint8_t m_response_buffer[LIBSPDM_ASYNC_TEST_MESSAGE_SIZE];
#if LIBSPDM_ENABLE_MSG_LOG
static uint8_t m_msg_log_buffer[LIBSPDM_ASYNC_TEST_LOG_SIZE];
#endif /* LIBSPDM_ENABLE_MSG_LOG */
#if LIBSPDM_ASYNC_TEST_SESSION
/* The transport message of a response in the session, and the request that the mock Responder
 * decoded. */
static uint8_t m_secured_buffer[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];
static uint8_t m_decode_buffer[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];
#endif /* LIBSPDM_ASYNC_TEST_SESSION */

/**
 * libspdm_sleep of this test program. It is used instead of the one in the platform library. It
 * does not wait: it records the call, because an asynchronous operation must not call it.
 **/
void libspdm_sleep(uint64_t microseconds)
{
    g_libspdm_async_test_sleep_count++;
    g_libspdm_async_test_sleep_time_us += microseconds;
}

/**
 * Take the SPDM request that the Requester sent as the request of the mock Responder.
 **/
static void libspdm_async_test_take_request(const void *spdm_request, size_t spdm_request_size)
{
    uint32_t log_entry_size;

    assert_true(spdm_request_size >= sizeof(spdm_message_header_t));
    assert_true(spdm_request_size <= sizeof(m_state.request));
    libspdm_copy_mem(m_state.request, sizeof(m_state.request), spdm_request, spdm_request_size);

    log_entry_size = (uint32_t)spdm_request_size;
    assert_true(m_state.log_size + sizeof(log_entry_size) + spdm_request_size <=
                sizeof(m_state.log));
    libspdm_copy_mem(m_state.log + m_state.log_size, sizeof(m_state.log) - m_state.log_size,
                     &log_entry_size, sizeof(log_entry_size));
    m_state.log_size += sizeof(log_entry_size);
    libspdm_copy_mem(m_state.log + m_state.log_size, sizeof(m_state.log) - m_state.log_size,
                     spdm_request, spdm_request_size);
    m_state.log_size += spdm_request_size;
    m_state.request_count++;
}

#if LIBSPDM_ASYNC_TEST_SESSION
/**
 * The mock Responder encodes and decodes with the secured message context of the Requester, as the
 * other tests of secured messages do. The Requester has not yet counted the message that the mock
 * Responder handled, so the count is put back.
 **/
static void libspdm_async_test_restore_sequence_number(libspdm_context_t *spdm_context)
{
    libspdm_session_info_t *session_info;
    libspdm_secured_message_context_t *secured_message_context;

    session_info = libspdm_get_session_info_via_session_id(spdm_context,
                                                           LIBSPDM_ASYNC_TEST_SESSION_ID);
    assert_non_null(session_info);
    secured_message_context = session_info->secured_message_context;
    secured_message_context->application_secret.response_data_sequence_number--;
}

/**
 * Decode the secured message that the mock transport sent last, and take its SPDM request.
 **/
static void libspdm_async_test_take_secured_request(libspdm_context_t *spdm_context)
{
    libspdm_return_t status;
    uint32_t *session_id;
    bool is_app_message;
    void *message;
    size_t message_size;

    session_id = NULL;
    message = m_decode_buffer;
    message_size = sizeof(m_decode_buffer);
    status = libspdm_transport_test_decode_message(spdm_context, &session_id, &is_app_message,
                                                   false, m_state.send_size, m_state.send_copy,
                                                   &message_size, &message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_non_null(session_id);
    assert_false(is_app_message);
    libspdm_async_test_restore_sequence_number(spdm_context);
    m_state.secured = true;

    libspdm_async_test_take_request(message, message_size);
}
#endif /* LIBSPDM_ASYNC_TEST_SESSION */

/**
 * The mock transport. The mock Responder gets the message that it sends.
 * It can tell libspdm that it has not sent the message yet. libspdm must then give it the same
 * message again, and the mock Responder gets the message once.
 **/
static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    m_state.send_call_count++;

    assert_int_equal(timeout, LIBSPDM_ASYNC_TEST_RTT);
    assert_true(request_size > sizeof(libspdm_test_message_header_t));

    if (m_state.send_in_progress) {
        assert_int_equal(request_size, m_state.send_size);
        assert_memory_equal(request, m_state.send_copy, request_size);
    } else {
        assert_true(request_size <= sizeof(m_state.send_copy));
        m_state.send_in_progress = true;
        m_state.send_pending_left = m_setting.send_pending_count;
        m_state.send_size = request_size;
        libspdm_copy_mem(m_state.send_copy, sizeof(m_state.send_copy), request, request_size);
    }

    if (m_state.send_pending_left != 0) {
        m_state.send_pending_left--;
        return LIBSPDM_STATUS_SEND_PENDING;
    }

    m_state.send_in_progress = false;

    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    if ((m_setting.send_fail_code != 0) &&
        (((const spdm_message_header_t *)((const uint8_t *)request +
                                          sizeof(libspdm_test_message_header_t)))->
         request_response_code == m_setting.send_fail_code)) {
        return LIBSPDM_ASYNC_TEST_SEND_STATUS;
    }
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

    #if LIBSPDM_ASYNC_TEST_SESSION
    if (((const libspdm_test_message_header_t *)request)->message_type ==
        LIBSPDM_TEST_MESSAGE_TYPE_SECURED_TEST) {
        libspdm_async_test_take_secured_request(spdm_context);
        return LIBSPDM_STATUS_SUCCESS;
    }
    m_state.secured = false;
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */

    libspdm_async_test_take_request(
        (const uint8_t *)request + sizeof(libspdm_test_message_header_t),
        request_size - sizeof(libspdm_test_message_header_t));

    return LIBSPDM_STATUS_SUCCESS;
}

static size_t libspdm_async_test_build_error(uint8_t spdm_version, uint8_t error_code,
                                             void *response)
{
    spdm_error_response_t *spdm_response;

    spdm_response = response;
    libspdm_zero_mem(spdm_response, sizeof(spdm_error_response_t));
    spdm_response->header.spdm_version = spdm_version;
    spdm_response->header.request_response_code = SPDM_ERROR;
    spdm_response->header.param1 = error_code;

    return sizeof(spdm_error_response_t);
}

static size_t libspdm_async_test_build_version(void *response)
{
    libspdm_async_test_version_response_t *spdm_response;

    spdm_response = response;
    libspdm_zero_mem(spdm_response, sizeof(libspdm_async_test_version_response_t));
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_response->header.request_response_code = SPDM_VERSION;
    spdm_response->version_number_entry_count = 1;
    spdm_response->version_number_entry[0] = SPDM_MESSAGE_VERSION_12 <<
                                             SPDM_VERSION_NUMBER_SHIFT_BIT;

    return sizeof(libspdm_async_test_version_response_t);
}

static size_t libspdm_async_test_build_capabilities(void *response)
{
    spdm_capabilities_response_t *spdm_response;

    spdm_response = response;
    libspdm_zero_mem(spdm_response, sizeof(spdm_capabilities_response_t));
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_CAPABILITIES;
    spdm_response->flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP |
                           SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP |
                           SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_response->data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_response->max_spdm_msg_size = LIBSPDM_DATA_TRANSFER_SIZE;

    return sizeof(spdm_capabilities_response_t);
}

static size_t libspdm_async_test_build_algorithms(void *response)
{
    spdm_algorithms_response_t *spdm_response;

    spdm_response = response;
    libspdm_zero_mem(spdm_response, sizeof(spdm_algorithms_response_t));
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_ALGORITHMS;
    spdm_response->length = sizeof(spdm_algorithms_response_t);
    spdm_response->measurement_specification_sel = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_response->measurement_hash_algo = g_libspdm_use_measurement_hash_algo;
    spdm_response->base_asym_sel = g_libspdm_use_asym_algo;
    spdm_response->base_hash_sel = g_libspdm_use_hash_algo;

    return sizeof(spdm_algorithms_response_t);
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static size_t libspdm_async_test_build_digests(void *response)
{
    spdm_digest_response_t *spdm_response;
    size_t hash_size;
    size_t index;

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);

    spdm_response = response;
    libspdm_zero_mem(spdm_response, sizeof(spdm_digest_response_t));
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_DIGESTS;
    spdm_response->header.param2 = LIBSPDM_ASYNC_TEST_SLOT_MASK;
    for (index = 0; index < LIBSPDM_ASYNC_TEST_SLOT_COUNT; index++) {
        libspdm_set_mem((uint8_t *)(spdm_response + 1) + index * hash_size, hash_size,
                        (uint8_t)(LIBSPDM_ASYNC_TEST_DIGEST_VALUE + index));
    }

    return sizeof(spdm_digest_response_t) + LIBSPDM_ASYNC_TEST_SLOT_COUNT * hash_size;
}

/**
 * Build CERTIFICATE for the portion of the certificate chain that the GET_CERTIFICATE asks for
 * which the Requester sent last.
 **/
static size_t libspdm_async_test_build_certificate(void *response)
{
    const spdm_get_certificate_request_t *spdm_request;
    spdm_certificate_response_t *spdm_response;
    size_t portion_length;
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    spdm_error_response_large_response_t *large_response;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    spdm_request = &m_state.get_certificate_request;
    assert_int_equal(spdm_request->header.param1, 0);
    assert_true(spdm_request->offset < m_cert_chain_size);

    portion_length = LIBSPDM_MIN((size_t)spdm_request->length,
                                 m_cert_chain_size - spdm_request->offset);
    portion_length = LIBSPDM_MIN(portion_length, LIBSPDM_ASYNC_TEST_PORTION_LENGTH);

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if ((m_setting.data_transfer_size != 0) &&
        (sizeof(spdm_certificate_response_t) + portion_length > m_setting.data_transfer_size)) {
        /* The Responder keeps CERTIFICATE for CHUNK_GET. */
        large_response = response;
        libspdm_async_test_build_error(spdm_request->header.spdm_version,
                                       SPDM_ERROR_CODE_LARGE_RESPONSE, response);
        large_response->extend_error_data.handle = LIBSPDM_ASYNC_TEST_CHUNK_HANDLE;
        return sizeof(spdm_error_response_large_response_t);
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    spdm_response = response;
    libspdm_zero_mem(spdm_response, sizeof(spdm_certificate_response_t));
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->portion_length = (uint16_t)portion_length;
    spdm_response->remainder_length =
        (uint16_t)(m_cert_chain_size - spdm_request->offset - portion_length);
    libspdm_copy_mem(spdm_response + 1,
                     LIBSPDM_MAX_SPDM_MSG_SIZE - sizeof(spdm_certificate_response_t),
                     (const uint8_t *)m_cert_chain + spdm_request->offset, portion_length);

    return sizeof(spdm_certificate_response_t) + portion_length;
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ASYNC_TEST_MEASUREMENT
/**
 * Add a message to L1/L2 of the mock Responder.
 **/
static void libspdm_async_test_append_l1l2(const void *message, size_t message_size)
{
    assert_true(m_state.l1l2_size + message_size <= sizeof(m_state.l1l2));
    libspdm_copy_mem(m_state.l1l2 + m_state.l1l2_size, sizeof(m_state.l1l2) - m_state.l1l2_size,
                     message, message_size);
    m_state.l1l2_size += message_size;
}

/**
 * Build MEASUREMENTS for the GET_MEASUREMENTS that the Requester sent last: the measurement
 * block that it asks for, or all measurement blocks. If it asks for a signature, MEASUREMENTS
 * is signed over L1/L2, with the key of the certificate chain of the mock Responder.
 * If the Requester and the Responder support chunks, a MEASUREMENTS that is larger than the
 * DataTransferSize of the Requester is a large SPDM response.
 * In SPDM 1.3 GET_MEASUREMENTS has a requester context after it, which MEASUREMENTS returns.
 **/
static size_t libspdm_async_test_build_measurements(void *response)
{
    const spdm_get_measurements_request_t *spdm_request;
    spdm_measurements_response_t *spdm_response;
    spdm_measurement_block_dmtf_t *measurement_block;
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    spdm_error_response_large_response_t *large_response;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    bool signature_requested;
    size_t spdm_request_size;
    size_t hash_size;
    size_t signature_size;
    uint8_t first_index;
    uint8_t block_count;
    uint8_t index;
    uint8_t *ptr;

    spdm_request = &m_state.get_measurements_request;
    assert_int_equal(spdm_request->header.spdm_version,
                     libspdm_get_connection_version(m_state.spdm_context));
    hash_size = libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo);

    /* The size of the request without the bytes that the transport added to align it. */
    signature_requested = (spdm_request->header.param1 &
                           SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) != 0;
    if (signature_requested) {
        spdm_request_size = sizeof(spdm_get_measurements_request_t);
        signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    } else {
        spdm_request_size = sizeof(spdm_message_header_t);
        signature_size = 0;
    }

    if (spdm_request->header.param2 ==
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS) {
        first_index = 1;
        block_count = LIBSPDM_ASYNC_TEST_BLOCK_COUNT;
    } else {
        first_index = spdm_request->header.param2;
        block_count = 1;
    }
    assert_true((first_index != 0) && (first_index <= LIBSPDM_ASYNC_TEST_BLOCK_COUNT));

    if (m_setting.decrypt_error) {
        return libspdm_async_test_build_error(spdm_request->header.spdm_version,
                                              SPDM_ERROR_CODE_DECRYPT_ERROR, response);
    }

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if ((m_setting.data_transfer_size != 0) &&
        (sizeof(spdm_measurements_response_t) +
         block_count * (sizeof(spdm_measurement_block_dmtf_t) + hash_size) +
         SPDM_NONCE_SIZE + sizeof(uint16_t) + signature_size > m_setting.data_transfer_size)) {
        /* The Responder keeps MEASUREMENTS for CHUNK_GET. */
        large_response = response;
        libspdm_async_test_build_error(spdm_request->header.spdm_version,
                                       SPDM_ERROR_CODE_LARGE_RESPONSE, response);
        large_response->extend_error_data.handle = LIBSPDM_ASYNC_TEST_CHUNK_HANDLE;
        return sizeof(spdm_error_response_large_response_t);
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    spdm_response = response;
    libspdm_zero_mem(spdm_response, sizeof(spdm_measurements_response_t));
    spdm_response->header.spdm_version = spdm_request->header.spdm_version;
    spdm_response->header.request_response_code = SPDM_MEASUREMENTS;
    if (signature_requested) {
        /* The slot of the signature, and that no measurement has changed. */
        spdm_response->header.param2 = spdm_request->slot_id_param |
                                       SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED;
    }
    spdm_response->number_of_blocks = block_count;
    if (m_setting.wrong_number_of_blocks) {
        spdm_response->number_of_blocks++;
    }
    libspdm_write_uint24(spdm_response->measurement_record_length,
                         (uint32_t)(block_count *
                                    (sizeof(spdm_measurement_block_dmtf_t) + hash_size)));

    ptr = (void *)(spdm_response + 1);
    for (index = first_index; index < first_index + block_count; index++) {
        measurement_block = (void *)ptr;
        measurement_block->measurement_block_common_header.index = index;
        measurement_block->measurement_block_common_header.measurement_specification =
            SPDM_MEASUREMENT_SPECIFICATION_DMTF;
        measurement_block->measurement_block_common_header.measurement_size =
            (uint16_t)(sizeof(spdm_measurement_block_dmtf_header_t) + hash_size);
        measurement_block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type =
            SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM;
        measurement_block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size =
            (uint16_t)hash_size;
        ptr += sizeof(spdm_measurement_block_dmtf_t);
        libspdm_set_mem(ptr, hash_size, (uint8_t)(LIBSPDM_ASYNC_TEST_BLOCK_VALUE + index));
        ptr += hash_size;
    }
    libspdm_set_mem(ptr, SPDM_NONCE_SIZE, LIBSPDM_ASYNC_TEST_RESPONDER_NONCE_VALUE);
    ptr += SPDM_NONCE_SIZE;
    /* No opaque data. */
    libspdm_write_uint16(ptr, 0);
    ptr += sizeof(uint16_t);

    libspdm_async_test_append_l1l2(spdm_request, spdm_request_size);
    if (spdm_request->header.spdm_version >= SPDM_MESSAGE_VERSION_13) {
        libspdm_async_test_append_l1l2(m_state.requester_context,
                                       sizeof(m_state.requester_context));
        libspdm_copy_mem(ptr, sizeof(m_state.requester_context),
                         m_state.requester_context, sizeof(m_state.requester_context));
        ptr += sizeof(m_state.requester_context);
    }
    libspdm_async_test_append_l1l2(spdm_response, (size_t)(ptr - (uint8_t *)spdm_response));

    if (signature_requested) {
        if ((m_state.l1l2_size != m_signed_l1l2_size) ||
            !libspdm_consttime_is_mem_equal(m_state.l1l2, m_signed_l1l2, m_state.l1l2_size)) {
            m_signature_size = signature_size;
            assert_true(m_signature_size <= sizeof(m_signature));
            assert_true(libspdm_responder_data_sign(
                            m_state.spdm_context,
                            m_state.spdm_context->connection_info.version,
                            0, SPDM_MEASUREMENTS,
                            g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo,
                            g_libspdm_use_hash_algo, false, m_state.l1l2, m_state.l1l2_size,
                            m_signature, &m_signature_size));
            m_signed_l1l2_size = m_state.l1l2_size;
            libspdm_copy_mem(m_signed_l1l2, sizeof(m_signed_l1l2),
                             m_state.l1l2, m_state.l1l2_size);
        }
        libspdm_copy_mem(ptr, m_signature_size, m_signature, m_signature_size);
        if (m_setting.wrong_signature) {
            ptr[0] ^= 0xFF;
        }
        ptr += m_signature_size;
        /* L1/L2 starts again after a signature. */
        m_state.l1l2_size = 0;
    }

    return (size_t)(ptr - (uint8_t *)spdm_response);
}
#endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * RDTExponent and RDTM that the mock Responder puts in ResponseNotReady.
 **/
static uint8_t libspdm_async_test_rd_exponent(void)
{
    return (m_setting.rd_exponent != 0) ? m_setting.rd_exponent : LIBSPDM_ASYNC_TEST_RD_EXPONENT;
}

static uint8_t libspdm_async_test_rd_tm(void)
{
    return (m_setting.rd_tm != 0) ? m_setting.rd_tm : LIBSPDM_ASYNC_TEST_RD_TM;
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

/**
 * WTMax for the ResponseNotReady of the mock Responder: (RDT * RDTM) - RTT, or 0 if that is not
 * positive.
 **/
static uint64_t libspdm_async_test_deadline(void)
{
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    uint64_t wt_max;

    wt_max = ((uint64_t)1 << libspdm_async_test_rd_exponent()) * libspdm_async_test_rd_tm();
    if (wt_max > LIBSPDM_ASYNC_TEST_RTT) {
        return wt_max - LIBSPDM_ASYNC_TEST_RTT;
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    return 0;
}

/**
 * The mock Responder. It builds the SPDM response to the request that the Requester sent last.
 **/
static size_t libspdm_async_test_build_response(void *response)
{
    const spdm_message_header_t *spdm_request;
    uint8_t request_code;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    spdm_error_response_data_response_not_ready_t *not_ready_response;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    spdm_request = (const void *)m_state.request;
    request_code = spdm_request->request_response_code;

    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    if (request_code == SPDM_GET_CERTIFICATE) {
        libspdm_copy_mem(&m_state.get_certificate_request,
                         sizeof(m_state.get_certificate_request),
                         m_state.request, sizeof(spdm_get_certificate_request_t));
        if (m_setting.busy_portion && !m_state.busy_portion_done &&
            (m_state.get_certificate_request.offset != 0)) {
            m_state.busy_portion_done = true;
            return libspdm_async_test_build_error(spdm_request->spdm_version,
                                                  SPDM_ERROR_CODE_BUSY, response);
        }
    }
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ASYNC_TEST_MEASUREMENT
    if (request_code == SPDM_GET_MEASUREMENTS) {
        libspdm_copy_mem(&m_state.get_measurements_request,
                         sizeof(m_state.get_measurements_request),
                         m_state.request, sizeof(spdm_get_measurements_request_t));
        if (spdm_request->spdm_version >= SPDM_MESSAGE_VERSION_13) {
            /* The requester context follows the nonce and the slot of the signature, or the
             * header. */
            libspdm_copy_mem(
                m_state.requester_context, sizeof(m_state.requester_context),
                m_state.request +
                (((spdm_request->param1 &
                   SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) != 0) ?
                 sizeof(spdm_get_measurements_request_t) : sizeof(spdm_message_header_t)),
                SPDM_REQ_CONTEXT_SIZE);
        }
    }
    #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */

    if ((m_state.busy_done < m_setting.busy_count) &&
        ((m_setting.busy_code == 0) || (m_setting.busy_code == request_code))) {
        m_state.busy_done++;
        #if LIBSPDM_ASYNC_TEST_MEASUREMENT
        /* A Requester that gets Busy starts its measurement transcript again, so L1/L2 starts
         * again too. */
        m_state.l1l2_size = 0;
        #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */
        return libspdm_async_test_build_error(spdm_request->spdm_version, SPDM_ERROR_CODE_BUSY,
                                              response);
    }
    m_state.busy_done = 0;

    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    if (request_code == SPDM_RESPOND_IF_READY) {
        /* It is answered with the response to the request that was answered with
         * ResponseNotReady. */
        assert_int_equal(spdm_request->param1, m_state.not_ready_code);
        assert_int_equal(spdm_request->param2, LIBSPDM_ASYNC_TEST_TOKEN);
        request_code = m_state.not_ready_code;
    } else if (m_setting.not_ready && (request_code != SPDM_GET_VERSION) &&
               (request_code != m_state.not_ready_code)) {
        m_state.not_ready_code = request_code;
        not_ready_response = response;
        libspdm_async_test_build_error(spdm_request->spdm_version,
                                       SPDM_ERROR_CODE_RESPONSE_NOT_READY, response);
        not_ready_response->extend_error_data.rd_exponent = libspdm_async_test_rd_exponent();
        not_ready_response->extend_error_data.request_code = request_code;
        not_ready_response->extend_error_data.token = LIBSPDM_ASYNC_TEST_TOKEN;
        not_ready_response->extend_error_data.rd_tm = libspdm_async_test_rd_tm();
        return sizeof(spdm_error_response_data_response_not_ready_t);
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    switch (request_code) {
    case SPDM_GET_VERSION:
        return libspdm_async_test_build_version(response);
    case SPDM_GET_CAPABILITIES:
        return libspdm_async_test_build_capabilities(response);
    case SPDM_NEGOTIATE_ALGORITHMS:
        return libspdm_async_test_build_algorithms(response);
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    case SPDM_GET_DIGESTS:
        #if LIBSPDM_ASYNC_TEST_MEASUREMENT
        /* A request other than GET_MEASUREMENTS starts L1/L2 again. */
        m_state.l1l2_size = 0;
        #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */
        return libspdm_async_test_build_digests(response);
    case SPDM_GET_CERTIFICATE:
        return libspdm_async_test_build_certificate(response);
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ASYNC_TEST_MEASUREMENT
    case SPDM_GET_MEASUREMENTS:
        return libspdm_async_test_build_measurements(response);
    #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */
    default:
        assert_true(false);
        return 0;
    }
}

/**
 * Get the transport message that the mock Responder answers with.
 **/
static void libspdm_async_test_get_message(libspdm_context_t *spdm_context,
                                           size_t *message_size, void **message)
{
    libspdm_return_t status;
    uint8_t *spdm_response;
    size_t spdm_response_size;
    #if LIBSPDM_ASYNC_TEST_SESSION
    uint32_t session_id;
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */

    spdm_response = m_response_buffer + LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    spdm_response_size = libspdm_async_test_build_response(spdm_response);

    #if LIBSPDM_ASYNC_TEST_MEASUREMENT
    if (m_setting.other_response &&
        (((const spdm_message_header_t *)m_state.request)->request_response_code ==
         SPDM_GET_MEASUREMENTS)) {
        ((spdm_message_header_t *)spdm_response)->request_response_code = SPDM_DIGESTS;
    }
    #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */

    #if LIBSPDM_ASYNC_TEST_SESSION
    if (m_state.secured) {
        session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;
        *message = m_secured_buffer;
        *message_size = sizeof(m_secured_buffer);
        status = libspdm_transport_test_encode_message(spdm_context, &session_id, false, false,
                                                       spdm_response_size, spdm_response,
                                                       message_size, message);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        libspdm_async_test_restore_sequence_number(spdm_context);
        return;
    }
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */

    *message = NULL;
    *message_size = sizeof(m_response_buffer) - LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    status = libspdm_transport_test_encode_message(spdm_context, NULL, false, false,
                                                   spdm_response_size, spdm_response,
                                                   message_size, message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    if ((m_setting.invalid_message_type_code != 0) &&
        (((const spdm_message_header_t *)m_state.request)->request_response_code ==
         m_setting.invalid_message_type_code)) {
        ((libspdm_test_message_header_t *)*message)->message_type =
            LIBSPDM_ASYNC_TEST_INVALID_MESSAGE_TYPE;
    }
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
}

/**
 * The receive function of the synchronous functions. An asynchronous operation must not call it.
 **/
static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    void *message;
    size_t message_size;

    m_state.receive_call_count++;
    m_state.response_time_us += timeout;

    #if LIBSPDM_ASYNC_TEST_MEASUREMENT
    if (m_setting.receive_fail) {
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }
    #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */

    libspdm_async_test_get_message(spdm_context, &message_size, &message);
    assert_true(message_size <= *response_size);
    libspdm_copy_mem(*response, *response_size, message, message_size);
    *response_size = message_size;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Give libspdm the message that the mock Responder answers with.
 *
 * The message is in a block of exactly its size, so that a build with a memory checker finds a
 * read or a write outside the message. libspdm must not change the message.
 **/
static libspdm_return_t libspdm_async_test_process_message(libspdm_context_t *spdm_context,
                                                           libspdm_async_wait_t *wait)
{
    libspdm_return_t status;
    void *message;
    size_t message_size;
    uint8_t *integrator_message;

    libspdm_async_test_get_message(spdm_context, &message_size, &message);

    integrator_message = malloc(message_size);
    assert_non_null(integrator_message);
    libspdm_copy_mem(integrator_message, message_size, message, message_size);

    status = libspdm_async_process_message(spdm_context, message_size, integrator_message, wait);
    assert_memory_equal(integrator_message, message, message_size);

    free(integrator_message);

    return status;
}

/**
 * Do once what libspdm told the Integrator to wait for.
 **/
static libspdm_return_t libspdm_async_test_step(libspdm_context_t *spdm_context,
                                                libspdm_async_wait_t *wait)
{
    switch (wait->kind) {
    case LIBSPDM_ASYNC_WAIT_RESPONSE:
        m_state.wait_response_count++;
        m_state.response_time_us += wait->time_us;
        assert_false(wait->deadline_valid);
        assert_int_equal(wait->deadline_us, 0);
        return libspdm_async_test_process_message(spdm_context, wait);
    case LIBSPDM_ASYNC_WAIT_SEND:
        /* The time is the same in each wait for the message: it is the time for the whole send,
         * and the Integrator keeps one deadline. */
        m_state.wait_send_count++;
        assert_int_equal(wait->time_us, LIBSPDM_ASYNC_TEST_RTT);
        /* The deadline is valid only while the message is RESPOND_IF_READY. It is the same in
         * each wait for the message, and the same as in the wait before it was sent. */
        if (wait->deadline_valid) {
            m_state.wait_send_deadline_count++;
            assert_int_equal(wait->deadline_us, libspdm_async_test_deadline());
        } else {
            assert_int_equal(wait->deadline_us, 0);
        }
        return libspdm_async_continue(spdm_context, wait);
    case LIBSPDM_ASYNC_WAIT_TIME:
        m_state.wait_time_count++;
        m_state.wait_time_us += wait->time_us;
        /* The deadline is valid after ResponseNotReady, not after Busy. */
        if (wait->deadline_valid) {
            m_state.wait_time_deadline_count++;
            assert_int_equal(wait->deadline_us, libspdm_async_test_deadline());
        } else {
            assert_int_equal(wait->deadline_us, 0);
        }
        return libspdm_async_continue(spdm_context, wait);
    default:
        assert_true(false);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }
}

/**
 * Do what an Integrator does until the operation ends.
 *
 * @param  status  What the function that started the operation returned.
 **/
static libspdm_return_t libspdm_async_test_run(libspdm_context_t *spdm_context,
                                               libspdm_return_t status,
                                               libspdm_async_wait_t *wait)
{
    size_t step_count;

    step_count = 0;
    while (!LIBSPDM_STATUS_IS_ERROR(status) && (wait->kind != LIBSPDM_ASYNC_WAIT_NONE)) {
        assert_true(step_count < LIBSPDM_ASYNC_TEST_MAX_STEP_COUNT);
        step_count++;
        status = libspdm_async_test_step(spdm_context, wait);
    }

    assert_int_equal(wait->kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait->time_us, 0);
    assert_false(wait->deadline_valid);
    assert_int_equal(wait->deadline_us, 0);
    assert_false(spdm_context->async_context.running);
    assert_false(spdm_context->async_context.send_pending);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);

    return status;
}

/**
 * Start with a new Requester context and a new mock Responder.
 **/
static libspdm_context_t *libspdm_async_test_new_context(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    assert_int_equal(libspdm_unit_test_reset_context(state), 0);
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    libspdm_zero_mem(&m_state, sizeof(m_state));
    g_libspdm_async_test_sleep_count = 0;
    g_libspdm_async_test_sleep_time_us = 0;

    spdm_context->retry_times = LIBSPDM_ASYNC_TEST_RETRY_TIMES;
    spdm_context->retry_delay_time = LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME;
    spdm_context->local_context.capability.rtt = LIBSPDM_ASYNC_TEST_RTT;
    /* A request with cryptographic processing, sent before this connection, leaves it set. A
     * request of VCA has the timeout of a request without cryptographic processing. */
    spdm_context->crypto_request = true;
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
                                                   SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->local_context.algorithm.measurement_spec = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

    #if LIBSPDM_ENABLE_MSG_LOG
    libspdm_init_msg_log(spdm_context, m_msg_log_buffer, sizeof(m_msg_log_buffer));
    libspdm_set_msg_log_mode(spdm_context, LIBSPDM_MSG_LOG_MODE_ENABLE);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    return spdm_context;
}

/**
 * Record what the Requester and the mock Responder have when an operation ended.
 **/
static void libspdm_async_test_get_result(libspdm_context_t *spdm_context, libspdm_return_t status,
                                          libspdm_async_test_result_t *result)
{
    #if (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    void *hash_context;
    #endif /* (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT) */
    #if LIBSPDM_ASYNC_TEST_SESSION
    libspdm_session_info_t *session_info;
    libspdm_secured_message_context_t *secured_message_context;
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */

    libspdm_zero_mem(result, sizeof(libspdm_async_test_result_t));

    result->status = status;
    result->connection_state = spdm_context->connection_info.connection_state;
    result->version = spdm_context->connection_info.version;
    libspdm_copy_mem(&result->capability, sizeof(result->capability),
                     &spdm_context->connection_info.capability,
                     sizeof(spdm_context->connection_info.capability));
    libspdm_copy_mem(&result->algorithm, sizeof(result->algorithm),
                     &spdm_context->connection_info.algorithm,
                     sizeof(spdm_context->connection_info.algorithm));
    result->request_count = m_state.request_count;
    result->log_size = m_state.log_size;
    libspdm_copy_mem(result->log, sizeof(result->log), m_state.log, m_state.log_size);
    result->response_time_us = m_state.response_time_us;
    result->message_a_size = libspdm_get_managed_buffer_size(&spdm_context->transcript.message_a);
    libspdm_copy_mem(result->message_a, sizeof(result->message_a),
                     libspdm_get_managed_buffer(&spdm_context->transcript.message_a),
                     result->message_a_size);
    #if LIBSPDM_ENABLE_MSG_LOG
    result->msg_log_size = libspdm_get_msg_log_size(spdm_context);
    libspdm_copy_mem(result->msg_log, sizeof(result->msg_log),
                     m_msg_log_buffer, result->msg_log_size);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
    /* A synchronous function waits in libspdm_sleep. An asynchronous operation tells the
     * Integrator to wait. */
    result->wait_time_count = g_libspdm_async_test_sleep_count + m_state.wait_time_count;
    result->wait_time_us = g_libspdm_async_test_sleep_time_us + m_state.wait_time_us;
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    result->message_b_size = libspdm_get_managed_buffer_size(&spdm_context->transcript.message_b);
    libspdm_copy_mem(result->message_b, sizeof(result->message_b),
                     libspdm_get_managed_buffer(&spdm_context->transcript.message_b),
                     result->message_b_size);
    #else
    /* libspdm keeps a hash context for M1/M2. The hash is taken from a copy of it. */
    if (spdm_context->transcript.digest_context_m1m2 != NULL) {
        hash_context = libspdm_hash_new(spdm_context->connection_info.algorithm.base_hash_algo);
        assert_non_null(hash_context);
        assert_true(libspdm_hash_duplicate(spdm_context->connection_info.algorithm.base_hash_algo,
                                           spdm_context->transcript.digest_context_m1m2,
                                           hash_context));
        assert_true(libspdm_hash_final(spdm_context->connection_info.algorithm.base_hash_algo,
                                       hash_context, result->m1m2_hash));
        libspdm_hash_free(spdm_context->connection_info.algorithm.base_hash_algo, hash_context);
        result->m1m2_hash_valid = true;
    }
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ASYNC_TEST_SESSION
    session_info = libspdm_get_session_info_via_session_id(spdm_context,
                                                           LIBSPDM_ASYNC_TEST_SESSION_ID);
    if (session_info != NULL) {
        result->session_found = true;
        secured_message_context = session_info->secured_message_context;
        result->request_sequence_number =
            secured_message_context->application_secret.request_data_sequence_number;
        result->response_sequence_number =
            secured_message_context->application_secret.response_data_sequence_number;
    }
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
}

/**
 * The asynchronous operation must leave what the synchronous function leaves: the same requests
 * were sent, and the Requester has the same status, connection, transcript and message log.
 * The Integrator was told to wait as long for the responses as the synchronous function told
 * libspdm_device_receive_message_func.
 * The Integrator waited as often and as long as the synchronous function did in libspdm_sleep.
 * In a session the sequence numbers are the same.
 **/
static void libspdm_async_test_assert_same_result(void)
{
    assert_int_equal(m_async_result.status, m_synchronous_result.status);
    if (m_setting.restart) {
        /* The Responder can still hold state for the operation: the connection has to start
         * again with GET_VERSION, and the sessions are freed. */
        assert_int_equal(m_async_result.connection_state, LIBSPDM_CONNECTION_STATE_NOT_STARTED);
        assert_int_not_equal(m_synchronous_result.connection_state,
                             LIBSPDM_CONNECTION_STATE_NOT_STARTED);
        assert_false(m_async_result.session_found);
    } else {
        assert_int_equal(m_async_result.connection_state,
                         m_synchronous_result.connection_state);
        assert_int_equal(m_async_result.session_found, m_synchronous_result.session_found);
    }
    assert_int_equal(m_async_result.version, m_synchronous_result.version);
    assert_memory_equal(&m_async_result.capability, &m_synchronous_result.capability,
                        sizeof(m_synchronous_result.capability));
    assert_memory_equal(&m_async_result.algorithm, &m_synchronous_result.algorithm,
                        sizeof(m_synchronous_result.algorithm));
    assert_int_equal(m_async_result.request_count, m_synchronous_result.request_count);
    assert_int_equal(m_async_result.log_size, m_synchronous_result.log_size);
    assert_memory_equal(m_async_result.log, m_synchronous_result.log,
                        m_synchronous_result.log_size);
    assert_int_equal(m_async_result.response_time_us, m_synchronous_result.response_time_us);
    assert_int_equal(m_async_result.message_a_size, m_synchronous_result.message_a_size);
    assert_memory_equal(m_async_result.message_a, m_synchronous_result.message_a,
                        m_synchronous_result.message_a_size);
    #if LIBSPDM_ENABLE_MSG_LOG
    assert_int_equal(m_async_result.msg_log_size, m_synchronous_result.msg_log_size);
    assert_memory_equal(m_async_result.msg_log, m_synchronous_result.msg_log,
                        m_synchronous_result.msg_log_size);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
    assert_int_equal(m_async_result.wait_time_count, m_synchronous_result.wait_time_count);
    assert_int_equal(m_async_result.wait_time_us, m_synchronous_result.wait_time_us);
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(m_async_result.message_b_size, m_synchronous_result.message_b_size);
    assert_memory_equal(m_async_result.message_b, m_synchronous_result.message_b,
                        m_synchronous_result.message_b_size);
    #else
    assert_int_equal(m_async_result.m1m2_hash_valid, m_synchronous_result.m1m2_hash_valid);
    assert_memory_equal(m_async_result.m1m2_hash, m_synchronous_result.m1m2_hash,
                        sizeof(m_synchronous_result.m1m2_hash));
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ASYNC_TEST_SESSION
    if (!m_setting.restart) {
        assert_int_equal(m_async_result.request_sequence_number,
                         m_synchronous_result.request_sequence_number);
        assert_int_equal(m_async_result.response_sequence_number,
                         m_synchronous_result.response_sequence_number);
    }
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * The asynchronous operation ended while its exchange with the Responder was not complete.
 * libspdm requires a new connection, and has freed the sessions. This sets the connection state
 * that the new connection would give, without the messages of that connection. Tests 3 and 19
 * make the new connection with its messages.
 **/
static void libspdm_async_test_reconnect(libspdm_context_t *spdm_context,
                                         libspdm_connection_state_t connection_state)
{
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context,
                                                        LIBSPDM_ASYNC_TEST_SESSION_ID));
    spdm_context->connection_info.connection_state = connection_state;
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

/**
 * Run VCA with the synchronous function or with the asynchronous operation.
 **/
static void libspdm_async_test_init_connection(void **state, bool is_async, bool get_version_only,
                                               libspdm_async_test_result_t *result)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    spdm_context = libspdm_async_test_new_context(state);

    if (is_async) {
        status = libspdm_async_init_connection(spdm_context, get_version_only, &wait);
        status = libspdm_async_test_run(spdm_context, status, &wait);
        assert_int_equal(m_state.receive_call_count, 0);
        assert_int_equal(g_libspdm_async_test_sleep_count, 0);
    } else {
        status = libspdm_init_connection(spdm_context, get_version_only);
    }

    libspdm_async_test_get_result(spdm_context, status, result);
}

/**
 * Test 1: VCA with libspdm_async_init_connection.
 * Expected behavior: the operation sends GET_VERSION, GET_CAPABILITIES and NEGOTIATE_ALGORITHMS,
 * waits for one response after each, and ends with LIBSPDM_STATUS_SUCCESS. libspdm does not call
 * libspdm_device_receive_message_func or libspdm_sleep. The result is the same as with
 * libspdm_init_connection.
 **/
static void req_async_case1(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_init_connection(state, false, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state, LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_synchronous_result.version,
                     SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
    assert_int_equal(m_synchronous_result.algorithm.base_hash_algo, g_libspdm_use_hash_algo);
    assert_int_equal(m_synchronous_result.request_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_synchronous_result.response_time_us,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * LIBSPDM_ASYNC_TEST_RESPONSE_TIMEOUT);

    libspdm_async_test_init_connection(state, true, false, &m_async_result);
    assert_int_equal(m_state.wait_response_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    libspdm_async_test_assert_same_result();
}

/**
 * Test 2: libspdm_async_init_connection with get_version_only set.
 * Expected behavior: the operation ends after VERSION, as libspdm_init_connection does.
 **/
static void req_async_case2(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_init_connection(state, false, true, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_VERSION);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_test_init_connection(state, true, true, &m_async_result);
    assert_int_equal(m_state.wait_response_count, 1);
    libspdm_async_test_assert_same_result();
}

/**
 * Test 3: the Integrator stops waiting for a response and cancels the operation.
 * Expected behavior: libspdm_async_cancel ends the operation. Its request is outstanding, so the
 * connection state is that before GET_VERSION. A message that arrives for the operation later is
 * not accepted. A new connection then runs to its end.
 **/
static void req_async_case3(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_test_new_context(state);

    status = libspdm_async_init_connection(spdm_context, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RESPONSE_TIMEOUT);
    status = libspdm_async_test_step(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RESPONSE_TIMEOUT);
    /* GET_VERSION and GET_CAPABILITIES were sent. */
    assert_int_equal(m_state.request_count, 2);

    /* CAPABILITIES does not arrive in time. */
    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);

    /* CAPABILITIES arrives late. */
    status = libspdm_async_test_process_message(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    /* GET_CAPABILITIES is outstanding: the connection has to start again with GET_VERSION. */
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    status = libspdm_async_init_connection(spdm_context, false, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_state.request_count, 2 + LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_state.receive_call_count, 0);
}

/**
 * Test 4: the transport does not send a message at once. libspdm_device_send_message_func returns
 * LIBSPDM_STATUS_SEND_PENDING twice for each message of VCA.
 * Expected behavior: the operation tells the Integrator to wait for the send, with the same time
 * each time. libspdm_async_continue gives the transport the same message again: a request is
 * built and recorded once. The requests and the result are the same as with
 * libspdm_init_connection and a transport that sends at once.
 **/
static void req_async_case4(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_init_connection(state, false, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);

    m_setting.send_pending_count = LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT;
    libspdm_async_test_init_connection(state, true, false, &m_async_result);
    assert_int_equal(m_state.wait_response_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_state.wait_send_count,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT *
                     (LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1));
    libspdm_async_test_assert_same_result();
}

/**
 * Test 5: the transport has not sent a message when the time for the send is over, and the
 * Integrator cancels the operation.
 * Expected behavior: while the send is pending libspdm keeps the sender buffer.
 * libspdm_async_cancel ends the operation and releases the sender buffer. A notification that
 * arrives for the canceled send later is not accepted. A new operation then runs to its end.
 **/
static void req_async_case5(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.send_pending_count = LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT;
    spdm_context = libspdm_async_test_new_context(state);

    status = libspdm_async_init_connection(spdm_context, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_SEND);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RTT);
    assert_non_null(spdm_context->sender_buffer);

    status = libspdm_async_continue(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_SEND);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RTT);
    assert_non_null(spdm_context->sender_buffer);
    assert_int_equal(m_state.send_call_count, 2);
    assert_int_equal(m_state.request_count, 0);

    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_null(spdm_context->sender_buffer);
    /* The transport of the Integrator drops the message. */
    m_state.send_in_progress = false;

    status = libspdm_async_continue(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(m_state.send_call_count, 2);

    m_setting.send_pending_count = 0;
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_state.request_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_state.receive_call_count, 0);
}

/**
 * Test 6: the Integrator resets the SPDM context, and later deinitializes it, while a send is
 * pending.
 * Expected behavior: libspdm_reset_context and libspdm_deinit_context end the operation and
 * release the sender buffer. After libspdm_reset_context a notification for the send is not
 * accepted, and a new operation runs to its end.
 **/
static void req_async_case6(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.send_pending_count = LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT;
    spdm_context = libspdm_async_test_new_context(state);

    status = libspdm_async_init_connection(spdm_context, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_SEND);
    assert_non_null(spdm_context->sender_buffer);

    libspdm_reset_context(spdm_context);
    assert_false(spdm_context->async_context.running);
    assert_false(spdm_context->async_context.send_pending);
    assert_null(spdm_context->sender_buffer);
    /* The transport of the Integrator drops the message. */
    m_state.send_in_progress = false;

    status = libspdm_async_continue(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(m_state.send_call_count, 1);

    m_setting.send_pending_count = 0;
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_state.request_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);

    m_setting.send_pending_count = LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT;
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_SEND);
    assert_non_null(spdm_context->sender_buffer);

    /* The next test starts with a new SPDM context. */
    libspdm_deinit_context(spdm_context);
    assert_false(spdm_context->async_context.running);
    assert_false(spdm_context->async_context.send_pending);
    assert_null(spdm_context->sender_buffer);
    assert_int_equal(m_state.receive_call_count, 0);
}

/**
 * Test 7: the Responder answers each request of VCA with Busy twice. The Requester has more
 * retries than that for each request.
 * Expected behavior: after Busy the operation tells the Integrator to wait for the retry delay
 * time, and libspdm_async_continue sends the same request again. The requests and the result are
 * the same as with libspdm_init_connection.
 **/
static void req_async_case7(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_count = LIBSPDM_ASYNC_TEST_BUSY_COUNT;

    libspdm_async_test_init_connection(state, false, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state, LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_synchronous_result.request_count,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * (LIBSPDM_ASYNC_TEST_BUSY_COUNT + 1));

    libspdm_async_test_init_connection(state, true, false, &m_async_result);
    assert_int_equal(m_state.wait_response_count,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * (LIBSPDM_ASYNC_TEST_BUSY_COUNT + 1));
    assert_int_equal(m_state.wait_time_count,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * LIBSPDM_ASYNC_TEST_BUSY_COUNT);
    assert_int_equal(m_state.wait_time_us,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * LIBSPDM_ASYNC_TEST_BUSY_COUNT *
                     LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);
    libspdm_async_test_assert_same_result();
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Run VCA with the synchronous function and with the asynchronous operation, and compare them.
 * The Responder answers GET_CAPABILITIES and NEGOTIATE_ALGORITHMS with ResponseNotReady, and then
 * RESPOND_IF_READY with CAPABILITIES and with ALGORITHMS.
 *
 * @param  send_pending_count  How often the transport does not send a message of the
 *                             asynchronous operation at once.
 **/
static void libspdm_async_test_compare_not_ready(void **state, size_t send_pending_count,
                                                 uint8_t rd_exponent, uint8_t rd_tm)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.not_ready = true;
    m_setting.rd_exponent = rd_exponent;
    m_setting.rd_tm = rd_tm;

    libspdm_async_test_init_connection(state, false, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state, LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    /* The requests of VCA, and RESPOND_IF_READY twice. */
    assert_int_equal(m_synchronous_result.request_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT + 2);

    m_setting.send_pending_count = send_pending_count;
    libspdm_async_test_init_connection(state, true, false, &m_async_result);
    assert_int_equal(m_state.wait_response_count, LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT + 2);
    assert_int_equal(m_state.wait_time_count, 2);
    assert_int_equal(m_state.wait_time_us, 2 * ((uint64_t)1 << libspdm_async_test_rd_exponent()));
    assert_int_equal(m_state.wait_send_count,
                     (LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT + 2) * send_pending_count);
    /* Both waits after ResponseNotReady have the deadline, and each wait for the send of
     * RESPOND_IF_READY, and no other wait. */
    assert_int_equal(m_state.wait_time_deadline_count, 2);
    assert_int_equal(m_state.wait_send_deadline_count, 2 * send_pending_count);
    libspdm_async_test_assert_same_result();
}

/**
 * Test 8: the Responder answers GET_CAPABILITIES with ResponseNotReady, and then
 * RESPOND_IF_READY with CAPABILITIES. It does the same for NEGOTIATE_ALGORITHMS.
 * Expected behavior: after ResponseNotReady the operation tells the Integrator to wait for the
 * time that the Responder asked for, and libspdm_async_continue sends RESPOND_IF_READY. Its
 * response is processed as the response to the request. libspdm does not call
 * libspdm_device_receive_message_func or libspdm_sleep. The requests and the result are the same
 * as with libspdm_init_connection.
 **/
static void req_async_case8(void **state)
{
    /* RDT is 8 and WTMax is 16 - RTT, which is not positive: the deadline is 0. */
    libspdm_async_test_compare_not_ready(state, 0, 0, 0);
    assert_int_equal(libspdm_async_test_deadline(), 0);
}

/**
 * Test 9: as test 8, and the transport does not send a message at once.
 * libspdm_device_send_message_func returns LIBSPDM_STATUS_SEND_PENDING twice for each message,
 * also for RESPOND_IF_READY.
 * Expected behavior: as test 8, and the operation tells the Integrator to wait for each send.
 **/
static void req_async_case9(void **state)
{
    libspdm_async_test_compare_not_ready(state, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT, 0, 0);
}

/**
 * Test 78: as test 9, and the Responder gives a time window that can be met: RDT is 8192 and
 * WTMax is 4 * 8192 - RTT.
 * Expected behavior: the wait after ResponseNotReady has the time RDT and the deadline WTMax.
 * Each wait for the send of RESPOND_IF_READY has the same deadline. No other wait has one.
 **/
static void req_async_case78(void **state)
{
    libspdm_async_test_compare_not_ready(state, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT, 13, 4);
    assert_int_equal(libspdm_async_test_deadline(), 4 * 8192 - LIBSPDM_ASYNC_TEST_RTT);
}

/**
 * Test 79: as test 8, and the deadline is before the time: RDT is 4096 and WTMax is
 * 2 * 4096 - RTT, which is 3192.
 * Expected behavior: the deadline is reported as it is, also when it is less than the time. The
 * operation goes on when the Integrator calls libspdm_async_continue.
 **/
static void req_async_case79(void **state)
{
    libspdm_async_test_compare_not_ready(state, 0, 12, 2);
    assert_int_equal(libspdm_async_test_deadline(), 3192);
}

/**
 * Test 10: the Responder answers GET_CAPABILITIES with ResponseNotReady, then RESPOND_IF_READY
 * with Busy, and then GET_CAPABILITIES with CAPABILITIES. It does the same for
 * NEGOTIATE_ALGORITHMS.
 * Expected behavior: after Busy to RESPOND_IF_READY the operation tells the Integrator to wait
 * for the retry delay time, and libspdm_async_continue sends the request again, not
 * RESPOND_IF_READY. The requests and the result are the same as with libspdm_init_connection.
 **/
static void req_async_case10(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.not_ready = true;
    m_setting.busy_code = SPDM_RESPOND_IF_READY;
    m_setting.busy_count = 1;

    libspdm_async_test_init_connection(state, false, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state, LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    /* GET_VERSION, and for each of the two other requests: the request, RESPOND_IF_READY and
     * the request again. */
    assert_int_equal(m_synchronous_result.request_count, 1 + 2 * 3);

    libspdm_async_test_init_connection(state, true, false, &m_async_result);
    assert_int_equal(m_state.wait_response_count, 1 + 2 * 3);
    assert_int_equal(m_state.wait_time_count, 2 * 2);
    assert_int_equal(m_state.wait_time_us,
                     2 * (((uint64_t)1 << LIBSPDM_ASYNC_TEST_RD_EXPONENT) +
                          LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME));
    libspdm_async_test_assert_same_result();
}

/**
 * Test 84: the Responder answers GET_CAPABILITIES with ResponseNotReady. The Integrator cancels
 * the operation in the wait after ResponseNotReady, or after RESPOND_IF_READY is sent and the
 * time for its response is over, or in the wait after the Responder answered RESPOND_IF_READY
 * with Busy.
 * Expected behavior: in each case the Responder can still keep the response, so libspdm
 * requires a new connection. libspdm_async_init_connection then runs to its end.
 **/
static void req_async_case84(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    size_t index;

    for (index = 0; index < 3; index++) {
        libspdm_zero_mem(&m_setting, sizeof(m_setting));
        m_setting.not_ready = true;

        spdm_context = libspdm_async_test_new_context(state);
        status = libspdm_async_init_connection(spdm_context, false, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        /* VERSION. */
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
        /* GET_CAPABILITIES is answered with ResponseNotReady. */
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
        assert_true(wait.deadline_valid);
        assert_int_equal(spdm_context->connection_info.connection_state,
                         LIBSPDM_CONNECTION_STATE_AFTER_VERSION);

        if (index == 1) {
            /* RESPOND_IF_READY is sent, and is not answered. */
            status = libspdm_async_test_step(spdm_context, &wait);
            assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
            assert_false(wait.deadline_valid);
            assert_int_equal(((const spdm_message_header_t *)m_state.request)->
                             request_response_code, SPDM_RESPOND_IF_READY);
        }
        if (index == 2) {
            /* RESPOND_IF_READY is sent, and is answered with Busy. The operation waits to send
             * GET_CAPABILITIES again. */
            m_setting.busy_code = SPDM_RESPOND_IF_READY;
            m_setting.busy_count = 1;
            status = libspdm_async_test_step(spdm_context, &wait);
            assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
            status = libspdm_async_test_step(spdm_context, &wait);
            assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
            assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);
            assert_false(wait.deadline_valid);
            m_setting.busy_count = 0;
        }

        status = libspdm_async_cancel(spdm_context);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_false(spdm_context->async_context.running);
        assert_int_equal(spdm_context->connection_info.connection_state,
                         LIBSPDM_CONNECTION_STATE_NOT_STARTED);

        m_setting.not_ready = false;
        status = libspdm_async_init_connection(spdm_context, false, &wait);
        status = libspdm_async_test_run(spdm_context, status, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(spdm_context->connection_info.connection_state,
                         LIBSPDM_CONNECTION_STATE_NEGOTIATED);
        assert_int_equal(m_state.receive_call_count, 0);
    }
}

/**
 * Test 89: the Responder answers GET_CAPABILITIES with ResponseNotReady, RESPOND_IF_READY with
 * Busy, and GET_CAPABILITIES, which is sent again, with Busy. Then the Integrator cancels the
 * operation in the wait before the next retry, or the Responder answers Busy until no retry is
 * left.
 * Expected behavior: Busy to the request that is sent again does not show that the Responder has
 * dropped the response that it keeps since ResponseNotReady, so in each case libspdm requires a
 * new connection. libspdm_async_init_connection then runs to its end.
 **/
static void req_async_case89(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    size_t index;

    for (index = 0; index < 2; index++) {
        libspdm_zero_mem(&m_setting, sizeof(m_setting));
        m_setting.not_ready = true;

        spdm_context = libspdm_async_test_new_context(state);
        status = libspdm_async_init_connection(spdm_context, false, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        /* VERSION. */
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
        /* GET_CAPABILITIES is answered with ResponseNotReady. */
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
        assert_true(wait.deadline_valid);

        /* RESPOND_IF_READY is sent, and is answered with Busy. */
        m_setting.busy_code = SPDM_RESPOND_IF_READY;
        m_setting.busy_count = 1;
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
        assert_false(wait.deadline_valid);

        /* GET_CAPABILITIES is sent again, and is answered with Busy each time. */
        m_setting.busy_code = SPDM_GET_CAPABILITIES;
        m_setting.busy_count = LIBSPDM_ASYNC_TEST_RETRY_TIMES + 1;
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
        assert_int_equal(((const spdm_message_header_t *)m_state.request)->
                         request_response_code, SPDM_GET_CAPABILITIES);
        status = libspdm_async_test_step(spdm_context, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
        assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);
        assert_false(wait.deadline_valid);

        if (index == 0) {
            status = libspdm_async_cancel(spdm_context);
            assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        } else {
            status = libspdm_async_test_run(spdm_context, status, &wait);
            assert_int_equal(status, LIBSPDM_STATUS_BUSY_PEER);
        }
        assert_false(spdm_context->async_context.running);
        assert_int_equal(spdm_context->connection_info.connection_state,
                         LIBSPDM_CONNECTION_STATE_NOT_STARTED);

        m_setting.not_ready = false;
        m_setting.busy_count = 0;
        status = libspdm_async_init_connection(spdm_context, false, &wait);
        status = libspdm_async_test_run(spdm_context, status, &wait);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(spdm_context->connection_info.connection_state,
                         LIBSPDM_CONNECTION_STATE_NEGOTIATED);
        assert_int_equal(m_state.receive_call_count, 0);
    }
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

/**
 * Test 11: the Integrator cancels the operation while it waits to send a request again after
 * Busy.
 * Expected behavior: libspdm_async_cancel ends the operation. When the time of the Integrator is
 * over later, libspdm_async_continue is not accepted and nothing is sent. A new operation then
 * runs to its end.
 **/
static void req_async_case11(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_count = LIBSPDM_ASYNC_TEST_BUSY_COUNT;
    spdm_context = libspdm_async_test_new_context(state);

    status = libspdm_async_init_connection(spdm_context, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    /* GET_VERSION is answered with Busy. */
    status = libspdm_async_test_step(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);

    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);

    status = libspdm_async_continue(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(m_state.send_call_count, 1);

    m_setting.busy_count = 0;
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_state.request_count, 1 + LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_state.receive_call_count, 0);
}

/**
 * Test 12: as test 7, and the transport does not send a message at once.
 * Expected behavior: as test 7. A request that was answered with Busy is built and sent again,
 * and the operation tells the Integrator to wait for that send too.
 **/
static void req_async_case12(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_count = LIBSPDM_ASYNC_TEST_BUSY_COUNT;

    libspdm_async_test_init_connection(state, false, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.request_count,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * (LIBSPDM_ASYNC_TEST_BUSY_COUNT + 1));

    m_setting.send_pending_count = LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT;
    libspdm_async_test_init_connection(state, true, false, &m_async_result);
    assert_int_equal(m_state.wait_send_count,
                     m_async_result.request_count * LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.wait_time_count,
                     LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT * LIBSPDM_ASYNC_TEST_BUSY_COUNT);
    libspdm_async_test_assert_same_result();
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Put the Requester where it is after VCA with a Responder that has certificates.
 **/
static void libspdm_async_test_set_negotiated(libspdm_context_t *spdm_context)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.ct_exponent = LIBSPDM_ASYNC_TEST_CT_EXPONENT;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    /* VCA leaves it clear. GET_DIGESTS has the timeout of a request with cryptographic
     * processing. */
    spdm_context->crypto_request = false;
}

#if LIBSPDM_ASYNC_TEST_SESSION
/**
 * Give the Requester an established session with the mock Responder.
 **/
static void libspdm_async_test_set_session(libspdm_context_t *spdm_context)
{
    libspdm_session_info_t *session_info;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, LIBSPDM_ASYNC_TEST_SESSION_ID,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
}
#endif /* LIBSPDM_ASYNC_TEST_SESSION */

/**
 * Get the digests with the synchronous function or with the asynchronous operation.
 *
 * @param  session_id  If not NULL, GET_DIGESTS is sent in this session, which is established
 *                     here.
 **/
static void libspdm_async_test_get_digest(void **state, bool is_async, const uint32_t *session_id,
                                          libspdm_async_test_digest_t *digest,
                                          libspdm_async_test_result_t *result)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    spdm_context = libspdm_async_test_new_context(state);
    libspdm_async_test_set_negotiated(spdm_context);
    #if LIBSPDM_ASYNC_TEST_SESSION
    if (session_id != NULL) {
        libspdm_async_test_set_session(spdm_context);
    }
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */

    libspdm_zero_mem(digest, sizeof(libspdm_async_test_digest_t));

    if (is_async) {
        status = libspdm_async_get_digest(spdm_context, session_id, &digest->slot_mask,
                                          digest->total_digest_buffer, &wait);
        status = libspdm_async_test_run(spdm_context, status, &wait);
        assert_int_equal(m_state.receive_call_count, 0);
        assert_int_equal(g_libspdm_async_test_sleep_count, 0);
    } else {
        status = libspdm_get_digest(spdm_context, session_id, &digest->slot_mask,
                                    digest->total_digest_buffer);
    }

    #if LIBSPDM_ASYNC_TEST_SESSION
    assert_int_equal(m_state.secured, session_id != NULL);
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
    libspdm_async_test_get_result(spdm_context, status, result);
}

/**
 * Get the digests both ways, and compare.
 *
 * @param  send_pending_count  How often the transport of the asynchronous operation does not
 *                             send a message at once.
 **/
static void libspdm_async_test_compare_digest(void **state, const uint32_t *session_id,
                                              size_t send_pending_count)
{
    size_t hash_size;

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);

    libspdm_async_test_get_digest(state, false, session_id, &m_synchronous_digest,
                                  &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_DIGESTS);
    /* The digests of the mock Responder, and nothing after them. */
    assert_int_equal(m_synchronous_digest.slot_mask, LIBSPDM_ASYNC_TEST_SLOT_MASK);
    assert_int_equal(m_synchronous_digest.total_digest_buffer[0],
                     LIBSPDM_ASYNC_TEST_DIGEST_VALUE);
    assert_int_equal(
        m_synchronous_digest.total_digest_buffer[LIBSPDM_ASYNC_TEST_SLOT_COUNT * hash_size - 1],
        LIBSPDM_ASYNC_TEST_DIGEST_VALUE + LIBSPDM_ASYNC_TEST_SLOT_COUNT - 1);
    assert_int_equal(
        m_synchronous_digest.total_digest_buffer[LIBSPDM_ASYNC_TEST_SLOT_COUNT * hash_size], 0);

    m_setting.send_pending_count = send_pending_count;
    libspdm_async_test_get_digest(state, true, session_id, &m_async_digest, &m_async_result);
    assert_int_equal(m_state.wait_send_count, m_state.request_count * send_pending_count);
    libspdm_async_test_assert_same_result();
    assert_memory_equal(&m_async_digest, &m_synchronous_digest, sizeof(m_synchronous_digest));
}

/**
 * Test 13: libspdm_async_get_digest outside a session.
 * Expected behavior: the operation sends GET_DIGESTS, waits for DIGESTS as long as a request with
 * cryptographic processing waits, and returns the slot mask and the digests of the Responder.
 * libspdm does not call libspdm_device_receive_message_func or libspdm_sleep. The request and
 * the result are the same as with libspdm_get_digest.
 **/
static void req_async_case13(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_digest(state, NULL, 0);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_int_equal(m_synchronous_result.response_time_us,
                     LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
}

/**
 * Test 14: as test 13, and the transport does not send a message at once.
 * Expected behavior: as test 13, and the operation tells the Integrator to wait for the send.
 **/
static void req_async_case14(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_digest(state, NULL, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1);
}

/**
 * Test 15: the Responder answers GET_DIGESTS with Busy twice, and then with DIGESTS.
 * Expected behavior: after Busy the operation tells the Integrator to wait for the retry delay
 * time, and libspdm_async_continue sends GET_DIGESTS again. The requests and the result are the
 * same as with libspdm_get_digest.
 **/
static void req_async_case15(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_count = LIBSPDM_ASYNC_TEST_BUSY_COUNT;

    libspdm_async_test_compare_digest(state, NULL, 0);
    assert_int_equal(m_synchronous_result.request_count, LIBSPDM_ASYNC_TEST_BUSY_COUNT + 1);
    assert_int_equal(m_state.wait_time_count, LIBSPDM_ASYNC_TEST_BUSY_COUNT);
    assert_int_equal(m_state.wait_time_us,
                     LIBSPDM_ASYNC_TEST_BUSY_COUNT * LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 16: the Responder answers GET_DIGESTS with ResponseNotReady, and then RESPOND_IF_READY
 * with DIGESTS.
 * Expected behavior: after ResponseNotReady the operation tells the Integrator to wait for the
 * time that the Responder asked for, and libspdm_async_continue sends RESPOND_IF_READY. The
 * operation waits for each of the two responses as long as a request with cryptographic
 * processing waits. The requests and the result are the same as with libspdm_get_digest.
 **/
static void req_async_case16(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.not_ready = true;

    libspdm_async_test_compare_digest(state, NULL, 0);
    /* GET_DIGESTS and RESPOND_IF_READY. */
    assert_int_equal(m_synchronous_result.request_count, 2);
    assert_int_equal(m_synchronous_result.response_time_us,
                     2 * LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_int_equal(m_state.wait_time_count, 1);
    assert_int_equal(m_state.wait_time_us, (uint64_t)1 << LIBSPDM_ASYNC_TEST_RD_EXPONENT);
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

#if LIBSPDM_ASYNC_TEST_SESSION
/**
 * Test 17: libspdm_async_get_digest in a session.
 * Expected behavior: GET_DIGESTS and DIGESTS are secured messages of the session. The request and
 * the result are the same as with libspdm_get_digest, and so are the sequence numbers of the
 * session.
 **/
static void req_async_case17(void **state)
{
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    libspdm_async_test_compare_digest(state, &session_id, 0);
    assert_int_equal(m_synchronous_result.request_count, 1);
    /* One secured request and one secured response. */
    assert_int_equal(m_async_result.request_sequence_number, 1);
    assert_int_equal(m_async_result.response_sequence_number, 1);
}

/**
 * Test 18: as test 17, and the transport does not send a message at once.
 * Expected behavior: as test 17. The secured request is encoded once: libspdm_async_continue
 * gives the transport the same message again, and the sequence number of the requests counts one
 * message.
 **/
static void req_async_case18(void **state)
{
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    libspdm_async_test_compare_digest(state, &session_id, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1);
    assert_int_equal(m_async_result.request_sequence_number, 1);
    assert_int_equal(m_async_result.response_sequence_number, 1);
}
#endif /* LIBSPDM_ASYNC_TEST_SESSION */

/**
 * Test 19: the Integrator cancels libspdm_async_get_digest while it waits for DIGESTS.
 * Expected behavior: libspdm_async_cancel ends the operation. DIGESTS, which arrives later, is not
 * accepted, and the slot mask and the digest buffer of the canceled operation are not written.
 * GET_DIGESTS is outstanding, so libspdm refuses a request until the connection has started
 * again. After a new connection a new operation writes its own slot mask and digest buffer only.
 **/
static void req_async_case19(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    libspdm_async_test_digest_t canceled_digest;
    libspdm_async_test_digest_t not_written;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_test_new_context(state);
    libspdm_async_test_set_negotiated(spdm_context);
    libspdm_set_mem(&canceled_digest, sizeof(canceled_digest), LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    libspdm_set_mem(&not_written, sizeof(not_written), LIBSPDM_ASYNC_TEST_NOT_WRITTEN);

    status = libspdm_async_get_digest(spdm_context, NULL, &canceled_digest.slot_mask,
                                      canceled_digest.total_digest_buffer, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_int_equal(m_state.request_count, 1);

    /* DIGESTS does not arrive in time. */
    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* DIGESTS arrives late. */
    status = libspdm_async_test_process_message(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_memory_equal(&canceled_digest, &not_written, sizeof(not_written));

    /* GET_DIGESTS is outstanding. A request is refused until the connection has started again,
     * by an asynchronous start function and by a synchronous function. */
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    status = libspdm_async_get_digest(spdm_context, NULL, &canceled_digest.slot_mask,
                                      canceled_digest.total_digest_buffer, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_false(spdm_context->async_context.running);
    status = libspdm_get_digest(spdm_context, NULL, &canceled_digest.slot_mask,
                                canceled_digest.total_digest_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_memory_equal(&canceled_digest, &not_written, sizeof(not_written));
    assert_int_equal(m_state.request_count, 1);

    /* The new connection. */
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_state.request_count, 1 + LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);

    libspdm_zero_mem(&m_async_digest, sizeof(m_async_digest));
    status = libspdm_async_get_digest(spdm_context, NULL, &m_async_digest.slot_mask,
                                      m_async_digest.total_digest_buffer, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_async_digest.slot_mask, LIBSPDM_ASYNC_TEST_SLOT_MASK);
    assert_int_equal(m_async_digest.total_digest_buffer[0], LIBSPDM_ASYNC_TEST_DIGEST_VALUE);
    assert_memory_equal(&canceled_digest, &not_written, sizeof(not_written));
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_DIGESTS);
    assert_int_equal(m_state.request_count, 2 + LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_state.receive_call_count, 0);
}

#if LIBSPDM_ASYNC_TEST_SESSION
/**
 * Test 86: the Integrator cancels libspdm_async_get_digest in a session while it waits for
 * DIGESTS, and makes the new connection that libspdm requires. It then uses the session ID of
 * the session that the cancel freed.
 * Expected behavior: libspdm_async_cancel frees the session. After the new connection
 * libspdm_async_get_digest and libspdm_get_digest return LIBSPDM_STATUS_INVALID_STATE_LOCAL for
 * that session ID. Nothing is sent and no operation is running.
 **/
static void req_async_case86(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;
    spdm_context = libspdm_async_test_new_context(state);
    libspdm_async_test_set_negotiated(spdm_context);
    libspdm_async_test_set_session(spdm_context);
    assert_non_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));

    libspdm_zero_mem(&m_async_digest, sizeof(m_async_digest));
    status = libspdm_async_get_digest(spdm_context, &session_id, &m_async_digest.slot_mask,
                                      m_async_digest.total_digest_buffer, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(m_state.request_count, 1);

    /* DIGESTS does not arrive in time. */
    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));

    /* The new connection. */
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_state.request_count, 1 + LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));

    status = libspdm_async_get_digest(spdm_context, &session_id, &m_async_digest.slot_mask,
                                      m_async_digest.total_digest_buffer, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_false(spdm_context->async_context.running);
    status = libspdm_get_digest(spdm_context, &session_id, &m_async_digest.slot_mask,
                                m_async_digest.total_digest_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(m_async_digest.slot_mask, 0);
    assert_int_equal(m_state.request_count, 1 + LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT);
    assert_int_equal(m_state.receive_call_count, 0);
}
#endif /* LIBSPDM_ASYNC_TEST_SESSION */

/**
 * Read the certificate chain of the mock Responder, and make its root certificate the trust
 * anchor of the Requester.
 **/
static void libspdm_async_test_set_cert_chain(libspdm_context_t *spdm_context)
{
    const uint8_t *root_cert;
    size_t root_cert_size;
    size_t hash_size;

    if (m_cert_chain == NULL) {
        assert_true(libspdm_read_responder_public_certificate_chain(
                        g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
                        &m_cert_chain, &m_cert_chain_size, NULL, NULL));
    }
    /* The mock Responder returns it in more than two portions. */
    assert_true(m_cert_chain_size > 2 * LIBSPDM_ASYNC_TEST_PORTION_LENGTH);

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    assert_true(libspdm_x509_get_cert_from_cert_chain(
                    (uint8_t *)m_cert_chain + sizeof(spdm_cert_chain_t) + hash_size,
                    m_cert_chain_size - sizeof(spdm_cert_chain_t) - hash_size, 0,
                    &root_cert, &root_cert_size));
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
}

static void libspdm_async_test_free_cert_chain(void)
{
    free(m_cert_chain);
    m_cert_chain = NULL;
    m_cert_chain_size = 0;
}

/**
 * The number of GET_CERTIFICATE that the certificate chain of the mock Responder needs.
 **/
static size_t libspdm_async_test_get_portion_count(void)
{
    return (m_cert_chain_size + LIBSPDM_ASYNC_TEST_PORTION_LENGTH - 1) /
           LIBSPDM_ASYNC_TEST_PORTION_LENGTH;
}

/**
 * Get a GET_CERTIFICATE from the requests that the mock Responder recorded.
 *
 * @param  log    Each request that was sent: its size, then its bytes.
 * @param  index  The number of the request, from 0. It and each request before it is a
 *                GET_CERTIFICATE.
 **/
static const spdm_get_certificate_request_t *libspdm_async_test_get_certificate_request(
    const uint8_t *log, size_t index)
{
    return (const void *)(log + index * (sizeof(uint32_t) +
                                         sizeof(spdm_get_certificate_request_t)) +
                          sizeof(uint32_t));
}

/**
 * Get the hash of the certificate chain that the Requester keeps for slot 0. It is all zero if
 * the Requester keeps none.
 **/
static void libspdm_async_test_get_kept_hash(libspdm_context_t *spdm_context, uint8_t *hash)
{
    libspdm_zero_mem(hash, LIBSPDM_MAX_HASH_SIZE);
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    if (spdm_context->connection_info.peer_used_cert_chain[0].buffer_size != 0) {
        assert_true(libspdm_hash_all(
                        g_libspdm_use_hash_algo,
                        spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                        spdm_context->connection_info.peer_used_cert_chain[0].buffer_size,
                        hash));
    }
    #else
    libspdm_copy_mem(hash, LIBSPDM_MAX_HASH_SIZE,
                     spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash,
                     spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size);
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
}

/**
 * The function of the Integrator that verifies the certificate chain. libspdm calls it when it
 * has the whole certificate chain and has released the sender buffer and the receiver buffer.
 * It does not accept the certificate chain.
 **/
static bool libspdm_async_test_verify_cert_chain(void *spdm_context, uint8_t slot_id,
                                                 size_t cert_chain_size, const void *cert_chain,
                                                 const void **trust_anchor,
                                                 size_t *trust_anchor_size)
{
    libspdm_context_t *context;

    context = spdm_context;
    m_state.verify_call_count++;

    assert_null(context->sender_buffer);
    assert_null(context->receiver_buffer);
    assert_int_equal(slot_id, 0);
    assert_int_equal(cert_chain_size, m_cert_chain_size);
    assert_memory_equal(cert_chain, m_cert_chain, m_cert_chain_size);
    assert_non_null(trust_anchor);
    assert_non_null(trust_anchor_size);

    return false;
}

/**
 * Fill the buffers of a certificate chain with what libspdm must not leave in them.
 *
 * @param  cert_chain_size  The size of the buffer that libspdm gets for the certificate chain.
 **/
static void libspdm_async_test_init_certificate(libspdm_async_test_certificate_t *certificate,
                                                size_t cert_chain_size)
{
    libspdm_set_mem(certificate, sizeof(libspdm_async_test_certificate_t),
                    LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    certificate->cert_chain_size = cert_chain_size;
    certificate->trust_anchor = NULL;
    certificate->trust_anchor_size = 0;
}

/**
 * Get the certificate chain of slot 0 with the synchronous function or with the asynchronous
 * operation.
 *
 * @param  session_id       If not NULL, GET_CERTIFICATE is sent in this session, which is
 *                          established here.
 * @param  cert_chain_size  The size of the buffer that libspdm gets for the certificate chain.
 **/
static void libspdm_async_test_get_certificate(void **state, bool is_async,
                                               const uint32_t *session_id, size_t cert_chain_size,
                                               libspdm_async_test_certificate_t *certificate,
                                               libspdm_async_test_result_t *result)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    spdm_context = libspdm_async_test_new_context(state);
    libspdm_async_test_set_negotiated(spdm_context);
    libspdm_async_test_set_cert_chain(spdm_context);
    #if LIBSPDM_ASYNC_TEST_SESSION
    if (session_id != NULL) {
        libspdm_async_test_set_session(spdm_context);
    }
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if (m_setting.data_transfer_size != 0) {
        spdm_context->local_context.capability.flags |=
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
        spdm_context->local_context.capability.data_transfer_size = m_setting.data_transfer_size;
        spdm_context->connection_info.capability.flags |=
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    if (m_setting.verify_function) {
        libspdm_register_verify_spdm_cert_chain_func(spdm_context,
                                                     libspdm_async_test_verify_cert_chain);
    }

    libspdm_async_test_init_certificate(certificate, cert_chain_size);

    if (is_async) {
        status = libspdm_async_get_certificate_ex(spdm_context, session_id, 0,
                                                  m_setting.length,
                                                  &certificate->cert_chain_size,
                                                  certificate->cert_chain,
                                                  &certificate->trust_anchor,
                                                  &certificate->trust_anchor_size, &wait);
        status = libspdm_async_test_run(spdm_context, status, &wait);
        assert_int_equal(m_state.receive_call_count, 0);
        assert_int_equal(g_libspdm_async_test_sleep_count, 0);
    } else {
        status = libspdm_get_certificate_ex(spdm_context, session_id, 0, m_setting.length,
                                            &certificate->cert_chain_size,
                                            certificate->cert_chain,
                                            &certificate->trust_anchor,
                                            &certificate->trust_anchor_size);
    }

    #if LIBSPDM_ASYNC_TEST_SESSION
    assert_int_equal(m_state.secured, (session_id != NULL) && (m_state.request_count != 0));
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
    libspdm_async_test_get_kept_hash(spdm_context, certificate->kept_hash);
    libspdm_async_test_get_result(spdm_context, status, result);
}

/**
 * Get the certificate chain both ways, and compare: the requests and the result as for the
 * other operations, and the certificate chain, its size, the trust anchor and the certificate
 * chain that the Requester keeps.
 *
 * @param  send_pending_count  How often the transport of the asynchronous operation does not
 *                             send a message at once.
 **/
static void libspdm_async_test_compare_certificate(void **state, const uint32_t *session_id,
                                                   size_t cert_chain_size,
                                                   size_t send_pending_count)
{
    libspdm_async_test_get_certificate(state, false, session_id, cert_chain_size,
                                       &m_synchronous_certificate, &m_synchronous_result);

    m_setting.send_pending_count = send_pending_count;
    libspdm_async_test_get_certificate(state, true, session_id, cert_chain_size,
                                       &m_async_certificate, &m_async_result);
    libspdm_async_test_assert_same_result();
    assert_memory_equal(&m_async_certificate, &m_synchronous_certificate,
                        sizeof(m_synchronous_certificate));
}

/**
 * libspdm returned the certificate chain of the mock Responder, verified it and keeps it, and
 * wrote nothing after it.
 **/
static void libspdm_async_test_assert_cert_chain(
    const libspdm_async_test_certificate_t *certificate)
{
    uint8_t hash[LIBSPDM_MAX_HASH_SIZE];

    assert_int_equal(certificate->cert_chain_size, m_cert_chain_size);
    assert_memory_equal(certificate->cert_chain, m_cert_chain, m_cert_chain_size);
    assert_int_equal(certificate->cert_chain[m_cert_chain_size], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_non_null(certificate->trust_anchor);
    assert_int_not_equal(certificate->trust_anchor_size, 0);

    libspdm_zero_mem(hash, sizeof(hash));
    assert_true(libspdm_hash_all(g_libspdm_use_hash_algo, m_cert_chain, m_cert_chain_size, hash));
    assert_memory_equal(certificate->kept_hash, hash, sizeof(hash));
}

/**
 * Test 20: libspdm_async_get_certificate_ex outside a session, for a certificate chain that the
 * Responder returns in more than two portions.
 * Expected behavior: the operation sends GET_CERTIFICATE for one portion, waits for CERTIFICATE
 * as long as a request with cryptographic processing waits, and then sends GET_CERTIFICATE for
 * the next portion, until no portion is left. Then it verifies the certificate chain and ends
 * with LIBSPDM_STATUS_SUCCESS. libspdm does not call libspdm_device_receive_message_func or
 * libspdm_sleep. The requests and the result are the same as with libspdm_get_certificate_ex.
 **/
static void req_async_case20(void **state)
{
    size_t portion_count;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_CERTIFICATE);
    libspdm_async_test_assert_cert_chain(&m_synchronous_certificate);

    portion_count = libspdm_async_test_get_portion_count();
    assert_int_equal(m_synchronous_result.request_count, portion_count);
    assert_int_equal(m_synchronous_result.response_time_us,
                     portion_count * LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_int_equal(m_state.wait_response_count, portion_count);
    assert_int_equal(m_state.send_call_count, portion_count);
    /* The second request asks for the portion after the first one. */
    assert_int_equal(libspdm_async_test_get_certificate_request(m_async_result.log, 0)->offset,
                     0);
    assert_int_equal(libspdm_async_test_get_certificate_request(m_async_result.log, 1)->offset,
                     LIBSPDM_ASYNC_TEST_PORTION_LENGTH);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 21: as test 20, and the transport does not send a message at once.
 * libspdm_device_send_message_func returns LIBSPDM_STATUS_SEND_PENDING twice for each
 * GET_CERTIFICATE.
 * Expected behavior: as test 20, and the operation tells the Integrator to wait for each send.
 * A GET_CERTIFICATE is built once and given to the transport again.
 **/
static void req_async_case21(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain),
                                           LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_cert_chain(&m_synchronous_certificate);
    assert_int_equal(m_state.wait_send_count,
                     m_state.request_count * LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count,
                     m_state.request_count * (LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1));

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 22: the Responder answers the GET_CERTIFICATE for the second portion with Busy once.
 * Expected behavior: the operation tells the Integrator to wait for the retry delay time, and
 * libspdm_async_continue sends the same GET_CERTIFICATE again. The operation returns the
 * certificate chain. This is not what libspdm_get_certificate_ex does: after Busy it starts
 * the certificate chain again with the first portion. It returns the same certificate chain
 * and waits as long, with one request more.
 **/
static void req_async_case22(void **state)
{
    size_t portion_count;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_portion = true;

    libspdm_async_test_get_certificate(state, false, NULL,
                                       sizeof(m_synchronous_certificate.cert_chain),
                                       &m_synchronous_certificate, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_cert_chain(&m_synchronous_certificate);
    portion_count = libspdm_async_test_get_portion_count();
    /* The first portion, Busy, and then each portion. */
    assert_int_equal(m_synchronous_result.request_count, 2 + portion_count);
    assert_int_equal(
        libspdm_async_test_get_certificate_request(m_synchronous_result.log, 2)->offset, 0);

    libspdm_async_test_get_certificate(state, true, NULL,
                                       sizeof(m_async_certificate.cert_chain),
                                       &m_async_certificate, &m_async_result);
    assert_int_equal(m_async_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_memory_equal(&m_async_certificate, &m_synchronous_certificate,
                        sizeof(m_synchronous_certificate));
    assert_int_equal(m_async_result.connection_state, m_synchronous_result.connection_state);
    /* Each portion, and the second one again after Busy. */
    assert_int_equal(m_async_result.request_count, 1 + portion_count);
    assert_int_equal(libspdm_async_test_get_certificate_request(m_async_result.log, 1)->offset,
                     LIBSPDM_ASYNC_TEST_PORTION_LENGTH);
    assert_memory_equal(libspdm_async_test_get_certificate_request(m_async_result.log, 2),
                        libspdm_async_test_get_certificate_request(m_async_result.log, 1),
                        sizeof(spdm_get_certificate_request_t));
    assert_int_equal(libspdm_async_test_get_certificate_request(m_async_result.log, 3)->offset,
                     2 * LIBSPDM_ASYNC_TEST_PORTION_LENGTH);
    assert_int_equal(m_state.wait_time_count, 1);
    assert_int_equal(m_state.wait_time_us, LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);
    assert_int_equal(m_async_result.wait_time_count, m_synchronous_result.wait_time_count);
    assert_int_equal(m_async_result.wait_time_us, m_synchronous_result.wait_time_us);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 23: the Responder answers each GET_CERTIFICATE with Busy as often as the Requester sends
 * a request again.
 * Expected behavior: the operation has that number of retries for each portion. It sends each
 * GET_CERTIFICATE again until it is answered, and returns the certificate chain.
 * libspdm_get_certificate_ex has that number of retries for the whole certificate chain.
 **/
static void req_async_case23(void **state)
{
    size_t portion_count;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_code = SPDM_GET_CERTIFICATE;
    m_setting.busy_count = LIBSPDM_ASYNC_TEST_RETRY_TIMES;

    libspdm_async_test_get_certificate(state, true, NULL,
                                       sizeof(m_async_certificate.cert_chain),
                                       &m_async_certificate, &m_async_result);
    assert_int_equal(m_async_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_cert_chain(&m_async_certificate);

    portion_count = libspdm_async_test_get_portion_count();
    assert_int_equal(m_async_result.request_count,
                     portion_count * (LIBSPDM_ASYNC_TEST_RETRY_TIMES + 1));
    assert_int_equal(m_state.wait_time_count, portion_count * LIBSPDM_ASYNC_TEST_RETRY_TIMES);
    assert_int_equal(m_state.wait_time_us,
                     portion_count * LIBSPDM_ASYNC_TEST_RETRY_TIMES *
                     LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);

    libspdm_async_test_free_cert_chain();
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 24: the Responder answers the first GET_CERTIFICATE with ResponseNotReady, and then
 * RESPOND_IF_READY with CERTIFICATE.
 * Expected behavior: after ResponseNotReady the operation tells the Integrator to wait for the
 * time that the Responder asked for, and libspdm_async_continue sends RESPOND_IF_READY. Its
 * response is processed as the first portion, and the operation goes on with GET_CERTIFICATE
 * for the next portion. The requests and the result are the same as with
 * libspdm_get_certificate_ex.
 **/
static void req_async_case24(void **state)
{
    size_t portion_count;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.not_ready = true;

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_cert_chain(&m_synchronous_certificate);

    portion_count = libspdm_async_test_get_portion_count();
    /* GET_CERTIFICATE for each portion, and RESPOND_IF_READY. */
    assert_int_equal(m_synchronous_result.request_count, portion_count + 1);
    assert_int_equal(m_synchronous_result.response_time_us,
                     (portion_count + 1) * LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_int_equal(m_state.wait_time_count, 1);
    assert_int_equal(m_state.wait_time_us, (uint64_t)1 << LIBSPDM_ASYNC_TEST_RD_EXPONENT);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

#if LIBSPDM_ASYNC_TEST_SESSION
/**
 * Test 25: libspdm_async_get_certificate_ex in a session.
 * Expected behavior: each GET_CERTIFICATE and each CERTIFICATE is a secured message of the
 * session. The requests and the result are the same as with libspdm_get_certificate_ex, and so
 * are the sequence numbers of the session.
 **/
static void req_async_case25(void **state)
{
    uint32_t session_id;
    size_t portion_count;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    libspdm_async_test_compare_certificate(state, &session_id,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_cert_chain(&m_synchronous_certificate);

    portion_count = libspdm_async_test_get_portion_count();
    assert_int_equal(m_synchronous_result.request_count, portion_count);
    /* One secured request and one secured response for each portion. */
    assert_int_equal(m_async_result.request_sequence_number, portion_count);
    assert_int_equal(m_async_result.response_sequence_number, portion_count);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_ASYNC_TEST_SESSION */

/**
 * Test 26: the Integrator cancels libspdm_async_get_certificate while it waits for the
 * CERTIFICATE of the second portion.
 * Expected behavior: libspdm_async_cancel ends the operation. The CERTIFICATE, which arrives
 * later, is not accepted: nothing is added to the buffer of the canceled operation, its size
 * is not written, and the Requester keeps no certificate chain. A new operation reads the
 * certificate chain from its first portion into its own buffer only.
 **/
static void req_async_case26(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint8_t kept_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t no_hash[LIBSPDM_MAX_HASH_SIZE];

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_test_new_context(state);
    libspdm_async_test_set_negotiated(spdm_context);
    libspdm_async_test_set_cert_chain(spdm_context);
    libspdm_async_test_init_certificate(&m_other_certificate,
                                        sizeof(m_other_certificate.cert_chain));
    libspdm_zero_mem(no_hash, sizeof(no_hash));

    status = libspdm_async_get_certificate(spdm_context, NULL, 0,
                                           &m_other_certificate.cert_chain_size,
                                           m_other_certificate.cert_chain, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    /* The CERTIFICATE of the first portion. */
    status = libspdm_async_test_step(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(m_state.request_count, 2);
    assert_memory_equal(m_other_certificate.cert_chain, m_cert_chain,
                        LIBSPDM_ASYNC_TEST_PORTION_LENGTH);

    /* The CERTIFICATE of the second portion does not arrive in time. */
    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);

    /* It arrives late. */
    status = libspdm_async_test_process_message(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(m_other_certificate.cert_chain[LIBSPDM_ASYNC_TEST_PORTION_LENGTH],
                     LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(m_other_certificate.cert_chain_size,
                     sizeof(m_other_certificate.cert_chain));
    libspdm_async_test_get_kept_hash(spdm_context, kept_hash);
    assert_memory_equal(kept_hash, no_hash, sizeof(no_hash));
    assert_int_equal(m_state.request_count, 2);

    /* GET_CERTIFICATE is outstanding: a new connection comes first. */
    libspdm_async_test_reconnect(spdm_context, LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    libspdm_async_test_init_certificate(&m_async_certificate,
                                        sizeof(m_async_certificate.cert_chain));
    status = libspdm_async_get_certificate(spdm_context, NULL, 0,
                                           &m_async_certificate.cert_chain_size,
                                           m_async_certificate.cert_chain, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_async_certificate.cert_chain_size, m_cert_chain_size);
    assert_memory_equal(m_async_certificate.cert_chain, m_cert_chain, m_cert_chain_size);
    libspdm_async_test_get_kept_hash(spdm_context, kept_hash);
    assert_memory_not_equal(kept_hash, no_hash, sizeof(no_hash));
    /* The two requests of the canceled operation, and each portion from the first one. */
    assert_int_equal(m_state.request_count, 2 + libspdm_async_test_get_portion_count());
    assert_int_equal(libspdm_async_test_get_certificate_request(m_state.log, 2)->offset, 0);
    assert_int_equal(m_other_certificate.cert_chain[LIBSPDM_ASYNC_TEST_PORTION_LENGTH],
                     LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(m_other_certificate.cert_chain_size,
                     sizeof(m_other_certificate.cert_chain));
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 27: libspdm_async_get_certificate is called again while the operation waits for the
 * CERTIFICATE of the second portion.
 * Expected behavior: the second call returns LIBSPDM_STATUS_INVALID_STATE_LOCAL. wait still
 * says what the running operation waits for, nothing is sent, and the buffer of the second call
 * is not written. The running operation is not disturbed: it reads the other portions and
 * returns the certificate chain.
 **/
static void req_async_case27(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_test_new_context(state);
    libspdm_async_test_set_negotiated(spdm_context);
    libspdm_async_test_set_cert_chain(spdm_context);
    libspdm_async_test_init_certificate(&m_async_certificate,
                                        sizeof(m_async_certificate.cert_chain));
    libspdm_async_test_init_certificate(&m_other_certificate,
                                        sizeof(m_other_certificate.cert_chain));

    status = libspdm_async_get_certificate(spdm_context, NULL, 0,
                                           &m_async_certificate.cert_chain_size,
                                           m_async_certificate.cert_chain, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* The CERTIFICATE of the first portion. */
    status = libspdm_async_test_step(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_certificate(spdm_context, NULL, 0,
                                           &m_other_certificate.cert_chain_size,
                                           m_other_certificate.cert_chain, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_true(spdm_context->async_context.running);
    assert_int_equal(m_state.send_call_count, 2);

    status = libspdm_async_test_run(spdm_context, LIBSPDM_STATUS_SUCCESS, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_async_certificate.cert_chain_size, m_cert_chain_size);
    assert_memory_equal(m_async_certificate.cert_chain, m_cert_chain, m_cert_chain_size);
    assert_int_equal(m_state.request_count, libspdm_async_test_get_portion_count());
    assert_int_equal(m_other_certificate.cert_chain[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(m_other_certificate.cert_chain_size,
                     sizeof(m_other_certificate.cert_chain));
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 28: the buffer for the certificate chain is smaller than the certificate chain of the
 * Responder.
 * Expected behavior: the operation ends after the first CERTIFICATE with
 * LIBSPDM_STATUS_BUFFER_TOO_SMALL, and the size of the certificate chain is returned in
 * cert_chain_size, as libspdm_get_certificate_ex does. Nothing is written to the buffer.
 **/
static void req_async_case28(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_certificate(state, NULL, LIBSPDM_ASYNC_TEST_PORTION_LENGTH, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_int_equal(m_synchronous_certificate.cert_chain_size, m_cert_chain_size);
    assert_int_equal(m_async_certificate.cert_chain[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 29: the Integrator verifies the certificate chain with its own function, which does not
 * accept it.
 * Expected behavior: after the last CERTIFICATE the operation calls the function once, with the
 * whole certificate chain and with no buffer acquired, and ends with LIBSPDM_STATUS_VERIF_FAIL.
 * The result is the same as with libspdm_get_certificate_ex.
 **/
static void req_async_case29(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.verify_function = true;

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_VERIF_FAIL);
    assert_int_equal(m_synchronous_result.request_count,
                     libspdm_async_test_get_portion_count());
    assert_int_equal(m_state.verify_call_count, 1);

    libspdm_async_test_free_cert_chain();
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * Test 30: the Requester and the Responder support chunks, and the Requester has the smallest
 * DataTransferSize of SPDM 1.2. The portion that GET_CERTIFICATE asks for is then not limited
 * to DataTransferSize, and the Responder answers with ERROR(LargeResponse).
 * Expected behavior: an asynchronous operation does not read a large SPDM response. The
 * operation ends with LIBSPDM_STATUS_ERROR_PEER. CHUNK_GET is not sent, and libspdm does not
 * call libspdm_device_receive_message_func or libspdm_sleep. The Responder keeps the large SPDM
 * response, so libspdm requires a new connection.
 * If the Integrator gives a length that fits DataTransferSize, no CERTIFICATE is a large SPDM
 * response, and the operation returns the certificate chain as libspdm_get_certificate_ex does.
 **/
static void req_async_case30(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_get_certificate_request_t *spdm_request;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.data_transfer_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;

    libspdm_async_test_get_certificate(state, true, NULL,
                                       sizeof(m_async_certificate.cert_chain),
                                       &m_async_certificate, &m_async_result);
    assert_int_equal(m_async_result.status, LIBSPDM_STATUS_ERROR_PEER);
    assert_int_equal(m_async_result.connection_state, LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    assert_int_equal(m_async_certificate.cert_chain[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);

    /* GET_CERTIFICATE was sent, and nothing after it. */
    assert_int_equal(m_state.wait_response_count, 1);
    assert_int_equal(m_state.send_call_count, 1);
    assert_int_equal(m_state.request_count, 1);
    spdm_request = libspdm_async_test_get_certificate_request(m_async_result.log, 0);
    assert_int_equal(spdm_request->header.request_response_code, SPDM_GET_CERTIFICATE);
    assert_true(spdm_request->length >
                SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12 - sizeof(spdm_certificate_response_t));

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    assert_false(spdm_context->chunk_context.get.chunk_in_use);

    m_setting.length = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12 -
                       sizeof(spdm_certificate_response_t);
    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_cert_chain(&m_synchronous_certificate);
    assert_int_equal(m_synchronous_result.request_count,
                     (m_cert_chain_size + m_setting.length - 1) / m_setting.length);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

/**
 * Test 31: the transport cannot send GET_CERTIFICATE, and returns a status that is not
 * LIBSPDM_STATUS_SEND_FAIL.
 * Expected behavior: libspdm_async_get_certificate_ex returns LIBSPDM_STATUS_SEND_FAIL, as
 * libspdm_get_certificate_ex does, and no operation is running.
 **/
static void req_async_case31(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* The request was given to the transport, and what the Responder got of it is not known. */
    m_setting.restart = true;
    m_setting.send_fail_code = SPDM_GET_CERTIFICATE;

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SEND_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 0);
    assert_int_equal(m_state.send_call_count, 1);
    assert_int_equal(m_state.wait_response_count, 0);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 32: as test 31, and the transport does not fail at once: it returns
 * LIBSPDM_STATUS_SEND_PENDING twice before.
 * Expected behavior: libspdm_async_continue returns LIBSPDM_STATUS_SEND_FAIL and the operation
 * has ended. The result, with the message log, is the same as with libspdm_get_certificate_ex
 * and a transport that fails at once.
 **/
static void req_async_case32(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* The request was given to the transport, and what the Responder got of it is not known. */
    m_setting.restart = true;
    m_setting.send_fail_code = SPDM_GET_CERTIFICATE;

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain),
                                           LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SEND_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 0);
    assert_int_equal(m_state.wait_send_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 33: the Responder answers GET_CERTIFICATE with a message that the transport layer cannot
 * decode.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_RECEIVE_FAIL, not with the status
 * of libspdm_transport_decode_message_func, as libspdm_get_certificate_ex does.
 **/
static void req_async_case33(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* No response to GET_CERTIFICATE was decoded. */
    m_setting.restart = true;
    m_setting.invalid_message_type_code = SPDM_GET_CERTIFICATE;

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_RECEIVE_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_int_equal(m_state.wait_response_count, 1);

    libspdm_async_test_free_cert_chain();
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 34: the Responder answers GET_CERTIFICATE with ResponseNotReady, and the transport
 * cannot send RESPOND_IF_READY.
 * Expected behavior: libspdm_async_continue returns the status of
 * libspdm_device_send_message_func, as it does in the other operations, and the operation has
 * ended. LIBSPDM_STATUS_SEND_FAIL is for a GET_CERTIFICATE that cannot be sent.
 **/
static void req_async_case34(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.not_ready = true;
    m_setting.send_fail_code = SPDM_RESPOND_IF_READY;

    libspdm_async_test_get_certificate(state, true, NULL,
                                       sizeof(m_async_certificate.cert_chain),
                                       &m_async_certificate, &m_async_result);
    assert_int_equal(m_async_result.status, LIBSPDM_ASYNC_TEST_SEND_STATUS);
    assert_int_equal(m_async_result.request_count, 1);
    assert_int_equal(m_state.wait_time_count, 1);
    assert_int_equal(m_state.send_call_count, 2);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 35: the Responder answers GET_CERTIFICATE with ResponseNotReady, and then
 * RESPOND_IF_READY with a message that the transport layer cannot decode.
 * Expected behavior: the operation ends with the status of
 * libspdm_transport_decode_message_func, not with LIBSPDM_STATUS_RECEIVE_FAIL, as
 * libspdm_get_certificate_ex does.
 **/
static void req_async_case35(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* No response to RESPOND_IF_READY was decoded. */
    m_setting.restart = true;
    m_setting.not_ready = true;
    m_setting.invalid_message_type_code = SPDM_RESPOND_IF_READY;

    libspdm_async_test_compare_certificate(state, NULL,
                                           sizeof(m_synchronous_certificate.cert_chain), 0);
    /* The status of the transport layer of the unit tests for such a message. */
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_synchronous_result.request_count, 2);
    assert_int_equal(m_state.wait_response_count, 2);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ASYNC_TEST_MEASUREMENT
/**
 * Get the session that holds the measurement transcript of the Requester. It is NULL outside a
 * session, and if the Requester has freed the session.
 **/
static libspdm_session_info_t *libspdm_async_test_get_session_info(
    libspdm_context_t *spdm_context, const uint32_t *session_id)
{
    if (session_id == NULL) {
        return NULL;
    }

    return libspdm_get_session_info_via_session_id(spdm_context, *session_id);
}

/**
 * Start with a new Requester context that is where it is after GET_CERTIFICATE with the mock
 * Responder, so that it can verify the signature of MEASUREMENTS.
 *
 * @param  session_id  If not NULL, GET_MEASUREMENTS is sent in this session, which is
 *                     established here.
 **/
static libspdm_context_t *libspdm_async_test_new_measurement_context(void **state,
                                                                     const uint32_t *session_id)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;

    spdm_context = libspdm_async_test_new_context(state);
    libspdm_async_test_set_negotiated(spdm_context);
    libspdm_async_test_set_cert_chain(spdm_context);
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    if (m_setting.version_13) {
        spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                                SPDM_VERSION_NUMBER_SHIFT_BIT;
    }
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.measurement_spec = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    /* The certificate chain of slot 0, as GET_CERTIFICATE leaves it. */
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = m_cert_chain_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     m_cert_chain, m_cert_chain_size);
    #else
    assert_true(libspdm_hash_all(
                    g_libspdm_use_hash_algo, m_cert_chain, m_cert_chain_size,
                    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash));
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    assert_true(libspdm_get_leaf_cert_public_key_from_cert_chain(
                    g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
                    m_cert_chain, m_cert_chain_size,
                    &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key));
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    #if LIBSPDM_ASYNC_TEST_SESSION
    if (session_id != NULL) {
        libspdm_async_test_set_session(spdm_context);
        assert_non_null(libspdm_async_test_get_session_info(spdm_context, session_id));
    }
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if (m_setting.data_transfer_size != 0) {
        spdm_context->local_context.capability.flags |=
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
        spdm_context->local_context.capability.data_transfer_size = m_setting.data_transfer_size;
        spdm_context->connection_info.capability.flags |=
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    m_state.spdm_context = spdm_context;
    if (m_setting.earlier_measurements) {
        libspdm_set_mem(m_state.l1l2, LIBSPDM_ASYNC_TEST_EARLIER_SIZE,
                        LIBSPDM_ASYNC_TEST_EARLIER_VALUE);
        m_state.l1l2_size = LIBSPDM_ASYNC_TEST_EARLIER_SIZE;
        status = libspdm_append_message_m(
            spdm_context, libspdm_async_test_get_session_info(spdm_context, session_id),
            m_state.l1l2, m_state.l1l2_size);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    }

    return spdm_context;
}

/**
 * The same as libspdm_async_test_reconnect, for a Requester that gets measurements. GET_VERSION
 * resets L1/L2 in the Requester and in the Responder.
 **/
static void libspdm_async_test_reconnect_measurement(libspdm_context_t *spdm_context)
{
    libspdm_async_test_reconnect(spdm_context, LIBSPDM_CONNECTION_STATE_AUTHENTICATED);
    libspdm_reset_message_m(spdm_context, NULL);
    m_state.l1l2_size = 0;
}

/**
 * Fill the buffers of a measurement with what libspdm must not leave in them.
 **/
static void libspdm_async_test_init_measurement(libspdm_async_test_measurement_t *measurement)
{
    libspdm_set_mem(measurement, sizeof(libspdm_async_test_measurement_t),
                    LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    measurement->measurement_record_length = sizeof(measurement->measurement_record);
    if (m_setting.record_length != 0) {
        measurement->measurement_record_length = m_setting.record_length;
    }
    measurement->opaque_data_size = sizeof(measurement->opaque_data);
}

/**
 * Record the measurement transcript that the Requester keeps.
 **/
static void libspdm_async_test_get_message_m(libspdm_context_t *spdm_context,
                                             const uint32_t *session_id,
                                             libspdm_async_test_measurement_t *measurement)
{
    libspdm_session_info_t *session_info;
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_message_m_managed_buffer_t *message_m;
    #else
    void *digest_context;
    void *hash_context;
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    session_info = libspdm_async_test_get_session_info(spdm_context, session_id);
    measurement->message_m_empty = libspdm_unit_test_is_message_m_empty(spdm_context,
                                                                        session_info);

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    message_m = &spdm_context->transcript.message_m;
    if (session_info != NULL) {
        message_m = &session_info->session_transcript.message_m;
    }
    measurement->message_m_size = libspdm_get_managed_buffer_size(message_m);
    libspdm_zero_mem(measurement->message_m, sizeof(measurement->message_m));
    libspdm_copy_mem(measurement->message_m, sizeof(measurement->message_m),
                     libspdm_get_managed_buffer(message_m), measurement->message_m_size);
    #else
    /* libspdm keeps a hash context for L1/L2. The hash is taken from a copy of it. */
    digest_context = spdm_context->transcript.digest_context_l1l2;
    if (session_info != NULL) {
        digest_context = session_info->session_transcript.digest_context_l1l2;
    }
    libspdm_zero_mem(measurement->l1l2_hash, sizeof(measurement->l1l2_hash));
    if (digest_context != NULL) {
        hash_context = libspdm_hash_new(g_libspdm_use_hash_algo);
        assert_non_null(hash_context);
        assert_true(libspdm_hash_duplicate(g_libspdm_use_hash_algo, digest_context,
                                           hash_context));
        assert_true(libspdm_hash_final(g_libspdm_use_hash_algo, hash_context,
                                       measurement->l1l2_hash));
        libspdm_hash_free(g_libspdm_use_hash_algo, hash_context);
    }
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
}

/**
 * Start libspdm_async_get_measurement_ex2 for slot 0, with the buffers of a measurement and with
 * the requester context and the nonce of these tests.
 **/
static libspdm_return_t libspdm_async_test_start_measurement(
    libspdm_context_t *spdm_context, const uint32_t *session_id, uint8_t request_attribute,
    uint8_t measurement_operation, libspdm_async_test_measurement_t *measurement,
    libspdm_async_wait_t *wait)
{
    libspdm_return_t status;

    libspdm_async_test_init_measurement(measurement);
    libspdm_set_mem(m_requester_context, sizeof(m_requester_context),
                    LIBSPDM_ASYNC_TEST_REQUESTER_CONTEXT_VALUE);
    libspdm_set_mem(m_requester_nonce_in, sizeof(m_requester_nonce_in),
                    LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE);

    if (m_setting.measurement_function == 1) {
        status = libspdm_async_get_measurement(
            spdm_context, session_id, request_attribute, measurement_operation, 0,
            &measurement->content_changed, &measurement->number_of_blocks,
            &measurement->measurement_record_length, measurement->measurement_record, wait);
    } else if (m_setting.measurement_function == 2) {
        status = libspdm_async_get_measurement_ex(
            spdm_context, session_id, request_attribute, measurement_operation, 0,
            &measurement->content_changed, &measurement->number_of_blocks,
            &measurement->measurement_record_length, measurement->measurement_record,
            m_requester_nonce_in, measurement->requester_nonce, measurement->responder_nonce,
            measurement->opaque_data, &measurement->opaque_data_size, wait);
    } else {
        status = libspdm_async_get_measurement_ex2(
            spdm_context, session_id, request_attribute, measurement_operation, 0,
            m_requester_context, &measurement->content_changed, &measurement->number_of_blocks,
            &measurement->measurement_record_length, measurement->measurement_record,
            m_requester_nonce_in, measurement->requester_nonce, measurement->responder_nonce,
            measurement->opaque_data, &measurement->opaque_data_size, wait);
    }

    /* libspdm has copied the requester context and the nonce. The Integrator uses its buffers
     * for something else. */
    libspdm_set_mem(m_requester_context, sizeof(m_requester_context),
                    LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    libspdm_set_mem(m_requester_nonce_in, sizeof(m_requester_nonce_in),
                    LIBSPDM_ASYNC_TEST_NOT_WRITTEN);

    return status;
}

/**
 * Get measurements with the synchronous function or with the asynchronous operation, in a
 * Requester context that exists.
 **/
static libspdm_return_t libspdm_async_test_run_measurement(
    libspdm_context_t *spdm_context, bool is_async, const uint32_t *session_id,
    uint8_t request_attribute, uint8_t measurement_operation,
    libspdm_async_test_measurement_t *measurement)
{
    libspdm_return_t status;
    libspdm_async_wait_t wait;

    if (is_async) {
        status = libspdm_async_test_start_measurement(spdm_context, session_id,
                                                      request_attribute, measurement_operation,
                                                      measurement, &wait);
        status = libspdm_async_test_run(spdm_context, status, &wait);
        assert_int_equal(m_state.receive_call_count, 0);
        assert_int_equal(g_libspdm_async_test_sleep_count, 0);
    } else {
        libspdm_async_test_init_measurement(measurement);
        libspdm_set_mem(m_requester_context, sizeof(m_requester_context),
                        LIBSPDM_ASYNC_TEST_REQUESTER_CONTEXT_VALUE);
        libspdm_set_mem(m_requester_nonce_in, sizeof(m_requester_nonce_in),
                        LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE);
        if (m_setting.measurement_function == 1) {
            status = libspdm_get_measurement(
                spdm_context, session_id, request_attribute, measurement_operation, 0,
                &measurement->content_changed, &measurement->number_of_blocks,
                &measurement->measurement_record_length, measurement->measurement_record);
        } else if (m_setting.measurement_function == 2) {
            status = libspdm_get_measurement_ex(
                spdm_context, session_id, request_attribute, measurement_operation, 0,
                &measurement->content_changed, &measurement->number_of_blocks,
                &measurement->measurement_record_length, measurement->measurement_record,
                m_requester_nonce_in, measurement->requester_nonce,
                measurement->responder_nonce, measurement->opaque_data,
                &measurement->opaque_data_size);
        } else {
            status = libspdm_get_measurement_ex2(
                spdm_context, session_id, request_attribute, measurement_operation, 0,
                m_requester_context, &measurement->content_changed,
                &measurement->number_of_blocks, &measurement->measurement_record_length,
                measurement->measurement_record, m_requester_nonce_in,
                measurement->requester_nonce, measurement->responder_nonce,
                measurement->opaque_data, &measurement->opaque_data_size);
        }
    }

    return status;
}

/**
 * Get measurements with the synchronous function or with the asynchronous operation.
 *
 * @param  session_id  If not NULL, GET_MEASUREMENTS is sent in this session, which is
 *                     established here.
 **/
static void libspdm_async_test_get_measurement(void **state, bool is_async,
                                               const uint32_t *session_id,
                                               uint8_t request_attribute,
                                               uint8_t measurement_operation,
                                               libspdm_async_test_measurement_t *measurement,
                                               libspdm_async_test_result_t *result)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;

    spdm_context = libspdm_async_test_new_measurement_context(state, session_id);
    status = libspdm_async_test_run_measurement(spdm_context, is_async, session_id,
                                                request_attribute, measurement_operation,
                                                measurement);

    #if LIBSPDM_ASYNC_TEST_SESSION
    assert_int_equal(m_state.secured, (session_id != NULL) && (m_state.request_count != 0));
    #endif /* LIBSPDM_ASYNC_TEST_SESSION */
    libspdm_async_test_get_message_m(spdm_context, session_id, measurement);
    libspdm_async_test_get_result(spdm_context, status, result);
}

/**
 * Get measurements both ways, and compare: the requests and the result as for the other
 * operations, and what is returned in each buffer, with the measurement transcript.
 *
 * @param  send_pending_count  How often the transport of the asynchronous operation does not
 *                             send a message at once.
 **/
static void libspdm_async_test_compare_measurement(void **state, const uint32_t *session_id,
                                                   uint8_t request_attribute,
                                                   uint8_t measurement_operation,
                                                   size_t send_pending_count)
{
    libspdm_async_test_get_measurement(state, false, session_id, request_attribute,
                                       measurement_operation, &m_synchronous_measurement,
                                       &m_synchronous_result);

    m_setting.send_pending_count = send_pending_count;
    libspdm_async_test_get_measurement(state, true, session_id, request_attribute,
                                       measurement_operation, &m_async_measurement,
                                       &m_async_result);
    m_setting.send_pending_count = 0;
    libspdm_async_test_assert_same_result();
    assert_memory_equal(&m_async_measurement, &m_synchronous_measurement,
                        sizeof(m_synchronous_measurement));
}

/**
 * libspdm returned the measurement blocks of the mock Responder from first_index on, their
 * number and the nonce of the Responder, and wrote nothing after the measurement record.
 **/
static void libspdm_async_test_assert_measurement_record(
    const libspdm_async_test_measurement_t *measurement, uint8_t first_index,
    uint8_t block_count)
{
    const spdm_measurement_block_dmtf_t *measurement_block;
    const uint8_t *value;
    size_t hash_size;
    size_t block_size;
    uint8_t index;

    hash_size = libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo);
    block_size = sizeof(spdm_measurement_block_dmtf_t) + hash_size;

    assert_int_equal(measurement->number_of_blocks, block_count);
    assert_int_equal(measurement->measurement_record_length, block_count * block_size);
    for (index = 0; index < block_count; index++) {
        measurement_block = (const void *)(measurement->measurement_record + index * block_size);
        assert_int_equal(measurement_block->measurement_block_common_header.index,
                         first_index + index);
        value = (const void *)(measurement_block + 1);
        assert_int_equal(value[0], LIBSPDM_ASYNC_TEST_BLOCK_VALUE + first_index + index);
        assert_int_equal(value[hash_size - 1],
                         LIBSPDM_ASYNC_TEST_BLOCK_VALUE + first_index + index);
    }
    assert_int_equal(measurement->measurement_record[block_count * block_size],
                     LIBSPDM_ASYNC_TEST_NOT_WRITTEN);

    assert_int_equal(measurement->responder_nonce[0], LIBSPDM_ASYNC_TEST_RESPONDER_NONCE_VALUE);
    assert_int_equal(measurement->responder_nonce[SPDM_NONCE_SIZE - 1],
                     LIBSPDM_ASYNC_TEST_RESPONDER_NONCE_VALUE);
    assert_int_equal(measurement->opaque_data_size, 0);
}

/**
 * libspdm wrote nothing of a MEASUREMENTS to the buffers of a measurement.
 **/
static void libspdm_async_test_assert_no_measurement(
    const libspdm_async_test_measurement_t *measurement)
{
    assert_int_equal(measurement->content_changed, LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(measurement->number_of_blocks, LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(measurement->measurement_record_length,
                     sizeof(measurement->measurement_record));
    assert_int_equal(measurement->measurement_record[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(measurement->responder_nonce[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(measurement->opaque_data_size, sizeof(measurement->opaque_data));
}

/**
 * Get a request from the requests that the mock Responder recorded.
 *
 * @param  log    Each request that was sent: its size, then its bytes.
 * @param  index  The number of the request, from 0.
 **/
static const spdm_get_measurements_request_t *libspdm_async_test_get_measurements_request(
    const uint8_t *log, size_t index)
{
    uint32_t log_entry_size;

    while (index != 0) {
        libspdm_copy_mem(&log_entry_size, sizeof(log_entry_size), log, sizeof(log_entry_size));
        log += sizeof(log_entry_size) + log_entry_size;
        index--;
    }

    return (const void *)(log + sizeof(log_entry_size));
}

/**
 * A GET_MEASUREMENTS of SPDM 1.3 that asks for a signature has this value in each byte of its
 * requester context.
 **/
static void libspdm_async_test_assert_requester_context(
    const spdm_get_measurements_request_t *spdm_request, uint8_t value)
{
    const uint8_t *requester_context;
    size_t index;

    assert_int_equal(spdm_request->header.request_response_code, SPDM_GET_MEASUREMENTS);
    assert_int_equal(spdm_request->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    requester_context = (const void *)(spdm_request + 1);
    for (index = 0; index < SPDM_REQ_CONTEXT_SIZE; index++) {
        assert_int_equal(requester_context[index], value);
    }
}

/**
 * Test 36: libspdm_async_get_measurement_ex2 for one measurement block with a signature, outside
 * a session, in a connection with SPDM 1.2 and in one with SPDM 1.3.
 * Expected behavior: the operation sends GET_MEASUREMENTS with the nonce of the Integrator,
 * waits for MEASUREMENTS as long as a request with cryptographic processing waits, verifies the
 * signature, and returns the measurement block and the nonces. The measurement transcript is
 * empty afterwards. libspdm does not call libspdm_device_receive_message_func or libspdm_sleep.
 * In SPDM 1.3 GET_MEASUREMENTS has the requester context of the Integrator.
 * The request and the result are the same as with libspdm_get_measurement_ex2.
 **/
static void req_async_case36(void **state)
{
    const spdm_get_measurements_request_t *spdm_request;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AUTHENTICATED);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_int_equal(m_synchronous_measurement.content_changed,
                     SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED);
    assert_int_equal(m_synchronous_measurement.requester_nonce[0],
                     LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE);
    assert_int_equal(m_synchronous_measurement.requester_nonce[SPDM_NONCE_SIZE - 1],
                     LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE);
    assert_true(m_synchronous_measurement.message_m_empty);

    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_int_equal(m_synchronous_result.response_time_us,
                     LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_int_equal(m_state.wait_response_count, 1);
    assert_int_equal(m_state.send_call_count, 1);
    spdm_request = libspdm_async_test_get_measurements_request(m_async_result.log, 0);
    assert_int_equal(spdm_request->header.request_response_code, SPDM_GET_MEASUREMENTS);
    assert_int_equal(spdm_request->nonce[0], LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE);
    assert_int_equal(spdm_request->nonce[SPDM_NONCE_SIZE - 1],
                     LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE);

    m_setting.version_13 = true;
    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    assert_int_equal(m_synchronous_result.request_count, 1);
    libspdm_async_test_assert_requester_context(
        libspdm_async_test_get_measurements_request(m_async_result.log, 0),
        LIBSPDM_ASYNC_TEST_REQUESTER_CONTEXT_VALUE);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 37: libspdm_async_get_measurement_ex2 for all measurement blocks with a signature.
 * Expected behavior: the operation returns the measurement record with each measurement block
 * of the Responder, and their number. The request and the result are the same as with
 * libspdm_get_measurement_ex2.
 **/
static void req_async_case37(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1,
                                                 LIBSPDM_ASYNC_TEST_BLOCK_COUNT);
    assert_true(m_synchronous_measurement.message_m_empty);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 38: libspdm_async_get_measurement_ex2 for one measurement block without a signature. The
 * measurement transcript is not empty before.
 * Expected behavior: the operation sends GET_MEASUREMENTS without a nonce and returns the
 * measurement block. GET_MEASUREMENTS and MEASUREMENTS are added to the measurement
 * transcript, which is then the same as with libspdm_get_measurement_ex2, as the request and the
 * result are.
 **/
static void req_async_case38(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(state, NULL, 0, 2, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 2, 1);
    assert_int_equal(m_synchronous_measurement.content_changed, 0);
    assert_int_equal(m_synchronous_measurement.requester_nonce[0], 0);
    assert_false(m_synchronous_measurement.message_m_empty);

    /* The request is its header only. */
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_int_equal(m_synchronous_result.log_size,
                     sizeof(uint32_t) + sizeof(spdm_message_header_t));
    assert_int_equal(m_synchronous_result.response_time_us,
                     LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 39: as test 36, and the transport does not send a message at once.
 * libspdm_device_send_message_func returns LIBSPDM_STATUS_SEND_PENDING twice for
 * GET_MEASUREMENTS.
 * Expected behavior: as test 36, and the operation tells the Integrator to wait for the send.
 * GET_MEASUREMENTS is built once and given to the transport again.
 **/
static void req_async_case39(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_int_equal(m_state.wait_send_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 40: the Responder answers GET_MEASUREMENTS with Busy twice, and then with MEASUREMENTS,
 * in a connection with SPDM 1.2 and in one with SPDM 1.3. The measurement transcript is not
 * empty before.
 * Expected behavior: after Busy the measurement transcript is empty, the operation tells the
 * Integrator to wait for the retry delay time, and libspdm_async_continue builds and sends
 * GET_MEASUREMENTS again, with the nonce that the Integrator gave when it started the
 * operation, and in SPDM 1.3 with the requester context that it gave then. The Integrator has
 * changed its buffers since. The signature of MEASUREMENTS is verified. The requests and the
 * result are the same as with libspdm_get_measurement_ex2.
 **/
static void req_async_case40(void **state)
{
    const spdm_get_measurements_request_t *spdm_request;
    size_t index;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_count = LIBSPDM_ASYNC_TEST_BUSY_COUNT;
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_true(m_synchronous_measurement.message_m_empty);

    assert_int_equal(m_synchronous_result.request_count, LIBSPDM_ASYNC_TEST_BUSY_COUNT + 1);
    assert_int_equal(m_state.wait_time_count, LIBSPDM_ASYNC_TEST_BUSY_COUNT);
    assert_int_equal(m_state.wait_time_us,
                     LIBSPDM_ASYNC_TEST_BUSY_COUNT * LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME);
    spdm_request = libspdm_async_test_get_measurements_request(m_async_result.log, 0);
    assert_int_equal(spdm_request->nonce[0], LIBSPDM_ASYNC_TEST_REQUESTER_NONCE_VALUE);
    for (index = 1; index <= LIBSPDM_ASYNC_TEST_BUSY_COUNT; index++) {
        assert_memory_equal(
            libspdm_async_test_get_measurements_request(m_async_result.log, index),
            spdm_request, sizeof(spdm_get_measurements_request_t));
    }

    m_setting.version_13 = true;
    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_int_equal(m_synchronous_result.request_count, LIBSPDM_ASYNC_TEST_BUSY_COUNT + 1);
    for (index = 0; index <= LIBSPDM_ASYNC_TEST_BUSY_COUNT; index++) {
        libspdm_async_test_assert_requester_context(
            libspdm_async_test_get_measurements_request(m_async_result.log, index),
            LIBSPDM_ASYNC_TEST_REQUESTER_CONTEXT_VALUE);
    }

    libspdm_async_test_free_cert_chain();
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 41: the Responder answers GET_MEASUREMENTS with ResponseNotReady, and then
 * RESPOND_IF_READY with MEASUREMENTS. The measurement transcript is not empty before.
 * Expected behavior: after ResponseNotReady the measurement transcript is kept, the operation
 * tells the Integrator to wait for the time that the Responder asked for, and
 * libspdm_async_continue sends RESPOND_IF_READY. The operation waits for each of the two
 * responses as long as a request with cryptographic processing waits. The signature of
 * MEASUREMENTS is verified. The requests and the result are the same as with
 * libspdm_get_measurement_ex2.
 **/
static void req_async_case41(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.not_ready = true;
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_true(m_synchronous_measurement.message_m_empty);

    /* GET_MEASUREMENTS and RESPOND_IF_READY. */
    assert_int_equal(m_synchronous_result.request_count, 2);
    assert_int_equal(m_synchronous_result.response_time_us,
                     2 * LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_int_equal(m_state.wait_time_count, 1);
    assert_int_equal(m_state.wait_time_us, (uint64_t)1 << LIBSPDM_ASYNC_TEST_RD_EXPONENT);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

#if LIBSPDM_ASYNC_TEST_SESSION
/**
 * Test 42: libspdm_async_get_measurement_ex2 in a session, in a connection with SPDM 1.2 and
 * in one with SPDM 1.3. The measurement transcript of the session is not empty before.
 * Expected behavior: GET_MEASUREMENTS and MEASUREMENTS are secured messages of the session, and
 * the signature is verified with the measurement transcript of the session. In SPDM 1.3
 * GET_MEASUREMENTS has the requester context of the Integrator. The request and the result are
 * the same as with libspdm_get_measurement_ex2, and so are the sequence numbers of the session.
 **/
static void req_async_case42(void **state)
{
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.earlier_measurements = true;
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    libspdm_async_test_compare_measurement(
        state, &session_id, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    assert_int_equal(m_synchronous_result.request_count, 1);
    /* One secured request and one secured response. */
    assert_int_equal(m_async_result.request_sequence_number, 1);
    assert_int_equal(m_async_result.response_sequence_number, 1);

    m_setting.version_13 = true;
    libspdm_async_test_compare_measurement(
        state, &session_id, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    assert_int_equal(m_synchronous_result.request_count, 1);
    libspdm_async_test_assert_requester_context(
        libspdm_async_test_get_measurements_request(m_async_result.log, 0),
        LIBSPDM_ASYNC_TEST_REQUESTER_CONTEXT_VALUE);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 43: as test 42, and the transport does not send a message at once.
 * Expected behavior: as test 42. The secured request is encoded once: libspdm_async_continue
 * gives the transport the same message again, and the sequence number of the requests counts
 * one message.
 **/
static void req_async_case43(void **state)
{
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.earlier_measurements = true;
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    libspdm_async_test_compare_measurement(
        state, &session_id, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_int_equal(m_state.wait_send_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1);
    assert_int_equal(m_async_result.request_sequence_number, 1);
    assert_int_equal(m_async_result.response_sequence_number, 1);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_ASYNC_TEST_SESSION */

/**
 * Test 44: the Integrator cancels libspdm_async_get_measurement_ex2 while it waits for
 * MEASUREMENTS. The measurement transcript is not empty before.
 * Expected behavior: libspdm_async_cancel ends the operation and leaves what
 * libspdm_get_measurement_ex2 leaves when it cannot receive MEASUREMENTS: the measurement
 * transcript is empty, and the buffers hold no result. MEASUREMENTS, which arrives later, is
 * not accepted and not written to the buffers of the canceled operation. A new operation then
 * verifies the signature of its MEASUREMENTS and writes its own buffers only.
 **/
static void req_async_case44(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.earlier_measurements = true;

    m_setting.receive_fail = true;
    libspdm_async_test_get_measurement(
        state, false, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_synchronous_measurement, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_RECEIVE_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    libspdm_async_test_assert_no_measurement(&m_synchronous_measurement);
    m_setting.receive_fail = false;

    spdm_context = libspdm_async_test_new_measurement_context(state, NULL);
    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_other_measurement, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_int_equal(m_state.request_count, 1);
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));

    /* MEASUREMENTS does not arrive in time. */
    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);
    libspdm_async_test_get_message_m(spdm_context, NULL, &m_other_measurement);
    assert_memory_equal(&m_other_measurement, &m_synchronous_measurement,
                        sizeof(m_synchronous_measurement));

    /* MEASUREMENTS arrives late. */
    status = libspdm_async_test_process_message(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    libspdm_async_test_assert_no_measurement(&m_other_measurement);

    /* GET_MEASUREMENTS is outstanding: a new connection comes first. */
    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_async_measurement, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    libspdm_async_test_reconnect_measurement(spdm_context);

    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_async_measurement, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_async_measurement, 1, 1);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
    libspdm_async_test_assert_no_measurement(&m_other_measurement);
    assert_int_equal(m_state.request_count, 2);
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 45: the signature of MEASUREMENTS is not the signature of the Responder. The measurement
 * transcript is not empty before.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_VERIF_FAIL, and the measurement
 * transcript is empty. No measurement block is returned. The result is the same as with
 * libspdm_get_measurement_ex2.
 **/
static void req_async_case45(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.wrong_signature = true;
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_VERIF_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    assert_int_equal(m_async_measurement.number_of_blocks, LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(m_async_measurement.measurement_record[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 46: MEASUREMENTS has a number of measurement blocks that the Requester does not accept.
 * The measurement transcript is not empty before.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_INVALID_MSG_FIELD before the
 * signature is verified, and the measurement transcript is empty, as with
 * libspdm_get_measurement_ex2. Nothing is written to the buffers.
 **/
static void req_async_case46(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.wrong_number_of_blocks = true;
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    libspdm_async_test_assert_no_measurement(&m_async_measurement);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 47: the Responder answers GET_MEASUREMENTS with a message that the transport layer cannot
 * decode. The measurement transcript is not empty before.
 * Expected behavior: the operation ends with the status of
 * libspdm_transport_decode_message_func, and the measurement transcript is empty, as with
 * libspdm_get_measurement_ex2 when it cannot receive MEASUREMENTS.
 **/
static void req_async_case47(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* No response to GET_MEASUREMENTS was decoded. */
    m_setting.restart = true;
    m_setting.invalid_message_type_code = SPDM_GET_MEASUREMENTS;
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    /* The status of the transport layer of the unit tests for such a message. */
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    libspdm_async_test_assert_no_measurement(&m_async_measurement);
    assert_int_equal(m_state.wait_response_count, 1);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 48: the transport cannot send GET_MEASUREMENTS: at once, and after it has returned
 * LIBSPDM_STATUS_SEND_PENDING twice. The measurement transcript is not empty before.
 * Expected behavior: libspdm_async_get_measurement_ex2, or libspdm_async_continue, returns the
 * status of libspdm_device_send_message_func, and no operation is running. The measurement
 * transcript is kept. The result, with the message log, is the same as with
 * libspdm_get_measurement_ex2 and a transport that fails at once.
 **/
static void req_async_case48(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* The request was given to the transport, and what the Responder got of it is not known. */
    m_setting.restart = true;
    m_setting.send_fail_code = SPDM_GET_MEASUREMENTS;
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_ASYNC_TEST_SEND_STATUS);
    assert_int_equal(m_synchronous_result.request_count, 0);
    assert_false(m_synchronous_measurement.message_m_empty);
    libspdm_async_test_assert_no_measurement(&m_async_measurement);
    assert_int_equal(m_state.send_call_count, 1);
    assert_int_equal(m_state.wait_response_count, 0);

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_ASYNC_TEST_SEND_STATUS);
    assert_int_equal(m_synchronous_result.request_count, 0);
    assert_false(m_synchronous_measurement.message_m_empty);
    assert_int_equal(m_state.wait_send_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT + 1);

    libspdm_async_test_free_cert_chain();
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * Test 49: the Requester and the Responder support chunks, and the Requester has the smallest
 * DataTransferSize of SPDM 1.2. MEASUREMENTS is larger, and the Responder answers with
 * ERROR(LargeResponse). The measurement transcript is not empty before.
 * Expected behavior: an asynchronous operation does not read a large SPDM response. The
 * operation ends with LIBSPDM_STATUS_ERROR_PEER, the measurement transcript is empty, and
 * nothing is written to the buffers. CHUNK_GET is not sent, and libspdm does not call
 * libspdm_device_receive_message_func or libspdm_sleep. The Responder keeps the large SPDM
 * response, so libspdm requires a new connection.
 * If MEASUREMENTS fits the DataTransferSize of the Requester, the operation returns the
 * measurement block as libspdm_get_measurement_ex2 does.
 **/
static void req_async_case49(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_get_measurements_request_t *spdm_request;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.data_transfer_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;
    m_setting.earlier_measurements = true;

    libspdm_async_test_get_measurement(
        state, true, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_async_measurement, &m_async_result);
    assert_int_equal(m_async_result.status, LIBSPDM_STATUS_ERROR_PEER);
    assert_int_equal(m_async_result.connection_state, LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    assert_true(m_async_measurement.message_m_empty);
    libspdm_async_test_assert_no_measurement(&m_async_measurement);

    /* GET_MEASUREMENTS was sent, and nothing after it. */
    assert_int_equal(m_state.wait_response_count, 1);
    assert_int_equal(m_state.send_call_count, 1);
    assert_int_equal(m_state.request_count, 1);
    spdm_request = libspdm_async_test_get_measurements_request(m_async_result.log, 0);
    assert_int_equal(spdm_request->header.request_response_code, SPDM_GET_MEASUREMENTS);

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    assert_false(spdm_context->chunk_context.get.chunk_in_use);

    m_setting.data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;
    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

/**
 * Test 50: libspdm_async_get_measurement_ex2 is called again while the operation waits for
 * MEASUREMENTS. The second call asks for all measurement blocks without a signature.
 * Expected behavior: the second call returns LIBSPDM_STATUS_INVALID_STATE_LOCAL. wait still says
 * what the running operation waits for, nothing is sent, and the buffers of the second call are
 * not written. The running operation is not disturbed: it verifies the signature and returns
 * the measurement block that it asked for.
 **/
static void req_async_case50(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_test_new_measurement_context(state, NULL);

    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_async_measurement, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, 0,
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
        &m_other_measurement, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_CRYPTO_RESPONSE_TIMEOUT);
    assert_true(spdm_context->async_context.running);
    assert_int_equal(m_state.send_call_count, 1);

    status = libspdm_async_test_run(spdm_context, LIBSPDM_STATUS_SUCCESS, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_async_measurement, 1, 1);
    assert_int_equal(m_async_measurement.content_changed,
                     SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
    libspdm_async_test_assert_no_measurement(&m_other_measurement);
    assert_int_equal(m_other_measurement.requester_nonce[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(m_state.request_count, 1);
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 51: libspdm_async_get_measurement_ex2 with NULL for each parameter that may be NULL:
 * the requester context, the content change, the nonces and the opaque data. The connection
 * has SPDM 1.3, and an operation with a requester context has ended before.
 * Expected behavior: the operation sends GET_MEASUREMENTS with a requester context of zeros and
 * with a nonce that libspdm makes, verifies the signature of MEASUREMENTS and returns the
 * measurement block, as libspdm_get_measurement_ex2 does with these parameters.
 **/
static void req_async_case51(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.version_13 = true;

    spdm_context = libspdm_async_test_new_measurement_context(state, NULL);
    libspdm_async_test_init_measurement(&m_synchronous_measurement);
    status = libspdm_get_measurement_ex2(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0,
        NULL, NULL, &m_synchronous_measurement.number_of_blocks,
        &m_synchronous_measurement.measurement_record_length,
        m_synchronous_measurement.measurement_record, NULL, NULL, NULL, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
    libspdm_async_test_assert_requester_context(
        libspdm_async_test_get_measurements_request(m_state.log, 0), 0);

    spdm_context = libspdm_async_test_new_measurement_context(state, NULL);
    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_other_measurement, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_requester_context(
        libspdm_async_test_get_measurements_request(m_state.log, 0),
        LIBSPDM_ASYNC_TEST_REQUESTER_CONTEXT_VALUE);

    libspdm_async_test_init_measurement(&m_async_measurement);
    status = libspdm_async_get_measurement_ex2(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0,
        NULL, NULL, &m_async_measurement.number_of_blocks,
        &m_async_measurement.measurement_record_length,
        m_async_measurement.measurement_record, NULL, NULL, NULL, NULL, NULL, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
    assert_int_equal(m_state.request_count, 2);
    assert_int_equal(m_state.receive_call_count, 0);
    assert_int_equal(g_libspdm_async_test_sleep_count, 0);
    libspdm_async_test_assert_requester_context(
        libspdm_async_test_get_measurements_request(m_state.log, 1), 0);

    /* The measurement block and its number, and nothing in the other buffers. */
    assert_int_equal(m_async_measurement.number_of_blocks, 1);
    assert_memory_equal(&m_async_measurement, &m_synchronous_measurement,
                        sizeof(m_synchronous_measurement));
    assert_int_equal(m_async_measurement.responder_nonce[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);

    libspdm_async_test_free_cert_chain();
}

#if (LIBSPDM_RESPOND_IF_READY_SUPPORT) && (LIBSPDM_ASYNC_TEST_SESSION)
/**
 * Test 52: in a session, the Responder answers GET_MEASUREMENTS with Busy, the next
 * GET_MEASUREMENTS with ResponseNotReady, and then RESPOND_IF_READY with MEASUREMENTS. The
 * transport does not send a message at once. The measurement transcript of the session is not
 * empty before.
 * Expected behavior: each request and each response, also Busy and ResponseNotReady, is a
 * secured message of the session. The operation tells the Integrator to wait for the retry
 * delay time and for the time that the Responder asked for, and for each send. The signature of
 * MEASUREMENTS is verified. The requests and the result are the same as with
 * libspdm_get_measurement_ex2, and so are the sequence numbers of the session.
 **/
static void req_async_case52(void **state)
{
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_code = SPDM_GET_MEASUREMENTS;
    m_setting.busy_count = 1;
    m_setting.not_ready = true;
    m_setting.earlier_measurements = true;
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    libspdm_async_test_compare_measurement(
        state, &session_id, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_synchronous_measurement, 1, 1);
    assert_true(m_synchronous_measurement.message_m_empty);

    /* GET_MEASUREMENTS, GET_MEASUREMENTS again after Busy, and RESPOND_IF_READY. */
    assert_int_equal(m_synchronous_result.request_count, 3);
    assert_int_equal(m_state.wait_time_count, 2);
    assert_int_equal(m_state.wait_time_us,
                     LIBSPDM_ASYNC_TEST_RETRY_DELAY_TIME +
                     ((uint64_t)1 << LIBSPDM_ASYNC_TEST_RD_EXPONENT));
    assert_int_equal(m_state.wait_send_count, 3 * LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_async_result.request_sequence_number, 3);
    assert_int_equal(m_async_result.response_sequence_number, 3);

    libspdm_async_test_free_cert_chain();
}
#endif /* (LIBSPDM_RESPOND_IF_READY_SUPPORT) && (LIBSPDM_ASYNC_TEST_SESSION) */

/**
 * Test 53: the Integrator cancels libspdm_async_get_measurement_ex2 while the send of
 * GET_MEASUREMENTS is pending. The measurement transcript is not empty before.
 * Expected behavior: libspdm_async_cancel ends the operation, releases the sender buffer, and
 * leaves what libspdm_get_measurement_ex2 leaves when the transport cannot send
 * GET_MEASUREMENTS: the measurement transcript is kept, and the buffers hold no result. A new
 * operation then verifies the signature of its MEASUREMENTS, which the Responder made over
 * the earlier messages too.
 **/
static void req_async_case53(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.earlier_measurements = true;

    m_setting.send_fail_code = SPDM_GET_MEASUREMENTS;
    libspdm_async_test_get_measurement(
        state, false, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_synchronous_measurement, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_ASYNC_TEST_SEND_STATUS);
    assert_false(m_synchronous_measurement.message_m_empty);
    libspdm_async_test_assert_no_measurement(&m_synchronous_measurement);
    m_setting.send_fail_code = 0;

    m_setting.send_pending_count = LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT;
    spdm_context = libspdm_async_test_new_measurement_context(state, NULL);
    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_other_measurement, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_SEND);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_TEST_RTT);
    assert_non_null(spdm_context->sender_buffer);
    assert_int_equal(m_state.request_count, 0);

    /* The transport has not sent GET_MEASUREMENTS when the time for the send is over. */
    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_null(spdm_context->sender_buffer);
    /* The transport of the Integrator drops the message. */
    m_state.send_in_progress = false;
    libspdm_async_test_get_message_m(spdm_context, NULL, &m_other_measurement);
    assert_memory_equal(&m_other_measurement, &m_synchronous_measurement,
                        sizeof(m_synchronous_measurement));

    m_setting.send_pending_count = 0;
    /* libspdm gave GET_MEASUREMENTS to the transport, which can have begun to send it: a new
     * connection comes first. */
    libspdm_async_test_reconnect_measurement(spdm_context);
    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_async_measurement, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_async_measurement, 1, 1);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
    libspdm_async_test_assert_no_measurement(&m_other_measurement);
    assert_int_equal(m_state.request_count, 1);
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 80: the Responder answers GET_MEASUREMENTS with Busy, and the Integrator cancels the
 * operation while it waits to send GET_MEASUREMENTS again.
 * Expected behavior: the Responder answered the request, so libspdm does not require a new
 * connection: the connection state is the same. Busy has reset L1/L2 in the Requester and in
 * the Responder, and a new operation gets MEASUREMENTS whose signature verifies.
 **/
static void req_async_case80(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.busy_code = SPDM_GET_MEASUREMENTS;
    m_setting.busy_count = 1;
    m_setting.earlier_measurements = true;

    spdm_context = libspdm_async_test_new_measurement_context(state, NULL);
    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_other_measurement, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    status = libspdm_async_test_step(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);

    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AUTHENTICATED);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));

    status = libspdm_async_test_start_measurement(
        spdm_context, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        &m_async_measurement, &wait);
    status = libspdm_async_test_run(spdm_context, status, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_test_assert_measurement_record(&m_async_measurement, 1, 1);
    libspdm_async_test_assert_no_measurement(&m_other_measurement);
    assert_int_equal(m_state.request_count, 2);
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 83: the operation of libspdm_get_measurement gets one measurement block without a
 * signature, and the operation of libspdm_get_measurement_ex gets one with a signature.
 * Expected behavior: the request and the result are the same as with the synchronous function.
 * The operation of libspdm_get_measurement does not return the nonces or the opaque data.
 **/
static void req_async_case83(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.earlier_measurements = true;

    /* libspdm_get_measurement has no parameter for the nonce of the Requester, so the nonce of
     * a request with a signature is not the same in the two runs. */
    m_setting.measurement_function = 1;
    libspdm_async_test_compare_measurement(state, NULL, 0, 1,
                                           LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_int_equal(m_async_measurement.number_of_blocks, 1);
    assert_false(m_async_measurement.message_m_empty);
    assert_int_equal(m_async_measurement.responder_nonce[0], LIBSPDM_ASYNC_TEST_NOT_WRITTEN);
    assert_int_equal(m_async_measurement.opaque_data_size,
                     sizeof(m_async_measurement.opaque_data));

    m_setting.measurement_function = 2;
    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1,
        LIBSPDM_ASYNC_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_synchronous_result.request_count, 1);
    libspdm_async_test_assert_measurement_record(&m_async_measurement, 1, 1);
    assert_true(m_async_measurement.message_m_empty);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 82: the Responder answers GET_MEASUREMENTS with a message that is not MEASUREMENTS and
 * not ERROR.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_INVALID_MSG_FIELD, as
 * libspdm_get_measurement_ex2 does. The message does not show that the Responder answered
 * GET_MEASUREMENTS, so libspdm requires a new connection. It does not after MEASUREMENTS that
 * it does not accept, as in test 45.
 **/
static void req_async_case82(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.restart = true;
    m_setting.other_response = true;
    m_setting.earlier_measurements = true;

    libspdm_async_test_compare_measurement(
        state, NULL, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_synchronous_result.request_count, 1);
    assert_true(m_synchronous_measurement.message_m_empty);
    libspdm_async_test_assert_no_measurement(&m_async_measurement);

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 87: MEASUREMENTS without a signature has a measurement record that is larger than the
 * buffer of the Integrator.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_BUFFER_TOO_SMALL, and the
 * measurement transcript is empty. The Responder answered GET_MEASUREMENTS, so no new
 * connection is required. The Responder has the exchange in L1/L2 and the Requester has not, so
 * the signature of the next MEASUREMENTS does not verify. If GET_DIGESTS is sent before it,
 * which starts L1/L2 again on both sides, the signature verifies. Each result is the same as
 * with the synchronous functions.
 **/
static void req_async_case87(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_test_measurement_t *measurement;
    libspdm_async_wait_t wait;
    uint32_t record_length;
    size_t index;
    size_t round;
    bool is_async;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* One byte less than the measurement record of all measurement blocks. */
    record_length = (uint32_t)(LIBSPDM_ASYNC_TEST_BLOCK_COUNT *
                               (sizeof(spdm_measurement_block_dmtf_t) +
                                libspdm_get_measurement_hash_size(
                                    g_libspdm_use_measurement_hash_algo)) - 1);

    for (index = 0; index < 2; index++) {
        is_async = (index == 1);
        measurement = is_async ? &m_async_measurement : &m_synchronous_measurement;
        spdm_context = libspdm_async_test_new_measurement_context(state, NULL);

        for (round = 0; round < 2; round++) {
            m_setting.record_length = record_length;
            status = libspdm_async_test_run_measurement(
                spdm_context, is_async, NULL, 0,
                SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
                measurement);
            m_setting.record_length = 0;
            assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
            assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
            assert_int_not_equal(m_state.l1l2_size, 0);
            assert_int_equal(spdm_context->connection_info.connection_state,
                             LIBSPDM_CONNECTION_STATE_AUTHENTICATED);
            assert_false(spdm_context->async_context.running);

            if (round == 1) {
                if (is_async) {
                    status = libspdm_async_get_digest(spdm_context, NULL,
                                                      &m_async_digest.slot_mask,
                                                      m_async_digest.total_digest_buffer, &wait);
                    status = libspdm_async_test_run(spdm_context, status, &wait);
                } else {
                    status = libspdm_get_digest(spdm_context, NULL,
                                                &m_synchronous_digest.slot_mask,
                                                m_synchronous_digest.total_digest_buffer);
                }
                assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
                assert_int_equal(m_state.l1l2_size, 0);
            }

            status = libspdm_async_test_run_measurement(
                spdm_context, is_async, NULL,
                SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, measurement);
            if (round == 0) {
                assert_int_equal(status, LIBSPDM_STATUS_VERIF_FAIL);
            } else {
                assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
                libspdm_async_test_assert_measurement_record(measurement, 1, 1);
            }
            assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
            assert_int_equal(m_state.l1l2_size, 0);
        }

        /* GET_MEASUREMENTS four times, and GET_DIGESTS. */
        assert_int_equal(m_state.request_count, 5);
    }
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}

#if LIBSPDM_ASYNC_TEST_SESSION
/**
 * Test 54: in a session, the Responder answers GET_MEASUREMENTS with ERROR(DecryptError).
 * Expected behavior: the operation ends with LIBSPDM_STATUS_SESSION_MSG_ERROR and the Requester
 * has freed the session, as with libspdm_get_measurement_ex2. Nothing is written to the
 * buffers.
 **/
static void req_async_case54(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.decrypt_error = true;
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    libspdm_async_test_compare_measurement(
        state, &session_id, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1, 0);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_int_equal(m_synchronous_result.request_count, 1);
    libspdm_async_test_assert_no_measurement(&m_async_measurement);

    spdm_test_context = *state;
    assert_null(libspdm_async_test_get_session_info(spdm_test_context->spdm_context,
                                                    &session_id));

    libspdm_async_test_free_cert_chain();
}

/**
 * Test 81: in a session, the Integrator stops waiting for MEASUREMENTS and cancels the
 * operation.
 * Expected behavior: GET_MEASUREMENTS is outstanding, so libspdm requires a new connection. The
 * connection state is that before GET_VERSION and the session is freed, which a new connection
 * does to each session. A start function and a synchronous function do not send a request.
 **/
static void req_async_case81(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint32_t session_id;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_TEST_SESSION_ID;

    spdm_context = libspdm_async_test_new_measurement_context(state, &session_id);
    status = libspdm_async_test_start_measurement(
        spdm_context, &session_id, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
        1, &m_other_measurement, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(m_state.request_count, 1);

    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(spdm_context->async_context.running);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    assert_null(libspdm_async_test_get_session_info(spdm_context, &session_id));

    status = libspdm_async_test_start_measurement(
        spdm_context, &session_id, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
        1, &m_async_measurement, &wait);
    assert_true(LIBSPDM_STATUS_IS_ERROR(status));
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_false(spdm_context->async_context.running);
    status = libspdm_get_measurement(
        spdm_context, NULL, 0, 1, 0, &m_async_measurement.content_changed,
        &m_async_measurement.number_of_blocks,
        &m_async_measurement.measurement_record_length,
        m_async_measurement.measurement_record);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    libspdm_async_test_assert_no_measurement(&m_other_measurement);
    assert_int_equal(m_state.request_count, 1);
    assert_int_equal(m_state.receive_call_count, 0);

    libspdm_async_test_free_cert_chain();
}
#endif /* LIBSPDM_ASYNC_TEST_SESSION */
#endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */

int libspdm_req_async_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_async_case1),
        cmocka_unit_test(req_async_case2),
        cmocka_unit_test(req_async_case3),
        cmocka_unit_test(req_async_case4),
        cmocka_unit_test(req_async_case5),
        cmocka_unit_test(req_async_case6),
        cmocka_unit_test(req_async_case7),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        cmocka_unit_test(req_async_case8),
        cmocka_unit_test(req_async_case9),
        cmocka_unit_test(req_async_case78),
        cmocka_unit_test(req_async_case79),
        cmocka_unit_test(req_async_case10),
        cmocka_unit_test(req_async_case84),
        cmocka_unit_test(req_async_case89),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        cmocka_unit_test(req_async_case11),
        cmocka_unit_test(req_async_case12),
        #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        cmocka_unit_test(req_async_case13),
        cmocka_unit_test(req_async_case14),
        cmocka_unit_test(req_async_case15),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        cmocka_unit_test(req_async_case16),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        #if LIBSPDM_ASYNC_TEST_SESSION
        cmocka_unit_test(req_async_case17),
        cmocka_unit_test(req_async_case18),
        #endif /* LIBSPDM_ASYNC_TEST_SESSION */
        cmocka_unit_test(req_async_case19),
        #if LIBSPDM_ASYNC_TEST_SESSION
        cmocka_unit_test(req_async_case86),
        #endif /* LIBSPDM_ASYNC_TEST_SESSION */
        cmocka_unit_test(req_async_case20),
        cmocka_unit_test(req_async_case21),
        cmocka_unit_test(req_async_case22),
        cmocka_unit_test(req_async_case23),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        cmocka_unit_test(req_async_case24),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        #if LIBSPDM_ASYNC_TEST_SESSION
        cmocka_unit_test(req_async_case25),
        #endif /* LIBSPDM_ASYNC_TEST_SESSION */
        cmocka_unit_test(req_async_case26),
        cmocka_unit_test(req_async_case27),
        cmocka_unit_test(req_async_case28),
        cmocka_unit_test(req_async_case29),
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        cmocka_unit_test(req_async_case30),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
        cmocka_unit_test(req_async_case31),
        cmocka_unit_test(req_async_case32),
        cmocka_unit_test(req_async_case33),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        cmocka_unit_test(req_async_case34),
        cmocka_unit_test(req_async_case35),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        #if LIBSPDM_ASYNC_TEST_MEASUREMENT
        cmocka_unit_test(req_async_case36),
        cmocka_unit_test(req_async_case37),
        cmocka_unit_test(req_async_case38),
        cmocka_unit_test(req_async_case39),
        cmocka_unit_test(req_async_case40),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        cmocka_unit_test(req_async_case41),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        #if LIBSPDM_ASYNC_TEST_SESSION
        cmocka_unit_test(req_async_case42),
        cmocka_unit_test(req_async_case43),
        #endif /* LIBSPDM_ASYNC_TEST_SESSION */
        cmocka_unit_test(req_async_case44),
        cmocka_unit_test(req_async_case45),
        cmocka_unit_test(req_async_case46),
        cmocka_unit_test(req_async_case47),
        cmocka_unit_test(req_async_case48),
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        cmocka_unit_test(req_async_case49),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
        cmocka_unit_test(req_async_case50),
        cmocka_unit_test(req_async_case51),
        #if (LIBSPDM_RESPOND_IF_READY_SUPPORT) && (LIBSPDM_ASYNC_TEST_SESSION)
        cmocka_unit_test(req_async_case52),
        #endif /* (LIBSPDM_RESPOND_IF_READY_SUPPORT) && (LIBSPDM_ASYNC_TEST_SESSION) */
        cmocka_unit_test(req_async_case53),
        cmocka_unit_test(req_async_case80),
        cmocka_unit_test(req_async_case82),
        cmocka_unit_test(req_async_case87),
        cmocka_unit_test(req_async_case83),
        #if LIBSPDM_ASYNC_TEST_SESSION
        cmocka_unit_test(req_async_case54),
        cmocka_unit_test(req_async_case81),
        #endif /* LIBSPDM_ASYNC_TEST_SESSION */
        #endif /* LIBSPDM_ASYNC_TEST_MEASUREMENT */
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        true,
        send_message,
        receive_message,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */
