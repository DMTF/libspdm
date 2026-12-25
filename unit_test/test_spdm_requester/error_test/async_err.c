/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_ENABLE_ASYNC_REQUESTER

#define LIBSPDM_ASYNC_ERR_TEST_RTT 5000
/* The time that the Requester waits for the response to a request of VCA. */
#define LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT (LIBSPDM_ASYNC_ERR_TEST_RTT + SPDM_ST1_VALUE_US)
#define LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT 2
#define LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES 3
#define LIBSPDM_ASYNC_ERR_TEST_RETRY_DELAY_TIME 700
#define LIBSPDM_ASYNC_ERR_TEST_RD_EXPONENT 3
#define LIBSPDM_ASYNC_ERR_TEST_RD_TM 2
#define LIBSPDM_ASYNC_ERR_TEST_TOKEN 0x5A
/* A message type that the transport layer of the unit tests does not know. */
#define LIBSPDM_ASYNC_ERR_TEST_INVALID_MESSAGE_TYPE 0xFF
#define LIBSPDM_ASYNC_ERR_TEST_NO_SESSION_ID 0x12345678
#define LIBSPDM_ASYNC_ERR_TEST_LOG_SIZE 0x400
/* The size of a buffer for a certificate chain that libspdm must not write. */
#define LIBSPDM_ASYNC_ERR_TEST_CERT_CHAIN_SIZE 0x100
/* The size of a buffer for a measurement record that libspdm must not write. */
#define LIBSPDM_ASYNC_ERR_TEST_RECORD_SIZE 0x100
/* What a test fills a buffer with that libspdm must not write. */
#define LIBSPDM_ASYNC_ERR_TEST_NOT_WRITTEN 0xEE
/* More steps than an operation of these tests takes. An operation that does not end fails. */
#define LIBSPDM_ASYNC_ERR_TEST_MAX_STEP_COUNT 0x100
#define LIBSPDM_ASYNC_ERR_TEST_MESSAGE_SIZE (LIBSPDM_TEST_TRANSPORT_HEADER_SIZE + \
                                             LIBSPDM_MAX_SPDM_MSG_SIZE + \
                                             LIBSPDM_TEST_TRANSPORT_TAIL_SIZE)

#pragma pack(1)
typedef struct {
    spdm_message_header_t header;
    uint8_t reserved;
    uint8_t version_number_entry_count;
    spdm_version_number_t version_number_entry[1];
} libspdm_async_err_test_version_response_t;
#pragma pack()

/* How the mock Responder and the mock transport behave. A test case sets it. */
typedef struct {
    /* How often send_message returns LIBSPDM_STATUS_SEND_PENDING for each message. */
    size_t send_pending_count;
    /* The request that send_message cannot send, or 0 for none. */
    uint8_t send_fail_code;
    /* The request that the mock Responder does not answer with its response, or 0 for none. It
     * answers with a message that has response_code. */
    uint8_t request_code;
    uint8_t response_code;
    /* If response_code is SPDM_ERROR: the error code, and RDTM of ResponseNotReady. */
    uint8_t error_code;
    uint8_t rd_tm;
    /* The transport message of each response has LIBSPDM_ASYNC_ERR_TEST_INVALID_MESSAGE_TYPE. */
    bool invalid_message_type;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* If not 0, RESPOND_IF_READY is answered with ERROR with this error code. */
    uint8_t respond_if_ready_error_code;
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* The mock Responder does not support chunks, and NEGOTIATE_ALGORITHMS of the Requester is
     * larger than its DataTransferSize. */
    bool small_responder;
    /* The Requester supports chunks, and its NEGOTIATE_ALGORITHMS is larger than the
     * DataTransferSize of the mock Responder: it is a large SPDM request. */
    bool large_request;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    /* The asynchronous operation ends while its exchange with the Responder is not complete:
     * the Responder did not answer the request, or it can still hold a chunk transfer. libspdm
     * then requires a new connection, which the synchronous function does not. */
    bool restart;
} libspdm_async_err_test_setting_t;

/* What the mock Responder and the mock transport keep for one Requester context. */
typedef struct {
    /* The message that send_message has returned LIBSPDM_STATUS_SEND_PENDING for. */
    bool send_in_progress;
    size_t send_pending_left;
    size_t send_size;
    uint8_t send_copy[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];

    size_t send_call_count;
    size_t receive_call_count;

    /* The SPDM request that was sent last, and the number of requests that were sent. */
    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t request_count;

    /* What libspdm told the Integrator to wait for. */
    size_t wait_response_count;
    size_t wait_send_count;
    size_t wait_time_count;
    uint64_t wait_time_us;
} libspdm_async_err_test_state_t;

/* What a synchronous function and its asynchronous operation are compared in. */
typedef struct {
    libspdm_return_t status;
    libspdm_connection_state_t connection_state;
    size_t request_count;
    size_t message_a_size;
    uint8_t message_a[LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE];
    #if LIBSPDM_ENABLE_MSG_LOG
    size_t msg_log_size;
    uint8_t msg_log[LIBSPDM_ASYNC_ERR_TEST_LOG_SIZE];
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
} libspdm_async_err_test_result_t;

/* How often libspdm_sleep was called. See libspdm_sleep in the tests of the asynchronous
 * Requester. */
extern size_t g_libspdm_async_test_sleep_count;

static libspdm_async_err_test_setting_t m_setting;
static libspdm_async_err_test_state_t m_state;
static libspdm_async_err_test_result_t m_synchronous_result;
static libspdm_async_err_test_result_t m_async_result;

/* The SPDM response, with room for the transport header before it. */
static uint8_t m_response_buffer[LIBSPDM_ASYNC_ERR_TEST_MESSAGE_SIZE];
#if LIBSPDM_ENABLE_MSG_LOG
static uint8_t m_msg_log_buffer[LIBSPDM_ASYNC_ERR_TEST_LOG_SIZE];
#endif /* LIBSPDM_ENABLE_MSG_LOG */

/**
 * The mock transport. It can fail to send a request. The mock Responder gets a request that it
 * sends.
 * It can tell libspdm that it has not sent the message yet. libspdm must then give it the same
 * message again.
 **/
static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    const spdm_message_header_t *spdm_request;
    size_t spdm_request_size;

    m_state.send_call_count++;

    assert_int_equal(timeout, LIBSPDM_ASYNC_ERR_TEST_RTT);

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

    assert_true(request_size >= sizeof(libspdm_test_message_header_t) +
                sizeof(spdm_message_header_t));
    spdm_request = (const void *)((const uint8_t *)request +
                                  sizeof(libspdm_test_message_header_t));
    spdm_request_size = request_size - sizeof(libspdm_test_message_header_t);
    assert_true(spdm_request_size <= sizeof(m_state.request));

    if (spdm_request->request_response_code == m_setting.send_fail_code) {
        return LIBSPDM_STATUS_SEND_FAIL;
    }

    libspdm_copy_mem(m_state.request, sizeof(m_state.request), spdm_request, spdm_request_size);
    m_state.request_count++;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * The mock Responder. It builds the SPDM response to the request that the Requester sent last.
 **/
static size_t libspdm_async_err_test_build_response(void *response)
{
    const spdm_message_header_t *spdm_request;
    uint8_t request_code;
    spdm_error_response_data_response_not_ready_t *spdm_response;
    libspdm_async_err_test_version_response_t *version_response;
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    spdm_capabilities_response_t *capabilities_response;
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    spdm_request = (const void *)m_state.request;
    request_code = spdm_request->request_response_code;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    if (request_code == SPDM_RESPOND_IF_READY) {
        if (m_setting.respond_if_ready_error_code != 0) {
            spdm_response = response;
            libspdm_zero_mem(spdm_response, sizeof(spdm_error_response_data_response_not_ready_t));
            spdm_response->header.spdm_version = spdm_request->spdm_version;
            spdm_response->header.request_response_code = SPDM_ERROR;
            spdm_response->header.param1 = m_setting.respond_if_ready_error_code;
            return sizeof(spdm_message_header_t);
        }
        /* It is answered as the request that it names is answered. */
        request_code = spdm_request->param1;
    }
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    if (request_code == m_setting.request_code) {
        spdm_response = response;
        libspdm_zero_mem(spdm_response, sizeof(spdm_error_response_data_response_not_ready_t));
        spdm_response->header.spdm_version = spdm_request->spdm_version;
        spdm_response->header.request_response_code = m_setting.response_code;
        spdm_response->header.param1 = m_setting.error_code;
        if ((m_setting.response_code != SPDM_ERROR) ||
            (m_setting.error_code != SPDM_ERROR_CODE_RESPONSE_NOT_READY)) {
            return sizeof(spdm_message_header_t);
        }
        spdm_response->extend_error_data.rd_exponent = LIBSPDM_ASYNC_ERR_TEST_RD_EXPONENT;
        spdm_response->extend_error_data.request_code = request_code;
        spdm_response->extend_error_data.token = LIBSPDM_ASYNC_ERR_TEST_TOKEN;
        spdm_response->extend_error_data.rd_tm = m_setting.rd_tm;
        return sizeof(spdm_error_response_data_response_not_ready_t);
    }

    switch (request_code) {
    case SPDM_GET_VERSION:
        version_response = response;
        libspdm_zero_mem(version_response, sizeof(libspdm_async_err_test_version_response_t));
        version_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
        version_response->header.request_response_code = SPDM_VERSION;
        version_response->version_number_entry_count = 1;
        version_response->version_number_entry[0] = SPDM_MESSAGE_VERSION_12 <<
                                                    SPDM_VERSION_NUMBER_SHIFT_BIT;
        return sizeof(libspdm_async_err_test_version_response_t);
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    case SPDM_GET_CAPABILITIES:
        /* The Responder supports chunks, and has the smallest DataTransferSize of SPDM 1.2. */
        capabilities_response = response;
        libspdm_zero_mem(capabilities_response, sizeof(spdm_capabilities_response_t));
        capabilities_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        capabilities_response->header.request_response_code = SPDM_CAPABILITIES;
        capabilities_response->flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
        capabilities_response->data_transfer_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;
        capabilities_response->max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
        if (m_setting.small_responder) {
            /* It does not support chunks: its largest SPDM message is its DataTransferSize. */
            capabilities_response->flags = 0;
            capabilities_response->max_spdm_msg_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;
        }
        return sizeof(spdm_capabilities_response_t);
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    default:
        assert_true(false);
        return 0;
    }
}

/**
 * Get the transport message that the mock Responder answers with.
 **/
static void libspdm_async_err_test_get_message(void *spdm_context,
                                               size_t *message_size, void **message)
{
    libspdm_return_t status;
    uint8_t *spdm_response;
    size_t spdm_response_size;
    libspdm_test_message_header_t *test_message_header;

    spdm_response = m_response_buffer + LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    spdm_response_size = libspdm_async_err_test_build_response(spdm_response);

    *message = NULL;
    *message_size = sizeof(m_response_buffer) - LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    status = libspdm_transport_test_encode_message(spdm_context, NULL, false, false,
                                                   spdm_response_size, spdm_response,
                                                   message_size, message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    if (m_setting.invalid_message_type) {
        test_message_header = *message;
        test_message_header->message_type = LIBSPDM_ASYNC_ERR_TEST_INVALID_MESSAGE_TYPE;
    }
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

    assert_int_equal(timeout, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    libspdm_async_err_test_get_message(spdm_context, &message_size, &message);
    assert_true(message_size <= *response_size);
    libspdm_copy_mem(*response, *response_size, message, message_size);
    *response_size = message_size;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Give libspdm the message that the mock Responder answers with, in a block of exactly its size.
 * libspdm must not change the message.
 **/
static libspdm_return_t libspdm_async_err_test_process_message(libspdm_context_t *spdm_context,
                                                               libspdm_async_wait_t *wait)
{
    libspdm_return_t status;
    void *message;
    size_t message_size;
    uint8_t *integrator_message;

    libspdm_async_err_test_get_message(spdm_context, &message_size, &message);

    integrator_message = malloc(message_size);
    assert_non_null(integrator_message);
    libspdm_copy_mem(integrator_message, message_size, message, message_size);

    status = libspdm_async_process_message(spdm_context, message_size, integrator_message, wait);
    assert_memory_equal(integrator_message, message, message_size);

    free(integrator_message);

    return status;
}

/**
 * Do what an Integrator does until the operation ends.
 *
 * @param  status  What the function that started the operation returned.
 **/
static libspdm_return_t libspdm_async_err_test_run(libspdm_context_t *spdm_context,
                                                   libspdm_return_t status,
                                                   libspdm_async_wait_t *wait)
{
    size_t step_count;

    step_count = 0;
    while (!LIBSPDM_STATUS_IS_ERROR(status) && (wait->kind != LIBSPDM_ASYNC_WAIT_NONE)) {
        assert_true(step_count < LIBSPDM_ASYNC_ERR_TEST_MAX_STEP_COUNT);
        step_count++;
        switch (wait->kind) {
        case LIBSPDM_ASYNC_WAIT_RESPONSE:
            m_state.wait_response_count++;
            assert_int_equal(wait->time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);
            status = libspdm_async_err_test_process_message(spdm_context, wait);
            break;
        case LIBSPDM_ASYNC_WAIT_SEND:
            m_state.wait_send_count++;
            assert_int_equal(wait->time_us, LIBSPDM_ASYNC_ERR_TEST_RTT);
            status = libspdm_async_continue(spdm_context, wait);
            break;
        case LIBSPDM_ASYNC_WAIT_TIME:
            m_state.wait_time_count++;
            m_state.wait_time_us += wait->time_us;
            status = libspdm_async_continue(spdm_context, wait);
            break;
        default:
            assert_true(false);
            break;
        }
    }

    return status;
}

/**
 * An operation has ended: nothing is left running or acquired, and libspdm did not call
 * libspdm_device_receive_message_func or libspdm_sleep.
 **/
static void libspdm_async_err_test_assert_ended(libspdm_context_t *spdm_context,
                                                const libspdm_async_wait_t *wait)
{
    assert_int_equal(wait->kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait->time_us, 0);
    assert_false(wait->deadline_valid);
    assert_int_equal(wait->deadline_us, 0);
    assert_false(spdm_context->async_context.running);
    assert_false(spdm_context->async_context.send_pending);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);
    assert_int_equal(m_state.receive_call_count, 0);
    assert_int_equal(g_libspdm_async_test_sleep_count, 0);
}

/**
 * Start with a new Requester context and a new mock Responder.
 **/
static libspdm_context_t *libspdm_async_err_test_new_context(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    assert_int_equal(libspdm_unit_test_reset_context(state), 0);
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    libspdm_zero_mem(&m_state, sizeof(m_state));
    g_libspdm_async_test_sleep_count = 0;

    spdm_context->retry_times = LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES;
    spdm_context->retry_delay_time = LIBSPDM_ASYNC_ERR_TEST_RETRY_DELAY_TIME;
    spdm_context->local_context.capability.rtt = LIBSPDM_ASYNC_ERR_TEST_RTT;
    /* A request with cryptographic processing, sent before this connection, leaves it set. A
     * request of VCA has the timeout of a request without cryptographic processing. */
    spdm_context->crypto_request = true;

    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    if (m_setting.large_request) {
        spdm_context->local_context.capability.flags =
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    }
    if (m_setting.large_request || m_setting.small_responder) {
        /* NEGOTIATE_ALGORITHMS has an algorithm structure table for each of these, and is then
         * larger than SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12. */
        spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
        spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
        spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
        spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    }
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    #if LIBSPDM_ENABLE_MSG_LOG
    libspdm_init_msg_log(spdm_context, m_msg_log_buffer, sizeof(m_msg_log_buffer));
    libspdm_set_msg_log_mode(spdm_context, LIBSPDM_MSG_LOG_MODE_ENABLE);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    return spdm_context;
}

/**
 * Record what the Requester and the mock Responder have when an operation ended.
 **/
static void libspdm_async_err_test_get_result(libspdm_context_t *spdm_context,
                                              libspdm_return_t status,
                                              libspdm_async_err_test_result_t *result)
{
    libspdm_zero_mem(result, sizeof(libspdm_async_err_test_result_t));

    result->status = status;
    result->connection_state = spdm_context->connection_info.connection_state;
    result->request_count = m_state.request_count;
    result->message_a_size = libspdm_get_managed_buffer_size(&spdm_context->transcript.message_a);
    libspdm_copy_mem(result->message_a, sizeof(result->message_a),
                     libspdm_get_managed_buffer(&spdm_context->transcript.message_a),
                     result->message_a_size);
    #if LIBSPDM_ENABLE_MSG_LOG
    result->msg_log_size = libspdm_get_msg_log_size(spdm_context);
    libspdm_copy_mem(result->msg_log, sizeof(result->msg_log),
                     m_msg_log_buffer, result->msg_log_size);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
}

/**
 * The asynchronous operation must fail as the synchronous function fails: with the same status,
 * after the same number of requests, and with the same transcript and message log. The
 * connection state is the same, or that before GET_VERSION if the exchange with the Responder
 * is not complete.
 **/
static void libspdm_async_err_test_assert_same_result(void)
{
    assert_true(LIBSPDM_STATUS_IS_ERROR(m_synchronous_result.status));
    assert_int_equal(m_async_result.status, m_synchronous_result.status);
    if (m_setting.restart) {
        assert_int_equal(m_async_result.connection_state, LIBSPDM_CONNECTION_STATE_NOT_STARTED);
        assert_int_not_equal(m_synchronous_result.connection_state,
                             LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    } else {
        assert_int_equal(m_async_result.connection_state,
                         m_synchronous_result.connection_state);
    }
    assert_int_equal(m_async_result.request_count, m_synchronous_result.request_count);
    assert_int_equal(m_async_result.message_a_size, m_synchronous_result.message_a_size);
    assert_memory_equal(m_async_result.message_a, m_synchronous_result.message_a,
                        m_synchronous_result.message_a_size);
    #if LIBSPDM_ENABLE_MSG_LOG
    assert_int_equal(m_async_result.msg_log_size, m_synchronous_result.msg_log_size);
    assert_memory_equal(m_async_result.msg_log, m_synchronous_result.msg_log,
                        m_synchronous_result.msg_log_size);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
}

/**
 * Run VCA with the synchronous function or with the asynchronous operation.
 **/
static void libspdm_async_err_test_init_connection(void **state, bool is_async,
                                                   libspdm_async_err_test_result_t *result)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    spdm_context = libspdm_async_err_test_new_context(state);

    if (is_async) {
        status = libspdm_async_init_connection(spdm_context, false, &wait);
        status = libspdm_async_err_test_run(spdm_context, status, &wait);
        libspdm_async_err_test_assert_ended(spdm_context, &wait);
    } else {
        status = libspdm_init_connection(spdm_context, false);
    }

    libspdm_async_err_test_get_result(spdm_context, status, result);
}

/**
 * Test 1: a function of the asynchronous Requester is called without an SPDM context or without
 * wait.
 * Expected behavior: each function returns LIBSPDM_STATUS_INVALID_PARAMETER. If wait is given, it
 * says that no operation is running. No operation is started and nothing is sent.
 **/
static void req_async_err_case1(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint8_t message[sizeof(spdm_message_header_t)];
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    size_t cert_chain_size;
    uint8_t cert_chain[LIBSPDM_ASYNC_ERR_TEST_CERT_CHAIN_SIZE];
    const void *trust_anchor;
    size_t trust_anchor_size;
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    uint8_t number_of_blocks;
    uint32_t measurement_record_length;
    uint8_t measurement_record[LIBSPDM_ASYNC_ERR_TEST_RECORD_SIZE];
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_zero_mem(message, sizeof(message));

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_init_connection(NULL, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);
    status = libspdm_async_init_connection(spdm_context, false, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_digest(NULL, NULL, &slot_mask, total_digest_buffer, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);
    status = libspdm_async_get_digest(spdm_context, NULL, &slot_mask, total_digest_buffer, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    cert_chain_size = sizeof(cert_chain);
    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_certificate(NULL, NULL, 0, &cert_chain_size, cert_chain, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);
    status = libspdm_async_get_certificate(spdm_context, NULL, 0, &cert_chain_size, cert_chain,
                                           NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_certificate_ex(NULL, NULL, 0, 0, &cert_chain_size, cert_chain,
                                              &trust_anchor, &trust_anchor_size, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);
    status = libspdm_async_get_certificate_ex(spdm_context, NULL, 0, 0, &cert_chain_size,
                                              cert_chain, &trust_anchor, &trust_anchor_size,
                                              NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    measurement_record_length = sizeof(measurement_record);
    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_measurement_ex2(NULL, NULL, 0, 1, 0, NULL, NULL,
                                               &number_of_blocks, &measurement_record_length,
                                               measurement_record, NULL, NULL, NULL, NULL, NULL,
                                               &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);
    status = libspdm_async_get_measurement_ex2(spdm_context, NULL, 0, 1, 0, NULL, NULL,
                                               &number_of_blocks, &measurement_record_length,
                                               measurement_record, NULL, NULL, NULL, NULL, NULL,
                                               NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_process_message(NULL, sizeof(message), message, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);
    status = libspdm_async_process_message(spdm_context, sizeof(message), message, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_continue(NULL, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);
    status = libspdm_async_continue(spdm_context, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    status = libspdm_async_cancel(NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    assert_false(spdm_context->async_context.running);
    assert_int_equal(m_state.send_call_count, 0);
}

/**
 * Test 2: a function of the asynchronous Requester that needs a running operation is called when
 * no operation is running.
 * Expected behavior: each function returns LIBSPDM_STATUS_INVALID_STATE_LOCAL. If the function
 * has wait, it says that no operation is running. Nothing is sent.
 **/
static void req_async_err_case2(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint8_t message[sizeof(spdm_message_header_t)];

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_zero_mem(message, sizeof(message));

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_process_message(spdm_context, sizeof(message), message, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_continue(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_NONE);
    assert_int_equal(wait.time_us, 0);

    status = libspdm_async_cancel(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    assert_false(spdm_context->async_context.running);
    assert_int_equal(m_state.send_call_count, 0);
}

/**
 * Test 3: while an operation waits for a response, a second operation is started, and
 * libspdm_async_process_message is called without a message.
 * libspdm_async_continue is called too.
 * Expected behavior: the calls return LIBSPDM_STATUS_INVALID_STATE_LOCAL, or
 * LIBSPDM_STATUS_INVALID_PARAMETER for the missing message. wait still says what the running
 * operation waits for, nothing is sent, and the running operation then ends with
 * LIBSPDM_STATUS_SUCCESS.
 **/
static void req_async_err_case3(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint8_t message[sizeof(spdm_message_header_t)];
    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    size_t cert_chain_size;
    uint8_t cert_chain[LIBSPDM_ASYNC_ERR_TEST_CERT_CHAIN_SIZE];
    const void *trust_anchor;
    size_t trust_anchor_size;
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    uint8_t number_of_blocks;
    uint32_t measurement_record_length;
    uint8_t measurement_record[LIBSPDM_ASYNC_ERR_TEST_RECORD_SIZE];
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_zero_mem(message, sizeof(message));

    status = libspdm_async_init_connection(spdm_context, true, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_digest(spdm_context, NULL, &slot_mask, total_digest_buffer, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    cert_chain_size = sizeof(cert_chain);
    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_certificate(spdm_context, NULL, 0, &cert_chain_size, cert_chain,
                                           &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_certificate_ex(spdm_context, NULL, 0, 0, &cert_chain_size,
                                              cert_chain, &trust_anchor, &trust_anchor_size,
                                              &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);
    #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

    #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    measurement_record_length = sizeof(measurement_record);
    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_get_measurement_ex2(spdm_context, NULL, 0, 1, 0, NULL, NULL,
                                               &number_of_blocks, &measurement_record_length,
                                               measurement_record, NULL, NULL, NULL, NULL, NULL,
                                               &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);
    #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_continue(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_process_message(spdm_context, sizeof(message), NULL, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_process_message(spdm_context, 0, message, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RESPONSE_TIMEOUT);

    assert_true(spdm_context->async_context.running);
    assert_int_equal(m_state.send_call_count, 1);

    /* The operation still ends after VERSION, as it was started. */
    status = libspdm_async_err_test_run(spdm_context, LIBSPDM_STATUS_SUCCESS, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_VERSION);
    assert_int_equal(m_state.request_count, 1);
}

/**
 * Test 4: the transport cannot send GET_VERSION.
 * Expected behavior: libspdm_async_init_connection returns the status of
 * libspdm_device_send_message_func, as libspdm_init_connection does, and no operation is running.
 **/
static void req_async_err_case4(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.send_fail_code = SPDM_GET_VERSION;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SEND_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 0);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.send_call_count, 1);
    assert_int_equal(m_state.wait_response_count, 0);
}

/**
 * Test 5: the transport cannot send GET_CAPABILITIES, the second request of the operation.
 * Expected behavior: libspdm_async_process_message, which sends GET_CAPABILITIES after it has
 * processed VERSION, returns the status of libspdm_device_send_message_func, and the operation
 * has ended. The result is the same as with libspdm_init_connection.
 **/
static void req_async_err_case5(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* libspdm gave GET_CAPABILITIES to the transport, and cannot tell what the transport did
     * with it. */
    m_setting.restart = true;
    m_setting.send_fail_code = SPDM_GET_CAPABILITIES;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SEND_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.send_call_count, 2);
    assert_int_equal(m_state.wait_response_count, 1);
}

/**
 * Test 6: the Responder answers GET_VERSION with the response code of another request.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_INVALID_MSG_FIELD, as
 * libspdm_init_connection does.
 **/
static void req_async_err_case6(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.request_code = SPDM_GET_VERSION;
    m_setting.response_code = SPDM_CHALLENGE_AUTH;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
}

/**
 * Test 7: the message that the Integrator received is larger than libspdm can process.
 * Expected behavior: libspdm_async_process_message returns LIBSPDM_STATUS_BUFFER_TOO_SMALL and the
 * operation has ended. The largest message that libspdm can process is not refused for its size.
 **/
static void req_async_err_case7(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    size_t message_capacity;
    size_t message_size;
    uint8_t *message;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    spdm_context = libspdm_async_err_test_new_context(state);

    /* The size of the buffer that libspdm_async_process_message copies the message to. */
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    message_capacity = libspdm_get_scratch_buffer_large_sender_receiver_capacity(spdm_context);
    #else
    message_capacity = LIBSPDM_MIN(spdm_context->receiver_buffer_size,
                                   libspdm_get_scratch_buffer_async_message_capacity(spdm_context));
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    message = malloc(message_capacity + 1);
    assert_non_null(message);
    libspdm_zero_mem(message, message_capacity + 1);
    message[0] = LIBSPDM_TEST_MESSAGE_TYPE_SPDM;

    status = libspdm_async_init_connection(spdm_context, true, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);

    status = libspdm_async_process_message(spdm_context, message_capacity + 1, message, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);

    /* The largest message that fits, with the alignment that the test transport needs. It holds
     * no VERSION, so the operation fails, but not for the size of the message. */
    message_size = ((message_capacity - sizeof(libspdm_test_message_header_t)) &
                    ~(size_t)(LIBSPDM_TEST_ALIGNMENT - 1)) + sizeof(libspdm_test_message_header_t);
    status = libspdm_async_init_connection(spdm_context, true, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);

    status = libspdm_async_process_message(spdm_context, message_size, message, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);

    free(message);
}

/**
 * Test 8: the Responder answers GET_VERSION with Busy each time.
 * Expected behavior: after Busy the operation tells the Integrator to wait for the retry delay
 * time, and libspdm_async_continue sends GET_VERSION again, until no retry is left. Then the
 * operation ends with LIBSPDM_STATUS_BUSY_PEER, after as many requests as libspdm_init_connection
 * sends.
 **/
static void req_async_err_case8(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.request_code = SPDM_GET_VERSION;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_BUSY;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_BUSY_PEER);
    assert_int_equal(m_synchronous_result.request_count, LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES + 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.wait_response_count, LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES + 1);
    assert_int_equal(m_state.wait_time_count, LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES);
    assert_int_equal(m_state.wait_time_us,
                     LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES * LIBSPDM_ASYNC_ERR_TEST_RETRY_DELAY_TIME);
}

/**
 * Test 9: the Responder answers GET_CAPABILITIES with ResponseNotReady, and then
 * RESPOND_IF_READY with ResponseNotReady.
 * Expected behavior: after the first ResponseNotReady the operation tells the Integrator to wait
 * for the time that the Responder asked for, and libspdm_async_continue sends RESPOND_IF_READY.
 * After the second ResponseNotReady the operation ends with LIBSPDM_STATUS_NOT_READY_PEER, as
 * libspdm_init_connection does. If libspdm does not support RESPOND_IF_READY, the operation ends
 * after the first ResponseNotReady.
 **/
static void req_async_err_case9(void **state)
{
    const spdm_message_header_t *spdm_request;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* After ResponseNotReady the Responder can still keep the response. */
    m_setting.restart = true;
    m_setting.request_code = SPDM_GET_CAPABILITIES;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    m_setting.rd_tm = LIBSPDM_ASYNC_ERR_TEST_RD_TM;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_NOT_READY_PEER);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_VERSION);

    spdm_request = (const void *)m_state.request;
    #if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* GET_VERSION, GET_CAPABILITIES and RESPOND_IF_READY. */
    assert_int_equal(m_async_result.request_count, 3);
    assert_int_equal(m_state.wait_time_count, 1);
    assert_int_equal(m_state.wait_time_us, (uint64_t)1 << LIBSPDM_ASYNC_ERR_TEST_RD_EXPONENT);
    assert_int_equal(spdm_request->request_response_code, SPDM_RESPOND_IF_READY);
    assert_int_equal(spdm_request->param1, SPDM_GET_CAPABILITIES);
    assert_int_equal(spdm_request->param2, LIBSPDM_ASYNC_ERR_TEST_TOKEN);
    #else
    /* GET_VERSION and GET_CAPABILITIES. */
    assert_int_equal(m_async_result.request_count, 2);
    assert_int_equal(m_state.wait_time_count, 0);
    assert_int_equal(spdm_request->request_response_code, SPDM_GET_CAPABILITIES);
    #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * The Requester ended its CHUNK_SEND transfer as libspdm_handle_large_request ends one that
 * fails.
 *
 * @param  send_handle  The handle of the next large SPDM request.
 **/
static void libspdm_async_err_test_assert_no_chunk(void **state, uint8_t send_handle)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.send.chunk_handle, send_handle);
    assert_int_equal(spdm_context->chunk_context.send.chunk_seq_no, 0);
    assert_int_equal(spdm_context->chunk_context.send.chunk_bytes_transferred, 0);
    assert_null(spdm_context->chunk_context.send.large_message);
    assert_false(spdm_context->chunk_context.get.chunk_in_use);
}

/**
 * Test 10: the Requester and the Responder support chunks, and NEGOTIATE_ALGORITHMS is larger
 * than the DataTransferSize of the Responder, so that it is a large SPDM request. The Responder
 * answers the first CHUNK_SEND with ERROR(Unspecified).
 * Expected behavior: libspdm_async_process_message, which sends the first CHUNK_SEND after it
 * has processed CAPABILITIES, returns with the wait for the response to it. When the operation
 * gets the ERROR it ends with LIBSPDM_STATUS_ERROR_PEER, as libspdm_init_connection does, after
 * the same requests. NEGOTIATE_ALGORITHMS is not in the message log, and the CHUNK_SEND
 * transfer has ended.
 **/
static void req_async_err_case10(void **state)
{
    const spdm_message_header_t *spdm_request;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* The Responder can still hold the CHUNK_SEND transfer. */
    m_setting.restart = true;
    m_setting.large_request = true;
    m_setting.request_code = SPDM_CHUNK_SEND;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_UNSPECIFIED;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_ERROR_PEER);
    libspdm_async_err_test_assert_no_chunk(state, 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);
    libspdm_async_err_test_assert_no_chunk(state, 1);

    /* GET_VERSION, GET_CAPABILITIES and one CHUNK_SEND were sent. */
    assert_int_equal(m_state.wait_response_count, 3);
    assert_int_equal(m_state.send_call_count, 3);
    assert_int_equal(m_async_result.request_count, 3);
    spdm_request = (const void *)m_state.request;
    assert_int_equal(spdm_request->request_response_code, SPDM_CHUNK_SEND);
    assert_int_equal(((const spdm_chunk_send_request_t *)spdm_request)->chunk_seq_no, 0);
}

/**
 * Test 28: the Responder does not support chunks, and NEGOTIATE_ALGORITHMS is larger than its
 * DataTransferSize.
 * Expected behavior: libspdm_async_process_message, which sends NEGOTIATE_ALGORITHMS after it
 * has processed CAPABILITIES, returns LIBSPDM_STATUS_PEER_BUFFER_TOO_SMALL, as
 * libspdm_init_connection does, and the operation has ended. NEGOTIATE_ALGORITHMS is not given
 * to the transport. The Responder has answered every request that was sent, so the connection
 * state is that of libspdm_init_connection: no new connection is required.
 **/
static void req_async_err_case28(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.small_responder = true;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_PEER_BUFFER_TOO_SMALL);
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);
    /* GET_VERSION and GET_CAPABILITIES. */
    assert_int_equal(m_synchronous_result.request_count, 2);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.send_call_count, 2);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

/**
 * Test 11: the sender buffer cannot be acquired for GET_VERSION.
 * Expected behavior: libspdm_async_init_connection returns LIBSPDM_STATUS_ACQUIRE_FAIL, as
 * libspdm_init_connection does. Nothing is sent and no operation is running.
 **/
static void req_async_err_case11(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    status = libspdm_init_connection(spdm_context, false);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    libspdm_async_err_test_get_result(spdm_context, status, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_ACQUIRE_FAIL);

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    libspdm_async_err_test_get_result(spdm_context, status, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.send_call_count, 0);
}

/**
 * Test 12: the receiver buffer cannot be acquired when VERSION has arrived.
 * Expected behavior: libspdm_async_process_message returns LIBSPDM_STATUS_ACQUIRE_FAIL and the
 * operation has ended. The result is the same as with libspdm_init_connection.
 **/
static void req_async_err_case12(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    status = libspdm_init_connection(spdm_context, false);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    libspdm_async_err_test_get_result(spdm_context, status, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_ACQUIRE_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 1);

    spdm_context = libspdm_async_err_test_new_context(state);
    status = libspdm_async_init_connection(spdm_context, false, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    status = libspdm_async_err_test_process_message(spdm_context, &wait);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    libspdm_async_err_test_get_result(spdm_context, status, &m_async_result);
    libspdm_async_err_test_assert_same_result();
}

/**
 * Test 13: the Responder answers GET_VERSION with a message that the transport layer cannot
 * decode.
 * Expected behavior: the operation ends with the status of
 * libspdm_transport_decode_message_func, as libspdm_init_connection does.
 **/
static void req_async_err_case13(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.invalid_message_type = true;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    /* The status of the transport layer of the unit tests for such a message. */
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.wait_response_count, 1);
}

/**
 * Test 14: the transport does not send GET_CAPABILITIES at once, and then fails to send it.
 * Expected behavior: libspdm_async_continue returns the status of
 * libspdm_device_send_message_func, the operation has ended, and the sender buffer is released.
 * The result, with the message log, is the same as with libspdm_init_connection and a transport
 * that fails at once.
 **/
static void req_async_err_case14(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* libspdm gave GET_CAPABILITIES to the transport, and cannot tell what the transport did
     * with it. */
    m_setting.restart = true;
    m_setting.send_fail_code = SPDM_GET_CAPABILITIES;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SEND_FAIL);
    assert_int_equal(m_synchronous_result.request_count, 1);

    m_setting.send_pending_count = LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT;
    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.wait_response_count, 1);
    assert_int_equal(m_state.wait_send_count, 2 * LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count,
                     2 * (LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT + 1));
}

/**
 * Test 15: a message arrives while the transport has not yet sent the request.
 * Expected behavior: libspdm_async_process_message returns LIBSPDM_STATUS_INVALID_STATE_LOCAL and
 * wait still says that the operation waits for the send. The send is not disturbed:
 * libspdm_async_continue completes it, and the operation ends with LIBSPDM_STATUS_SUCCESS.
 **/
static void req_async_err_case15(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint8_t message[sizeof(spdm_message_header_t)];

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.send_pending_count = LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT;
    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_zero_mem(message, sizeof(message));

    status = libspdm_async_init_connection(spdm_context, true, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_SEND);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RTT);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_process_message(spdm_context, sizeof(message), message, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_SEND);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RTT);
    assert_true(spdm_context->async_context.running);
    assert_true(spdm_context->async_context.send_pending);
    assert_non_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);
    assert_int_equal(m_state.send_call_count, 1);

    status = libspdm_async_err_test_run(spdm_context, LIBSPDM_STATUS_SUCCESS, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_VERSION);
    assert_int_equal(m_state.send_call_count, LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT + 1);
    assert_int_equal(m_state.request_count, 1);
}

/**
 * Test 16: a synchronous function is called, and libspdm_device_send_message_func returns
 * LIBSPDM_STATUS_SEND_PENDING, which only an asynchronous operation can handle.
 * Expected behavior: the synchronous function fails with LIBSPDM_STATUS_SEND_PENDING. It does not
 * call libspdm_device_send_message_func again or wait for a response, and it leaves no operation
 * running and no buffer acquired.
 **/
static void req_async_err_case16(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.send_pending_count = LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT;
    spdm_context = libspdm_async_err_test_new_context(state);

    status = libspdm_init_connection(spdm_context, false);
    assert_int_equal(status, LIBSPDM_STATUS_SEND_PENDING);
    assert_true(LIBSPDM_STATUS_IS_ERROR(status));
    assert_int_equal(m_state.send_call_count, 1);
    assert_int_equal(m_state.receive_call_count, 0);
    assert_false(spdm_context->async_context.running);
    assert_false(spdm_context->async_context.send_pending);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 17: the Responder answers GET_CAPABILITIES with ResponseNotReady whose RDTM is 1, which
 * libspdm does not accept.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_INVALID_MSG_FIELD, as
 * libspdm_init_connection does. It does not tell the Integrator to wait, and RESPOND_IF_READY is
 * not sent.
 **/
static void req_async_err_case17(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* After ResponseNotReady the Responder can still keep the response. */
    m_setting.restart = true;
    m_setting.request_code = SPDM_GET_CAPABILITIES;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    m_setting.rd_tm = 1;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_synchronous_result.request_count, 2);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.wait_time_count, 0);
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

/**
 * Test 18: the Responder answers GET_VERSION with ResponseNotReady, which SPDM does not allow.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_ERROR_PEER, as
 * libspdm_init_connection does. It does not tell the Integrator to wait, and RESPOND_IF_READY is
 * not sent.
 **/
static void req_async_err_case18(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.request_code = SPDM_GET_VERSION;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    m_setting.rd_tm = LIBSPDM_ASYNC_ERR_TEST_RD_TM;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_ERROR_PEER);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.wait_time_count, 0);
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 27: the Responder answers GET_CAPABILITIES with ResponseNotReady, and then
 * RESPOND_IF_READY with ERROR(Unspecified), or with Busy each time.
 * Expected behavior: the operation ends with the status of libspdm_init_connection, after the
 * same requests. After Busy to RESPOND_IF_READY it sends GET_CAPABILITIES again, until no retry
 * is left. An ERROR in answer to RESPOND_IF_READY does not show that the Responder has dropped
 * the response that it keeps, so libspdm requires a new connection.
 **/
static void req_async_err_case27(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.restart = true;
    m_setting.request_code = SPDM_GET_CAPABILITIES;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    m_setting.rd_tm = LIBSPDM_ASYNC_ERR_TEST_RD_TM;

    m_setting.respond_if_ready_error_code = SPDM_ERROR_CODE_UNSPECIFIED;
    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_ERROR_PEER);
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_VERSION);
    /* GET_VERSION, GET_CAPABILITIES and RESPOND_IF_READY. */
    assert_int_equal(m_synchronous_result.request_count, 3);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.wait_time_count, 1);

    m_setting.respond_if_ready_error_code = SPDM_ERROR_CODE_BUSY;
    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_BUSY_PEER);
    assert_int_equal(m_synchronous_result.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_VERSION);
    /* GET_VERSION, and GET_CAPABILITIES and RESPOND_IF_READY each time. */
    assert_int_equal(m_synchronous_result.request_count,
                     1 + 2 * (LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES + 1));

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    /* The wait after each ResponseNotReady, and the wait before each retry. */
    assert_int_equal(m_state.wait_time_count, 2 * LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES + 1);
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

/**
 * Test 19: the Responder answers GET_VERSION with Busy each time, and a message arrives while
 * the Integrator waits to send GET_VERSION again.
 * Expected behavior: libspdm_async_process_message returns LIBSPDM_STATUS_INVALID_STATE_LOCAL and
 * wait still says that the operation waits for the retry delay time. The operation is not
 * disturbed: it has the same number of retries as in test 8.
 **/
static void req_async_err_case19(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint8_t message[sizeof(spdm_message_header_t)];

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.request_code = SPDM_GET_VERSION;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_BUSY;
    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_zero_mem(message, sizeof(message));

    status = libspdm_async_init_connection(spdm_context, true, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_RESPONSE);
    status = libspdm_async_err_test_process_message(spdm_context, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RETRY_DELAY_TIME);

    libspdm_set_mem(&wait, sizeof(wait), 0xFF);
    status = libspdm_async_process_message(spdm_context, sizeof(message), message, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    assert_int_equal(wait.kind, LIBSPDM_ASYNC_WAIT_TIME);
    assert_int_equal(wait.time_us, LIBSPDM_ASYNC_ERR_TEST_RETRY_DELAY_TIME);
    assert_true(spdm_context->async_context.running);
    assert_null(spdm_context->sender_buffer);
    assert_null(spdm_context->receiver_buffer);
    assert_int_equal(m_state.send_call_count, 1);

    status = libspdm_async_err_test_run(spdm_context, LIBSPDM_STATUS_SUCCESS, &wait);
    assert_int_equal(status, LIBSPDM_STATUS_BUSY_PEER);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    assert_int_equal(m_state.request_count, LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES + 1);
}

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/**
 * Put the Requester where it is after VCA with a Responder that has certificates.
 **/
static void libspdm_async_err_test_set_negotiated(libspdm_context_t *spdm_context)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
}

/**
 * Test 20: GET_DIGESTS is to be sent in a session that does not exist.
 * Expected behavior: libspdm_async_get_digest returns LIBSPDM_STATUS_INVALID_STATE_LOCAL, as
 * libspdm_get_digest does. Nothing is sent and no operation is running.
 **/
static void req_async_err_case20(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint32_t session_id;
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_ERR_TEST_NO_SESSION_ID;

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_async_err_test_set_negotiated(spdm_context);
    status = libspdm_get_digest(spdm_context, &session_id, &slot_mask, total_digest_buffer);
    libspdm_async_err_test_get_result(spdm_context, status, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_async_err_test_set_negotiated(spdm_context);
    status = libspdm_async_get_digest(spdm_context, &session_id, &slot_mask, total_digest_buffer,
                                      &wait);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    libspdm_async_err_test_get_result(spdm_context, status, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.send_call_count, 0);
}

/**
 * Test 21: GET_CERTIFICATE is to be sent in a session that does not exist.
 * Expected behavior: libspdm_async_get_certificate returns LIBSPDM_STATUS_INVALID_STATE_LOCAL,
 * as libspdm_get_certificate does. Nothing is sent, no operation is running, and the size of
 * the buffer for the certificate chain is not written.
 **/
static void req_async_err_case21(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint32_t session_id;
    size_t cert_chain_size;
    uint8_t cert_chain[LIBSPDM_ASYNC_ERR_TEST_CERT_CHAIN_SIZE];

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_ERR_TEST_NO_SESSION_ID;

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_async_err_test_set_negotiated(spdm_context);
    cert_chain_size = sizeof(cert_chain);
    status = libspdm_get_certificate(spdm_context, &session_id, 0, &cert_chain_size, cert_chain);
    libspdm_async_err_test_get_result(spdm_context, status, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_async_err_test_set_negotiated(spdm_context);
    status = libspdm_async_get_certificate(spdm_context, &session_id, 0, &cert_chain_size,
                                           cert_chain, &wait);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    libspdm_async_err_test_get_result(spdm_context, status, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.send_call_count, 0);
    assert_int_equal(cert_chain_size, sizeof(cert_chain));
}
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/**
 * Put the Requester where it is after VCA with a Responder that has measurements.
 **/
static void libspdm_async_err_test_set_measurement(libspdm_context_t *spdm_context)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.measurement_spec = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
}

/**
 * Test 22: GET_MEASUREMENTS is to be sent in a session that does not exist.
 * Expected behavior: libspdm_async_get_measurement_ex2 returns
 * LIBSPDM_STATUS_INVALID_STATE_LOCAL, as libspdm_get_measurement_ex2 does. Nothing is sent, no
 * operation is running, and the buffers for the measurement record are not written.
 **/
static void req_async_err_case22(void **state)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    libspdm_async_wait_t wait;
    uint32_t session_id;
    uint8_t number_of_blocks;
    uint32_t measurement_record_length;
    uint8_t measurement_record[LIBSPDM_ASYNC_ERR_TEST_RECORD_SIZE];

    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    session_id = LIBSPDM_ASYNC_ERR_TEST_NO_SESSION_ID;
    number_of_blocks = LIBSPDM_ASYNC_ERR_TEST_NOT_WRITTEN;
    measurement_record_length = sizeof(measurement_record);
    libspdm_set_mem(measurement_record, sizeof(measurement_record),
                    LIBSPDM_ASYNC_ERR_TEST_NOT_WRITTEN);

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_async_err_test_set_measurement(spdm_context);
    status = libspdm_get_measurement_ex2(spdm_context, &session_id, 0, 1, 0, NULL, NULL,
                                         &number_of_blocks, &measurement_record_length,
                                         measurement_record, NULL, NULL, NULL, NULL, NULL);
    libspdm_async_err_test_get_result(spdm_context, status, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    spdm_context = libspdm_async_err_test_new_context(state);
    libspdm_async_err_test_set_measurement(spdm_context);
    status = libspdm_async_get_measurement_ex2(spdm_context, &session_id, 0, 1, 0, NULL, NULL,
                                               &number_of_blocks, &measurement_record_length,
                                               measurement_record, NULL, NULL, NULL, NULL, NULL,
                                               &wait);
    libspdm_async_err_test_assert_ended(spdm_context, &wait);
    libspdm_async_err_test_get_result(spdm_context, status, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    assert_int_equal(m_state.send_call_count, 0);
    assert_int_equal(number_of_blocks, LIBSPDM_ASYNC_ERR_TEST_NOT_WRITTEN);
    assert_int_equal(measurement_record_length, sizeof(measurement_record));
    assert_int_equal(measurement_record[0], LIBSPDM_ASYNC_ERR_TEST_NOT_WRITTEN);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * Test 23: NEGOTIATE_ALGORITHMS is a large SPDM request, as in test 10, and the Responder
 * answers each CHUNK_SEND with Busy.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_BUSY_PEER after the first
 * CHUNK_SEND, although retries are left, and the Integrator is not told to wait. The Responder
 * can still keep the CHUNK_SEND transfer, so NEGOTIATE_ALGORITHMS is not sent again and libspdm
 * requires a new connection. The CHUNK_SEND transfer has ended in the Requester.
 * libspdm_init_connection sends NEGOTIATE_ALGORITHMS again from its first chunk until no retry
 * is left, and returns the same status.
 **/
static void req_async_err_case23(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.large_request = true;
    m_setting.request_code = SPDM_CHUNK_SEND;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_BUSY;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_BUSY_PEER);
    /* GET_VERSION, GET_CAPABILITIES, and the first CHUNK_SEND each time. */
    assert_int_equal(m_synchronous_result.request_count,
                     2 + LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES + 1);
    libspdm_async_err_test_assert_no_chunk(state, LIBSPDM_ASYNC_ERR_TEST_RETRY_TIMES + 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    assert_int_equal(m_async_result.status, LIBSPDM_STATUS_BUSY_PEER);
    assert_int_equal(m_async_result.connection_state, LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    /* GET_VERSION, GET_CAPABILITIES, and the first CHUNK_SEND. */
    assert_int_equal(m_async_result.request_count, 3);
    assert_int_equal(m_state.wait_time_count, 0);
    libspdm_async_err_test_assert_no_chunk(state, 1);
    /* The transcript and the message log are those of libspdm_init_connection. */
    assert_int_equal(m_async_result.message_a_size, m_synchronous_result.message_a_size);
    assert_memory_equal(m_async_result.message_a, m_synchronous_result.message_a,
                        m_synchronous_result.message_a_size);
    #if LIBSPDM_ENABLE_MSG_LOG
    assert_int_equal(m_async_result.msg_log_size, m_synchronous_result.msg_log_size);
    assert_memory_equal(m_async_result.msg_log, m_synchronous_result.msg_log,
                        m_synchronous_result.msg_log_size);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
}

/**
 * Test 24: NEGOTIATE_ALGORITHMS is a large SPDM request, as in test 10, and the Responder
 * answers the first CHUNK_SEND with ResponseNotReady.
 * Expected behavior: the operation ends with LIBSPDM_STATUS_NOT_READY_PEER, as
 * libspdm_init_connection does. RESPOND_IF_READY is not sent for CHUNK_SEND, and the Integrator
 * is not told to wait.
 **/
static void req_async_err_case24(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* The Responder can still hold the CHUNK_SEND transfer. */
    m_setting.restart = true;
    m_setting.large_request = true;
    m_setting.request_code = SPDM_CHUNK_SEND;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    m_setting.rd_tm = LIBSPDM_ASYNC_ERR_TEST_RD_TM;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_NOT_READY_PEER);
    /* GET_VERSION, GET_CAPABILITIES and one CHUNK_SEND. */
    assert_int_equal(m_synchronous_result.request_count, 3);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    libspdm_async_err_test_assert_no_chunk(state, 1);
    assert_int_equal(m_state.wait_time_count, 0);
    assert_int_equal(((const spdm_message_header_t *)m_state.request)->request_response_code,
                     SPDM_CHUNK_SEND);
}

/**
 * Test 25: NEGOTIATE_ALGORITHMS is a large SPDM request, as in test 10, and the transport
 * cannot send the first CHUNK_SEND, at once or after it has not sent it at once.
 * Expected behavior: the operation ends with the status of libspdm_device_send_message_func, as
 * libspdm_init_connection does. NEGOTIATE_ALGORITHMS is not in the message log, and the
 * CHUNK_SEND transfer has ended.
 **/
static void req_async_err_case25(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    /* libspdm gave CHUNK_SEND to the transport, and cannot tell what the transport did with it. */
    m_setting.restart = true;
    m_setting.large_request = true;
    m_setting.send_fail_code = SPDM_CHUNK_SEND;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_SEND_FAIL);
    /* GET_VERSION and GET_CAPABILITIES. */
    assert_int_equal(m_synchronous_result.request_count, 2);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    libspdm_async_err_test_assert_no_chunk(state, 1);
    assert_int_equal(m_state.send_call_count, 3);

    m_setting.send_pending_count = LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT;
    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    libspdm_async_err_test_assert_no_chunk(state, 1);
    assert_int_equal(m_state.wait_send_count, 3 * LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT);
    assert_int_equal(m_state.send_call_count,
                     3 * (LIBSPDM_ASYNC_ERR_TEST_SEND_PENDING_COUNT + 1));
}

/**
 * Test 26: the Responder answers GET_VERSION with ERROR(LargeResponse).
 * Expected behavior: the operation ends with LIBSPDM_STATUS_UNSUPPORTED_CAP, as
 * libspdm_init_connection does: the version of the connection is not known, and CHUNK_GET is
 * not sent.
 **/
static void req_async_err_case26(void **state)
{
    libspdm_zero_mem(&m_setting, sizeof(m_setting));
    m_setting.request_code = SPDM_GET_VERSION;
    m_setting.response_code = SPDM_ERROR;
    m_setting.error_code = SPDM_ERROR_CODE_LARGE_RESPONSE;

    libspdm_async_err_test_init_connection(state, false, &m_synchronous_result);
    assert_int_equal(m_synchronous_result.status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_synchronous_result.request_count, 1);

    libspdm_async_err_test_init_connection(state, true, &m_async_result);
    libspdm_async_err_test_assert_same_result();
    libspdm_async_err_test_assert_no_chunk(state, 0);
    assert_int_equal(m_state.wait_response_count, 1);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

int libspdm_req_async_error_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_async_err_case1),
        cmocka_unit_test(req_async_err_case2),
        cmocka_unit_test(req_async_err_case3),
        cmocka_unit_test(req_async_err_case4),
        cmocka_unit_test(req_async_err_case5),
        cmocka_unit_test(req_async_err_case6),
        cmocka_unit_test(req_async_err_case7),
        cmocka_unit_test(req_async_err_case8),
        cmocka_unit_test(req_async_err_case9),
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        cmocka_unit_test(req_async_err_case10),
        cmocka_unit_test(req_async_err_case28),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
        cmocka_unit_test(req_async_err_case11),
        cmocka_unit_test(req_async_err_case12),
        cmocka_unit_test(req_async_err_case13),
        cmocka_unit_test(req_async_err_case14),
        cmocka_unit_test(req_async_err_case15),
        cmocka_unit_test(req_async_err_case16),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        cmocka_unit_test(req_async_err_case17),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        cmocka_unit_test(req_async_err_case18),
        cmocka_unit_test(req_async_err_case19),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        cmocka_unit_test(req_async_err_case27),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        #if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        cmocka_unit_test(req_async_err_case20),
        cmocka_unit_test(req_async_err_case21),
        #endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */
        #if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
        cmocka_unit_test(req_async_err_case22),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        cmocka_unit_test(req_async_err_case23),
        cmocka_unit_test(req_async_err_case24),
        cmocka_unit_test(req_async_err_case25),
        cmocka_unit_test(req_async_err_case26),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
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
