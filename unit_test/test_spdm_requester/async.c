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
/* GET_VERSION, GET_CAPABILITIES and NEGOTIATE_ALGORITHMS. */
#define LIBSPDM_ASYNC_TEST_VCA_REQUEST_COUNT 3
#define LIBSPDM_ASYNC_TEST_LOG_SIZE 0x1000
/* More steps than an operation of these tests takes. An operation that does not end fails. */
#define LIBSPDM_ASYNC_TEST_MAX_STEP_COUNT 0x100
#define LIBSPDM_ASYNC_TEST_MESSAGE_SIZE (LIBSPDM_TEST_TRANSPORT_HEADER_SIZE + \
                                         LIBSPDM_MAX_SPDM_MSG_SIZE + \
                                         LIBSPDM_TEST_TRANSPORT_TAIL_SIZE)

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
} libspdm_async_test_result_t;

/* How often libspdm_sleep was called. The error tests of the asynchronous Requester use it
 * too. */
size_t g_libspdm_async_test_sleep_count;
/* The sum of the times that libspdm_sleep was called with. */
uint64_t g_libspdm_async_test_sleep_time_us;

static libspdm_async_test_setting_t m_setting;
static libspdm_async_test_state_t m_state;
static libspdm_async_test_result_t m_synchronous_result;
static libspdm_async_test_result_t m_async_result;

/* The SPDM response, with room for the transport header before it. */
static uint8_t m_response_buffer[LIBSPDM_ASYNC_TEST_MESSAGE_SIZE];
#if LIBSPDM_ENABLE_MSG_LOG
static uint8_t m_msg_log_buffer[LIBSPDM_ASYNC_TEST_LOG_SIZE];
#endif /* LIBSPDM_ENABLE_MSG_LOG */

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

    if ((m_state.busy_done < m_setting.busy_count) &&
        ((m_setting.busy_code == 0) || (m_setting.busy_code == request_code))) {
        m_state.busy_done++;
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

    spdm_response = m_response_buffer + LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    spdm_response_size = libspdm_async_test_build_response(spdm_response);

    *message = NULL;
    *message_size = sizeof(m_response_buffer) - LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
    status = libspdm_transport_test_encode_message(spdm_context, NULL, false, false,
                                                   spdm_response_size, spdm_response,
                                                   message_size, message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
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
}

/**
 * The asynchronous operation must leave what the synchronous function leaves: the same requests
 * were sent, and the Requester has the same status, connection, transcript and message log.
 * The Integrator was told to wait as long for the responses as the synchronous function told
 * libspdm_device_receive_message_func.
 * The Integrator waited as often and as long as the synchronous function did in libspdm_sleep.
 **/
static void libspdm_async_test_assert_same_result(void)
{
    assert_int_equal(m_async_result.status, m_synchronous_result.status);
    assert_int_equal(m_async_result.connection_state, m_synchronous_result.connection_state);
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
}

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
