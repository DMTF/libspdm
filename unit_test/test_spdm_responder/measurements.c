/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP

static void spdm_meas_log_reset_callback ( void *spdm_context, const uint32_t *session_id) {
    libspdm_context_t *context = spdm_context;
    if (session_id == NULL) {
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
        assert_int_equal(context->transcript.message_m.buffer_size, 0);
#else
        assert_null(context->transcript.digest_context_l1l2);
#endif
    } else {
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
        libspdm_session_info_t* session_info = &context->session_info[0];
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
        assert_int_equal(session_info->session_transcript.message_m.buffer_size, 0);
#else
        assert_null(session_info->session_transcript.digest_context_l1l2);
#endif
#else
        /* There are no sessions. */
        fail();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
    }
}

static spdm_get_measurements_request_t m_libspdm_get_measurements_request1 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_GET_MEASUREMENTS, 0,
      SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS },
};
static size_t m_libspdm_get_measurements_request1_size = sizeof(spdm_message_header_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request3 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1 },
};
static size_t m_libspdm_get_measurements_request3_size =
    sizeof(m_libspdm_get_measurements_request3) - sizeof(uint8_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request4 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1 },
};
static size_t m_libspdm_get_measurements_request4_size = sizeof(spdm_message_header_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request5 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
      SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS },
};
static size_t m_libspdm_get_measurements_request5_size =
    sizeof(m_libspdm_get_measurements_request5) - sizeof(uint8_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request6 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_GET_MEASUREMENTS, 0, 1 },
};
static size_t m_libspdm_get_measurements_request6_size = sizeof(spdm_message_header_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request7 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_GET_MEASUREMENTS, 0,
      SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS },
};
static size_t m_libspdm_get_measurements_request7_size = sizeof(spdm_message_header_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request8 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
      SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS },
};
static size_t m_libspdm_get_measurements_request8_size =
    sizeof(m_libspdm_get_measurements_request8) - sizeof(uint8_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request9 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_GET_MEASUREMENTS, 0, 1 },
};
static size_t m_libspdm_get_measurements_request9_size = sizeof(spdm_message_header_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request10 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1 },
};
static size_t m_libspdm_get_measurements_request10_size = sizeof(m_libspdm_get_measurements_request10);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request11 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1 },
    /* nonce
     * SlotId != 0*/
};
static size_t m_libspdm_get_measurements_request11_size = sizeof(m_libspdm_get_measurements_request11);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request12 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1 },
    /* nonce
     * SlotId >= SPDM_MAX_SLOT_COUNT*/
};
static size_t m_libspdm_get_measurements_request12_size = sizeof(m_libspdm_get_measurements_request12);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request13 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_GET_MEASUREMENTS, 0, 0xF0 },
};
static size_t m_libspdm_get_measurements_request13_size = sizeof(spdm_message_header_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request14 = {
    { SPDM_MESSAGE_VERSION_12, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED, 1},
};
static size_t m_libspdm_get_measurements_request14_size = sizeof(spdm_message_header_t);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request15 = {
    { SPDM_MESSAGE_VERSION_12, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1},
};
static size_t m_libspdm_get_measurements_request15_size = sizeof(m_libspdm_get_measurements_request14);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request16 = {
    { SPDM_MESSAGE_VERSION_12, SPDM_GET_MEASUREMENTS,
      SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE, 1 },
};
static size_t m_libspdm_get_measurements_request16_size = sizeof(m_libspdm_get_measurements_request16);

static spdm_get_measurements_request_t m_libspdm_get_measurements_request17 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_MEASUREMENTS, 0,
      SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS },
};
static size_t m_libspdm_get_measurements_request17_size = sizeof(spdm_message_header_t);

extern size_t libspdm_secret_lib_meas_opaque_data_size;

/**
 * Test 1: Successful response to get a number of measurements without signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, correct transcript.message_m size, and correct response message size and fields
 **/
static void rsp_measurements_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->spdm_meas_log_reset_callback = spdm_meas_log_reset_callback;
    libspdm_reset_message_m(spdm_context, NULL);

    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);

    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request1_size,
        &m_libspdm_get_measurements_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) + SPDM_NONCE_SIZE + sizeof(uint16_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     m_libspdm_get_measurements_request1_size +
                     sizeof(spdm_measurements_response_t) +
                     SPDM_NONCE_SIZE +
                     sizeof(uint16_t));
#endif
}

/**
 * Test 2:
 * Expected Behavior:
 **/
static void rsp_measurements_case2(void **state)
{
}

/**
 * Test 3: Force response_state = SPDM_RESPONSE_STATE_BUSY when asked GET_MEASUREMENTS
 * Expected Behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_BUSY
 **/
static void rsp_measurements_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_BUSY;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request1.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request1_size,
        &m_libspdm_get_measurements_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_BUSY);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_BUSY);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 4: Force response_state = SPDM_RESPONSE_STATE_NEED_RESYNC when asked GET_MEASUREMENTS
 * Expected Behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_REQUEST_RESYNCH
 **/
static void rsp_measurements_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request1.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request1_size,
        &m_libspdm_get_measurements_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_REQUEST_RESYNCH);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NEED_RESYNC);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 5: Force response_state = SPDM_RESPONSE_STATE_NOT_READY when asked GET_MEASUREMENTS
 * Expected Behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_RESPONSE_NOT_READY
 **/
static void rsp_measurements_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    spdm_error_data_response_not_ready_t *error_data;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NOT_READY;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request1.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request1_size,
        &m_libspdm_get_measurements_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_error_response_t) +
                     sizeof(spdm_error_data_response_not_ready_t));
    spdm_response = (void *)response;
    error_data = (spdm_error_data_response_not_ready_t
                  *)(&spdm_response->number_of_blocks);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_RESPONSE_NOT_READY);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NOT_READY);
    assert_int_equal(error_data->request_code, SPDM_GET_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

/**
 * Test 6: simulate wrong connection_state when asked GET_MEASUREMENTS
 *        (missing SPDM_GET_DIGESTS_RECEIVE_FLAG, SPDM_GET_CAPABILITIES_RECEIVE_FLAG and SPDM_NEGOTIATE_ALGORITHMS_RECEIVE_FLAG)
 * Expected Behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_UNEXPECTED_REQUEST
 **/
static void rsp_measurements_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request1.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request1_size,
        &m_libspdm_get_measurements_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 7: Successful response to get a number of measurements with signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m, and correct response message size and fields
 **/
static void rsp_measurements_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    size_t measurement_sig_size;

    bool result;
    uint32_t measurement_record_data_length;
    uint8_t *measurement_record_data;
    uint8_t *ptr;
    uint16_t opaque_length;
    void *signature;
    size_t signature_size;
    libspdm_session_info_t *session_info;
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         &hash, &hash_size)) {
        fail();
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        (uint16_t)g_libspdm_use_asym_algo;
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);
    measurement_record_data = (void *)(spdm_response + 1);
    ptr = measurement_record_data + measurement_record_data_length;
    ptr += SPDM_NONCE_SIZE;
    opaque_length = libspdm_read_uint16((const uint8_t *)ptr);
    ptr += sizeof(uint16_t);
    ptr += opaque_length;
    signature = ptr;
    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    session_info = NULL;

    status = libspdm_append_message_m(spdm_context, session_info,
                                      &m_libspdm_get_measurements_request5,
                                      m_libspdm_get_measurements_request5_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_m(spdm_context, session_info, spdm_response,
                                      response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    result = libspdm_verify_measurement_signature(
        spdm_context, session_info, 0, signature, signature_size);
    assert_true(result);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif

    free(data);
}

/**
 * Test 8: Successful response to get one measurement with signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m, and correct response message size and fields
 **/
static void rsp_measurements_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    size_t measurement_sig_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request3.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request3_size,
        &m_libspdm_get_measurements_request3, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     libspdm_get_measurement_hash_size(
                         g_libspdm_use_measurement_hash_algo) +
                     measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 9: Error case, Bad request size (sizeof(spdm_message_header_t)x) to get measurement number with signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m size, and Error message as response
 **/
static void rsp_measurements_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request4.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request4_size,
        &m_libspdm_get_measurements_request4, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 10: Successful response to get one measurement without signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, correct transcript.message_m size, and correct response message size and fields
 **/
static void rsp_measurements_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request6.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request6_size,
        &m_libspdm_get_measurements_request6, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     libspdm_get_measurement_hash_size(
                         g_libspdm_use_measurement_hash_algo) + SPDM_NONCE_SIZE +
                     sizeof(uint16_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     m_libspdm_get_measurements_request6_size +
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     libspdm_get_measurement_hash_size(
                         g_libspdm_use_measurement_hash_algo) + SPDM_NONCE_SIZE +
                     sizeof(uint16_t));
#endif
}

/**
 * Test 11: Successful response to get all measurements with signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m, and correct response message size and fields
 **/
static void rsp_measurements_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    size_t measurement_sig_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request8.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request8_size,
        &m_libspdm_get_measurements_request8, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER *
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(
                          g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_secure_version_number_t)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(
                          g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      LIBSPDM_MEASUREMENT_MANIFEST_SIZE) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_device_mode_t)) +
                     measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->number_of_blocks, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 12: Successful response to get all measurements without signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, correct transcript.message_m size, and correct response message size and fields
 **/
static void rsp_measurements_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request7.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request7_size,
        &m_libspdm_get_measurements_request7, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER *
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(
                          g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_secure_version_number_t)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(
                          g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      LIBSPDM_MEASUREMENT_MANIFEST_SIZE) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_device_mode_t)) +
                     SPDM_NONCE_SIZE + sizeof(uint16_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->number_of_blocks, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     m_libspdm_get_measurements_request7_size +
                     sizeof(spdm_measurements_response_t) +
                     LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER *
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(
                          g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_secure_version_number_t)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(
                          g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      LIBSPDM_MEASUREMENT_MANIFEST_SIZE) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_device_mode_t)) +
                     SPDM_NONCE_SIZE + sizeof(uint16_t));
#endif
}

/**
 * Test 13:
 * Expected Behavior:
 **/
static void rsp_measurements_case13(void **state)
{
}

/**
 * Test 14: Error case, signature was required, but there is no nonce and/or slotID
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m size, and Error message as response
 **/
static void rsp_measurements_case14(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    uint16_t TestMsgSizes[3];

    TestMsgSizes[0] =
        (uint16_t)(m_libspdm_get_measurements_request10_size -
                   sizeof(m_libspdm_get_measurements_request10.slot_id_param) -
                   sizeof(m_libspdm_get_measurements_request10.nonce));
    TestMsgSizes[1] =
        (uint16_t)(m_libspdm_get_measurements_request10_size -
                   sizeof(m_libspdm_get_measurements_request10.slot_id_param));
    TestMsgSizes[2] =
        (uint16_t)(m_libspdm_get_measurements_request10_size -
                   sizeof(m_libspdm_get_measurements_request10.nonce));

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xE;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request10.nonce);
    for (int i = 0; i < sizeof(TestMsgSizes) / sizeof(TestMsgSizes[0]); i++) {
        response_size = sizeof(response);
        status = libspdm_get_response_measurements(
            spdm_context, TestMsgSizes[i],
            &m_libspdm_get_measurements_request10, &response_size,
            response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(response_size, sizeof(spdm_error_response_t));
        spdm_response = (void *)response;
        assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
        assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
        assert_int_equal(spdm_response->header.param2, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
        assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
    }
}

/**
 * Test 15: Error case, meas_cap = 01b, but signature was requested (request message includes nonce and slotID)
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m size, and Error message as response
 **/
static void rsp_measurements_case15(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    /* size_t                measurement_sig_size;*/

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xF;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_NO_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    /* measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 + libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);*/

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request10.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request10_size,
        &m_libspdm_get_measurements_request10, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 16: Error case, meas_cap = 01b, but signature was requested (request message does not include nonce and slotID)
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m size, and Error message as response
 **/
static void rsp_measurements_case16(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    /* size_t                measurement_sig_size;*/

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x10;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_NO_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    /* measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 + libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);*/

    response_size = sizeof(response);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request9_size,
        &m_libspdm_get_measurements_request10, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 17: Error case, meas_cap = 00
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m size, and Error message as response
 **/
static void rsp_measurements_case17(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    /* size_t                measurement_sig_size;*/

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x11;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    /* measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 + libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);*/

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request9.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request9_size,
        &m_libspdm_get_measurements_request9, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(
        spdm_response->header.param2,
        m_libspdm_get_measurements_request10.header.request_response_code);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 18: Successful response to get one measurement with signature, SlotId different from default
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m, and correct response message size and fields
 **/
static void rsp_measurements_case18(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    void *data;
    size_t data_size;
    size_t measurement_sig_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x12;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    for (int i = 0; i < SPDM_MAX_SLOT_COUNT; i++) {
        spdm_context->local_context.local_cert_chain_provision_size[i] = data_size;
        spdm_context->local_context.local_cert_chain_provision[i] = data;
    }

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request11.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request11_size,
        &m_libspdm_get_measurements_request11, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     libspdm_get_measurement_hash_size(
                         g_libspdm_use_measurement_hash_algo) +
                     measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
    assert_int_equal(m_libspdm_get_measurements_request11.slot_id_param,
                     spdm_response->header.param2);

    free(data);
}

/**
 * Test 19: Error case, invalid SlotId parameter (SlotId >= SPDM_MAX_SLOT_COUNT)
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m size, and Error message as response
 **/
static void rsp_measurements_case19(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    /* size_t                measurement_sig_size;*/

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x13;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    /* measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 + libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);*/

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request12.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request12_size,
        &m_libspdm_get_measurements_request12, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 21: Error case, request a measurement index not found
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m size, and Error message as response
 **/
static void rsp_measurements_case21(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x15;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request13.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request13_size,
        &m_libspdm_get_measurements_request13, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
}

/**
 * Test 22: request a large number of measurements before requesting a signed response
 * Expected Behavior: while transcript.message_m is not full, get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m, and correct response message size and fields
 *                    if transcript.message_m has no more room, an error response is expected
 **/
static void rsp_measurements_case22(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    size_t NumberOfMessages;
#define TOTAL_MESSAGES 100

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x16;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    for (NumberOfMessages = 1; NumberOfMessages <= TOTAL_MESSAGES; NumberOfMessages++) {
        libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request9.nonce);
        response_size = sizeof(response);
        status = libspdm_get_response_measurements(
            spdm_context, m_libspdm_get_measurements_request9_size,
            &m_libspdm_get_measurements_request9, &response_size,
            response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        spdm_response = (void *)response;
        if (spdm_response->header.request_response_code == SPDM_MEASUREMENTS) {
            assert_int_equal( spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
            assert_int_equal(
                response_size,
                sizeof(spdm_measurements_response_t) +
                sizeof(spdm_measurement_block_dmtf_t) +
                libspdm_get_measurement_hash_size(
                    g_libspdm_use_measurement_hash_algo) + SPDM_NONCE_SIZE +
                sizeof(uint16_t));
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
            assert_int_equal(
                spdm_context->transcript.message_m.buffer_size,
                NumberOfMessages *
                (m_libspdm_get_measurements_request9_size +
                 sizeof(spdm_measurements_response_t) +
                 sizeof(spdm_measurement_block_dmtf_t) +
                 libspdm_get_measurement_hash_size(
                     g_libspdm_use_measurement_hash_algo) + SPDM_NONCE_SIZE +
                 sizeof(uint16_t)));
#endif
        } else {
            assert_int_equal( spdm_response->header.request_response_code, SPDM_ERROR);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
            assert_int_equal( spdm_context->transcript.message_m.buffer_size, 0);
#endif
            break;
        }
    }
}

/**
 * Test 23: Successful response to get a session based measurement with signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, with an empty session_transcript.message_m
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_measurements_case23(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    size_t measurement_sig_size;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x17;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);


    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(session_info->session_transcript.message_m.buffer_size, 0);
#endif
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 24: receiving a correct GET_MEASUREMENTS from the requester that does not request a
 * signature. Buffer M already has arbitrary data.
 * Expected behavior: the responder accepts the request and produces a valid
 * MEASUREMENTS response message, and buffer M appends the exchanged GET_MEASUREMENTS and MEASUREMENTS
 * messages.
 **/
static void rsp_measurements_case24(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    size_t arbitrary_size;
#endif

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x18;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    spdm_context->last_spdm_request_session_id_valid = 0;

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    /*filling M buffer with arbitrary data*/
    arbitrary_size = 18;
    libspdm_set_mem(spdm_context->transcript.message_m.buffer, arbitrary_size, (uint8_t) 0xFF);
    spdm_context->transcript.message_m.buffer_size = arbitrary_size;
#endif

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request7.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request7_size,
        &m_libspdm_get_measurements_request7, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) + LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER*
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_secure_version_number_t)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) + LIBSPDM_MEASUREMENT_MANIFEST_SIZE) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_device_mode_t)) +
                     SPDM_NONCE_SIZE + sizeof(uint16_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->number_of_blocks, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     arbitrary_size + m_libspdm_get_measurements_request7_size +
                     sizeof(spdm_measurements_response_t) + LIBSPDM_MEASUREMENT_BLOCK_HASH_NUMBER*
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_secure_version_number_t)) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo)) +
                     (sizeof(spdm_measurement_block_dmtf_t) + LIBSPDM_MEASUREMENT_MANIFEST_SIZE) +
                     (sizeof(spdm_measurement_block_dmtf_t) +
                      sizeof(spdm_measurements_device_mode_t)) +
                     SPDM_NONCE_SIZE + sizeof(uint16_t));

    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     arbitrary_size + m_libspdm_get_measurements_request7_size + response_size);
    assert_memory_equal(spdm_context->transcript.message_m.buffer + arbitrary_size,
                        &m_libspdm_get_measurements_request7,
                        m_libspdm_get_measurements_request7_size);
    assert_memory_equal(spdm_context->transcript.message_m.buffer + arbitrary_size
                        + m_libspdm_get_measurements_request7_size,
                        response, response_size);
#endif
}

static void rsp_measurements_case25(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x19;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request14.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request14_size,
        &m_libspdm_get_measurements_request14, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     LIBSPDM_MEASUREMENT_RAW_DATA_SIZE + SPDM_NONCE_SIZE +
                     sizeof(uint16_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     m_libspdm_get_measurements_request14_size +
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     LIBSPDM_MEASUREMENT_RAW_DATA_SIZE + SPDM_NONCE_SIZE +
                     sizeof(uint16_t));
#endif
}

static void rsp_measurements_case26(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    void *data;
    size_t data_size;
    size_t measurement_sig_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1A;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    for (int i = 0; i < SPDM_MAX_SLOT_COUNT; i++) {
        spdm_context->local_context.local_cert_chain_provision_size[i] = data_size;
        spdm_context->local_context.local_cert_chain_provision[i] = data;
    }

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request15.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request15_size,
        &m_libspdm_get_measurements_request15, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     libspdm_get_measurement_hash_size(
                         g_libspdm_use_measurement_hash_algo) +
                     measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
    assert_int_equal(spdm_response->header.param2, m_libspdm_get_measurements_request15.slot_id_param|
                     (SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED &
                      SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK));

    free(data);
}

static void rsp_measurements_case27(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    void *data;
    size_t data_size;
    size_t measurement_sig_size;
    uint8_t content_changed;
    uint8_t measurements_count;
    uint8_t *measurement_record_data;
    size_t measurement_record_data_length;
    uint8_t expect_measurement_record_data[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    size_t expect_measurement_record_data_length;
    uint8_t *opaque_data;
    uint8_t *opaque_data_size;
    uint8_t expect_opaque_data[SPDM_MAX_OPAQUE_DATA_SIZE];
    size_t expect_opaque_data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1B;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    libspdm_reset_message_m(spdm_context, NULL);

    /*opaque data*/
    libspdm_secret_lib_meas_opaque_data_size = 0x20;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) +
                           libspdm_secret_lib_meas_opaque_data_size +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    for (int i = 0; i < SPDM_MAX_SLOT_COUNT; i++) {
        spdm_context->local_context.local_cert_chain_provision_size[i] = data_size;
        spdm_context->local_context.local_cert_chain_provision[i] = data;
    }

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request15.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request15_size,
        &m_libspdm_get_measurements_request15, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) +
                     sizeof(spdm_measurement_block_dmtf_t) +
                     libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo) +
                     measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);

    expect_measurement_record_data_length = sizeof(expect_measurement_record_data);
    expect_opaque_data_size = sizeof(expect_opaque_data);

    libspdm_measurement_collection(
        spdm_context,
        NULL,
        spdm_context->connection_info.version,
        spdm_context->connection_info.algorithm.measurement_spec,
        spdm_context->connection_info.algorithm.measurement_hash_algo,
        m_libspdm_get_measurements_request15.header.param2,
        m_libspdm_get_measurements_request15.header.param1,
        NULL,
        0,
        0,
        NULL,
        &content_changed,
        &measurements_count,
        expect_measurement_record_data,
        &expect_measurement_record_data_length);

    libspdm_measurement_opaque_data(
        spdm_context,
        NULL,
        spdm_context->connection_info.version,
        spdm_context->connection_info.algorithm.measurement_spec,
        spdm_context->connection_info.algorithm.measurement_hash_algo,
        m_libspdm_get_measurements_request15.header.param2,
        m_libspdm_get_measurements_request15.header.param1,
        0,
        NULL,
        expect_opaque_data,
        &expect_opaque_data_size);

    measurement_record_data = (uint8_t *)response + sizeof(spdm_measurements_response_t);
    opaque_data_size =
        measurement_record_data + sizeof(spdm_measurement_block_dmtf_t) +
        libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo) +
        SPDM_NONCE_SIZE;
    opaque_data = opaque_data_size + sizeof(uint16_t);

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);

    assert_int_equal(measurement_record_data_length, expect_measurement_record_data_length );
    assert_memory_equal(measurement_record_data, expect_measurement_record_data,
                        expect_measurement_record_data_length);
    assert_int_equal(libspdm_read_uint16(opaque_data_size),
                     libspdm_secret_lib_meas_opaque_data_size);
    assert_memory_equal(opaque_data, expect_opaque_data, libspdm_secret_lib_meas_opaque_data_size);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
    assert_int_equal(spdm_response->header.param2, m_libspdm_get_measurements_request15.slot_id_param|
                     (SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED &
                      SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK));

    free(data);
}

/**
 * Test 28: Successful response to get all measurements with signature using slot_id 0xFF
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, empty transcript.message_m, and correct response message size and fields
 **/
static void rsp_measurements_case28(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    void *data;
    size_t data_size;
    size_t measurement_sig_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1C;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PUB_KEY_ID_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_reset_message_m(spdm_context, NULL);

    /*opaque data*/
    libspdm_secret_lib_meas_opaque_data_size = 0x20;

    if (!libspdm_read_responder_public_key(g_libspdm_use_asym_algo, &data, &data_size)) {
        fail();
    }
    spdm_context->local_context.local_public_key_provision = data;
    spdm_context->local_context.local_public_key_provision_size = data_size;

    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) +
                           libspdm_secret_lib_meas_opaque_data_size +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request16.nonce);
    m_libspdm_get_measurements_request16.slot_id_param = 0xF;
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request16_size,
        &m_libspdm_get_measurements_request16, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) + sizeof(spdm_measurement_block_dmtf_t) +
                     libspdm_get_measurement_hash_size(g_libspdm_use_measurement_hash_algo) +
                     measurement_sig_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif
    assert_int_equal(spdm_response->header.param2,
                     m_libspdm_get_measurements_request16.slot_id_param |
                     (SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED &
                      SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK));

    free(data);
}

/**
 * Test 29: Based of Test Case 7  Successful response to get a number of measurements
 * with signature.
 * Signature test with signing in big endian but verification in little endian.
 *
 * Expected Behavior: Failing signature verification
 **/
static void rsp_measurements_case29(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t* spdm_response;
    size_t measurement_sig_size;

    bool result;
    uint32_t measurement_record_data_length;
    uint8_t* measurement_record_data;
    uint8_t* ptr;
    uint16_t opaque_length;
    void* signature;
    size_t signature_size;
    libspdm_session_info_t* session_info;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 29;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_LITTLE_ONLY;

    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         &hash, &hash_size)) {
        fail();
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        (uint16_t)g_libspdm_use_asym_algo;
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);
    measurement_record_data = (void*)(spdm_response + 1);
    ptr = measurement_record_data + measurement_record_data_length;
    ptr += SPDM_NONCE_SIZE;
    opaque_length = libspdm_read_uint16((const uint8_t*)ptr);
    ptr += sizeof(uint16_t);
    ptr += opaque_length;
    signature = ptr;
    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    session_info = NULL;

    status = libspdm_append_message_m(spdm_context, session_info,
                                      &m_libspdm_get_measurements_request5,
                                      m_libspdm_get_measurements_request5_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_m(spdm_context, session_info, spdm_response,
                                      response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    result = libspdm_verify_measurement_signature(
        spdm_context, session_info, 0, signature, signature_size);
    assert_false(result);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif

    free(data);
}

/**
 * Test 30: Based of Test Case 7  Successful response to get a number of measurements
 * with signature.
 * Signature test with signing in big endian but verification in little endian.
 *
 * Expected Behavior: Failing signature verification
 **/
static void rsp_measurements_case30(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t* spdm_response;
    size_t measurement_sig_size;

    bool result;
    uint32_t measurement_record_data_length;
    uint8_t* measurement_record_data;
    uint8_t* ptr;
    uint16_t opaque_length;
    void* signature;
    size_t signature_size;
    libspdm_session_info_t* session_info;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 30;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_ONLY;

    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &data, &data_size,
            &hash, &hash_size)) {
        fail();
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        (uint16_t)g_libspdm_use_asym_algo;
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);
    measurement_record_data = (void*)(spdm_response + 1);
    ptr = measurement_record_data + measurement_record_data_length;
    ptr += SPDM_NONCE_SIZE;
    opaque_length = libspdm_read_uint16((const uint8_t*)ptr);
    ptr += sizeof(uint16_t);
    ptr += opaque_length;
    signature = ptr;
    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    session_info = NULL;

    status = libspdm_append_message_m(
        spdm_context, session_info,
        &m_libspdm_get_measurements_request5,
        m_libspdm_get_measurements_request5_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_m(
        spdm_context, session_info, spdm_response,
        response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    result = libspdm_verify_measurement_signature(
        spdm_context, session_info, 0, signature, signature_size);
    assert_true(result);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif

    free(data);
}

/**
 * Test 31: Based of Test Case 7  Successful response to get a number of measurements
 * with signature.
 * Signature test with signing in big endian but verification in big or little endian.
 *
 * Expected Behavior: Passing signature verification
 **/
static void rsp_measurements_case31(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t* spdm_response;
    size_t measurement_sig_size;

    bool result;
    uint32_t measurement_record_data_length;
    uint8_t* measurement_record_data;
    uint8_t* ptr;
    uint16_t opaque_length;
    void* signature;
    size_t signature_size;
    libspdm_session_info_t* session_info;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 31;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_OR_LITTLE;

    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &data, &data_size,
            &hash, &hash_size)) {
        fail();
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        (uint16_t)g_libspdm_use_asym_algo;
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);
    measurement_record_data = (void*)(spdm_response + 1);
    ptr = measurement_record_data + measurement_record_data_length;
    ptr += SPDM_NONCE_SIZE;
    opaque_length = libspdm_read_uint16((const uint8_t*)ptr);
    ptr += sizeof(uint16_t);
    ptr += opaque_length;
    signature = ptr;
    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    session_info = NULL;

    status = libspdm_append_message_m(
        spdm_context, session_info,
        &m_libspdm_get_measurements_request5,
        m_libspdm_get_measurements_request5_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_m(
        spdm_context, session_info, spdm_response,
        response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    result = libspdm_verify_measurement_signature(
        spdm_context, session_info, 0, signature, signature_size);
    assert_true(result);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif

    free(data);
}

/**
 * Test 32: Based of Test Case 7  Successful response to get a number of measurements
 * with signature.
 * Signature test with signing in little endian but verification in little endian.
 *
 * Expected Behavior: Failing signature verification
 **/
static void rsp_measurements_case32(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t* spdm_response;
    size_t measurement_sig_size;

    bool result;
    uint32_t measurement_record_data_length;
    uint8_t* measurement_record_data;
    uint8_t* ptr;
    uint16_t opaque_length;
    void* signature;
    size_t signature_size;
    libspdm_session_info_t* session_info;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 32;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_LITTLE_ONLY;

    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &data, &data_size,
            &hash, &hash_size)) {
        fail();
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        (uint16_t)g_libspdm_use_asym_algo;
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);
    measurement_record_data = (void*)(spdm_response + 1);
    ptr = measurement_record_data + measurement_record_data_length;
    ptr += SPDM_NONCE_SIZE;
    opaque_length = libspdm_read_uint16((const uint8_t*)ptr);
    ptr += sizeof(uint16_t);
    ptr += opaque_length;
    signature = ptr;
    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    libspdm_copy_signature_swap_endian(
        g_libspdm_use_asym_algo,
        signature, signature_size, signature, signature_size);

    session_info = NULL;

    status = libspdm_append_message_m(
        spdm_context, session_info,
        &m_libspdm_get_measurements_request5,
        m_libspdm_get_measurements_request5_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_m(
        spdm_context, session_info, spdm_response,
        response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    result = libspdm_verify_measurement_signature(
        spdm_context, session_info, 0, signature, signature_size);
    assert_true(result);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif

    free(data);
}

/**
 * Test 33: Based of Test Case 7  Successful response to get a number of measurements
 * with signature.
 * Signature test with signing in little endian but verification in big endian.
 *
 * Expected Behavior: Failing signature verification
 **/
static void rsp_measurements_case33(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t* spdm_response;
    size_t measurement_sig_size;

    bool result;
    uint32_t measurement_record_data_length;
    uint8_t* measurement_record_data;
    uint8_t* ptr;
    uint16_t opaque_length;
    void* signature;
    size_t signature_size;
    libspdm_session_info_t* session_info;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 33;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_ONLY;

    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &data, &data_size,
            &hash, &hash_size)) {
        fail();
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        (uint16_t)g_libspdm_use_asym_algo;
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);
    measurement_record_data = (void*)(spdm_response + 1);
    ptr = measurement_record_data + measurement_record_data_length;
    ptr += SPDM_NONCE_SIZE;
    opaque_length = libspdm_read_uint16((const uint8_t*)ptr);
    ptr += sizeof(uint16_t);
    ptr += opaque_length;
    signature = ptr;
    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    libspdm_copy_signature_swap_endian(
        g_libspdm_use_asym_algo,
        signature, signature_size, signature, signature_size);

    session_info = NULL;

    status = libspdm_append_message_m(
        spdm_context, session_info,
        &m_libspdm_get_measurements_request5,
        m_libspdm_get_measurements_request5_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_m(
        spdm_context, session_info, spdm_response,
        response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    result = libspdm_verify_measurement_signature(
        spdm_context, session_info, 0, signature, signature_size);
    assert_false(result);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif

    free(data);
}


/**
 * Test 34: Based of Test Case 7  Successful response to get a number of measurements
 * with signature.
 * Signature test with signing in little endian but verification in big or little endian.
 *
 * Expected Behavior: Passing signature verification
 **/
static void rsp_measurements_case34(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t* spdm_response;
    size_t measurement_sig_size;

    bool result;
    uint32_t measurement_record_data_length;
    uint8_t* measurement_record_data;
    uint8_t* ptr;
    uint16_t opaque_length;
    void* signature;
    size_t signature_size;
    libspdm_session_info_t* session_info;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 34;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_OR_LITTLE;

    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;
    measurement_sig_size = SPDM_NONCE_SIZE + sizeof(uint16_t) + 0 +
                           libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);

    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_measurements_request5.nonce);
    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request5_size,
        &m_libspdm_get_measurements_request5, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_measurements_response_t) + measurement_sig_size);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_MEASUREMENT_BLOCK_NUMBER);

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &data, &data_size,
            &hash, &hash_size)) {
        fail();
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        (uint16_t)g_libspdm_use_asym_algo;
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    measurement_record_data_length = libspdm_read_uint24(spdm_response->measurement_record_length);
    measurement_record_data = (void*)(spdm_response + 1);
    ptr = measurement_record_data + measurement_record_data_length;
    ptr += SPDM_NONCE_SIZE;
    opaque_length = libspdm_read_uint16((const uint8_t*)ptr);
    ptr += sizeof(uint16_t);
    ptr += opaque_length;
    signature = ptr;
    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    libspdm_copy_signature_swap_endian(
        g_libspdm_use_asym_algo,
        signature, signature_size, signature, signature_size);

    session_info = NULL;

    status = libspdm_append_message_m(
        spdm_context, session_info,
        &m_libspdm_get_measurements_request5,
        m_libspdm_get_measurements_request5_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_m(
        spdm_context, session_info, spdm_response,
        response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    result = libspdm_verify_measurement_signature(
        spdm_context, session_info, 0, signature, signature_size);
    assert_true(result);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#endif

    free(data);
}

/**
 * Test 35: Successful response V1.3 to get a number of measurements without signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, correct context field
 **/
static void rsp_measurements_case35(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    uint8_t *requester_context;
    uint8_t *responder_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 35;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);

    libspdm_secret_lib_meas_opaque_data_size = 0;

    response_size = sizeof(response);

    requester_context = ((uint8_t *)&m_libspdm_get_measurements_request17) +
                        m_libspdm_get_measurements_request17_size;
    libspdm_set_mem(requester_context, SPDM_REQ_CONTEXT_SIZE, 0xAA);
    m_libspdm_get_measurements_request17_size += SPDM_REQ_CONTEXT_SIZE;

    status = libspdm_get_response_measurements(
        spdm_context, m_libspdm_get_measurements_request17_size,
        &m_libspdm_get_measurements_request17, &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) + SPDM_NONCE_SIZE + sizeof(uint16_t) +
                     SPDM_REQ_CONTEXT_SIZE);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    responder_context = (void *)response;
    responder_context += sizeof(spdm_measurements_response_t) + SPDM_NONCE_SIZE + sizeof(uint16_t);
    assert_memory_equal((void *)requester_context, responder_context, SPDM_REQ_CONTEXT_SIZE);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     m_libspdm_get_measurements_request17_size +
                     sizeof(spdm_measurements_response_t) +
                     SPDM_NONCE_SIZE +
                     sizeof(uint16_t) +
                     SPDM_REQ_CONTEXT_SIZE);
#endif
}

/**
 * Test 36: The key usage bit mask is not set, the SlotID fields in GET_MEASUREMENTS and MEASUREMENTS shall not specify this certificate slot
 * Expected Behavior: get a SPDM_ERROR_CODE_INVALID_REQUEST return code
 **/
static void rsp_measurements_case36(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_get_measurements_request_t *spdm_request;
    spdm_measurements_response_t *spdm_response;
    uint8_t *requester_context;
    uint8_t slot_id;
    void *data;
    size_t data_size;
    size_t request_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 36;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PUB_KEY_ID_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.multi_key_conn_rsp = true;
    libspdm_reset_message_m(spdm_context, NULL);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }
    for (int i = 0; i < SPDM_MAX_SLOT_COUNT; i++) {
        spdm_context->local_context.local_cert_chain_provision_size[i] = data_size;
        spdm_context->local_context.local_cert_chain_provision[i] = data;
    }

    spdm_request = (void *)request;
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request->header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request->header.param1 = SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE;
    spdm_request->header.param2 = 1;
    libspdm_get_random_number(SPDM_NONCE_SIZE, spdm_request->nonce);
    /* If set, the SlotID fields in GET_MEASUREMENTS and MEASUREMENTS can specify this certificate slot. If not set,
     * the SlotID fields in GET_MEASUREMENTS and MEASUREMENTS shall not specify this certificate slot. */
    slot_id = 0;
    spdm_request->slot_id_param = slot_id;
    spdm_context->local_context.local_key_usage_bit_mask[slot_id] =
        SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
        SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;
    requester_context = ((uint8_t *)spdm_request) + sizeof(spdm_get_measurements_request_t);
    libspdm_set_mem(requester_context, SPDM_REQ_CONTEXT_SIZE, 0xAA);
    request_size = sizeof(spdm_get_measurements_request_t) + SPDM_REQ_CONTEXT_SIZE;

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_append_managed_buffer(&spdm_context->transcript.message_m, requester_context,
                                  SPDM_REQ_CONTEXT_SIZE);
    assert_int_not_equal(spdm_context->transcript.message_m.buffer_size, 0);
#else
    spdm_context->transcript.digest_context_l1l2 =
        libspdm_hash_new(spdm_context->connection_info.algorithm.base_hash_algo);
    assert_non_null(spdm_context->transcript.digest_context_l1l2);
#endif

    response_size = sizeof(response);
    status = libspdm_get_response_measurements(
        spdm_context, request_size,
        (void *)spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#else
    assert_null(spdm_context->transcript.digest_context_l1l2);
#endif

    free(data);
}

static size_t m_meas_log_reset_count;
static bool m_meas_log_reset_in_session;

static void meas_log_reset_callback(void *spdm_context, const uint32_t *session_id)
{
    m_meas_log_reset_count++;
    m_meas_log_reset_in_session = (session_id != NULL);
}

/**
 * Test 37: A GET_MEASUREMENTS request outside a session, whose SPDM version differs from the
 * connection's, with a measurement log reset callback registered.
 * Expected Behavior: the Responder returns ERROR(VersionMismatch) and resets L1/L2, which calls
 * the callback once, without a session ID.
 **/
static void rsp_measurements_case37(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_get_measurements_request_t spdm_request;
    spdm_error_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 37;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->last_spdm_request_session_id_valid = false;

    m_meas_log_reset_count = 0;
    m_meas_log_reset_in_session = true;
    status = libspdm_register_meas_log_reset_callback(spdm_context, meas_log_reset_callback);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    /* {ERROR} The request's SPDM version is not the connection's. */
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 =
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS;

    response_size = sizeof(response);
    status = libspdm_get_response_measurements(spdm_context, sizeof(spdm_message_header_t),
                                               &spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_VERSION_MISMATCH);
    assert_int_equal(m_meas_log_reset_count, 1);
    assert_false(m_meas_log_reset_in_session);

    libspdm_register_meas_log_reset_callback(spdm_context, NULL);
}

/**
 * Test 38: Request the number of measurements and then all measurements, when the measurement hash
 * algorithm is raw bitstream only.
 * Expected Behavior: the hash-extend measurement (HEM) is neither counted nor returned, because it
 * is always a digest. Every other measurement is returned as a raw bitstream.
 **/
static void rsp_measurements_case38(void **state)
{
    const uint8_t expected_index[] = {
        1, 2, 3, 4,
        LIBSPDM_MEASUREMENT_INDEX_SVN,
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST,
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_DEVICE_MODE
    };
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_get_measurements_request_t spdm_request;
    spdm_measurements_response_t *spdm_response;
    spdm_measurement_block_dmtf_t *measurement_block;
    size_t measurement_record_size;
    size_t index;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 38;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 =
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS;

    response_size = sizeof(response);
    status = libspdm_get_response_measurements(spdm_context, sizeof(spdm_message_header_t),
                                               &spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->header.param1, LIBSPDM_ARRAY_SIZE(expected_index));

    spdm_request.header.param2 =
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS;

    response_size = sizeof(response);
    status = libspdm_get_response_measurements(spdm_context, sizeof(spdm_message_header_t),
                                               &spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
    assert_int_equal(spdm_response->number_of_blocks, LIBSPDM_ARRAY_SIZE(expected_index));

    measurement_record_size = 0;
    for (index = 0; index < LIBSPDM_ARRAY_SIZE(expected_index); index++) {
        measurement_block =
            (void *)((uint8_t *)(spdm_response + 1) + measurement_record_size);
        assert_int_equal(measurement_block->measurement_block_common_header.index,
                         expected_index[index]);
        assert_int_not_equal(measurement_block->measurement_block_dmtf_header
                             .dmtf_spec_measurement_value_type &
                             SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM, 0);
        measurement_record_size +=
            sizeof(spdm_measurement_block_common_header_t) +
            measurement_block->measurement_block_common_header.measurement_size;
    }
    assert_int_equal(libspdm_read_uint24(spdm_response->measurement_record_length),
                     measurement_record_size);
    assert_int_equal(response_size,
                     sizeof(spdm_measurements_response_t) + measurement_record_size +
                     SPDM_NONCE_SIZE + sizeof(uint16_t));
}

/**
 * Test 39: Request the hash-extend measurement (HEM) when the measurement hash algorithm is raw
 * bitstream only.
 * Expected Behavior: the Responder returns ERROR(InvalidRequest), because there is no HEM.
 **/
static void rsp_measurements_case39(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_get_measurements_request_t spdm_request;
    spdm_error_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 39;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request.header.param1 = 0;
    /* {ERROR} The HEM is a digest, which raw bitstream only excludes. */
    spdm_request.header.param2 = LIBSPDM_MEASUREMENT_INDEX_HEM;

    response_size = sizeof(response);
    status = libspdm_get_response_measurements(spdm_context, sizeof(spdm_message_header_t),
                                               &spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 40: receive a large number of requests for unsigned measurements, and the Responder cannot
 * sign them (MEAS_CAP = 01b)
 * Expected Behavior: every request gets a MEASUREMENTS response, and transcript.message_m stays
 * empty.
 **/
static void rsp_measurements_case40(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurements_response_t *spdm_response;
    uint32_t capability_flags;
    size_t index;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 40;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->last_spdm_request_session_id_valid = false;
    capability_flags = spdm_context->local_context.capability.flags;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_NO_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_m(spdm_context, NULL);
    libspdm_secret_lib_meas_opaque_data_size = 0;

    for (index = 0; index < TOTAL_MESSAGES; index++) {
        response_size = sizeof(response);
        status = libspdm_get_response_measurements(
            spdm_context, m_libspdm_get_measurements_request9_size,
            &m_libspdm_get_measurements_request9, &response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        spdm_response = (void *)response;
        assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENTS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
        assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
#else
        assert_null(spdm_context->transcript.digest_context_l1l2);
#endif
    }

    spdm_context->local_context.capability.flags = capability_flags;
}

int libspdm_rsp_measurements_test(void)
{
    m_libspdm_get_measurements_request11.slot_id_param = SPDM_MAX_SLOT_COUNT - 1;
    m_libspdm_get_measurements_request12.slot_id_param = SPDM_MAX_SLOT_COUNT + 1;

    const struct CMUnitTest test_cases[] = {
        /* Success Case to get measurement number without signature*/
        cmocka_unit_test(rsp_measurements_case1),
        /* Can be populated with new test.*/
        cmocka_unit_test(rsp_measurements_case2),
        /* response_state: SPDM_RESPONSE_STATE_BUSY*/
        cmocka_unit_test(rsp_measurements_case3),
        /* response_state: SPDM_RESPONSE_STATE_NEED_RESYNC*/
        cmocka_unit_test(rsp_measurements_case4),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        /* response_state: SPDM_RESPONSE_STATE_NOT_READY*/
        cmocka_unit_test(rsp_measurements_case5),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        /* connection_state Check*/
        cmocka_unit_test(rsp_measurements_case6),
        /* Success Case to get measurement number with signature*/
        cmocka_unit_test(rsp_measurements_case7),
        /* Success Case to get one measurement with signature*/
        cmocka_unit_test(rsp_measurements_case8),
        /* Bad request size to get one measurement with signature*/
        cmocka_unit_test(rsp_measurements_case9),
        /* Success Case to get one measurement without signature*/
        cmocka_unit_test(rsp_measurements_case10),
        /* Success Case to get all measurements with signature*/
        cmocka_unit_test(rsp_measurements_case11),
        /* Success Case to get all measurements without signature*/
        cmocka_unit_test(rsp_measurements_case12),
        /* Can be populated with new test.*/
        cmocka_unit_test(rsp_measurements_case13),
        /* Error Case: sig required, but no nonce and/or SlotID*/
        cmocka_unit_test(rsp_measurements_case14),
        /* Error Case: sig required, but meas_cap = 01b (including nonce and SlotId on request)*/
        cmocka_unit_test(rsp_measurements_case15),
        /* Error Case: sig required, but meas_cap = 01b (not including nonce and SlotId on request)*/
        cmocka_unit_test(rsp_measurements_case16),
        /* Error Case: meas_cap = 00b*/
        cmocka_unit_test(rsp_measurements_case17),
        /* Success Case: SlotId different from default*/
        cmocka_unit_test(rsp_measurements_case18),
        /* Bad SlotId parameter (>= SPDM_MAX_SLOT_COUNT)*/
        cmocka_unit_test(rsp_measurements_case19),
        /* Error Case: request a measurement out of bounds*/
        cmocka_unit_test(rsp_measurements_case21),
        /* Large number of requests before requiring a signature*/
        cmocka_unit_test(rsp_measurements_case22),
        /* Successful response to get a session based measurement with signature*/
        cmocka_unit_test(rsp_measurements_case23),
        /* Buffer verification */
        cmocka_unit_test(rsp_measurements_case24),
        /* Success Case V1.2 to get one measurement without signature*/
        cmocka_unit_test(rsp_measurements_case25),
        /* Successful response V1.2 to get one measurement with signature and without opqaue data*/
        cmocka_unit_test(rsp_measurements_case26),
        /* Successful response V1.2 to get one measurement with signature and with opqaue data*/
        cmocka_unit_test(rsp_measurements_case27),
        /* Success Case to get measurement with signature using slot_id 0xFF */
        cmocka_unit_test(rsp_measurements_case28),
        /* Error Case: Big Endian Signature. Little Endian Verify */
        cmocka_unit_test(rsp_measurements_case29),
        /* Success Case: Big Endian Signature. Big Endian Verify */
        cmocka_unit_test(rsp_measurements_case30),
        /* Success Case: Big Endian Signature. Big or Little Endian Verify */
        cmocka_unit_test(rsp_measurements_case31),
        /* Success Case: Little Endian Signature. Little Endian Verify */
        cmocka_unit_test(rsp_measurements_case32),
        /* Error Case: Little Endian Signature. Big Endian Verify */
        cmocka_unit_test(rsp_measurements_case33),
        /* Success Case: Little Endian Signature. Big or Little Endian Verify */
        cmocka_unit_test(rsp_measurements_case34),
        /* Success Case: V1.3 get a correct context field */
        cmocka_unit_test(rsp_measurements_case35),
        /* The key usage bit mask is not set, failed Case*/
        cmocka_unit_test(rsp_measurements_case36),
        /* A registered measurement log reset callback is called when L1/L2 is reset. */
        cmocka_unit_test(rsp_measurements_case37),
        /* Success Case: raw bitstream only, so all measurements except the HEM */
        cmocka_unit_test(rsp_measurements_case38),
        /* Error Case: raw bitstream only, request the HEM */
        cmocka_unit_test(rsp_measurements_case39),
        /* Success Case: large number of requests, but meas_cap = 01b */
        cmocka_unit_test(rsp_measurements_case40),
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        false,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP*/
