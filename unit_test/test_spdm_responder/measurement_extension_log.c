/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_MEL_CAP

static spdm_get_measurement_extension_log_request_t m_libspdm_get_measurement_extension_log_request1 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_MEASUREMENT_EXTENSION_LOG, 0, 0 },
    0,
    LIBSPDM_MAX_MEL_BLOCK_LEN
};
static size_t m_libspdm_get_measurement_extension_log_request1_size =
    sizeof(m_libspdm_get_measurement_extension_log_request1);

static spdm_get_measurement_extension_log_request_t m_libspdm_get_measurement_extension_log_request2 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_MEASUREMENT_EXTENSION_LOG, 0, 0 },
    0,
    0
};
static size_t m_libspdm_get_measurement_extension_log_request2_size =
    sizeof(m_libspdm_get_measurement_extension_log_request2);

static spdm_get_measurement_extension_log_request_t m_libspdm_get_measurement_extension_log_request3 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_MEASUREMENT_EXTENSION_LOG, 0, 0 },
    0,
    LIBSPDM_MAX_MEL_BLOCK_LEN + 1
};
static size_t m_libspdm_get_measurement_extension_log_request3_size =
    sizeof(m_libspdm_get_measurement_extension_log_request3);

static spdm_get_measurement_extension_log_request_t m_libspdm_get_measurement_extension_log_request4 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_MEASUREMENT_EXTENSION_LOG, 0, 0 },
    LIBSPDM_MAX_MEL_BLOCK_LEN,
    LIBSPDM_MAX_MEL_BLOCK_LEN
};
static size_t m_libspdm_get_measurement_extension_log_request4_size =
    sizeof(m_libspdm_get_measurement_extension_log_request4);

/* Check the MeasIndex of every entry in the MEL. */
static void check_meas_index(const spdm_measurement_extension_log_dmtf_t *spdm_mel,
                             uint8_t expected_meas_index)
{
    const spdm_mel_entry_dmtf_t *mel_entry;
    uint32_t index;

    assert_int_not_equal(spdm_mel->number_of_entries, 0);
    mel_entry = (const void *)(spdm_mel + 1);
    for (index = 0; index < spdm_mel->number_of_entries; index++) {
        assert_int_equal(mel_entry->meas_index, expected_meas_index);
        mel_entry = (const void *)((const uint8_t *)(mel_entry + 1) +
                                   mel_entry->measurement_block_dmtf_header
                                   .dmtf_spec_measurement_value_size);
    }
}

/**
 * Test 1: request the first LIBSPDM_MAX_MEL_BLOCK_LEN bytes of the MEL
 * Expected Behavior: generate a correctly formed MEL message, including its portion_length and remainder_length fields
 **/
static void rsp_measurement_extension_log_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t *spdm_response;
    spdm_measurement_extension_log_dmtf_t *spdm_mel;
    size_t spdm_mel_len;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request1_size,
        &m_libspdm_get_measurement_extension_log_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    spdm_mel = NULL;
    spdm_mel_len = 0;
    libspdm_measurement_extension_log_collection(
        spdm_context, NULL,
        g_libspdm_use_mel_spec,
        g_libspdm_use_measurement_spec,
        g_libspdm_use_measurement_hash_algo,
        (void **)&spdm_mel, &spdm_mel_len);

    assert_int_equal(response_size,
                     sizeof(spdm_measurement_extension_log_response_t) +
                     spdm_mel_len);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENT_EXTENSION_LOG);
    assert_int_equal(spdm_response->header.param1, 0);
    assert_int_equal(spdm_response->portion_length, spdm_mel_len);
    assert_int_equal(spdm_response->remainder_length, 0);
    assert_memory_equal(spdm_response + 1, spdm_mel, spdm_mel_len);
    /* The measurement hash algorithm is a digest, so every entry extends the HEM. */
    check_meas_index((const void *)(spdm_response + 1), LIBSPDM_MEASUREMENT_INDEX_HEM);
}

/**
 * Test 2: request.length is less than the MEL len
 * Expected Behavior: generate a correctly formed MEL message, including its portion_length and remainder_length fields
 **/
static void rsp_measurement_extension_log_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t  *spdm_response;
    spdm_measurement_extension_log_dmtf_t *spdm_mel;
    size_t spdm_mel_len;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_mel = NULL;
    spdm_mel_len = 0;
    libspdm_measurement_extension_log_collection(spdm_context, NULL,
                                                 g_libspdm_use_mel_spec,
                                                 g_libspdm_use_measurement_spec,
                                                 g_libspdm_use_measurement_hash_algo,
                                                 (void **)&spdm_mel, &spdm_mel_len);

    /* Test the validity of the request.length.*/
    m_libspdm_get_measurement_extension_log_request2.length = (uint32_t)spdm_mel_len / 2;

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request2_size,
        &m_libspdm_get_measurement_extension_log_request2, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(response_size,
                     sizeof(spdm_measurement_extension_log_response_t) +
                     spdm_mel_len / 2);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENT_EXTENSION_LOG);
    assert_int_equal(spdm_response->header.param1, 0);
    assert_int_equal(spdm_response->portion_length, spdm_mel_len / 2);
    assert_int_equal(spdm_response->remainder_length, spdm_mel_len / 2 + 1);
    assert_memory_equal(spdm_response + 1, (void *)spdm_mel,
                        response_size - sizeof(spdm_measurement_extension_log_response_t));
}

/**
 * Test 3: When the request.length is greater than LIBSPDM_MAX_MEL_BLOCK_LEN.
 * Expected Behavior: generate a correctly formed MEL message, including its portion_length and remainder_length fields
 **/
static void rsp_measurement_extension_log_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t *spdm_response;
    spdm_measurement_extension_log_dmtf_t *spdm_mel;
    size_t spdm_mel_len;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request3_size,
        &m_libspdm_get_measurement_extension_log_request3, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    spdm_mel = NULL;
    spdm_mel_len = 0;
    libspdm_measurement_extension_log_collection(spdm_context, NULL,
                                                 g_libspdm_use_mel_spec,
                                                 g_libspdm_use_measurement_spec,
                                                 g_libspdm_use_measurement_hash_algo,
                                                 (void **)&spdm_mel, &spdm_mel_len);

    assert_int_equal(response_size,
                     sizeof(spdm_measurement_extension_log_response_t) +
                     spdm_mel_len);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENT_EXTENSION_LOG);
    assert_int_equal(spdm_response->header.param1, 0);
    assert_int_equal(spdm_response->portion_length, spdm_mel_len);
    assert_int_equal(spdm_response->remainder_length, 0);
    assert_memory_equal(spdm_response + 1, (void *)spdm_mel,
                        response_size - sizeof(spdm_measurement_extension_log_response_t));
}

/**
 * Test 4: request.offset > spdm mel len , wrong request message
 * Expected Behavior: Generate error response message
 **/
static void rsp_measurement_extension_log_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t *spdm_response;
    spdm_measurement_extension_log_dmtf_t *spdm_mel;
    size_t spdm_mel_len;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_mel = NULL;
    spdm_mel_len = 0;
    libspdm_measurement_extension_log_collection(spdm_context, NULL,
                                                 g_libspdm_use_mel_spec,
                                                 g_libspdm_use_measurement_spec,
                                                 g_libspdm_use_measurement_hash_algo,
                                                 (void **)&spdm_mel, &spdm_mel_len);
    /* request.offset > total MEL len*/
    m_libspdm_get_measurement_extension_log_request4.offset = (uint32_t)spdm_mel_len +
                                                              LIBSPDM_MAX_MEL_BLOCK_LEN;

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request4_size,
        &m_libspdm_get_measurement_extension_log_request4, &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 5: A correct and not zero request.offset.
 * Expected Behavior: generate a correctly formed MEL message, including its portion_length and remainder_length fields
 **/
static void rsp_measurement_extension_log_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t  *spdm_response;
    spdm_measurement_extension_log_dmtf_t *spdm_mel;
    size_t spdm_mel_len;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_mel = NULL;
    spdm_mel_len = 0;
    libspdm_measurement_extension_log_collection(spdm_context, NULL,
                                                 g_libspdm_use_mel_spec,
                                                 g_libspdm_use_measurement_spec,
                                                 g_libspdm_use_measurement_hash_algo,
                                                 (void **)&spdm_mel, &spdm_mel_len);

    /* Test the validity of the request.offset.*/
    m_libspdm_get_measurement_extension_log_request2.offset = (uint32_t)spdm_mel_len / 2;
    m_libspdm_get_measurement_extension_log_request2.length = LIBSPDM_MAX_MEL_BLOCK_LEN;

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request2_size,
        &m_libspdm_get_measurement_extension_log_request2, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(response_size,
                     sizeof(spdm_measurement_extension_log_response_t) +
                     spdm_mel_len / 2 + 1);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENT_EXTENSION_LOG);
    assert_int_equal(spdm_response->header.param1, 0);
    assert_int_equal(spdm_response->portion_length, spdm_mel_len / 2 + 1);
    assert_int_equal(spdm_response->remainder_length, 0);
    assert_memory_equal(spdm_response + 1, (void *)((uint8_t *)spdm_mel + spdm_mel_len / 2),
                        response_size - sizeof(spdm_measurement_extension_log_response_t));
}

/**
 * Test 6: without chunking, request more of the MEL than the Responder can send in one message.
 * Expected Behavior: the portion is cut so that the MEASUREMENT_EXTENSION_LOG response fits in the
 *                    Responder's sender data transfer size.
 **/
static void rsp_measurement_extension_log_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t *spdm_response;
    spdm_measurement_extension_log_dmtf_t *spdm_mel;
    size_t spdm_mel_len;
    uint32_t sender_data_transfer_size;
    const uint32_t transfer_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    sender_data_transfer_size = spdm_context->local_context.capability.sender_data_transfer_size;
    spdm_context->local_context.capability.sender_data_transfer_size = transfer_size;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_mel = NULL;
    spdm_mel_len = 0;
    libspdm_measurement_extension_log_collection(spdm_context, NULL,
                                                 g_libspdm_use_mel_spec,
                                                 g_libspdm_use_measurement_spec,
                                                 g_libspdm_use_measurement_hash_algo,
                                                 (void **)&spdm_mel, &spdm_mel_len);
    assert_true(sizeof(spdm_measurement_extension_log_response_t) + spdm_mel_len > transfer_size);

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request1_size,
        &m_libspdm_get_measurement_extension_log_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, transfer_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENT_EXTENSION_LOG);
    assert_int_equal(spdm_response->portion_length,
                     transfer_size - sizeof(spdm_measurement_extension_log_response_t));
    assert_int_equal(spdm_response->remainder_length,
                     spdm_mel_len - spdm_response->portion_length);
    assert_memory_equal(spdm_response + 1, spdm_mel, spdm_response->portion_length);

    spdm_context->local_context.capability.sender_data_transfer_size = sender_data_transfer_size;
}

/**
 * Test 7: as test 6, where the Requester's DataTransferSize is smaller than the Responder's sender
 * data transfer size.
 * Expected Behavior: the portion is cut so that the MEASUREMENT_EXTENSION_LOG response fits in the
 *                    Requester's DataTransferSize.
 **/
static void rsp_measurement_extension_log_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t *spdm_response;
    spdm_measurement_extension_log_dmtf_t *spdm_mel;
    size_t spdm_mel_len;
    uint32_t sender_data_transfer_size;
    const uint32_t transfer_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.data_transfer_size = transfer_size;
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    sender_data_transfer_size = spdm_context->local_context.capability.sender_data_transfer_size;
    spdm_context->local_context.capability.sender_data_transfer_size =
        LIBSPDM_SENDER_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    spdm_mel = NULL;
    spdm_mel_len = 0;
    libspdm_measurement_extension_log_collection(spdm_context, NULL,
                                                 g_libspdm_use_mel_spec,
                                                 g_libspdm_use_measurement_spec,
                                                 g_libspdm_use_measurement_hash_algo,
                                                 (void **)&spdm_mel, &spdm_mel_len);
    assert_true(sizeof(spdm_measurement_extension_log_response_t) + spdm_mel_len > transfer_size);

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request1_size,
        &m_libspdm_get_measurement_extension_log_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, transfer_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENT_EXTENSION_LOG);
    assert_int_equal(spdm_response->portion_length,
                     transfer_size - sizeof(spdm_measurement_extension_log_response_t));
    assert_int_equal(spdm_response->remainder_length,
                     spdm_mel_len - spdm_response->portion_length);
    assert_memory_equal(spdm_response + 1, spdm_mel, spdm_response->portion_length);

    spdm_context->local_context.capability.sender_data_transfer_size = sender_data_transfer_size;
}

/**
 * Test 8: request the MEL when the measurement hash algorithm is raw bitstream only.
 * Expected Behavior: the MeasIndex of every entry is 0, because there is no hash-extend measurement
 *                    (HEM) for the entries to extend.
 **/
static void rsp_measurement_extension_log_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_measurement_extension_log_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.mel_spec = g_libspdm_use_mel_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY;

    response_size = sizeof(response);
    status = libspdm_get_response_measurement_extension_log(
        spdm_context, m_libspdm_get_measurement_extension_log_request1_size,
        &m_libspdm_get_measurement_extension_log_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_MEASUREMENT_EXTENSION_LOG);
    assert_int_equal(spdm_response->remainder_length, 0);
    check_meas_index((const void *)(spdm_response + 1), 0);
}

int libspdm_rsp_measurement_extension_log_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Success Case*/
        cmocka_unit_test(rsp_measurement_extension_log_case1),
        /* Success Case, request.length < total MEL len*/
        cmocka_unit_test(rsp_measurement_extension_log_case2),
        /* Success Case, request.length > LIBSPDM_MAX_MEL_BLOCK_LEN*/
        cmocka_unit_test(rsp_measurement_extension_log_case3),
        /* failed Case,  request.offset > total MEL len*/
        cmocka_unit_test(rsp_measurement_extension_log_case4),
        /* Success Case, request.offset < total MEL len*/
        cmocka_unit_test(rsp_measurement_extension_log_case5),
        /* Without chunking, a portion that fits in the sender data transfer size */
        cmocka_unit_test(rsp_measurement_extension_log_case6),
        /* Without chunking, a portion that fits in the Requester's DataTransferSize */
        cmocka_unit_test(rsp_measurement_extension_log_case7),
        /* Success Case: raw bitstream only, so the entries do not extend any measurement */
        cmocka_unit_test(rsp_measurement_extension_log_case8),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_MEL_CAP */
