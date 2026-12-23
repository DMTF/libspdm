/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP

#define CHUNK_SEND_ACK_RESPONDER_UNIT_TEST_DATA_TRANSFER_SIZE (42)

/* The SPDM 1.2 and 1.3 chunk transfer size limit is
 * (DataTransferSize - sizeof(spdm_chunk_send_request_t)) * 65536 - sizeof(uint32_t).
 * 65549 is the smallest DataTransferSize whose limit exceeds UINT32_MAX:
 * (65549 - 12) * 65536 - 4 = 4295032828, which wraps to 65532 in 32 bits. */
#define CHUNK_SEND_ACK_RESPONDER_UNIT_TEST_LARGE_DATA_TRANSFER_SIZE (65549)

static uint8_t m_libspdm_chunk_send_large_request[
    CHUNK_SEND_ACK_RESPONDER_UNIT_TEST_LARGE_DATA_TRANSFER_SIZE];

typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[4];
} libspdm_negotiate_algorithms_request_spdm_tables_t;

static libspdm_negotiate_algorithms_request_spdm_tables_t
    m_libspdm_chunk_send_negotiate_algorithm_request1 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm_tables_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};

#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
static libspdm_negotiate_algorithms_request_spdm_tables_t
    m_libspdm_chunk_send_negotiate_algorithm_request22 = {
    {
        {
            SPDM_MESSAGE_VERSION_14,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm_tables_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

static void libspdm_test_responder_chunk_send_ack_setup_algo_state(libspdm_context_t* spdm_context)
{
    /* This state is copied form Algorithms test case 22 */
    m_libspdm_chunk_send_negotiate_algorithm_request1.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_chunk_send_negotiate_algorithm_request1.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    /* spdm_context->connection_info.algorithm.other_params_support = SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1; */
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    spdm_context->local_context.capability.data_transfer_size =
        CHUNK_SEND_ACK_RESPONDER_UNIT_TEST_DATA_TRANSFER_SIZE;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
}

/**
 * Test 0: Responder receives a large NEGOTIATE_ALGORITHMS request in multiple CHUNK_SEND requests.
 * Expected Behavior: the last CHUNK_SEND_ACK carries the ALGORITHMS response, and the large message
 * state and scratch buffer are cleared.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is disabled, as it negotiates a DHE group.
 **/
static void rsp_chunk_send_ack_case0(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t *chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_algorithms_response_t *algorithms_response;
    size_t algorithms_response_size;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_sent;
    uint32_t bytes_total;

    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *large_message;
    size_t large_message_capacity;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    chunk_num = 0;
    bytes_sent = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t *)&m_libspdm_chunk_send_negotiate_algorithm_request1;

    do {
        libspdm_zero_mem(request, sizeof(request));
        chunk_send_request = (spdm_chunk_send_request_t*)request;

        chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
        chunk_send_request->header.param1 = 0;
        chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
        chunk_send_request->chunk_seq_no = chunk_num;

        if (chunk_num == 0) {
            *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
            chunk_send_request->chunk_size =
                spdm_context->local_context.capability.data_transfer_size
                - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

            request_size = sizeof(spdm_chunk_send_request_t)
                           + sizeof(uint32_t)
                           + chunk_send_request->chunk_size;
        } else {
            chunk_send_request->chunk_size =
                LIBSPDM_MIN(
                    spdm_context->local_context.capability.data_transfer_size
                    - sizeof(spdm_chunk_send_request_t),
                    bytes_total - bytes_sent);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1));

            request_size = sizeof(spdm_chunk_send_request_t)
                           + chunk_send_request->chunk_size;

            if (bytes_total - bytes_sent == chunk_send_request->chunk_size) {
                chunk_send_request->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            }
        }

        libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                         chunk_src, chunk_send_request->chunk_size);

        chunk_src += chunk_send_request->chunk_size;
        bytes_sent += chunk_send_request->chunk_size;
        chunk_num++;

        response_size = sizeof(response);
        status = libspdm_get_response_chunk_send(
            spdm_context,
            request_size, request,
            &response_size, response);

        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_true(response_size >= sizeof(spdm_chunk_send_ack_response_t));

        chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
        assert_int_equal(chunk_send_ack_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
        assert_int_equal(chunk_send_ack_response->header.request_response_code,
                         SPDM_CHUNK_SEND_ACK);
        assert_int_equal(chunk_send_ack_response->header.param1, 0);
        assert_int_equal(chunk_send_ack_response->header.param2, spdm_test_context->case_id);
        assert_int_equal(chunk_send_ack_response->chunk_seq_no, chunk_send_request->chunk_seq_no);

    } while (bytes_sent < bytes_total);

    algorithms_response = (spdm_algorithms_response_t*) (chunk_send_ack_response + 1);
    algorithms_response_size = response_size - sizeof(spdm_chunk_send_ack_response_t);
    assert_int_equal(algorithms_response->header.request_response_code, SPDM_ALGORITHMS);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(algorithms_response_size,
                     sizeof(spdm_algorithms_response_t) + 4 *
                     sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    assert_int_equal(algorithms_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(algorithms_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(algorithms_response->header.param1, 4);

    /* Verify the completion cleanup fully reset large_message state and
     * scrubbed the scratch buffer, so the consumed large request does not linger. */
    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_null(spdm_context->chunk_context.send.large_message);
    assert_int_equal(spdm_context->chunk_context.send.large_message_size, 0);
    assert_int_equal(spdm_context->chunk_context.send.large_message_capacity, 0);

    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    large_message = (uint8_t *)scratch_buffer +
                    libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_message_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    for (i = 0; i < large_message_capacity; i++) {
        assert_int_equal(large_message[i], 0);
    }
#else
    skip();
#endif
}

/**
 * Test 1: Responder receives a CHUNK_SEND request without chunk capabilities.
 * Expected Behavior: Returns ERROR response message with an error code.
 **/
static void rsp_chunk_send_ack_case1(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 1;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    spdm_context->local_context.capability.flags &= ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    chunk_num = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = chunk_num;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(error_response->header.param2, SPDM_CHUNK_SEND);
}

/**
 * Test 2: Responder receives a CHUNK_SEND request with bad response state.
 * Expected Behavior: Returns ERROR response message
 * with request_response_code as error code.
 **/
static void rsp_chunk_send_ack_case2(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 2;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_BUSY;

    chunk_num = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t)spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = chunk_num;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_BUSY);
    assert_int_equal(error_response->header.param2, 0);
}

/**
 * Test 3: Responder receives a CHUNK_SEND request with bad connection state.
 * Expected Behavior: Returns ERROR response message
 * with SPDM_ERROR_CODE_UNEXPECTED_REQUEST error code.
 **/
static void rsp_chunk_send_ack_case3(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 3;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    spdm_context->connection_info.connection_state
        = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES - 1;

    chunk_num = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = chunk_num;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(error_response->header.param2, 0);
}

/**
 * Test 4: Responder receives a CHUNK_SEND request with bad size.
 * Expected Behavior: Returns ERROR response message
 * with SPDM_ERROR_CODE_INVALID_REQUEST error code.
 **/
static void rsp_chunk_send_ack_case4(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 4;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    chunk_num = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = chunk_num;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    request_size = sizeof(spdm_chunk_send_request_t) - 1;
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);
}
/**
 * Test 5: Responder receives a CHUNK_SEND request SPDM version less than 1.2.
 * Expected Behavior: Returns ERROR response message
 * with SPDM_ERROR_CODE_UNSUPPORTED_REQUEST error code.
 **/
static void rsp_chunk_send_ack_case5(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 5;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    chunk_num = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = chunk_num;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(error_response->header.param2, SPDM_CHUNK_SEND);
}
/**
 * Test 6: Responder receives a CHUNK_SEND request with wrong SPDM version.
 * Expected Behavior: Returns ERROR response message
 * with SPDM_ERROR_CODE_VERSION_MISMATCH error code.
 **/
static void rsp_chunk_send_ack_case6(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 6;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    chunk_num = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = 0x13;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = chunk_num;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_VERSION_MISMATCH);
    assert_int_equal(error_response->header.param2, 0);
}

/**
 * Test 7: Responder gets chunk send when chunk get already in use.
 **/
static void rsp_chunk_send_ack_case7(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 7;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    spdm_context->chunk_context.get.chunk_in_use = true;

    chunk_num = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = chunk_num;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    spdm_context->chunk_context.get.chunk_in_use = false;
}

/**
 * Test 8: First request has bad sequence number.
 **/
static void rsp_chunk_send_ack_case8(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t *chunk_send_request;
    spdm_chunk_send_ack_response_t *chunk_send_ack_response;
    spdm_error_response_t *error_response;

    const uint8_t *chunk_src;
    uint8_t *chunk_dst;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 8;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 1; /* Bad seq num */

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);
}

/**
 * Test 9: First request has chunk size too large.
 **/
static void rsp_chunk_send_ack_case9(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 9;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    chunk_send_request->chunk_size += 1; /* chunk size too large */

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);
}

/**
 * Test 10: First request has size larger than data transfer size.
 **/
static void rsp_chunk_send_ack_case10(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 10;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size
                   + 1; /* Request size too large */

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);
}

/**
 * Test 11: First request has LAST CHUNK bit set.
 **/
static void rsp_chunk_send_ack_case11(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 11;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;

    *((uint32_t*) (chunk_send_request + 1)) = LIBSPDM_MAX_SPDM_MSG_SIZE + 1;

    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);
}

/**
 * Test 12: First request has LAST CHUNK bit set.
 **/
static void rsp_chunk_send_ack_case12(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 12;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;

    *((uint32_t*) (chunk_send_request + 1)) = bytes_total;

    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);
}

static void libspdm_test_responder_chunk_send_ack_reset_send_state(libspdm_context_t* spdm_context)
{
    libspdm_chunk_info_t* send_info;

    send_info = &spdm_context->chunk_context.send;
    send_info->chunk_in_use = false;
    send_info->chunk_handle = 0;
    send_info->chunk_seq_no = 0;
    send_info->chunk_bytes_transferred = 0;
    send_info->large_message = NULL;
    send_info->large_message_size = 0;
    send_info->large_message_capacity = 0;
}

/**
 * Test 13: Request has bad sequence number.
 **/
static void rsp_chunk_send_ack_case13(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *large_message;
    size_t large_message_capacity;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 13;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    large_message = (uint8_t *)scratch_buffer +
                    libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_message_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    libspdm_set_mem(large_message, large_message_capacity, 0xa5);

    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;
    spdm_context->chunk_context.send.large_message = large_message;
    spdm_context->chunk_context.send.large_message_capacity = large_message_capacity;
    spdm_context->chunk_context.send.large_message_size = large_message_capacity;
    spdm_context->chunk_context.send.chunk_bytes_transferred = large_message_capacity;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 2; /* Bad seq num */

    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    assert_null(spdm_context->chunk_context.send.large_message);
    assert_int_equal(spdm_context->chunk_context.send.large_message_size, 0);
    assert_int_equal(spdm_context->chunk_context.send.large_message_capacity, 0);
    for (i = 0; i < large_message_capacity; i++) {
        assert_int_equal(large_message[i], 0);
    }

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 14: Request has bad chunk handle.
 **/
static void rsp_chunk_send_ack_case14(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 14;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id + 1; /* bad chunk_handle */
    chunk_send_request->chunk_seq_no = 1;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 15: Request has size larger than data transfer size.
 **/
static void rsp_chunk_send_ack_case15(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 15;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 1;

    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size
                   + 1; /* Request size too large */

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 16: Request has chunk size + transferred size > large message size
 **/
static void rsp_chunk_send_ack_case16(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 16;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;
    spdm_context->chunk_context.send.large_message_size = 1024;
    spdm_context->chunk_context.send.chunk_bytes_transferred = 1023;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 1;
    chunk_send_request->chunk_size = 2; /* Bad size. Over large message size */

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 17: Request has LAST_CHUNK indicated before all bytes transferred.
 **/
static void rsp_chunk_send_ack_case17(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 17;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;
    spdm_context->chunk_context.send.large_message_size = 1024;
    spdm_context->chunk_context.send.chunk_bytes_transferred = 1023;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;
    chunk_send_request->chunk_size = 1;

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 18: Request missing LAST_CHUNK after all bytes transferred.
 * Expected Behavior: the Responder rejects the chunk with EarlyErrorDetected and
 * ERROR(InvalidRequest), and ends the transfer.
 **/
static void rsp_chunk_send_ack_case18(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    void *scratch_buffer;
    size_t scratch_buffer_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 18;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);

    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;
    spdm_context->chunk_context.send.large_message =
        (uint8_t *)scratch_buffer + libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    spdm_context->chunk_context.send.large_message_capacity =
        libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    spdm_context->chunk_context.send.large_message_size = 1024;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 1;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t);

    /* The chunk carries the final bytes of the large message. */
    spdm_context->chunk_context.send.chunk_bytes_transferred =
        spdm_context->chunk_context.send.large_message_size - chunk_send_request->chunk_size;

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_null(spdm_context->chunk_context.send.large_message);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 *  Test 19: Request missing LAST_CHUNK when request size != data transfer size.
 **/
static void rsp_chunk_send_ack_case19(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 19;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;
    spdm_context->chunk_context.send.large_message_size = 1024;
    spdm_context->chunk_context.send.chunk_bytes_transferred = 0;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t)
        - 1; /* Chunk size too small. */

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 *  Test 20: Request chunk seq wrapped.
 **/
static void rsp_chunk_send_ack_case20(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    /* Format the last chunk. */
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 20;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 65535; /* maximum chunk seq received */
    spdm_context->chunk_context.send.large_message_size = 0x10000;
    spdm_context->chunk_context.send.chunk_bytes_transferred = 0x8000;

    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0; /* chunk seq wrapped */

    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1));

    request_size = sizeof(spdm_chunk_send_request_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 *  Test 21: Request size exceed max chunk seq no.
 **/
static void rsp_chunk_send_ack_case21(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;

    /* Format the last chunk. */
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 21;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
    chunk_src = (const uint8_t*) &m_libspdm_chunk_send_negotiate_algorithm_request1;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;

    *((uint32_t*) (chunk_send_request + 1)) = 0x1000000; /* a size exceed max chunk seq */
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     chunk_src, chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 22: as test 0, in SPDM 1.4.
 * Expected Behavior: the last CHUNK_SEND_ACK carries the ALGORITHMS response, and the large message
 * state and scratch buffer are cleared.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is disabled, as it negotiates a DHE group.
 **/
static void rsp_chunk_send_ack_case22(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_14_t *chunk_send_request;
    spdm_chunk_send_ack_response_14_t* chunk_send_ack_response;
    spdm_algorithms_response_t *algorithms_response;
    size_t algorithms_response_size;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_sent;
    uint32_t bytes_total;

    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *large_message;
    size_t large_message_capacity;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 22;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    m_libspdm_chunk_send_negotiate_algorithm_request22.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_chunk_send_negotiate_algorithm_request22.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;

    chunk_num = 0;
    bytes_sent = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request22);
    chunk_src = (const uint8_t *)&m_libspdm_chunk_send_negotiate_algorithm_request22;

    do {
        libspdm_zero_mem(request, sizeof(request));
        chunk_send_request = (spdm_chunk_send_request_14_t*)request;

        chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_14;
        chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
        chunk_send_request->header.param1 = 0;
        chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
        chunk_send_request->chunk_seq_no = chunk_num;

        if (chunk_num == 0) {
            *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
            chunk_send_request->chunk_size =
                spdm_context->local_context.capability.data_transfer_size
                - sizeof(spdm_chunk_send_request_14_t) - sizeof(uint32_t);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

            request_size = sizeof(spdm_chunk_send_request_14_t)
                           + sizeof(uint32_t)
                           + chunk_send_request->chunk_size;
        } else {
            chunk_send_request->chunk_size =
                LIBSPDM_MIN(
                    spdm_context->local_context.capability.data_transfer_size
                    - sizeof(spdm_chunk_send_request_14_t),
                    bytes_total - bytes_sent);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1));

            request_size = sizeof(spdm_chunk_send_request_14_t)
                           + chunk_send_request->chunk_size;

            if (bytes_total - bytes_sent == chunk_send_request->chunk_size) {
                chunk_send_request->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            }
        }

        libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                         chunk_src, chunk_send_request->chunk_size);

        chunk_src += chunk_send_request->chunk_size;
        bytes_sent += chunk_send_request->chunk_size;
        chunk_num++;

        response_size = sizeof(response);
        status = libspdm_get_response_chunk_send(
            spdm_context,
            request_size, request,
            &response_size, response);

        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_true(response_size >= sizeof(spdm_chunk_send_ack_response_14_t));

        chunk_send_ack_response = (spdm_chunk_send_ack_response_14_t*) response;
        assert_int_equal(chunk_send_ack_response->header.spdm_version, SPDM_MESSAGE_VERSION_14);
        assert_int_equal(chunk_send_ack_response->header.request_response_code,
                         SPDM_CHUNK_SEND_ACK);
        assert_int_equal(chunk_send_ack_response->header.param1, 0);
        assert_int_equal(chunk_send_ack_response->header.param2, spdm_test_context->case_id);
        assert_int_equal(chunk_send_ack_response->chunk_seq_no, chunk_send_request->chunk_seq_no);

    } while (bytes_sent < bytes_total);

    algorithms_response = (spdm_algorithms_response_t*) (chunk_send_ack_response + 1);
    algorithms_response_size = response_size - sizeof(spdm_chunk_send_ack_response_14_t);
    assert_int_equal(algorithms_response->header.request_response_code, SPDM_ALGORITHMS);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(algorithms_response_size,
                     sizeof(spdm_algorithms_response_t) + 4 *
                     sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    assert_int_equal(algorithms_response->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(algorithms_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(algorithms_response->header.param1, 4);

    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_null(spdm_context->chunk_context.send.large_message);
    assert_int_equal(spdm_context->chunk_context.send.large_message_size, 0);
    assert_int_equal(spdm_context->chunk_context.send.large_message_capacity, 0);

    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    large_message = (uint8_t *)scratch_buffer +
                    libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_message_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    for (i = 0; i < large_message_capacity; i++) {
        assert_int_equal(large_message[i], 0);
    }
#else
    skip();
#endif
}

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
/**
 * Test 23: A large request is delivered by CHUNK_SEND while an encapsulated flow is in progress.
 * libspdm_build_response() only sees CHUNK_SEND, which is legal during a flow, so the ordering
 * checks have to be applied to the assembled request instead. Otherwise a Requester could wrap
 * any request in CHUNK_SEND and have it processed.
 * Expected Behavior: the CHUNK_SEND_ACK carries ERROR(RequestInFlight) rather than the response
 * to the assembled NEGOTIATE_ALGORITHMS.
 **/
static void rsp_chunk_send_ack_case23(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t *chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t *error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_sent;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 23;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    /* An encapsulated flow is in progress on this channel. */
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;

    chunk_num = 0;
    bytes_sent = 0;
    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);
    chunk_src = (const uint8_t *)&m_libspdm_chunk_send_negotiate_algorithm_request1;

    do {
        libspdm_zero_mem(request, sizeof(request));
        chunk_send_request = (spdm_chunk_send_request_t*)request;

        chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
        chunk_send_request->header.param1 = 0;
        chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
        chunk_send_request->chunk_seq_no = chunk_num;

        if (chunk_num == 0) {
            *((uint32_t*) (chunk_send_request + 1)) = bytes_total;
            chunk_send_request->chunk_size =
                spdm_context->local_context.capability.data_transfer_size
                - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

            request_size = sizeof(spdm_chunk_send_request_t)
                           + sizeof(uint32_t)
                           + chunk_send_request->chunk_size;
        } else {
            chunk_send_request->chunk_size =
                LIBSPDM_MIN(
                    spdm_context->local_context.capability.data_transfer_size
                    - sizeof(spdm_chunk_send_request_t),
                    bytes_total - bytes_sent);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1));

            request_size = sizeof(spdm_chunk_send_request_t)
                           + chunk_send_request->chunk_size;

            if (bytes_total - bytes_sent == chunk_send_request->chunk_size) {
                chunk_send_request->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            }
        }

        libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                         chunk_src, chunk_send_request->chunk_size);

        chunk_src += chunk_send_request->chunk_size;
        bytes_sent += chunk_send_request->chunk_size;
        chunk_num++;

        response_size = sizeof(response);
        status = libspdm_get_response_chunk_send(
            spdm_context,
            request_size, request,
            &response_size, response);

        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_true(response_size >= sizeof(spdm_chunk_send_ack_response_t));

        chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
        assert_int_equal(chunk_send_ack_response->header.request_response_code,
                         SPDM_CHUNK_SEND_ACK);
        assert_int_equal(chunk_send_ack_response->header.param1, 0);

    } while (bytes_sent < bytes_total);

    /* NEGOTIATE_ALGORITHMS does not advance the encapsulated flow, so the assembled request is
     * rejected instead of being processed. */
    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(response_size,
                     sizeof(spdm_chunk_send_ack_response_t) + sizeof(spdm_error_response_t));
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT);
    assert_int_equal(error_response->header.param2, 0);

    /* The chunk send sequence is still completed and its state released. */
    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_null(spdm_context->chunk_context.send.large_message);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

/**
 * Test 24: CHUNK_SEND from a session other than the one that started the transfer.
 * Expected Behavior: the request is rejected with UNEXPECTED_REQUEST, and the transfer and the
 *                    chunks received so far are left intact.
 **/
static void rsp_chunk_send_ack_case24(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_error_response_t* error_response;

    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *large_message;
    size_t large_message_capacity;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 24;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    large_message = (uint8_t *)scratch_buffer +
                    libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_message_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    libspdm_set_mem(large_message, large_message_capacity, 0xa5);

    /* The transfer was started by session 0xFFFFFFFE. */
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.session_id_valid = true;
    spdm_context->chunk_context.send.session_id = 0xFFFFFFFE;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) spdm_test_context->case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;
    spdm_context->chunk_context.send.large_message = large_message;
    spdm_context->chunk_context.send.large_message_capacity = large_message_capacity;
    spdm_context->chunk_context.send.large_message_size = large_message_capacity;
    spdm_context->chunk_context.send.chunk_bytes_transferred = 10;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;
    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id;
    chunk_send_request->chunk_seq_no = 1;
    chunk_send_request->chunk_size =
        spdm_context->local_context.capability.data_transfer_size
        - sizeof(spdm_chunk_send_request_t);
    request_size = sizeof(spdm_chunk_send_request_t) + chunk_send_request->chunk_size;

    /* The request is outside any session. */
    spdm_context->last_spdm_request_session_id_valid = false;
    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context, request_size, request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    error_response = (spdm_error_response_t*) response;
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    /* Another session. */
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = 0xFFFFFFFD;
    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context, request_size, request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    assert_true(spdm_context->chunk_context.send.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.send.chunk_seq_no, 0);
    assert_int_equal(spdm_context->chunk_context.send.chunk_bytes_transferred, 10);
    assert_ptr_equal(spdm_context->chunk_context.send.large_message, large_message);
    for (i = 0; i < large_message_capacity; i++) {
        assert_int_equal(large_message[i], 0xa5);
    }

    spdm_context->last_spdm_request_session_id_valid = false;
    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 25: the first CHUNK_SEND of a 65550-byte request, when the Responder's DataTransferSize is
 * 65549.
 * Expected Behavior: the Responder accepts the chunk and returns CHUNK_SEND_ACK.
 **/
static void rsp_chunk_send_ack_case25(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;

    uint32_t data_transfer_size;
    uint32_t large_message_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 25;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    data_transfer_size = CHUNK_SEND_ACK_RESPONDER_UNIT_TEST_LARGE_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.data_transfer_size = data_transfer_size;

    /* The request does not fit in one message. */
    large_message_size = data_transfer_size + 1;
    spdm_context->local_context.capability.max_spdm_msg_size = large_message_size;
    libspdm_unit_test_resize_scratch_buffer(spdm_test_context);

    libspdm_zero_mem(m_libspdm_chunk_send_large_request,
                     sizeof(m_libspdm_chunk_send_large_request));
    chunk_send_request = (spdm_chunk_send_request_t*) m_libspdm_chunk_send_large_request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;
    chunk_send_request->chunk_size =
        data_transfer_size - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);
    libspdm_write_uint32((uint8_t*) (chunk_send_request + 1), large_message_size);
    request_size = data_transfer_size;

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, chunk_send_request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_chunk_send_ack_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(chunk_send_ack_response->header.request_response_code, SPDM_CHUNK_SEND_ACK);
    assert_int_equal(chunk_send_ack_response->header.param1, 0);
    assert_int_equal(chunk_send_ack_response->header.param2, spdm_test_context->case_id);
    assert_int_equal(chunk_send_ack_response->chunk_seq_no, 0);

    assert_true(spdm_context->chunk_context.send.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.send.large_message_size, large_message_size);
    assert_int_equal(spdm_context->chunk_context.send.chunk_bytes_transferred,
                     chunk_send_request->chunk_size);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 26: the first CHUNK_SEND carries all of a large NEGOTIATE_ALGORITHMS request, with LastChunk
 * clear.
 * Expected Behavior: the Responder rejects the chunk with EarlyErrorDetected and
 * ERROR(InvalidRequest), and does not process the request.
 **/
static void rsp_chunk_send_ack_case26(void **state)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    uint8_t* chunk_dst;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 26;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    bytes_total = sizeof(m_libspdm_chunk_send_negotiate_algorithm_request1);

    /* The first CHUNK_SEND has room for the whole request. */
    spdm_context->local_context.capability.data_transfer_size =
        sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t) + bytes_total;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = 0;
    chunk_send_request->header.param2 = (uint8_t) spdm_test_context->case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 0;
    chunk_send_request->chunk_size = bytes_total;

    libspdm_write_uint32((uint8_t*) (chunk_send_request + 1), bytes_total);
    chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

    request_size = sizeof(spdm_chunk_send_request_t)
                   + sizeof(uint32_t)
                   + chunk_send_request->chunk_size;

    libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                     &m_libspdm_chunk_send_negotiate_algorithm_request1,
                     chunk_send_request->chunk_size);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    /* NEGOTIATE_ALGORITHMS was not processed. */
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);
}

/* Sends a CHUNK_SEND with ChunkSize 0 and the given attributes partway through a large message,
 * and checks that the Responder rejects it and ends the transfer. */
static void rsp_chunk_send_ack_empty_chunk(void **state, uint32_t case_id, uint8_t attributes)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];

    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    void *scratch_buffer;
    size_t scratch_buffer_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = case_id;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);

    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);

    /* Half of a 1024-byte large message has been received in the first chunk. */
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = (uint8_t) case_id;
    spdm_context->chunk_context.send.chunk_seq_no = 0;
    spdm_context->chunk_context.send.large_message =
        (uint8_t *)scratch_buffer + libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    spdm_context->chunk_context.send.large_message_capacity =
        libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    spdm_context->chunk_context.send.large_message_size = 1024;
    spdm_context->chunk_context.send.chunk_bytes_transferred = 512;

    libspdm_zero_mem(request, sizeof(request));
    chunk_send_request = (spdm_chunk_send_request_t*) request;

    chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
    chunk_send_request->header.param1 = attributes;
    chunk_send_request->header.param2 = (uint8_t) case_id; /* chunk_handle */
    chunk_send_request->chunk_seq_no = 1;
    chunk_send_request->chunk_size = 0;

    request_size = sizeof(spdm_chunk_send_request_t);

    response_size = sizeof(response);
    status = libspdm_get_response_chunk_send(
        spdm_context,
        request_size, request,
        &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(response_size == sizeof(spdm_chunk_send_ack_response_t)
                + sizeof(spdm_error_response_t));

    chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
    assert_int_equal(chunk_send_ack_response->header.param1,
                     SPDM_CHUNK_SEND_ACK_RESPONSE_ATTRIBUTE_EARLY_ERROR_DETECTED);

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(error_response->header.param2, 0);

    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_null(spdm_context->chunk_context.send.large_message);

    libspdm_test_responder_chunk_send_ack_reset_send_state(spdm_context);
}

/**
 * Test 27: a CHUNK_SEND with ChunkSize 0 and LastChunk clear, partway through a large message.
 * Expected Behavior: the Responder rejects the chunk with EarlyErrorDetected and
 * ERROR(InvalidRequest), and ends the transfer.
 **/
static void rsp_chunk_send_ack_case27(void **state)
{
    rsp_chunk_send_ack_empty_chunk(state, 27, 0);
}

/**
 * Test 28: a CHUNK_SEND with ChunkSize 0 and LastChunk set, partway through a large message.
 * Expected Behavior: the Responder rejects the chunk with EarlyErrorDetected and
 * ERROR(InvalidRequest), and ends the transfer.
 **/
static void rsp_chunk_send_ack_case28(void **state)
{
    rsp_chunk_send_ack_empty_chunk(state, 28, SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK);
}

/* Sends a request that is never a large SPDM message, padded with zeros to 64 bytes, through
 * CHUNK_SEND, outside of a session or within a session in session_state, and checks that the last
 * CHUNK_SEND_ACK carries ERROR(error_code) with SPDMVersion error_version, and that the Responder
 * did not process the request. */
static void rsp_chunk_send_ack_small_request(void **state, uint32_t case_id,
                                             uint8_t spdm_version, uint8_t request_code,
                                             libspdm_session_state_t session_state,
                                             uint8_t error_version, uint8_t error_code)
{
    libspdm_return_t status;

    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_session_info_t* session_info;
    uint32_t session_id;
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    size_t request_size;
    size_t response_size;

    uint8_t request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t large_message[64];

    spdm_message_header_t* large_message_header;
    spdm_chunk_send_request_t* chunk_send_request;
    spdm_chunk_send_ack_response_t* chunk_send_ack_response;
    spdm_error_response_t* error_response;

    const uint8_t* chunk_src;
    uint8_t* chunk_dst;
    uint16_t chunk_num;
    uint32_t bytes_sent;
    uint32_t bytes_total;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = case_id;

    libspdm_test_responder_chunk_send_ack_setup_algo_state(spdm_context);
#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    /* No encapsulated flow is in progress, so only the chunk transfer rules apply. */
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

    spdm_context->last_spdm_request_session_id_valid = false;
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    session_info = NULL;
    session_id = 0xFFFFFFFF;
    if (session_state != LIBSPDM_SESSION_STATE_NOT_STARTED) {
        session_info = &spdm_context->session_info[0];
        libspdm_session_info_init(spdm_context, session_info, session_id,
                                  SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
        libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                                  session_state);
        spdm_context->last_spdm_request_session_id_valid = true;
        spdm_context->last_spdm_request_session_id = session_id;
    }
#else
    assert_int_equal(session_state, LIBSPDM_SESSION_STATE_NOT_STARTED);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    /* Longer than the 42 bytes that a large message must exceed. */
    libspdm_zero_mem(large_message, sizeof(large_message));
    large_message_header = (spdm_message_header_t*) large_message;
    large_message_header->spdm_version = spdm_version;
    large_message_header->request_response_code = request_code;

    chunk_num = 0;
    bytes_sent = 0;
    bytes_total = sizeof(large_message);
    chunk_src = large_message;

    do {
        libspdm_zero_mem(request, sizeof(request));
        chunk_send_request = (spdm_chunk_send_request_t*) request;

        chunk_send_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk_send_request->header.request_response_code = SPDM_CHUNK_SEND;
        chunk_send_request->header.param1 = 0;
        chunk_send_request->header.param2 = (uint8_t) case_id; /* chunk_handle */
        chunk_send_request->chunk_seq_no = chunk_num;

        if (chunk_num == 0) {
            libspdm_write_uint32((uint8_t*) (chunk_send_request + 1), bytes_total);
            chunk_send_request->chunk_size =
                spdm_context->local_context.capability.data_transfer_size
                - sizeof(spdm_chunk_send_request_t) - sizeof(uint32_t);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1)) + sizeof(uint32_t);

            request_size = sizeof(spdm_chunk_send_request_t)
                           + sizeof(uint32_t)
                           + chunk_send_request->chunk_size;
        } else {
            chunk_send_request->chunk_size =
                LIBSPDM_MIN(
                    spdm_context->local_context.capability.data_transfer_size
                    - sizeof(spdm_chunk_send_request_t),
                    bytes_total - bytes_sent);

            chunk_dst = ((uint8_t*) (chunk_send_request + 1));

            request_size = sizeof(spdm_chunk_send_request_t)
                           + chunk_send_request->chunk_size;

            if (bytes_total - bytes_sent == chunk_send_request->chunk_size) {
                chunk_send_request->header.param1 = SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
            }
        }

        libspdm_copy_mem(chunk_dst, chunk_send_request->chunk_size,
                         chunk_src, chunk_send_request->chunk_size);

        chunk_src += chunk_send_request->chunk_size;
        bytes_sent += chunk_send_request->chunk_size;
        chunk_num++;

        response_size = sizeof(response);
        status = libspdm_get_response_chunk_send(
            spdm_context,
            request_size, request,
            &response_size, response);

        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_true(response_size >= sizeof(spdm_chunk_send_ack_response_t));

        chunk_send_ack_response = (spdm_chunk_send_ack_response_t*) response;
        assert_int_equal(chunk_send_ack_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
        assert_int_equal(chunk_send_ack_response->header.request_response_code,
                         SPDM_CHUNK_SEND_ACK);
        assert_int_equal(chunk_send_ack_response->header.param1, 0);
        assert_int_equal(chunk_send_ack_response->header.param2, case_id);
        assert_int_equal(chunk_send_ack_response->chunk_seq_no, chunk_send_request->chunk_seq_no);
    } while (bytes_sent < bytes_total);

    assert_int_equal(response_size,
                     sizeof(spdm_chunk_send_ack_response_t) + sizeof(spdm_error_response_t));

    error_response = (spdm_error_response_t*) (chunk_send_ack_response + 1);
    assert_int_equal(error_response->header.spdm_version, error_version);
    assert_int_equal(error_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(error_response->header.param1, error_code);
    assert_int_equal(error_response->header.param2, 0);

    /* The request was not processed. */
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);
    assert_int_equal(spdm_context->connection_info.version,
                     SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT);
    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_null(spdm_context->chunk_context.send.large_message);

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    if (session_info != NULL) {
        /* The session is still there, in the same state. */
        assert_int_equal(session_info->session_id, session_id);
        assert_int_equal(libspdm_secured_message_get_session_state(
                             session_info->secured_message_context), session_state);

        libspdm_free_session_id(spdm_context, session_id);
        spdm_context->last_spdm_request_session_id_valid = false;
    }
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 29: GET_VERSION, padded to 64 bytes, in CHUNK_SEND requests outside of a session.
 * Expected Behavior: the last CHUNK_SEND_ACK carries ERROR(InvalidRequest) with SPDMVersion 0x10,
 * as an ERROR in response to a GET_VERSION has, and the connection is not reset.
 **/
static void rsp_chunk_send_ack_case29(void **state)
{
    rsp_chunk_send_ack_small_request(state, 29, SPDM_MESSAGE_VERSION_10, SPDM_GET_VERSION,
                                     LIBSPDM_SESSION_STATE_NOT_STARTED,
                                     SPDM_MESSAGE_VERSION_10, SPDM_ERROR_CODE_INVALID_REQUEST);
}

/**
 * Test 30: GET_CAPABILITIES, padded to 64 bytes, in CHUNK_SEND requests.
 * Expected Behavior: the last CHUNK_SEND_ACK carries ERROR(UnexpectedRequest), as for any
 * GET_CAPABILITIES after CAPABILITIES.
 **/
static void rsp_chunk_send_ack_case30(void **state)
{
    rsp_chunk_send_ack_small_request(state, 30, SPDM_MESSAGE_VERSION_12, SPDM_GET_CAPABILITIES,
                                     LIBSPDM_SESSION_STATE_NOT_STARTED,
                                     SPDM_MESSAGE_VERSION_12, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
}

/**
 * Test 31: GET_VERSION, padded to 64 bytes, in CHUNK_SEND requests within a session in the
 * session handshake phase.
 * Expected Behavior: the last CHUNK_SEND_ACK carries ERROR(UnexpectedRequest), as for any
 * GET_VERSION within a session, and neither the session nor the connection is reset.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_chunk_send_ack_case31(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    rsp_chunk_send_ack_small_request(state, 31, SPDM_MESSAGE_VERSION_10, SPDM_GET_VERSION,
                                     LIBSPDM_SESSION_STATE_HANDSHAKING,
                                     SPDM_MESSAGE_VERSION_12, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 32: GET_VERSION, padded to 64 bytes, in CHUNK_SEND requests within a session in the
 * application phase.
 * Expected Behavior: the last CHUNK_SEND_ACK carries ERROR(UnexpectedRequest), as for any
 * GET_VERSION within a session, and neither the session nor the connection is reset.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_chunk_send_ack_case32(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    rsp_chunk_send_ack_small_request(state, 32, SPDM_MESSAGE_VERSION_10, SPDM_GET_VERSION,
                                     LIBSPDM_SESSION_STATE_ESTABLISHED,
                                     SPDM_MESSAGE_VERSION_12, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

int libspdm_rsp_chunk_send_ack_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Responder sent multiple chunks and processed correctly */
        cmocka_unit_test(rsp_chunk_send_ack_case0),
        /* Responder has no response flag chunk cap */
        cmocka_unit_test(rsp_chunk_send_ack_case1),
        /* Responder has bad response state */
        cmocka_unit_test(rsp_chunk_send_ack_case2),
        /* Responder has connection state <= NOT_START */
        cmocka_unit_test(rsp_chunk_send_ack_case3),
        /* Request has wrong size */
        cmocka_unit_test(rsp_chunk_send_ack_case4),
        /* Request has SPDM version less than 1.2*/
        cmocka_unit_test(rsp_chunk_send_ack_case5),
        /* Request has SPDM version not matching connection */
        cmocka_unit_test(rsp_chunk_send_ack_case6),
        /* Responder is already in chunking mode */
        cmocka_unit_test(rsp_chunk_send_ack_case7),

        /* First request has bad sequence number */
        cmocka_unit_test(rsp_chunk_send_ack_case8),
        /* First request has chunk size too large */
        cmocka_unit_test(rsp_chunk_send_ack_case9),
        /* First request has size larger than data transfer size */
        cmocka_unit_test(rsp_chunk_send_ack_case10),
        /* Large message size larger than max SPDM message size. */
        cmocka_unit_test(rsp_chunk_send_ack_case11),
        /* First request has LAST CHUNK bit set. */
        cmocka_unit_test(rsp_chunk_send_ack_case12),

        /* Request has bad sequence number */
        cmocka_unit_test(rsp_chunk_send_ack_case13),
        /* Request has bad chunk handle */
        cmocka_unit_test(rsp_chunk_send_ack_case14),
        /* Request has chunk size too large for request*/
        cmocka_unit_test(rsp_chunk_send_ack_case15),
        /* Request has chunk size + transferred size > large message size */
        cmocka_unit_test(rsp_chunk_send_ack_case16),
        /* Request has LAST_CHUNK indicated before all bytes transferred. */
        cmocka_unit_test(rsp_chunk_send_ack_case17),
        /* Request missing LAST_CHUNK after all bytes transferred. */
        cmocka_unit_test(rsp_chunk_send_ack_case18),
        /* Request missing LAST_CHUNK when request size != data transfer size. */
        cmocka_unit_test(rsp_chunk_send_ack_case19),
        /* Request chunk seq wrapped. */
        cmocka_unit_test(rsp_chunk_send_ack_case20),
        /* Request size exceed max chunk seq no. */
        cmocka_unit_test(rsp_chunk_send_ack_case21),

        /* Responder sent multiple chunks and processed correctly, spdm 1.4 */
        cmocka_unit_test(rsp_chunk_send_ack_case22),

        #if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
        /* Assembled request is rejected when it does not advance the encapsulated flow */
        cmocka_unit_test(rsp_chunk_send_ack_case23),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

        /* CHUNK_SEND from a session other than the one that started the transfer */
        cmocka_unit_test(rsp_chunk_send_ack_case24),
        /* First CHUNK_SEND of a request larger than 65532 bytes, with a DataTransferSize of 65549 */
        cmocka_unit_test(rsp_chunk_send_ack_case25),
        /* First request carries the whole large message */
        cmocka_unit_test(rsp_chunk_send_ack_case26),
        /* Request has ChunkSize 0, with LastChunk clear and then set */
        cmocka_unit_test(rsp_chunk_send_ack_case27),
        cmocka_unit_test(rsp_chunk_send_ack_case28),
        /* Assembled request is GET_VERSION, then GET_CAPABILITIES */
        cmocka_unit_test(rsp_chunk_send_ack_case29),
        cmocka_unit_test(rsp_chunk_send_ack_case30),
        /* Assembled request is GET_VERSION within a session, in each phase */
        cmocka_unit_test(rsp_chunk_send_ack_case31),
        cmocka_unit_test(rsp_chunk_send_ack_case32),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP*/
