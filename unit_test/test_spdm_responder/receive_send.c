/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP

#define CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE (64)

typedef struct {
    spdm_message_header_t header;
    /* param1 == RSVD
     * param2 == RSVD*/
    uint16_t standard_id;
    uint8_t len;
    /*uint8_t                vendor_id[len];*/
    uint16_t payload_length;
    /* uint8_t                vendor_defined_payload[payload_length];*/
} my_spdm_vendor_defined_request_msg_t;


static libspdm_return_t my_test_get_response_func(
    void *spdm_context, const uint32_t *session_id, bool is_app_message,
    size_t request_size, const void *request, size_t *response_size,
    void *response)
{
    /* response message size is greater than the sending transmit buffer size of responder */
    *response_size = CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE + 1;
    return LIBSPDM_STATUS_SUCCESS;
}

#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES
static libspdm_return_t my_test_get_response_func2(
    void *spdm_context,
    const uint32_t *session_id,
    uint16_t req_standard_id,
    uint8_t req_vendor_id_len,
    const void *req_vendor_id,
    uint32_t req_size,
    const void *req_data,
    uint32_t *resp_size,
    void *resp_data)
{
    /* response message size is greater than the sending transmit buffer size of responder */
    *resp_size = CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE + 1;
    return LIBSPDM_STATUS_SUCCESS;
}
#endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */

/**
 * Test 1: Test Responder Receive Send flow triggers chunk get mode
 * if response buffer is larger than requester data_transfer_size.
 **/
static void rsp_receive_send_case1(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    /* This test case is partially copied from test_requester_get_measurement_case4 */
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t* response;
    spdm_error_response_t* spdm_response;
    spdm_get_measurements_request_t spdm_request;
    void* message;
    size_t message_size;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;
    uint32_t transport_header_size;
    uint8_t chunk_handle;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;

    spdm_context->local_context.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo,
            g_libspdm_use_asym_algo, &data,
            &data_size,
            &hash, &hash_size)) {
        fail();
    }

    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    libspdm_reset_message_m(spdm_context, NULL);

    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(
        spdm_context->connection_info.peer_used_cert_chain[0].buffer,
        sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
        data, data_size);
    #else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    #endif

    spdm_context->connection_info.capability.data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request.header.param1 = SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE;
    spdm_request.header.param2 =
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS;
    spdm_request.slot_id_param = 0;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, false);
    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void**) &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void**)&response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    /* Verify responder returned error large response with chunk_handle == 1
     * and responder is in chunking mode (get.chunk_in_use). */
    spdm_response = (spdm_error_response_t*) ((uint8_t*)message + transport_header_size);
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_LARGE_RESPONSE);
    assert_int_equal(spdm_response->header.param2, 0);

    chunk_handle = *(uint8_t*)(spdm_response + 1);
    assert_int_equal(chunk_handle, spdm_context->chunk_context.get.chunk_handle);
    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, true);
    assert_int_equal(spdm_context->chunk_context.get.large_message_capacity,
                     spdm_context->local_context.capability.max_spdm_msg_size);
    libspdm_release_sender_buffer(spdm_context);

    free(data);
    libspdm_reset_message_m(spdm_context, NULL);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
}

/**
 * Test 2: Test Responder Receive Send flow triggers chunk get mode
 * if response message size is larger than responder sending transmit buffer size.
 **/
static void rsp_receive_send_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t* response;
    spdm_error_response_t* spdm_response;
    my_spdm_vendor_defined_request_msg_t spdm_request;
    void* message;
    size_t message_size;
    uint32_t transport_header_size;
    uint8_t chunk_handle;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;

    spdm_context->local_context.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    /* The local Responder transmit buffer size for sending a single and complete SPDM message */
    spdm_context->local_context.capability.sender_data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;
    /* The peer Requester buffer size for receiving a single and complete SPDM message */
    spdm_context->connection_info.capability.data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, false);
    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void**) &message);

    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    /* Make response message size greater than the sending transmit buffer size of responder */
    spdm_context->get_response_func = (void *)my_test_get_response_func;

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void**)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    /* Verify responder returned error large response with chunk_handle == 1
     * and responder is in chunking mode (get.chunk_in_use). */
    spdm_response = (spdm_error_response_t*) ((uint8_t*)message + transport_header_size);
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_LARGE_RESPONSE);
    assert_int_equal(spdm_response->header.param2, 0);

    chunk_handle = *(uint8_t*)(spdm_response + 1);
    assert_int_equal(chunk_handle, spdm_context->chunk_context.get.chunk_handle);
    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, true);
    assert_int_equal(spdm_context->chunk_context.get.large_message_capacity,
                     spdm_context->local_context.capability.max_spdm_msg_size);
    libspdm_release_sender_buffer(spdm_context);
}


#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES
/**
 * Test 3: Test Responder Receive Send flow triggers chunk get mode
 * if response message size is larger than responder sending transmit buffer size.
 **/
static void rsp_receive_send_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t* response;
    spdm_error_response_t* spdm_response;
    my_spdm_vendor_defined_request_msg_t spdm_request;
    void* message;
    size_t message_size;
    uint32_t transport_header_size;
    uint8_t chunk_handle;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;

    spdm_context->local_context.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    /* The local Responder transmit buffer size for sending a single and complete SPDM message */
    spdm_context->local_context.capability.sender_data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;
    /* The peer Requester buffer size for receiving a single and complete SPDM message */
    spdm_context->connection_info.capability.data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, false);
    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void**) &message);

    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    /* Make response message size greater than the sending transmit buffer size of responder */
    libspdm_register_vendor_callback_func(spdm_context, my_test_get_response_func2);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void**)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    /* Verify responder returned error large response with chunk_handle == 1
     * and responder is in chunking mode (get.chunk_in_use). */
    spdm_response = (spdm_error_response_t*) ((uint8_t*)message + transport_header_size);
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_LARGE_RESPONSE);
    assert_int_equal(spdm_response->header.param2, 0);

    chunk_handle = *(uint8_t*)(spdm_response + 1);
    assert_int_equal(chunk_handle, spdm_context->chunk_context.get.chunk_handle);
    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, true);
    assert_int_equal(spdm_context->chunk_context.get.large_message_capacity,
                     spdm_context->local_context.capability.max_spdm_msg_size);
    libspdm_release_sender_buffer(spdm_context);
}
#endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */

/**
 * Test 4: Test Responder Receive Send flow triggers chunk get mode
 * if response buffer is larger than requester max_spdm_msg_size.
 * expect: SPDM_ERROR_CODE_RESPONSE_TOO_LARGE
 **/
static void rsp_receive_send_case4(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    /* This test case is partially copied from test_requester_get_measurement_case4 */
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t* response;
    spdm_error_response_t* spdm_response;
    spdm_get_measurements_request_t spdm_request;
    void* message;
    size_t message_size;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;
    uint32_t transport_header_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;

    spdm_context->local_context.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo,
            g_libspdm_use_asym_algo, &data,
            &data_size,
            &hash, &hash_size)) {
        fail();
    }

    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    libspdm_reset_message_m(spdm_context, NULL);

    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(
        spdm_context->connection_info.peer_used_cert_chain[0].buffer,
        sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
        data, data_size);
    #else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    #endif

    spdm_context->connection_info.capability.data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;

    /*set requester small max_spdm_msg_size*/
    spdm_context->connection_info.capability.max_spdm_msg_size = 100;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request.header.param1 = SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE;
    spdm_request.header.param2 =
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS;
    spdm_request.slot_id_param = 0;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, false);
    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void**) &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void**)&response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    /* Verify responder returned SPDM_ERROR_CODE_RESPONSE_TOO_LARGE response with chunk_handle == 0
     * and responder is not in chunking mode (get.chunk_in_use). */
    spdm_response = (spdm_error_response_t*) ((uint8_t*)message + transport_header_size);
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);

    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_RESPONSE_TOO_LARGE);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(0, spdm_context->chunk_context.get.chunk_handle);
    assert_int_equal(spdm_context->chunk_context.get.chunk_in_use, false);
    libspdm_release_sender_buffer(spdm_context);

    free(data);
    libspdm_reset_message_m(spdm_context, NULL);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
}

/**
 * Test 5: During an active chunk GET transfer, a non-chunk, non-GET_VERSION
 * request should be rejected with UnexpectedRequest error, and
 * the chunk transfer sequence should NOT be terminated.
 **/
static void rsp_receive_send_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t *response;
    spdm_error_response_t *spdm_response;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;
    uint8_t saved_chunk_handle;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.data_transfer_size =
        LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size =
        LIBSPDM_MAX_SPDM_MSG_SIZE;

    /* Simulate an active chunk GET transfer. */
    spdm_context->chunk_context.get.chunk_in_use = true;
    spdm_context->chunk_context.get.chunk_handle = 1;
    spdm_context->chunk_context.get.chunk_seq_no = 2;
    saved_chunk_handle = spdm_context->chunk_context.get.chunk_handle;

    /* Send a GET_CAPABILITIES request (non-chunk, non-GET_VERSION). */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.request_response_code = SPDM_GET_CAPABILITIES;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size =
        spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_error_response_t *)((uint8_t *)message + transport_header_size);

    /* Verify error UnexpectedRequest is returned. */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1,
                     SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    /* Verify chunk transfer sequence is NOT terminated. */
    assert_true(spdm_context->chunk_context.get.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.get.chunk_handle,
                     saved_chunk_handle);
    assert_int_equal(spdm_context->chunk_context.get.chunk_seq_no, 2);

    libspdm_release_sender_buffer(spdm_context);

    /* Clean up chunk state for subsequent tests. */
    spdm_context->chunk_context.get.chunk_in_use = false;
}

/**
 * Test 6: During an active chunk GET transfer, a GET_VERSION request
 * should be allowed to interrupt: the chunk transfer should be
 * terminated and GET_VERSION processed normally.
 **/
static void rsp_receive_send_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t *response;
    spdm_message_header_t *spdm_response;
    spdm_get_version_request_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;
    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *large_message;
    size_t large_message_capacity;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.data_transfer_size =
        LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size =
        LIBSPDM_MAX_SPDM_MSG_SIZE;

    /* Simulate an active chunk GET transfer. */
    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    large_message = (uint8_t *)scratch_buffer +
                    libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_message_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    libspdm_set_mem(large_message, large_message_capacity, 0xa5);

    spdm_context->chunk_context.get.chunk_in_use = true;
    spdm_context->chunk_context.get.chunk_handle = 1;
    spdm_context->chunk_context.get.chunk_seq_no = 2;
    spdm_context->chunk_context.get.large_message = large_message;
    spdm_context->chunk_context.get.large_message_size = large_message_capacity;
    spdm_context->chunk_context.get.large_message_capacity = large_message_capacity;

    /* Send a GET_VERSION request. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size =
        spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_message_header_t *)((uint8_t *)message + transport_header_size);

    /* Verify GET_VERSION was processed: response should be VERSION. */
    assert_int_equal(spdm_response->request_response_code, SPDM_VERSION);

    /* Verify chunk transfer was terminated. */
    assert_false(spdm_context->chunk_context.get.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.get.chunk_seq_no, 0);

    assert_null(spdm_context->chunk_context.get.large_message);
    assert_int_equal(spdm_context->chunk_context.get.large_message_size, 0);
    assert_int_equal(spdm_context->chunk_context.get.large_message_capacity, 0);
    for (i = 0; i < large_message_capacity; i++) {
        assert_int_equal(large_message[i], 0);
    }

    libspdm_release_sender_buffer(spdm_context);
}

/**
 * Test 7: During an active chunk SEND transfer, a non-chunk, non-GET_VERSION
 * request should be rejected with UnexpectedRequest error, and
 * the chunk transfer sequence should NOT be terminated.
 **/
static void rsp_receive_send_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t *response;
    spdm_error_response_t *spdm_response;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.data_transfer_size =
        LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size =
        LIBSPDM_MAX_SPDM_MSG_SIZE;

    /* Simulate an active chunk SEND transfer. */
    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = 1;
    spdm_context->chunk_context.send.chunk_seq_no = 3;

    /* Send a GET_CAPABILITIES request (non-chunk, non-GET_VERSION). */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.request_response_code = SPDM_GET_CAPABILITIES;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size =
        spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_error_response_t *)((uint8_t *)message + transport_header_size);

    /* Verify error UnexpectedRequest is returned. */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1,
                     SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    /* Verify chunk SEND transfer sequence is NOT terminated. */
    assert_true(spdm_context->chunk_context.send.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.send.chunk_handle, 1);
    assert_int_equal(spdm_context->chunk_context.send.chunk_seq_no, 3);

    libspdm_release_sender_buffer(spdm_context);

    /* Clean up chunk state for subsequent tests. */
    spdm_context->chunk_context.send.chunk_in_use = false;
}

/**
 * Test 8: During an active chunk SEND transfer, a GET_VERSION request
 * should be allowed to interrupt: the chunk send transfer should be
 * terminated and GET_VERSION processed normally.
 **/
static void rsp_receive_send_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t *response;
    spdm_message_header_t *spdm_response;
    spdm_get_version_request_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;
    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *large_message;
    size_t large_message_capacity;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.data_transfer_size =
        LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size =
        LIBSPDM_MAX_SPDM_MSG_SIZE;

    /* Simulate an active chunk SEND transfer. */
    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    large_message = (uint8_t *)scratch_buffer +
                    libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_message_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    libspdm_set_mem(large_message, large_message_capacity, 0xa5);

    spdm_context->chunk_context.send.chunk_in_use = true;
    spdm_context->chunk_context.send.chunk_handle = 1;
    spdm_context->chunk_context.send.chunk_seq_no = 3;
    spdm_context->chunk_context.send.large_message = large_message;
    spdm_context->chunk_context.send.large_message_size = large_message_capacity;
    spdm_context->chunk_context.send.large_message_capacity = large_message_capacity;

    /* Send a GET_VERSION request. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size =
        spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_message_header_t *)((uint8_t *)message + transport_header_size);

    /* Verify GET_VERSION was processed: response should be VERSION. */
    assert_int_equal(spdm_response->request_response_code, SPDM_VERSION);

    /* Verify chunk send transfer was terminated. */
    assert_false(spdm_context->chunk_context.send.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.send.chunk_seq_no, 0);

    assert_null(spdm_context->chunk_context.send.large_message);
    assert_int_equal(spdm_context->chunk_context.send.large_message_size, 0);
    assert_int_equal(spdm_context->chunk_context.send.large_message_capacity, 0);
    for (i = 0; i < large_message_capacity; i++) {
        assert_int_equal(large_message[i], 0);
    }

    libspdm_release_sender_buffer(spdm_context);
}

/**
 * Test 24: During an active chunk GET transfer, a GET_VERSION request whose SPDMVersion is not 1.0
 * is invalid, and an invalid GET_VERSION request that results in an ERROR shall not affect the
 * connection state.
 * Expected behavior: the Responder returns ERROR(VersionMismatch) and the chunk transfer sequence
 * is not terminated.
 **/
static void rsp_receive_send_case24(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t *response;
    spdm_error_response_t *spdm_response;
    spdm_get_version_request_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;
    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t *large_message;
    size_t large_message_capacity;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 24;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.data_transfer_size =
        LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size =
        LIBSPDM_MAX_SPDM_MSG_SIZE;

    /* Simulate an active chunk GET transfer. */
    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    large_message = (uint8_t *)scratch_buffer +
                    libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    large_message_capacity = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    libspdm_set_mem(large_message, large_message_capacity, 0xa5);

    spdm_context->chunk_context.get.chunk_in_use = true;
    spdm_context->chunk_context.get.chunk_handle = 1;
    spdm_context->chunk_context.get.chunk_seq_no = 2;
    spdm_context->chunk_context.get.large_message = large_message;
    spdm_context->chunk_context.get.large_message_size = large_message_capacity;
    spdm_context->chunk_context.get.large_message_capacity = large_message_capacity;

    /* {ERROR} GET_VERSION with an SPDMVersion other than 1.0. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size =
        spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_error_response_t *)((uint8_t *)message + transport_header_size);

    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_VERSION_MISMATCH);

    /* Verify chunk transfer sequence is NOT terminated. */
    assert_true(spdm_context->chunk_context.get.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.get.chunk_handle, 1);
    assert_int_equal(spdm_context->chunk_context.get.chunk_seq_no, 2);
    assert_ptr_equal(spdm_context->chunk_context.get.large_message, large_message);
    for (i = 0; i < large_message_capacity; i++) {
        assert_int_equal(large_message[i], 0xa5);
    }

    libspdm_release_sender_buffer(spdm_context);
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)

/**
 * Set up a session in the HANDSHAKING state for session-based mut_auth enforcement testing.
 * Returns true on success, false if the test should be skipped (e.g. DHE not configured).
 **/
static bool setup_handshaking_session(libspdm_context_t *spdm_context,
                                      libspdm_session_info_t **session_info_out,
                                      uint32_t *session_id_out)
{
    libspdm_session_info_t *session_info;
    libspdm_secured_message_context_t *secured_ctx;
    const uint32_t session_id = 0xFFFFFFFF;
    uint8_t placeholder_shared_secret[LIBSPDM_MAX_SHARED_KEY_SIZE];
    uint8_t placeholder_th1[LIBSPDM_MAX_HASH_SIZE];

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->connection_info.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;

    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);

    secured_ctx = (libspdm_secured_message_context_t*)session_info->secured_message_context;
    if (secured_ctx->shared_key_size == 0) {
        return false;
    }
    libspdm_set_mem(placeholder_shared_secret, sizeof(placeholder_shared_secret), 0xFF);
    libspdm_copy_mem(secured_ctx->master_secret.shared_secret,
                     sizeof(secured_ctx->master_secret.shared_secret),
                     placeholder_shared_secret, secured_ctx->shared_key_size);

    libspdm_set_mem(placeholder_th1, sizeof(placeholder_th1), 0xAA);
    if (!libspdm_generate_session_handshake_key(session_info->secured_message_context, placeholder_th1)) {
        return false;
    }

    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);

    /* The enforcement under test keys off session_info->mut_auth_requested, which each test case
     * sets. Deliberately no encapsulated state is primed here, so the test exercises the same
     * state that KEY_EXCHANGE_RSP actually produces. */
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;

    *session_info_out = session_info;
    *session_id_out = session_id;
    return true;
}

/**
 * Verify that an encrypted response in the sender buffer contains UNEXPECTED_REQUEST.
 * Releases the sender buffer, then acquires the receiver buffer to decrypt and check.
 **/
/* Decrypts the response the Responder built inside the session and checks it. When
 * expected_error is non-zero the response shall be that ERROR, otherwise it shall be a
 * successful response carrying expected_code. */
static void verify_session_response(libspdm_context_t *spdm_context,
                                    libspdm_session_info_t *session_info,
                                    void *response, size_t response_size,
                                    uint8_t expected_error, uint8_t expected_code)
{
    libspdm_secured_message_context_t *secured_ctx;
    uint8_t saved_response[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];
    void *message;
    size_t message_size;
    void *decoded_msg;
    size_t decoded_msg_size;
    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint32_t *decoded_session_id_ptr;
    bool is_app_msg;
    uint32_t transport_header_size;
    spdm_error_response_t *spdm_response;
    libspdm_return_t status;

    /* Save the encrypted response before releasing the sender buffer. */
    libspdm_copy_mem(saved_response, sizeof(saved_response), response, response_size);
    libspdm_release_sender_buffer(spdm_context);

    /* Reset sequence number so decode uses the same sequence (0) as encode. */
    secured_ctx = (libspdm_secured_message_context_t*)session_info->secured_message_context;
    secured_ctx->handshake_secret.response_handshake_sequence_number = 0;

    /* Load the encrypted response into the receiver buffer. */
    libspdm_acquire_receiver_buffer(spdm_context, &message_size, &message);
    libspdm_copy_mem(message, message_size, saved_response, response_size);

    /* Use the scratch buffer's secure-message section as the decryption output area.
     * With CHUNK_CAP the ciphertext lives in the large-sender-receiver section of the
     * same scratch buffer, so the output size must be capped at secure_message_capacity
     * to avoid the zero-on-entry in libspdm_decode_secured_message overwriting the
     * ciphertext before it is read. */
    transport_header_size = spdm_context->local_context.capability.transport_header_size;
    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    decoded_msg = (uint8_t*)scratch_buffer + transport_header_size;
    decoded_msg_size = libspdm_get_scratch_buffer_secure_message_capacity(spdm_context) -
                       transport_header_size;
    decoded_session_id_ptr = NULL;
    is_app_msg = false;

    status = spdm_context->transport_decode_message(
        spdm_context, &decoded_session_id_ptr, &is_app_msg, false,
        response_size, message,
        &decoded_msg_size, &decoded_msg);

    libspdm_release_receiver_buffer(spdm_context);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_non_null(decoded_session_id_ptr);
    spdm_response = (spdm_error_response_t*)decoded_msg;
    if (expected_error != 0) {
        assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
        assert_int_equal(spdm_response->header.param1, expected_error);
        assert_int_equal(spdm_response->header.param2, 0);
    } else {
        assert_int_equal(spdm_response->header.request_response_code, expected_code);
    }
}

static void verify_unexpected_request_response(libspdm_context_t *spdm_context,
                                               libspdm_session_info_t *session_info,
                                               void *response, size_t response_size)
{
    verify_session_response(spdm_context, session_info, response, response_size,
                            SPDM_ERROR_CODE_UNEXPECTED_REQUEST, 0);
}

/**
 * Test 9: Session-based mutual authentication enforcement for MUT_AUTH_REQUESTED (bit 0).
 * After KEY_EXCHANGE_RSP with MUT_AUTH_REQUESTED, the Responder must only accept FINISH.
 * Expected behavior: any other request produces SPDM_ERROR / UNEXPECTED_REQUEST.
 **/
static void rsp_receive_send_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    void *response;
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 9;
    if (!setup_handshaking_session(spdm_context, &session_info, &session_id)) {
        return;
    }
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    /* Wrong request: GET_VERSION instead of FINISH. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.request_response_code = SPDM_GET_VERSION;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, &session_id, false, &response_size, &response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    verify_unexpected_request_response(spdm_context, session_info, response, response_size);
}

/* Bits 1 and 2 are only reachable when the encapsulated flow is available. Bit 0, tested above,
 * is not, and is the only legal value when the Requester has set PUB_KEY_ID_CAP. */
#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
/**
 * Test 10: Session-based mutual authentication enforcement for
 * MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST (bit 1).
 * After KEY_EXCHANGE_RSP with this bit set, the Responder must only accept
 * GET_ENCAPSULATED_REQUEST. Expected behavior: any other request produces
 * SPDM_ERROR / UNEXPECTED_REQUEST.
 **/
static void rsp_receive_send_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    void *response;
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 10;
    if (!setup_handshaking_session(spdm_context, &session_info, &session_id)) {
        return;
    }
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;

    /* Wrong request: GET_VERSION instead of GET_ENCAPSULATED_REQUEST. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.request_response_code = SPDM_GET_VERSION;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, &session_id, false, &response_size, &response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    verify_unexpected_request_response(spdm_context, session_info, response, response_size);
}

/**
 * Test 11: Session-based mutual authentication enforcement for
 * MUT_AUTH_REQUESTED_WITH_GET_DIGESTS (bit 2).
 * After KEY_EXCHANGE_RSP with this bit set, the Responder must only accept
 * DELIVER_ENCAPSULATED_RESPONSE. Expected behavior: any other request produces
 * SPDM_ERROR / RequestInFlight, as the optimized flow has already started.
 **/
static void rsp_receive_send_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    void *response;
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 11;
    if (!setup_handshaking_session(spdm_context, &session_info, &session_id)) {
        return;
    }
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS;

    /* Wrong request: GET_VERSION instead of DELIVER_ENCAPSULATED_RESPONSE. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.request_response_code = SPDM_GET_VERSION;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, &session_id, false, &response_size, &response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    verify_session_response(spdm_context, session_info, response, response_size,
                            SPDM_ERROR_CODE_REQUEST_IN_FLIGHT, 0);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP)

/**
 * Put the connection into the basic mutual authentication encapsulated flow, as it would be
 * after the Responder signals mutual authentication in its CHALLENGE_AUTH response.
 **/
static void set_basic_mut_auth_state(libspdm_context_t *spdm_context)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->encap_context.request_id = 0;
}

/**
 * Test 12: Basic mutual authentication enforcement. After the Responder signals mutual
 * authentication in CHALLENGE_AUTH, the next request must be GET_ENCAPSULATED_REQUEST.
 * Expected behavior: any other request produces SPDM_ERROR / UNEXPECTED_REQUEST.
 **/
static void rsp_receive_send_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_message_header_t spdm_request;
    spdm_error_response_t *spdm_response;
    void *message;
    size_t message_size;
    uint8_t *response;
    size_t response_size;
    uint32_t transport_header_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 12;
    set_basic_mut_auth_state(spdm_context);

    /* Wrong request: GET_CAPABILITIES instead of GET_ENCAPSULATED_REQUEST. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.request_response_code = SPDM_GET_CAPABILITIES;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size = spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_error_response_t *)((uint8_t *)message + transport_header_size);

    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

    /* The flow is not terminated by the rejected request. */
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

    libspdm_release_sender_buffer(spdm_context);
}

/**
 * Test 13: Basic mutual authentication enforcement must not reject GET_VERSION, which resets
 * the connection.
 * Expected behavior: GET_VERSION is processed normally and returns a VERSION response.
 **/
static void rsp_receive_send_case13(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_get_version_request_t spdm_request;
    spdm_message_header_t *spdm_response;
    void *message;
    size_t message_size;
    uint8_t *response;
    size_t response_size;
    uint32_t transport_header_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 13;
    set_basic_mut_auth_state(spdm_context);

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size = spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_message_header_t *)((uint8_t *)message + transport_header_size);

    assert_int_equal(spdm_response->request_response_code, SPDM_VERSION);

    libspdm_release_sender_buffer(spdm_context);
}

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP

#define RECEIVE_SEND_CHUNK_DATA_TRANSFER_SIZE 0x100

/**
 * Test 23: Basic mutual authentication enforcement must not reject the chunk transfer messages.
 * When CHALLENGE_AUTH is larger than the Requester's DataTransferSize it is delivered with
 * ERROR(LargeResponse) followed by CHUNK_GET, so the Requester cannot issue
 * GET_ENCAPSULATED_REQUEST until that chunked transfer has completed. Rejecting CHUNK_GET would
 * deadlock the connection, as the Requester can neither retrieve CHALLENGE_AUTH nor advance the
 * flow.
 * Expected behavior: CHUNK_GET reaches the chunk handler and returns CHUNK_RESPONSE, and the
 * encapsulated flow is still pending.
 **/
static void rsp_receive_send_case23(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_chunk_get_request_t spdm_request;
    spdm_message_header_t *spdm_response;
    void *message;
    size_t message_size;
    uint8_t *response;
    size_t response_size;
    uint32_t transport_header_size;
    void *scratch_buffer;
    size_t scratch_buffer_size;
    uint8_t chunk_handle;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 23;
    set_basic_mut_auth_state(spdm_context);

    /* The chunk transfer mechanism was introduced in SPDM 1.2. */
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.data_transfer_size =
        RECEIVE_SEND_CHUNK_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.sender_data_transfer_size =
        RECEIVE_SEND_CHUNK_DATA_TRANSFER_SIZE;

    /* A large CHALLENGE_AUTH is waiting to be retrieved with CHUNK_GET. */
    libspdm_get_scratch_buffer(spdm_context, &scratch_buffer, &scratch_buffer_size);
    scratch_buffer = (uint8_t *)scratch_buffer +
                     libspdm_get_scratch_buffer_large_message_offset(spdm_context);
    scratch_buffer_size = libspdm_get_scratch_buffer_large_message_capacity(spdm_context);
    libspdm_zero_mem(scratch_buffer, scratch_buffer_size);

    chunk_handle = (uint8_t)spdm_test_context->case_id;
    spdm_context->chunk_context.get.chunk_in_use = true;
    spdm_context->chunk_context.get.chunk_handle = chunk_handle;
    spdm_context->chunk_context.get.chunk_seq_no = 0;
    spdm_context->chunk_context.get.chunk_bytes_transferred = 0;
    spdm_context->chunk_context.get.large_message = scratch_buffer;
    spdm_context->chunk_context.get.large_message_size = scratch_buffer_size;
    spdm_context->chunk_context.get.large_message_capacity = scratch_buffer_size;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_CHUNK_GET;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 = chunk_handle;
    spdm_request.chunk_seq_no = 0;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size = spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_message_header_t *)((uint8_t *)message + transport_header_size);

    /* The chunked transfer proceeds instead of being rejected as an out-of-order request. */
    assert_int_equal(spdm_response->request_response_code, SPDM_CHUNK_RESPONSE);

    /* The flow is still pending, so GET_ENCAPSULATED_REQUEST is still required next. */
    assert_int_equal(spdm_context->encap_context.flow_type, LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);

    libspdm_release_sender_buffer(spdm_context);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

#if (LIBSPDM_RESPOND_IF_READY_SUPPORT) || (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
/* Minimal handler: ends the flow as soon as libspdm asks for a request. Registered because
 * ENCAP_CAP requires a handler; the tests below are about which requests reach libspdm at all. */
static libspdm_return_t receive_send_encap_handler(
    void *spdm_context, const uint32_t *session_id, libspdm_encap_flow_type_t encap_flow_type,
    uint8_t last_request_code, libspdm_return_t encap_response_status, uint8_t error_code,
    bool *terminate_flow, size_t *request_size, void *request)
{
    *terminate_flow = true;
    *request_size = 0;
    return LIBSPDM_STATUS_SUCCESS;
}
#endif /* (LIBSPDM_RESPOND_IF_READY_SUPPORT) || (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) */

#if LIBSPDM_RESPOND_IF_READY_SUPPORT

/**
 * Test 14: an encapsulated ERROR(ResponseNotReady) terminated the flow, but the encapsulated
 * request is still outstanding.
 * Expected behavior: an unrelated request is rejected with ERROR(RequestInFlight), while
 * GET_ENCAPSULATED_REQUEST and, outside of a session, GET_VERSION are accepted.
 * GET_ENCAPSULATED_REQUEST reissues the outstanding request with RESPOND_IF_READY without
 * consulting the Integrator's handler.
 **/
static void rsp_receive_send_case14(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_message_header_t spdm_request;
    spdm_error_response_t *spdm_response;
    void *message;
    size_t message_size;
    uint8_t *response;
    size_t response_size;
    uint32_t transport_header_size;
    size_t index;
    const uint8_t codes[] = {SPDM_GET_CAPABILITIES, SPDM_GET_ENCAPSULATED_REQUEST, SPDM_GET_VERSION};

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 14;
    set_basic_mut_auth_state(spdm_context);
    libspdm_register_encap_flow_handler(spdm_context, receive_send_encap_handler);

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(codes); index++) {
        /* The state an encapsulated ResponseNotReady leaves behind: the flow is terminated but the
         * GET_DIGESTS it interrupted is still outstanding. */
        spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
        spdm_context->encap_context.response_not_ready = true;
        spdm_context->encap_context.response_not_ready_flow_type =
            LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH;
        spdm_context->encap_context.response_not_ready_data.request_code = SPDM_GET_DIGESTS;
        spdm_context->encap_context.response_not_ready_data.token = 0x5A;
        spdm_context->encap_context.last_encap_request_header.request_response_code =
            SPDM_GET_DIGESTS;
        spdm_context->encap_context.has_last_encap_request = true;

        libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
        /* GET_VERSION always carries the 1.0 version, unlike the rest of the connection. */
        spdm_request.spdm_version = (codes[index] == SPDM_GET_VERSION) ?
                                    SPDM_MESSAGE_VERSION_10 : SPDM_MESSAGE_VERSION_11;
        spdm_request.request_response_code = codes[index];
        libspdm_copy_mem(spdm_context->last_spdm_request,
                         libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                         &spdm_request, sizeof(spdm_request));
        spdm_context->last_spdm_request_size = sizeof(spdm_request);

        libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
        response = message;
        response_size = message_size;
        libspdm_zero_mem(response, response_size);

        status = libspdm_build_response(spdm_context, NULL, false,
                                        &response_size, (void **)&response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

        transport_header_size = spdm_context->local_context.capability.transport_header_size;
        spdm_response = (spdm_error_response_t *)((uint8_t *)message + transport_header_size);

        if (codes[index] == SPDM_GET_CAPABILITIES) {
            /* Unrelated request while the encapsulated request is outstanding. */
            assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
            assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT);
            /* The retained state survives the rejection. */
            assert_true(spdm_context->encap_context.response_not_ready);
        } else if (codes[index] == SPDM_GET_ENCAPSULATED_REQUEST) {
            /* The flow resumes and libspdm reissues the outstanding request itself.
             * receive_send_encap_handler would have terminated the flow, so reaching
             * RESPOND_IF_READY shows that the handler was not consulted. */
            const spdm_message_header_t *encap_request =
                (const void *)((const uint8_t *)spdm_response +
                               sizeof(spdm_encapsulated_request_response_t));

            assert_int_equal(spdm_response->header.request_response_code,
                             SPDM_ENCAPSULATED_REQUEST);
            assert_int_equal(encap_request->request_response_code, SPDM_RESPOND_IF_READY);
            assert_int_equal(encap_request->param1, SPDM_GET_DIGESTS);
            assert_int_equal(encap_request->param2, 0x5A);
            assert_int_equal(spdm_context->encap_context.flow_type,
                             LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH);
        } else {
            /* GET_VERSION resets the connection rather than being rejected by the gate. */
            assert_int_equal(spdm_response->header.request_response_code, SPDM_VERSION);
        }

        libspdm_release_sender_buffer(spdm_context);
    }
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
/**
 * Test 15: session-based mutual authentication when both endpoints have set
 * HANDSHAKE_IN_THE_CLEAR_CAP. The encapsulated flow is then conducted outside of a session, so the
 * enforcement applies to the channel outside of a session.
 * Expected behavior: before the flow has issued a request only the message that MutAuthRequested
 * calls for is accepted, plus GET_VERSION. Bit 1 calls for GET_ENCAPSULATED_REQUEST and bit 2
 * for DELIVER_ENCAPSULATED_RESPONSE. Once the flow has issued a request the messages that
 * advance it are accepted. FINISH is rejected until the flow has ended.
 **/
static void rsp_receive_send_case15(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_message_header_t spdm_request;
    spdm_error_response_t *spdm_response;
    void *message;
    size_t message_size;
    uint8_t *response;
    size_t response_size;
    uint32_t transport_header_size;
    uint32_t session_id;
    size_t index;
    const struct {
        uint8_t mut_auth_requested;
        uint8_t code;
        bool has_last_encap_request;
        /* The enforcement error expected, or 0 if the request must not be rejected. */
        uint8_t expected_error;
    } cases[] = {
        /* Bit 1: the flow has not issued a request, so only GET_ENCAPSULATED_REQUEST
         * advances it. */
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_GET_CAPABILITIES, false, SPDM_ERROR_CODE_UNEXPECTED_REQUEST },
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_DELIVER_ENCAPSULATED_RESPONSE, false, SPDM_ERROR_CODE_UNEXPECTED_REQUEST },
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_GET_ENCAPSULATED_REQUEST, false, 0 },
        /* GET_VERSION resets the connection, so it is legal outside of a session. */
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_GET_VERSION, false, 0 },
        /* The flow has issued a request, so the message that delivers its response is legal. */
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_DELIVER_ENCAPSULATED_RESPONSE, true, 0 },
        /* Anything that does not advance the flow is rejected on that channel. */
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_GET_CAPABILITIES, true, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT },
        /* FINISH cannot bypass the flow, whether or not it has issued a request. */
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_FINISH, false, SPDM_ERROR_CODE_UNEXPECTED_REQUEST },
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
          SPDM_FINISH, true, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT },

        /* Bit 2 embeds GET_DIGESTS in KEY_EXCHANGE_RSP, so the next non-session message is
         * DELIVER_ENCAPSULATED_RESPONSE rather than GET_ENCAPSULATED_REQUEST. */
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS,
          SPDM_DELIVER_ENCAPSULATED_RESPONSE, false, 0 },
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS,
          SPDM_GET_ENCAPSULATED_REQUEST, false, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT },
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS,
          SPDM_GET_CAPABILITIES, false, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT },
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS,
          SPDM_FINISH, false, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT },
        { SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS,
          SPDM_GET_VERSION, false, 0 },
    };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 15;
    session_id = 0xFFFFFFFF;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(cases); index++) {
        set_basic_mut_auth_state(spdm_context);
        libspdm_register_encap_flow_handler(spdm_context, receive_send_encap_handler);

        /* 1.3 and above so that terminating the flow yields NoPendingRequests rather than
         * UnexpectedRequest, which would be indistinguishable from the enforcement below. */
        spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                                SPDM_VERSION_NUMBER_SHIFT_BIT;
        spdm_context->connection_info.capability.flags |=
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
        spdm_context->local_context.capability.flags |=
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

        /* Basic mutual authentication is not in play here. */
        spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
        spdm_context->encap_context.has_last_encap_request = false;

        /* The state that KEY_EXCHANGE_RSP with MutAuthRequested bit 1 leaves behind. */
        session_info = &spdm_context->session_info[0];
        libspdm_session_info_init(spdm_context, session_info, session_id,
                                  SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
        libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                                  LIBSPDM_SESSION_STATE_HANDSHAKING);
        spdm_context->latest_session_id = session_id;
        session_info->mut_auth_requested = cases[index].mut_auth_requested;
        session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
        session_info->encap_context.has_last_encap_request = cases[index].has_last_encap_request;

        libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
        spdm_request.spdm_version = (cases[index].code == SPDM_GET_VERSION) ?
                                    SPDM_MESSAGE_VERSION_10 : SPDM_MESSAGE_VERSION_13;
        spdm_request.request_response_code = cases[index].code;
        libspdm_copy_mem(spdm_context->last_spdm_request,
                         libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                         &spdm_request, sizeof(spdm_request));
        spdm_context->last_spdm_request_size = sizeof(spdm_request);
        spdm_context->last_spdm_request_session_id_valid = false;

        libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
        response = message;
        response_size = message_size;
        libspdm_zero_mem(response, response_size);

        status = libspdm_build_response(spdm_context, NULL, false,
                                        &response_size, (void **)&response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

        transport_header_size = spdm_context->local_context.capability.transport_header_size;
        spdm_response = (spdm_error_response_t *)((uint8_t *)message + transport_header_size);

        if (cases[index].expected_error != 0) {
            assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
            assert_int_equal(spdm_response->header.param1, cases[index].expected_error);
        } else if (cases[index].code == SPDM_GET_VERSION) {
            assert_int_equal(spdm_response->header.request_response_code, SPDM_VERSION);
        } else {
            assert_int_not_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
            assert_int_not_equal(spdm_response->header.param1, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT);
        }

        libspdm_release_sender_buffer(spdm_context);
    }

    spdm_context->session_info[0].encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->session_info[0].mut_auth_requested = 0;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 16: an encapsulated ERROR(ResponseNotReady) terminated a flow that belongs to a session,
 * and the encapsulated request is still outstanding. Unlike the flow outside of a session in
 * test 14, GET_VERSION is not an escape here, because within a session the next request message
 * must be GET_ENCAPSULATED_REQUEST.
 * Expected behavior: GET_VERSION and an unrelated request are both rejected with
 * ERROR(RequestInFlight), while GET_ENCAPSULATED_REQUEST resumes the flow.
 **/
static void rsp_receive_send_case16(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    void *response;
    size_t response_size;
    size_t index;
    const struct {
        uint8_t code;
        /* The enforcement error expected, or 0 if the request must be accepted. */
        uint8_t expected_error;
    } cases[] = {
        /* Unrelated request while the encapsulated request is outstanding. */
        { SPDM_GET_CAPABILITIES, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT },
        /* Within a session GET_VERSION does not release the Requester from the flow, which is
         * what distinguishes this from test 14. */
        { SPDM_GET_VERSION, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT },
        /* Returning to the flow is how the Requester makes progress. */
        { SPDM_GET_ENCAPSULATED_REQUEST, 0 },
    };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 16;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(cases); index++) {
        if (!setup_handshaking_session(spdm_context, &session_info, &session_id)) {
            return;
        }
        libspdm_register_encap_flow_handler(spdm_context, receive_send_encap_handler);

        /* The mutual authentication enforcement keys off mut_auth_requested, so leave it clear to
         * isolate the ResponseNotReady enforcement under test. */
        session_info->mut_auth_requested = 0;

        /* The state an encapsulated ResponseNotReady leaves behind on the session's channel: the
         * flow is terminated but the GET_DIGESTS it interrupted is still outstanding. */
        session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
        session_info->encap_context.response_not_ready = true;
        session_info->encap_context.response_not_ready_flow_type = LIBSPDM_ENCAP_FLOW_GENERAL;
        session_info->encap_context.response_not_ready_data.request_code = SPDM_GET_DIGESTS;
        session_info->encap_context.response_not_ready_data.token = 0x5A;
        session_info->encap_context.response_not_ready_data.rd_exponent = 1;
        session_info->encap_context.response_not_ready_data.rd_tm = 1;
        session_info->encap_context.last_encap_request_header.request_response_code =
            SPDM_GET_DIGESTS;
        session_info->encap_context.has_last_encap_request = true;

        /* The request arrives on the session's channel, so that is the channel the enforcement
         * resolves to. */
        spdm_context->last_spdm_request_session_id_valid = true;
        spdm_context->last_spdm_request_session_id = session_id;

        libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
        /* GET_VERSION always carries the 1.0 version, unlike the rest of the connection. */
        spdm_request.spdm_version = (cases[index].code == SPDM_GET_VERSION) ?
                                    SPDM_MESSAGE_VERSION_10 : SPDM_MESSAGE_VERSION_11;
        spdm_request.request_response_code = cases[index].code;
        libspdm_copy_mem(spdm_context->last_spdm_request,
                         libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                         &spdm_request, sizeof(spdm_request));
        spdm_context->last_spdm_request_size = sizeof(spdm_request);

        libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
        response = message;
        response_size = message_size;
        libspdm_zero_mem(response, response_size);

        status = libspdm_build_response(spdm_context, &session_id, false,
                                        &response_size, &response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

        verify_session_response(spdm_context, session_info, response, response_size,
                                cases[index].expected_error, SPDM_ENCAPSULATED_REQUEST);

        if (cases[index].expected_error != 0) {
            /* The retained state survives the rejection, so the flow can still be resumed. */
            assert_true(session_info->encap_context.response_not_ready);
        }
    }

    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->latest_session_id = INVALID_SESSION_ID;
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) */

/**
 * Test 17: libspdm_process_request() returns INVALID_PARAMETER when request is NULL
 * or request_size is 0.
 **/
static void rsp_receive_send_case17(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t *session_id;
    bool is_app_message;
    uint8_t request_buffer[16];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 17;

    status = libspdm_process_request(spdm_context, &session_id, &is_app_message, 16, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    status = libspdm_process_request(spdm_context, &session_id, &is_app_message, 0,
                                     request_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
}

/**
 * Test 18: libspdm_process_request() successfully decodes a normal (non-session)
 * GET_VERSION message via the test transport layer.
 **/
static void rsp_receive_send_case18(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t *session_id;
    bool is_app_message;
    spdm_get_version_request_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;
    void *transport_message;
    size_t transport_message_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 18;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;

    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    status = libspdm_acquire_receiver_buffer(spdm_context, &message_size, &message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    libspdm_copy_mem((uint8_t *)message + transport_header_size,
                     message_size - transport_header_size,
                     &spdm_request, sizeof(spdm_request));

    transport_message_size = message_size;
    status = spdm_context->transport_encode_message(
        spdm_context, NULL, false, true, sizeof(spdm_request),
        (uint8_t *)message + transport_header_size,
        &transport_message_size, &transport_message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    is_app_message = false;
    session_id = NULL;
    status = libspdm_process_request(spdm_context, &session_id, &is_app_message,
                                     transport_message_size, transport_message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_null(session_id);
    assert_false(is_app_message);
    assert_int_equal(((spdm_message_header_t *)spdm_context->last_spdm_request)
                     ->request_response_code, SPDM_GET_VERSION);

    libspdm_release_receiver_buffer(spdm_context);
}

/**
 * Test 19: libspdm_register_get_response_func(), libspdm_register_session_state_callback_func(),
 * libspdm_register_connection_state_callback_func(), and libspdm_register_key_update_callback_func()
 * correctly register callbacks, and the corresponding trigger functions
 * (libspdm_set_session_state(), libspdm_set_connection_state(), libspdm_trigger_key_update_callback())
 * invoke them only when state actually changes.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
static uint32_t m_session_state_callback_count;
static libspdm_session_state_t m_session_state_callback_last_state;
static uint32_t m_connection_state_callback_count;
static libspdm_connection_state_t m_connection_state_callback_last_state;
static uint32_t m_key_update_callback_count;

static libspdm_return_t libspdm_test_get_response_func_stub(
    void *spdm_context, const uint32_t *session_id, bool is_app_message,
    size_t request_size, const void *request, size_t *response_size,
    void *response)
{
    return LIBSPDM_STATUS_SUCCESS;
}

static void libspdm_test_session_state_callback(
    void *spdm_context, uint32_t session_id, libspdm_session_state_t session_state)
{
    m_session_state_callback_count++;
    m_session_state_callback_last_state = session_state;
}

static void libspdm_test_connection_state_callback(
    void *spdm_context, libspdm_connection_state_t connection_state)
{
    m_connection_state_callback_count++;
    m_connection_state_callback_last_state = connection_state;
}

static void libspdm_test_key_update_callback(
    void *spdm_context, uint32_t session_id,
    libspdm_key_update_operation_t key_update_op,
    libspdm_key_update_action_t key_update_action)
{
    m_key_update_callback_count++;
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

static void rsp_receive_send_case19(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 19;

    m_session_state_callback_count = 0;
    m_connection_state_callback_count = 0;
    m_key_update_callback_count = 0;

    /* Register callbacks. */
    libspdm_register_get_response_func(spdm_context, libspdm_test_get_response_func_stub);
    assert_ptr_equal(spdm_context->get_response_func, libspdm_test_get_response_func_stub);

    libspdm_register_session_state_callback_func(spdm_context,
                                                 libspdm_test_session_state_callback);
    libspdm_register_connection_state_callback_func(spdm_context,
                                                    libspdm_test_connection_state_callback);
    libspdm_register_key_update_callback_func(spdm_context, libspdm_test_key_update_callback);

    /* Set up a session so libspdm_set_session_state() can find it. */
    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_NOT_STARTED);

    /* Changing session state should trigger the callback. */
    libspdm_set_session_state(spdm_context, session_id, LIBSPDM_SESSION_STATE_HANDSHAKING);
    assert_int_equal(m_session_state_callback_count, 1);
    assert_int_equal(m_session_state_callback_last_state, LIBSPDM_SESSION_STATE_HANDSHAKING);

    /* Setting the same state again should not trigger the callback. */
    libspdm_set_session_state(spdm_context, session_id, LIBSPDM_SESSION_STATE_HANDSHAKING);
    assert_int_equal(m_session_state_callback_count, 1);

    /* Changing connection state should trigger the callback. */
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
    libspdm_set_connection_state(spdm_context, LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_connection_state_callback_count, 1);
    assert_int_equal(m_connection_state_callback_last_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    /* Setting the same connection state again should not trigger the callback. */
    libspdm_set_connection_state(spdm_context, LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(m_connection_state_callback_count, 1);

    /* Trigger the key update callback directly. */
    libspdm_trigger_key_update_callback(spdm_context, session_id,
                                        LIBSPDM_KEY_UPDATE_OPERATION_CREATE_UPDATE,
                                        LIBSPDM_KEY_UPDATE_ACTION_REQUESTER);
    assert_int_equal(m_key_update_callback_count, 1);

    /* libspdm_terminate_session() on a valid session succeeds, resets the session state to
     * NOT_STARTED (triggering the callback again), and frees the session id. */
    m_session_state_callback_count = 0;
    assert_int_equal(libspdm_terminate_session(spdm_context, session_id),
                     LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_session_state_callback_count, 1);
    assert_int_equal(m_session_state_callback_last_state, LIBSPDM_SESSION_STATE_NOT_STARTED);
    assert_int_equal(session_info->session_id, INVALID_SESSION_ID);

    /* libspdm_terminate_session() on a nonexistent session id returns INVALID_PARAMETER. */
    assert_int_equal(libspdm_terminate_session(spdm_context, 0x12345678),
                     LIBSPDM_STATUS_INVALID_PARAMETER);

    /* Clean up registrations for other tests. */
    spdm_context->get_response_func = NULL;
    spdm_context->spdm_session_state_callback = NULL;
    spdm_context->spdm_connection_state_callback = NULL;
    spdm_context->spdm_key_update_callback = NULL;
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 20: libspdm_get_response_func_via_request_code() returns NULL for a request code
 * that has no registered handler. This is exercised indirectly by building a response to
 * an unrecognized (unsupported) SPDM request code, and observing that libspdm_build_response()
 * falls back on context->get_response_func (which is NULL by default), then converts the
 * resulting LIBSPDM_STATUS_UNSUPPORTED_CAP into an UNSUPPORTED_REQUEST error response.
 **/
static void rsp_receive_send_case20(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t *response;
    spdm_error_response_t *spdm_response;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 20;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->get_response_func = NULL;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_10;
    /* An unregistered/reserved request code, not present in the internal dispatch table. */
    spdm_request.request_response_code = 0x00;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    status = libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size = spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_error_response_t *)((uint8_t *)message + transport_header_size);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0x00);

    libspdm_release_sender_buffer(spdm_context);
}

/**
 * Test 21: libspdm_build_response() when context->last_spdm_error.error_code is
 * SPDM_ERROR_CODE_DECRYPT_ERROR. Covers both the "generate error response and send it"
 * branch (drop-on-decrypt-error policy bit not set) and the "silently drop" branch
 * (policy bit set).
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled or LIBSPDM_AEAD_AES_256_GCM_SUPPORT is disabled, as the case runs in a session that
 * uses AES-256-GCM.
 **/
static void rsp_receive_send_case21(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    size_t response_size;
    uint8_t *response;
    void *message;
    size_t message_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 21;

    /* Set up algorithms and encrypt/mac capabilities so the session's secured message context
     * has a valid session type (ENC_MAC) and valid hash/AEAD sizes. */
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;

    /* Set up a session so the session-based encode path has a valid session_info. */
    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    /* Case A: drop-on-decrypt-error policy NOT set: an error response is generated and sent. */
    spdm_context->handle_error_return_policy = 0;
    spdm_context->last_spdm_error.error_code = SPDM_ERROR_CODE_DECRYPT_ERROR;
    spdm_context->last_spdm_error.session_id = session_id;

    status = libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, &session_id, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* Session should have been freed as part of decrypt-error handling. */
    assert_int_equal(session_info->session_id, INVALID_SESSION_ID);
    assert_int_equal(spdm_context->last_spdm_error.error_code, 0);

    libspdm_release_sender_buffer(spdm_context);

    /* Case B: drop-on-decrypt-error policy set: message is silently dropped. */
    session_id = 0xFFFFFFFE;
    spdm_context->latest_session_id = session_id;
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    spdm_context->handle_error_return_policy =
        LIBSPDM_DATA_HANDLE_ERROR_RETURN_POLICY_DROP_ON_DECRYPT_ERROR;
    spdm_context->last_spdm_error.error_code = SPDM_ERROR_CODE_DECRYPT_ERROR;
    spdm_context->last_spdm_error.session_id = session_id;

    status = libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, &session_id, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(response_size, 0);

    libspdm_release_sender_buffer(spdm_context);
    spdm_context->handle_error_return_policy = 0;

    /* Case C: SPDM_ERROR_CODE_INVALID_SESSION: message is silently dropped
     * (no valid session id needed). */
    spdm_context->last_spdm_error.error_code = SPDM_ERROR_CODE_INVALID_SESSION;
    spdm_context->last_spdm_error.session_id = 0;

    status = libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(response_size, 0);

    libspdm_release_sender_buffer(spdm_context);

    libspdm_zero_mem(&spdm_context->last_spdm_error, sizeof(spdm_context->last_spdm_error));
#else
    skip();
#endif
}

/**
 * Test 22: libspdm_build_response() rejects a NULL *response, a zero *response_size,
 * and a zero context->last_spdm_request_size (INVALID_STATE_LOCAL).
 *
 * When session_id is NULL, my_response is derived from (and immediately zeroes) the
 * caller-supplied response/response_size before the *response==NULL / *response_size==0
 * checks run, so invalid values there would fault instead of hitting the checks. To reach
 * those checks safely, a valid session is set up so my_response is instead derived from the
 * internal scratch buffer, leaving *response and *response_size unread until the checks.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_receive_send_case22(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    size_t response_size;
    uint8_t *response;
    void *message;
    size_t message_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 22;

    libspdm_zero_mem(&spdm_context->last_spdm_error, sizeof(spdm_context->last_spdm_error));

    /* Set up a valid session so my_response is derived from the scratch buffer instead of
     * from *response, allowing the *response == NULL and *response_size == 0 checks to be
     * exercised without dereferencing an invalid response pointer first. */
    session_id = 0xFFFFFFFD;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    /* *response == NULL. */
    response = NULL;
    response_size = sizeof(spdm_message_header_t);
    status = libspdm_build_response(spdm_context, &session_id, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    /* *response_size == 0. */
    status = libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    response = message;
    response_size = 0;
    status = libspdm_build_response(spdm_context, &session_id, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    libspdm_release_sender_buffer(spdm_context);

    /* Zero context->last_spdm_request_size (session_id == NULL path). */
    spdm_context->last_spdm_request_size = 0;
    status = libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    response = message;
    response_size = message_size;
    status = libspdm_build_response(spdm_context, NULL, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    libspdm_release_sender_buffer(spdm_context);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 25: the Requester sends a secured message whose session ID is 0.
 * Expected behavior: libspdm_process_request() rejects the message as InvalidSession, the same
 * as for any other session ID that does not belong to a session.
 **/
static void rsp_receive_send_case25(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t *session_id;
    bool is_app_message;
    uint8_t request[sizeof(libspdm_test_message_header_t) + 2 * sizeof(uint32_t)];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 25;

    /* The test transport header is followed by the session ID and 4 bytes of padding, since the
     * payload must be longer than the session ID and a multiple of 4 bytes. */
    libspdm_zero_mem(request, sizeof(request));
    ((libspdm_test_message_header_t *)request)->message_type =
        LIBSPDM_TEST_MESSAGE_TYPE_SECURED_TEST;

    is_app_message = false;
    session_id = NULL;
    status = libspdm_process_request(spdm_context, &session_id, &is_app_message,
                                     sizeof(request), request);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->last_spdm_error.error_code, SPDM_ERROR_CODE_INVALID_SESSION);
}

static libspdm_return_t libspdm_test_get_response_func_transfer_size(
    void *spdm_context, const uint32_t *session_id, bool is_app_message,
    size_t request_size, const void *request, size_t *response_size,
    void *response)
{
    libspdm_set_mem(response, CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE, 0xA5);
    *response_size = CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;
    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Test 26: Neither endpoint supports chunking, and the response is the size of both the
 * DataTransferSize of the Requester and the transmit buffer of the Responder.
 * Expected behavior: the Responder sends the response.
 **/
static void rsp_receive_send_case26(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t *response;
    spdm_message_header_t *spdm_response;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    uint32_t transport_header_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 26;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.sender_data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;

    /* libspdm has no handler for this request code, so the Integrator's function answers it. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.request_response_code = 0x00;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);
    libspdm_register_get_response_func(spdm_context,
                                       libspdm_test_get_response_func_transfer_size);

    status = libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size,
                                    (void **)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    transport_header_size = spdm_context->local_context.capability.transport_header_size;
    spdm_response = (spdm_message_header_t *)((uint8_t *)message + transport_header_size);
    assert_int_equal(spdm_response->request_response_code, 0xA5);

    libspdm_release_sender_buffer(spdm_context);
}

/**
 * Test 27: A large response is bound to the session of the request that produced it.
 * Expected Behavior: the Responder returns ErrorCode=LargeResponse, and CHUNK_GET for that handle
 *                    is rejected from any other session, or outside a session, and accepted from
 *                    the session of the request.
 **/
static void rsp_receive_send_case27(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_session_info_t* session_info;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t* response;
    spdm_error_response_t* spdm_error;
    my_spdm_vendor_defined_request_msg_t spdm_request;
    spdm_chunk_get_request_t chunk_get_request;
    uint8_t chunk_get_response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t chunk_get_response_size;
    void* message;
    size_t message_size;
    uint8_t chunk_handle;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 27;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;

    spdm_context->local_context.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.sender_data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);

    /* The request that produces the large response is in session 0xFFFFFFFE. */
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, 0xFFFFFFFE,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = 0xFFFFFFFE;
    spdm_context->get_response_func = (void *)my_test_get_response_func;

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void**) &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false, &response_size, (void**)&response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_release_sender_buffer(spdm_context);

    assert_true(spdm_context->chunk_context.get.chunk_in_use);
    assert_true(spdm_context->chunk_context.get.session_id_valid);
    assert_int_equal(spdm_context->chunk_context.get.session_id, 0xFFFFFFFE);
    chunk_handle = spdm_context->chunk_context.get.chunk_handle;

    libspdm_zero_mem(&chunk_get_request, sizeof(chunk_get_request));
    chunk_get_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    chunk_get_request.header.request_response_code = SPDM_CHUNK_GET;
    chunk_get_request.header.param2 = chunk_handle;
    chunk_get_request.chunk_seq_no = 0;

    /* Outside a session. */
    spdm_context->last_spdm_request_session_id_valid = false;
    chunk_get_response_size = sizeof(chunk_get_response);
    status = libspdm_get_response_chunk_get(
        spdm_context, sizeof(chunk_get_request), &chunk_get_request,
        &chunk_get_response_size, chunk_get_response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_error = (spdm_error_response_t*) chunk_get_response;
    assert_int_equal(spdm_error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_error->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    /* Another session. */
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = 0xFFFFFFFD;
    chunk_get_response_size = sizeof(chunk_get_response);
    status = libspdm_get_response_chunk_get(
        spdm_context, sizeof(chunk_get_request), &chunk_get_request,
        &chunk_get_response_size, chunk_get_response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_error->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_error->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_true(spdm_context->chunk_context.get.chunk_in_use);
    assert_int_equal(spdm_context->chunk_context.get.chunk_seq_no, 0);

    /* The session of the request. */
    spdm_context->last_spdm_request_session_id = 0xFFFFFFFE;
    chunk_get_response_size = sizeof(chunk_get_response);
    status = libspdm_get_response_chunk_get(
        spdm_context, sizeof(chunk_get_request), &chunk_get_request,
        &chunk_get_response_size, chunk_get_response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_error->header.request_response_code, SPDM_CHUNK_RESPONSE);
    assert_int_equal(spdm_context->chunk_context.get.chunk_seq_no, 1);

    spdm_context->last_spdm_request_session_id_valid = false;
#endif
}

/**
 * Test 28: session-based mutual authentication with the handshake in the clear, where the
 * Integrator's handler fails to issue the first encapsulated request.
 * Expected behavior: libspdm_build_response() sends ERROR(Unspecified). The flow has failed, so
 * once the ERROR has been encoded libspdm terminates the session, which notifies the session state
 * callback of LIBSPDM_SESSION_STATE_NOT_STARTED.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP, LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP or
 * LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is not set.
 **/
static void rsp_receive_send_case28(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_message_header_t spdm_request;
    spdm_error_response_t spdm_response;
    void *message;
    size_t message_size;
    uint8_t *response;
    size_t response_size;
    uint32_t transport_header_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 28;
    session_id = 0xFFFFFFFF;

    set_basic_mut_auth_state(spdm_context);
    libspdm_register_encap_flow_handler(spdm_context, receive_send_encap_handler);
    libspdm_register_session_state_callback_func(spdm_context,
                                                 libspdm_test_session_state_callback);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.has_last_encap_request = false;

    /* The state that KEY_EXCHANGE_RSP with MutAuthRequested bit 1 leaves behind. */
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    spdm_context->latest_session_id = session_id;
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.request_response_code = SPDM_GET_ENCAPSULATED_REQUEST;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);
    spdm_context->last_spdm_request_session_id_valid = false;

    m_session_state_callback_count = 0;
    m_session_state_callback_last_state = LIBSPDM_SESSION_STATE_HANDSHAKING;

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);

    /* Release the sender buffer and the callback before the checks, so that a failed check does
     * not leave them to the tests that follow. */
    transport_header_size = spdm_context->local_context.capability.transport_header_size;
    libspdm_copy_mem(&spdm_response, sizeof(spdm_response),
                     (uint8_t *)message + transport_header_size, sizeof(spdm_response));
    libspdm_release_sender_buffer(spdm_context);
    libspdm_register_session_state_callback_func(spdm_context, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_response.header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response.header.param1, SPDM_ERROR_CODE_UNSPECIFIED);

    /* The session that the flow belonged to has ended. */
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));
    assert_int_equal(spdm_context->session_id_to_terminate, INVALID_SESSION_ID);
    assert_int_equal(m_session_state_callback_count, 1);
    assert_int_equal(m_session_state_callback_last_state, LIBSPDM_SESSION_STATE_NOT_STARTED);
#else
    skip();
#endif
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
/* Within a handshaking session whose KEY_EXCHANGE_RSP set mut_auth_requested, send FINISH,
 * optionally after the encapsulated flow has issued a request, and check that it is rejected with
 * expected_error. */
static void send_finish_during_mut_auth(libspdm_context_t *spdm_context,
                                        uint8_t mut_auth_requested, bool flow_started,
                                        uint8_t expected_error)
{
    libspdm_return_t status;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    void *response;
    size_t response_size;

    if (!setup_handshaking_session(spdm_context, &session_info, &session_id)) {
        fail();
    }
    session_info->mut_auth_requested = mut_auth_requested;
    if (flow_started) {
        session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
        session_info->encap_context.has_last_encap_request = true;
    }

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.request_response_code = SPDM_FINISH;
    spdm_request.param1 = SPDM_FINISH_REQUEST_ATTRIBUTES_SIGNATURE_INCLUDED;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;

    libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);

    status = libspdm_build_response(spdm_context, &session_id, false, &response_size, &response);

    /* verify_session_response releases the sender buffer before its checks, so the status is
     * checked after it, and a failed check does not leave the buffer to the tests that follow. */
    verify_session_response(spdm_context, session_info, response, response_size,
                            expected_error, 0);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */

/**
 * Test 29: session-based mutual authentication with MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST (bit 1),
 * where the Requester sends FINISH without conducting the encapsulated flow.
 * Expected behavior: only GET_ENCAPSULATED_REQUEST is accepted, so FINISH produces
 * ERROR(UnexpectedRequest).
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP, LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP or
 * LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is not set.
 **/
static void rsp_receive_send_case29(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 29;
    send_finish_during_mut_auth(spdm_test_context->spdm_context,
                                SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
                                false, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
#else
    skip();
#endif
}

/**
 * Test 30: session-based mutual authentication with MUT_AUTH_REQUESTED_WITH_GET_DIGESTS (bit 2),
 * where the Requester sends FINISH instead of answering the GET_DIGESTS that KEY_EXCHANGE_RSP
 * carried.
 * Expected behavior: the optimized flow has already started, so FINISH produces
 * ERROR(RequestInFlight).
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP, LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP or
 * LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is not set.
 **/
static void rsp_receive_send_case30(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 30;
    send_finish_during_mut_auth(spdm_test_context->spdm_context,
                                SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS,
                                false, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT);
#else
    skip();
#endif
}

/**
 * Test 31: session-based mutual authentication with MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST (bit 1),
 * where the Requester sends FINISH while the encapsulated flow is in progress.
 * Expected behavior: only the messages that advance the flow are accepted, so FINISH produces
 * ERROR(RequestInFlight).
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP, LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP or
 * LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is not set.
 **/
static void rsp_receive_send_case31(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 31;
    send_finish_during_mut_auth(spdm_test_context->spdm_context,
                                SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST,
                                true, SPDM_ERROR_CODE_REQUEST_IN_FLIGHT);
#else
    skip();
#endif
}

/**
 * Test 32: session-based mutual authentication with the handshake in the clear, where the
 * Integrator's handler fails to issue the first encapsulated request, so libspdm terminates the
 * session. The Requester then sends FINISH anyway.
 * Expected behavior: the session no longer exists, so FINISH produces ERROR(SessionRequired) and
 * no session is established.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP, LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP or
 * LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is not set.
 **/
static void rsp_receive_send_case32(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_message_header_t spdm_request;
    spdm_error_response_t spdm_response;
    void *message;
    size_t message_size;
    uint8_t *response;
    size_t response_size;
    uint32_t transport_header_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 32;
    session_id = 0xFFFFFFFF;

    set_basic_mut_auth_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_register_encap_flow_handler(spdm_context, receive_send_encap_handler);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;
    spdm_context->encap_context.has_last_encap_request = false;
    transport_header_size = spdm_context->local_context.capability.transport_header_size;

    /* The state that KEY_EXCHANGE_RSP with MutAuthRequested bit 1 leaves behind. */
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);
    spdm_context->latest_session_id = session_id;
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;

    /* The handler issues no request, so the flow fails and the session is terminated. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.request_response_code = SPDM_GET_ENCAPSULATED_REQUEST;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);
    spdm_context->last_spdm_request_session_id_valid = false;

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);
    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);
    libspdm_copy_mem(&spdm_response, sizeof(spdm_response),
                     (uint8_t *)message + transport_header_size, sizeof(spdm_response));
    libspdm_release_sender_buffer(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_response.header.request_response_code, SPDM_ERROR);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));

    /* The Requester sends FINISH regardless. */
    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.request_response_code = SPDM_FINISH;
    spdm_request.param1 = SPDM_FINISH_REQUEST_ATTRIBUTES_SIGNATURE_INCLUDED;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);
    spdm_context->last_spdm_request_session_id_valid = false;

    libspdm_acquire_sender_buffer(spdm_context, &message_size, (void **)&message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);
    status = libspdm_build_response(spdm_context, NULL, false,
                                    &response_size, (void **)&response);
    libspdm_copy_mem(&spdm_response, sizeof(spdm_response),
                     (uint8_t *)message + transport_header_size, sizeof(spdm_response));
    libspdm_release_sender_buffer(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_response.header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response.header.param1, SPDM_ERROR_CODE_SESSION_REQUIRED);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));
#else
    skip();
#endif
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
/* The header of the last SPDM message that capture_encode_message encoded, before any session
 * keys protected it. */
static spdm_message_header_t m_encoded_header;

/* Record the header of the SPDM message, then encode it as the test transport does. */
static libspdm_return_t capture_encode_message(
    void *spdm_context, const uint32_t *session_id, bool is_app_message, bool is_request_message,
    size_t message_size, void *message, size_t *transport_message_size, void **transport_message)
{
    libspdm_zero_mem(&m_encoded_header, sizeof(m_encoded_header));
    libspdm_copy_mem(&m_encoded_header, sizeof(m_encoded_header), message,
                     LIBSPDM_MIN(message_size, sizeof(m_encoded_header)));

    return libspdm_transport_test_encode_message(spdm_context, session_id, is_app_message,
                                                 is_request_message, message_size, message,
                                                 transport_message_size, transport_message);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (...) */

/**
 * Test 33: session-based mutual authentication within the session, where the Integrator's handler
 * fails to issue the first encapsulated request.
 * Expected behavior: libspdm_build_response() succeeds, and the response that it encodes is
 * ERROR(Unspecified), which requires the session to still exist, as the session's keys protect it.
 * libspdm then terminates the session, which notifies the session state callback of
 * LIBSPDM_SESSION_STATE_NOT_STARTED.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP, LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP or
 * LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is not set.
 **/
static void rsp_receive_send_case33(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    void *response;
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 33;

    if (!setup_handshaking_session(spdm_context, &session_info, &session_id)) {
        fail();
    }
    libspdm_register_encap_flow_handler(spdm_context, receive_send_encap_handler);
    libspdm_register_session_state_callback_func(spdm_context,
                                                 libspdm_test_session_state_callback);
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_request.request_response_code = SPDM_GET_ENCAPSULATED_REQUEST;
    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     &spdm_request, sizeof(spdm_request));
    spdm_context->last_spdm_request_size = sizeof(spdm_request);
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;

    m_session_state_callback_count = 0;
    m_session_state_callback_last_state = LIBSPDM_SESSION_STATE_HANDSHAKING;
    libspdm_register_transport_layer_func(spdm_context,
                                          LIBSPDM_MAX_SPDM_MSG_SIZE,
                                          LIBSPDM_TEST_TRANSPORT_HEADER_SIZE,
                                          LIBSPDM_TEST_TRANSPORT_TAIL_SIZE,
                                          capture_encode_message,
                                          libspdm_transport_test_decode_message);

    libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
    response = message;
    response_size = message_size;
    libspdm_zero_mem(response, response_size);
    status = libspdm_build_response(spdm_context, &session_id, false, &response_size, &response);
    libspdm_release_sender_buffer(spdm_context);
    libspdm_register_session_state_callback_func(spdm_context, NULL);
    libspdm_register_transport_layer_func(spdm_context,
                                          LIBSPDM_MAX_SPDM_MSG_SIZE,
                                          LIBSPDM_TEST_TRANSPORT_HEADER_SIZE,
                                          LIBSPDM_TEST_TRANSPORT_TAIL_SIZE,
                                          libspdm_transport_test_encode_message,
                                          libspdm_transport_test_decode_message);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_encoded_header.request_response_code, SPDM_ERROR);
    assert_int_equal(m_encoded_header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));
    assert_int_equal(m_session_state_callback_count, 1);
    assert_int_equal(m_session_state_callback_last_state, LIBSPDM_SESSION_STATE_NOT_STARTED);
#else
    skip();
#endif
}

#if (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) && (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
extern size_t libspdm_secret_lib_psk_finish_opaque_data_size;
extern bool g_generate_psk_finish_opaque_data;
#endif

/**
 * Test 34: in a session in the HANDSHAKING state, the Requester sends PSK_FINISH and the
 * Integrator's OpaqueData makes PSK_FINISH_RSP larger than the Requester's DataTransferSize. The
 * Responder answers with ErrorCode=LargeResponse, and the Requester retrieves PSK_FINISH_RSP in
 * two chunks.
 * Expected behavior: the session stays in the HANDSHAKING state after ErrorCode=LargeResponse and
 * after the first CHUNK_RESPONSE, as the Requester protects the next CHUNK_GET with the handshake
 * keys, and is ESTABLISHED after the CHUNK_RESPONSE with LastChunk.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP or LIBSPDM_AEAD_AES_256_GCM_SUPPORT is not set, as
 * the case runs in a PSK session that uses AES-256-GCM.
 **/
static void rsp_receive_send_case34(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) && (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    const uint32_t session_id = 0xFFFFFFFF;
    uint32_t response_session_id;
    libspdm_chunk_info_t *get_info;
    uint8_t psk_finish_request[sizeof(spdm_psk_finish_request_t) + sizeof(uint16_t) +
                               LIBSPDM_MAX_HASH_SIZE];
    size_t psk_finish_request_size;
    spdm_chunk_get_request_14_t chunk_get_request;
    uint8_t placeholder_th1[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint32_t hash_size;
    void *message;
    size_t message_size;
    void *response;
    size_t response_size;
    uint32_t chunk_seq_no;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 34;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->connection_info.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.data_transfer_size =
        CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    libspdm_reset_message_a(spdm_context);

    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_session_info_set_psk_hint(session_info, LIBSPDM_TEST_PSK_HINT_STRING,
                                      sizeof(LIBSPDM_TEST_PSK_HINT_STRING));
    libspdm_set_mem(placeholder_th1, sizeof(placeholder_th1), 0xAA);
    if (!libspdm_generate_session_handshake_key(session_info->secured_message_context,
                                                placeholder_th1)) {
        fail();
    }
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_HANDSHAKING);

    /* The OpaqueData makes PSK_FINISH_RSP fill two chunks, as the first also carries
     * LargeMessageSize. */
    g_generate_psk_finish_opaque_data = true;
    libspdm_secret_lib_psk_finish_opaque_data_size =
        2 * (CHUNK_GET_UNIT_TEST_OVERRIDE_DATA_TRANSFER_SIZE -
             sizeof(spdm_chunk_response_response_14_t)) - sizeof(uint32_t) -
        sizeof(spdm_psk_finish_response_t) - sizeof(uint16_t);

    /* PSK_FINISH with no OpaqueData. Message A and message K are empty, so RequesterVerifyData is
     * the HMAC of the hash of PSK_FINISH without RequesterVerifyData. */
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_zero_mem(psk_finish_request, sizeof(psk_finish_request));
    ((spdm_message_header_t *)psk_finish_request)->spdm_version = SPDM_MESSAGE_VERSION_14;
    ((spdm_message_header_t *)psk_finish_request)->request_response_code = SPDM_PSK_FINISH;
    psk_finish_request_size = sizeof(spdm_psk_finish_request_t) + sizeof(uint16_t);
    libspdm_hash_all(g_libspdm_use_hash_algo, psk_finish_request, psk_finish_request_size,
                     hash_data);
    libspdm_hmac_all_with_request_finished_key(session_info->secured_message_context,
                                               hash_data, hash_size,
                                               psk_finish_request + psk_finish_request_size);
    psk_finish_request_size += hash_size;

    libspdm_copy_mem(spdm_context->last_spdm_request,
                     libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                     psk_finish_request, psk_finish_request_size);
    spdm_context->last_spdm_request_size = psk_finish_request_size;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;

    libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
    response = message;
    response_size = message_size;
    response_session_id = session_id;
    status = libspdm_build_response(spdm_context, &response_session_id, false, &response_size,
                                    &response);
    libspdm_release_sender_buffer(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    get_info = &spdm_context->chunk_context.get;
    assert_true(get_info->chunk_in_use);
    assert_int_equal(libspdm_secured_message_get_session_state(
                         session_info->secured_message_context),
                     LIBSPDM_SESSION_STATE_HANDSHAKING);

    for (chunk_seq_no = 0; chunk_seq_no < 2; chunk_seq_no++) {
        libspdm_zero_mem(&chunk_get_request, sizeof(chunk_get_request));
        chunk_get_request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
        chunk_get_request.header.request_response_code = SPDM_CHUNK_GET;
        chunk_get_request.header.param2 = get_info->chunk_handle;
        chunk_get_request.chunk_seq_no = chunk_seq_no;
        libspdm_copy_mem(spdm_context->last_spdm_request,
                         libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                         &chunk_get_request, sizeof(chunk_get_request));
        spdm_context->last_spdm_request_size = sizeof(chunk_get_request);
        spdm_context->last_spdm_request_session_id_valid = true;
        spdm_context->last_spdm_request_session_id = session_id;

        libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
        response = message;
        response_size = message_size;
        response_session_id = session_id;
        status = libspdm_build_response(spdm_context, &response_session_id, false,
                                        &response_size, &response);
        libspdm_release_sender_buffer(spdm_context);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

        if (chunk_seq_no == 0) {
            assert_true(get_info->chunk_in_use);
            assert_int_equal(libspdm_secured_message_get_session_state(
                                 session_info->secured_message_context),
                             LIBSPDM_SESSION_STATE_HANDSHAKING);
        }
    }

    g_generate_psk_finish_opaque_data = false;

    assert_false(get_info->chunk_in_use);
    assert_int_equal(libspdm_secured_message_get_session_state(
                         session_info->secured_message_context),
                     LIBSPDM_SESSION_STATE_ESTABLISHED);
#else
    skip();
#endif
}


/**
 * Test 35: the Responder refuses a request outside of a session.
 * Expected behavior: the transcripts are the same as if the request had been successful, as the
 * Requester applies the transcript rules when it issues the request.
 **/
static void rsp_receive_send_case35(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    void *response;
    spdm_message_header_t *spdm_response;
    spdm_message_header_t spdm_request;
    void *message;
    size_t message_size;
    size_t index;
    const struct {
        uint8_t request_code;
        bool is_m1m2_reset;
    } test_vectors[] = {
        { SPDM_GET_DIGESTS, true },
        /* GET_CERTIFICATE is part of M1/M2. */
        { SPDM_GET_CERTIFICATE, false },
        { SPDM_GET_MEASUREMENTS, true },
        { SPDM_HEARTBEAT, true },
        /* libspdm has no handler for this request code. */
        { 0x00, true },
    };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 35;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    /* The Responder refuses GET_DIGESTS and GET_CERTIFICATE without CERT_CAP, and
     * GET_MEASUREMENTS as no measurement specification is negotiated. */
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.measurement_spec = 0;

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.spdm_version = SPDM_MESSAGE_VERSION_12;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(test_vectors); index++) {
        libspdm_reset_message_b(spdm_context);
        libspdm_reset_message_m(spdm_context, NULL);
        status = libspdm_append_message_b(spdm_context, &spdm_request, sizeof(spdm_request));
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        libspdm_unit_test_append_message_m(spdm_context, NULL);
        spdm_context->connection_info.digest_transcript_window_closed = false;

        spdm_request.request_response_code = test_vectors[index].request_code;
        libspdm_copy_mem(spdm_context->last_spdm_request,
                         libspdm_get_scratch_buffer_last_spdm_request_capacity(spdm_context),
                         &spdm_request, sizeof(spdm_request));
        spdm_context->last_spdm_request_size = sizeof(spdm_request);

        status = libspdm_acquire_sender_buffer(spdm_context, &message_size, &message);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        response = message;
        response_size = message_size;
        status = libspdm_build_response(spdm_context, NULL, false, &response_size, &response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        spdm_response = (void *)((uint8_t *)message +
                                 spdm_context->local_context.capability.transport_header_size);
        assert_int_equal(spdm_response->request_response_code, SPDM_ERROR);
        libspdm_release_sender_buffer(spdm_context);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
        assert_int_equal(spdm_context->transcript.message_b.buffer_size == 0,
                         test_vectors[index].is_m1m2_reset);
#else
        assert_int_equal(spdm_context->transcript.digest_context_m1m2 == NULL,
                         test_vectors[index].is_m1m2_reset);
#endif
        assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
        assert_int_equal(spdm_context->connection_info.digest_transcript_window_closed,
                         test_vectors[index].request_code != SPDM_GET_DIGESTS);
    }
}

int libspdm_rsp_receive_send_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* response message size is larger than requester data_transfer_size */
        cmocka_unit_test(rsp_receive_send_case1),
        /* response message size is larger than responder sending transmit buffer size */
        cmocka_unit_test_setup(rsp_receive_send_case2,
                               libspdm_unit_test_reset_context),
        #if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES
        /* response message size is larger than responder sending transmit buffer size
         * using the new Vendor Defined Message API */
        cmocka_unit_test_setup(rsp_receive_send_case3,
                               libspdm_unit_test_reset_context),
        #endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */
        /* response message size is larger than requester max_spdm_msg_size */
        cmocka_unit_test_setup(rsp_receive_send_case4,
                               libspdm_unit_test_reset_context),
        /* non-chunk request during active chunk GET transfer returns UnexpectedRequest
         * and does not terminate chunk transfer */
        cmocka_unit_test_setup(rsp_receive_send_case5,
                               libspdm_unit_test_reset_context),
        /* GET_VERSION during active chunk GET transfer terminates chunk and proceeds */
        cmocka_unit_test_setup(rsp_receive_send_case6,
                               libspdm_unit_test_reset_context),
        /* non-chunk request during active chunk SEND transfer returns UnexpectedRequest
         * and does not terminate chunk transfer */
        cmocka_unit_test_setup(rsp_receive_send_case7,
                               libspdm_unit_test_reset_context),
        /* GET_VERSION during active chunk SEND transfer terminates chunk and proceeds */
        cmocka_unit_test_setup(rsp_receive_send_case8,
                               libspdm_unit_test_reset_context),
        /* invalid GET_VERSION during active chunk GET transfer does not terminate chunk */
        cmocka_unit_test_setup(rsp_receive_send_case24,
                               libspdm_unit_test_reset_context),
        #if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
        /* session-based mutual auth enforcement: MUT_AUTH_REQUESTED (bit 0). This has no
         * encapsulated flow, so it is also exercised without ENCAP_CAP. */
        cmocka_unit_test_setup(rsp_receive_send_case9,
                               libspdm_unit_test_reset_context),
        #if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
        /* session-based mutual auth enforcement: MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST (bit 1) */
        cmocka_unit_test_setup(rsp_receive_send_case10,
                               libspdm_unit_test_reset_context),
        /* session-based mutual auth enforcement: MUT_AUTH_REQUESTED_WITH_GET_DIGESTS (bit 2) */
        cmocka_unit_test_setup(rsp_receive_send_case11,
                               libspdm_unit_test_reset_context),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
        #endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */
        #if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP)
        /* basic mutual auth enforcement: next request must be GET_ENCAPSULATED_REQUEST */
        cmocka_unit_test_setup(rsp_receive_send_case12,
                               libspdm_unit_test_reset_context),
        /* basic mutual auth enforcement: GET_VERSION is not rejected */
        cmocka_unit_test_setup(rsp_receive_send_case13,
                               libspdm_unit_test_reset_context),
        #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
        /* basic mutual auth enforcement: the chunk transfer messages are not rejected */
        cmocka_unit_test_setup(rsp_receive_send_case23,
                               libspdm_unit_test_reset_context),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        /* ResponseNotReady outstanding: only GET_ENCAPSULATED_REQUEST or GET_VERSION */
        cmocka_unit_test_setup(rsp_receive_send_case14,
                               libspdm_unit_test_reset_context),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        #if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
        /* session-based mutual auth enforcement with the handshake in the clear */
        cmocka_unit_test_setup(rsp_receive_send_case15,
                               libspdm_unit_test_reset_context),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        /* ResponseNotReady outstanding in a session: GET_VERSION is not an escape */
        cmocka_unit_test_setup(rsp_receive_send_case16,
                               libspdm_unit_test_reset_context),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */
        #endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) */
        /* libspdm_process_request() rejects NULL request / zero request_size */
        cmocka_unit_test_setup(rsp_receive_send_case17,
                               libspdm_unit_test_reset_context),
        /* libspdm_process_request() successfully decodes a normal GET_VERSION message */
        cmocka_unit_test_setup(rsp_receive_send_case18,
                               libspdm_unit_test_reset_context),
        /* register/trigger session state, connection state, and key update callbacks;
         * libspdm_terminate_session() success and failure paths */
        cmocka_unit_test_setup(rsp_receive_send_case19,
                               libspdm_unit_test_reset_context),
        /* libspdm_get_response_func_via_request_code() NULL-return branch */
        cmocka_unit_test_setup(rsp_receive_send_case20,
                               libspdm_unit_test_reset_context),
        /* libspdm_build_response() DECRYPT_ERROR / INVALID_SESSION error-code handling */
        cmocka_unit_test_setup(rsp_receive_send_case21,
                               libspdm_unit_test_reset_context),
        /* libspdm_build_response() NULL response / zero response_size / zero request_size */
        cmocka_unit_test_setup(rsp_receive_send_case22,
                               libspdm_unit_test_reset_context),
        /* secured message with session ID 0 is rejected as InvalidSession */
        cmocka_unit_test_setup(rsp_receive_send_case25,
                               libspdm_unit_test_reset_context),
        /* a response that fits in a single transfer is sent without chunking */
        cmocka_unit_test_setup(rsp_receive_send_case26,
                               libspdm_unit_test_reset_context),
        /* a large response is bound to the session of the request that produced it */
        cmocka_unit_test_setup(rsp_receive_send_case27,
                               libspdm_unit_test_reset_context),
        /* a failed session mutual auth flow terminates the session after the response */
        cmocka_unit_test_setup(rsp_receive_send_case28,
                               libspdm_unit_test_reset_context),
        /* FINISH is rejected before the encapsulated flow of MutAuthRequested bit 1 */
        cmocka_unit_test_setup(rsp_receive_send_case29,
                               libspdm_unit_test_reset_context),
        /* FINISH is rejected before the implicit GET_DIGESTS of bit 2 is answered */
        cmocka_unit_test_setup(rsp_receive_send_case30,
                               libspdm_unit_test_reset_context),
        /* FINISH is rejected while the encapsulated flow is in progress */
        cmocka_unit_test_setup(rsp_receive_send_case31,
                               libspdm_unit_test_reset_context),
        /* FINISH after a failed session mutual auth flow finds no session */
        cmocka_unit_test_setup(rsp_receive_send_case32,
                               libspdm_unit_test_reset_context),
        /* Within the session the ERROR is encoded before the session is terminated */
        cmocka_unit_test_setup(rsp_receive_send_case33,
                               libspdm_unit_test_reset_context),
        /* A chunked FINISH_RSP establishes the session after its last chunk */
        cmocka_unit_test_setup(rsp_receive_send_case34,
                               libspdm_unit_test_reset_context),
        /* A request that the Responder refuses resets the transcripts */
        cmocka_unit_test_setup(rsp_receive_send_case35,
                               libspdm_unit_test_reset_context),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
