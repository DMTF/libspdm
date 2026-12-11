/**
 *  Copyright Notice:
 *  Copyright 2023-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/


#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES

#define VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE  16
#define VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE  64

/* Room for a response payload one byte larger than the RespLength field can represent. */
#define VENDOR_DEFINED_LARGE_RESPONSE_BUFFER_SIZE \
    (sizeof(spdm_vendor_defined_response_msg_t) + SPDM_MAX_VENDOR_ID_LENGTH + sizeof(uint16_t) + \
     SPDM_MAX_VENDOR_DEFINED_DATA_LEN + 1)

#pragma pack(1)
typedef struct {
    spdm_message_header_t header;
    uint16_t standard_id;
    uint8_t vendor_id_len;
    uint8_t vendor_id[SPDM_MAX_VENDOR_ID_LENGTH];
} libspdm_vendor_request_test;

typedef struct {
    spdm_message_header_t header;
    uint16_t standard_id;
    uint8_t vendor_id_len;
    uint8_t vendor_id[SPDM_MAX_VENDOR_ID_LENGTH];
} libspdm_vendor_response_test;
#pragma pack()

static void set_standard_state(libspdm_context_t *spdm_context)
{
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
}

static libspdm_return_t libspdm_vendor_response_func_err_test(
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
    if (resp_size == NULL || *resp_size == 0)
        return LIBSPDM_STATUS_INVALID_PARAMETER;

    /* get pointer to response data payload and populate */
    uint8_t *resp_payload = (uint8_t *)resp_data;
    /* get pointer to response length and populate */
    *resp_size = VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;
    /* store length of response */
    libspdm_set_mem(resp_payload, *resp_size, 0xFF);

    printf("Got request 0x%x, sent response 0x%x\n",
           ((const uint8_t*)req_data)[0], ((uint8_t*)resp_data)[0]);

    return LIBSPDM_STATUS_SUCCESS;
}

static uint32_t m_resp_payload_size;

/* Returns a response payload of m_resp_payload_size bytes if it fits in resp_data. */
static libspdm_return_t libspdm_vendor_response_func_size_err_test(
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
    if (*resp_size < m_resp_payload_size) {
        *resp_size = m_resp_payload_size;
        return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    }

    *resp_size = m_resp_payload_size;
    libspdm_set_mem(resp_data, *resp_size, 0xFF);

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Test 1: Sending a vendor defined request with one parameter NULL
 * Expected behavior: client returns a status of LIBSPDM_STATUS_INVALID_PARAMETER
 **/
static void rsp_vendor_defined_response_err_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request;
    libspdm_vendor_response_test response = {0};
    response.vendor_id_len = sizeof(response.vendor_id);
    size_t response_len = 0;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_context->connection_info.version = request.header.spdm_version <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.is_requester = true;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    request.standard_id = 6;
    request.vendor_id_len = sizeof(request.vendor_id);
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    response_len = sizeof(response) + sizeof(uint16_t)
                   + VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer), &request,
                     sizeof(request.header) + 3 + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(request.header) + 3 + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);

    /* requires correctly encoded spdm vendor request message */
    status = libspdm_get_vendor_defined_response(spdm_context, sizeof(request),
                                                 request_buffer, &response_len, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(
        spdm_context->connection_info.version >> SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_10);
}

/**
 * Test 2: Responder does not support VDMs.
 * Expected behavior: Responder replies with UnsupportedRequest.
 **/
static void rsp_vendor_defined_response_err_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_vendor_request_test request;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    size_t response_size;
    spdm_error_response_t *response;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;

    set_standard_state(spdm_context);

    status = libspdm_register_vendor_callback_func(spdm_context, NULL);

    request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = 0;
    request.header.param2 = 0;
    request.standard_id = SPDM_REGISTRY_ID_IANA;
    request.vendor_id_len = 4;
    request.vendor_id[0] = 33;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer), &request,
                     sizeof(request.header) + 3 + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(request.header) + 3 + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);

    response_size = sizeof(response_buffer);

    status = libspdm_get_vendor_defined_response(spdm_context, sizeof(request),
                                                 request_buffer, &response_size, response_buffer);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));

    response = (spdm_error_response_t *)response_buffer;

    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_10);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(response->header.param2, SPDM_VENDOR_DEFINED_REQUEST);
}

/**
 * Test 3: Responder does not support Large Resp Cap when Large payload requested.
 * Expected behavior: Responder replies with InvalidRequest.
 **/

static void rsp_vendor_defined_response_err_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    spdm_error_response_t *response;
    size_t response_len = 0;
    size_t request_len = 0;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    spdm_context->connection_info.version = request.header.spdm_version <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.capability.flags = 0; /* responder not support large payload */
    spdm_context->local_context.is_requester = false;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = SPDM_VENDOR_DEFINED_REQUEST_LARGE_REQ;
    request.standard_id = 6;
    request.vendor_id_len = sizeof(request.vendor_id);
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    response_len = sizeof(response) + sizeof(uint16_t) + sizeof(uint32_t)
                   + VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer),
                     &request, sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, 0);
    request_ptr += sizeof(uint16_t);
    libspdm_write_uint32(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint32_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len + sizeof(uint16_t) +
                  sizeof(uint32_t) + VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE;

    /* requires correctly encoded spdm vendor request message */
    status = libspdm_get_vendor_defined_response(spdm_context, request_len,
                                                 request_buffer, &response_len, response_buffer);

    response = (spdm_error_response_t *)response_buffer;

    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(response->header.param2, 0);
}

/**
 * Test 4: When payload requested, request size mismatch.
 * Expected behavior: Responder replies with InvalidRequest.
 **/
static void rsp_vendor_defined_response_err_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    spdm_error_response_t *response;
    size_t response_len = 0;
    size_t request_len = 0;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    request.header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_context->connection_info.version = request.header.spdm_version <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.is_requester = false;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = 0;
    request.standard_id = 6;
    request.vendor_id_len = sizeof(request.vendor_id);
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    response_len = sizeof(response) + sizeof(uint16_t) + sizeof(uint32_t)
                   + VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer),
                     &request, sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);

    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len; /* incorrect request len */
    /* requires correctly encoded spdm vendor request message */
    status = libspdm_get_vendor_defined_response(spdm_context, request_len,
                                                 request_buffer, &response_len, response_buffer);

    response = (spdm_error_response_t *)response_buffer;

    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(response->header.param2, 0);
}

/**
 * Test 5: When payload requested, request payload size mismatch.
 * Expected behavior: Responder replies with InvalidRequest.
 **/
static void rsp_vendor_defined_response_err_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    spdm_error_response_t *response;
    size_t response_len = 0;
    size_t request_len = 0;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    request.header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_context->connection_info.version = request.header.spdm_version <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.is_requester = false;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = 0;
    request.standard_id = 6;
    request.vendor_id_len = sizeof(request.vendor_id);
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    response_len = sizeof(response) + sizeof(uint16_t) + sizeof(uint32_t)
                   + VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer),
                     &request, sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len + sizeof(uint16_t) +
                  VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE - 1; /* incorrect request data len */
    /* requires correctly encoded spdm vendor request message */
    status = libspdm_get_vendor_defined_response(spdm_context, request_len,
                                                 request_buffer, &response_len, response_buffer);

    response = (spdm_error_response_t *)response_buffer;

    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(response->header.param2, 0);
}

/**
 * Test 6: When Large payload requested, request size mismatch.
 * Expected behavior: Responder replies with InvalidRequest.
 **/
static void rsp_vendor_defined_response_err_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    spdm_error_response_t *response;
    size_t response_len = 0;
    size_t request_len = 0;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    spdm_context->connection_info.version = request.header.spdm_version <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.is_requester = false;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = SPDM_VENDOR_DEFINED_REQUEST_LARGE_REQ;
    request.standard_id = 6;
    request.vendor_id_len = sizeof(request.vendor_id);
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    response_len = sizeof(response) + sizeof(uint16_t) + sizeof(uint32_t)
                   + VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer),
                     &request, sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, 0);
    request_ptr += sizeof(uint16_t);
    libspdm_write_uint32(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint32_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    /* incorrect request len*/
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len + sizeof(uint16_t);

    /* requires correctly encoded spdm vendor request message */
    status = libspdm_get_vendor_defined_response(spdm_context, request_len,
                                                 request_buffer, &response_len, response_buffer);

    response = (spdm_error_response_t *)response_buffer;

    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(response->header.param2, 0);
}

/**
 * Test 7: When Large payload requested, request payload size mismatch.
 * Expected behavior: Responder replies with InvalidRequest.
 **/
static void rsp_vendor_defined_response_err_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    spdm_error_response_t *response;
    size_t response_len = 0;
    size_t request_len = 0;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    spdm_context->connection_info.version = request.header.spdm_version <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.is_requester = false;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = SPDM_VENDOR_DEFINED_REQUEST_LARGE_REQ;
    request.standard_id = 6;
    request.vendor_id_len = sizeof(request.vendor_id);
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    response_len = sizeof(response) + sizeof(uint16_t) + sizeof(uint32_t)
                   + VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer),
                     &request, sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, 0);
    request_ptr += sizeof(uint16_t);
    libspdm_write_uint32(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint32_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len + sizeof(uint16_t) +
                  sizeof(uint32_t) + VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE - 1; /* incorrect request data len */

    /* requires correctly encoded spdm vendor request message */
    status = libspdm_get_vendor_defined_response(spdm_context, request_len,
                                                 request_buffer, &response_len, response_buffer);

    response = (spdm_error_response_t *)response_buffer;

    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(response->header.param2, 0);
}

/**
 * Test 8: Sending a vendor defined request in a session with NOT_STARTED state.
 * Expected behavior: Responder replies with UnexpectedRequest.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_vendor_defined_response_err_case8(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_vendor_request_test request;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    size_t response_size;
    spdm_error_response_t *response;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SPDM_MESSAGE_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_NOT_STARTED);

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    request.header.spdm_version = SPDM_MESSAGE_VERSION_11;
    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = 0;
    request.header.param2 = 0;
    request.standard_id = SPDM_REGISTRY_ID_IANA;
    request.vendor_id_len = 4;
    request.vendor_id[0] = 33;

    /* copy header of request structure to buffer */
    libspdm_copy_mem(request_buffer, sizeof(request_buffer), &request,
                     sizeof(request.header) + 3 + request.vendor_id_len);
    /* write the request data len to the correct offset in the request_buffer */
    request_ptr = request_buffer + sizeof(request.header) + 3 + request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    /* set the request data to the correct offset in the request_buffer */
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);

    response_size = sizeof(response_buffer);

    status = libspdm_get_vendor_defined_response(spdm_context, sizeof(request),
                                                 request_buffer, &response_size, response_buffer);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));

    response = (spdm_error_response_t *)response_buffer;

    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_11);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(response->header.param2, 0);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 9: The request uses the 2-byte ReqLength field, and the response payload is one byte larger
 * than the RespLength field can represent, although it fits in the Responder's buffer. DSP0274 1.4
 * requires an ERROR message with ErrorCode=DataTooLarge, whose ExtendedErrorData holds the
 * ActualSize of the response payload.
 * Expected behavior: Responder replies with DataTooLarge and the size of the response payload in
 * its extended error data.
 **/
static void rsp_vendor_defined_response_err_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[VENDOR_DEFINED_LARGE_RESPONSE_BUFFER_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    spdm_error_response_t *response;
    size_t request_len;
    size_t response_len;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_size_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* {ERROR} The response payload is too large for the RespLength field. */
    m_resp_payload_size = SPDM_MAX_VENDOR_DEFINED_DATA_LEN + 1;

    request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = 0;
    request.standard_id = 6;
    request.vendor_id_len = 2;
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    libspdm_copy_mem(request_buffer, sizeof(request_buffer), &request,
                     sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) +
                  request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len +
                  sizeof(uint16_t) + VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE;

    response_len = sizeof(response_buffer);
    status = libspdm_get_vendor_defined_response(spdm_context, request_len, request_buffer,
                                                 &response_len, response_buffer);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_len, sizeof(spdm_error_response_t) + sizeof(uint32_t));
    response = (void *)response_buffer;
    assert_int_equal(response->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response->header.param1, SPDM_ERROR_CODE_DATA_TOO_LARGE);
    assert_int_equal(response->header.param2, 0);
    assert_int_equal(libspdm_read_uint32(response_buffer + sizeof(spdm_error_response_t)),
                     SPDM_MAX_VENDOR_DEFINED_DATA_LEN + 1);
}

/**
 * Test 10: As in Test 9, but with SPDM 1.3, which does not define DataTooLarge.
 * Expected behavior: the Responder returns the vendor callback's LIBSPDM_STATUS_BUFFER_TOO_SMALL
 * rather than an ERROR message.
 **/
static void rsp_vendor_defined_response_err_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[VENDOR_DEFINED_LARGE_RESPONSE_BUFFER_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    size_t request_len;
    size_t response_len;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_size_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* {ERROR} The response payload is too large for the RespLength field. */
    m_resp_payload_size = SPDM_MAX_VENDOR_DEFINED_DATA_LEN + 1;

    request.header.spdm_version = SPDM_MESSAGE_VERSION_13;
    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = 0;
    request.standard_id = 6;
    request.vendor_id_len = 2;
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    libspdm_copy_mem(request_buffer, sizeof(request_buffer), &request,
                     sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) +
                  request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len +
                  sizeof(uint16_t) + VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE;

    response_len = sizeof(response_buffer);
    status = libspdm_get_vendor_defined_response(spdm_context, request_len, request_buffer,
                                                 &response_len, response_buffer);

    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
}

/**
 * Test 11: The request uses the 4-byte LargeReqLength field, and the response payload is larger
 * than both 0xFFFF bytes and the Responder's buffer. The LargeRespLength field can represent the
 * size of the response payload, so DataTooLarge does not apply.
 * Expected behavior: the Responder returns the vendor callback's LIBSPDM_STATUS_BUFFER_TOO_SMALL
 * rather than an ERROR message.
 **/
static void rsp_vendor_defined_response_err_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    size_t request_len;
    size_t response_len;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_size_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* {ERROR} The response payload does not fit in the Responder's buffer. */
    m_resp_payload_size = SPDM_MAX_VENDOR_DEFINED_DATA_LEN + 1;

    request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = SPDM_VENDOR_DEFINED_REQUEST_LARGE_REQ;
    request.standard_id = 6;
    request.vendor_id_len = 2;
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    libspdm_copy_mem(request_buffer, sizeof(request_buffer), &request,
                     sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) +
                  request.vendor_id_len;
    libspdm_write_uint16(request_ptr, 0);
    request_ptr += sizeof(uint16_t);
    libspdm_write_uint32(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    request_ptr += sizeof(uint32_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len +
                  sizeof(uint16_t) + sizeof(uint32_t) + VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE;

    response_len = sizeof(response_buffer);
    status = libspdm_get_vendor_defined_response(spdm_context, request_len, request_buffer,
                                                 &response_len, response_buffer);

    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
}

/**
 * Test 12: The request uses the 2-byte ReqLength field, and the response payload is 0xFFFF bytes,
 * which the RespLength field can represent but the Responder's buffer cannot hold. DataTooLarge
 * does not apply.
 * Expected behavior: the Responder returns the vendor callback's LIBSPDM_STATUS_BUFFER_TOO_SMALL
 * rather than an ERROR message.
 **/
static void rsp_vendor_defined_response_err_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    uint8_t response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE] = {0};
    libspdm_vendor_request_test request = {0};
    size_t request_len;
    size_t response_len;
    uint8_t *request_ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    status = libspdm_register_vendor_callback_func(spdm_context,
                                                   libspdm_vendor_response_func_size_err_test);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* {ERROR} The response payload does not fit in the Responder's buffer. */
    m_resp_payload_size = SPDM_MAX_VENDOR_DEFINED_DATA_LEN;

    request.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    request.header.request_response_code = SPDM_VENDOR_DEFINED_REQUEST;
    request.header.param1 = 0;
    request.standard_id = 6;
    request.vendor_id_len = 2;
    libspdm_set_mem(request.vendor_id, sizeof(request.vendor_id), 0xAA);

    libspdm_copy_mem(request_buffer, sizeof(request_buffer), &request,
                     sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len);
    request_ptr = request_buffer + sizeof(spdm_vendor_defined_request_msg_t) +
                  request.vendor_id_len;
    libspdm_write_uint16(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE);
    request_ptr += sizeof(uint16_t);
    libspdm_set_mem(request_ptr, VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE, 0xAA);
    request_len = sizeof(spdm_vendor_defined_request_msg_t) + request.vendor_id_len +
                  sizeof(uint16_t) + VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE;

    response_len = sizeof(response_buffer);
    status = libspdm_get_vendor_defined_response(spdm_context, request_len, request_buffer,
                                                 &response_len, response_buffer);

    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
}

int libspdm_rsp_vendor_defined_response_error_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(rsp_vendor_defined_response_err_case1),
        cmocka_unit_test(rsp_vendor_defined_response_err_case2),
        cmocka_unit_test(rsp_vendor_defined_response_err_case3),
        cmocka_unit_test(rsp_vendor_defined_response_err_case4),
        cmocka_unit_test(rsp_vendor_defined_response_err_case5),
        cmocka_unit_test(rsp_vendor_defined_response_err_case6),
        cmocka_unit_test(rsp_vendor_defined_response_err_case7),
        cmocka_unit_test(rsp_vendor_defined_response_err_case8),
        cmocka_unit_test_setup(rsp_vendor_defined_response_err_case9,
                               libspdm_unit_test_reset_context),
        cmocka_unit_test_setup(rsp_vendor_defined_response_err_case10,
                               libspdm_unit_test_reset_context),
        cmocka_unit_test_setup(rsp_vendor_defined_response_err_case11,
                               libspdm_unit_test_reset_context),
        cmocka_unit_test_setup(rsp_vendor_defined_response_err_case12,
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

#endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */
