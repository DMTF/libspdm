/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP)

#pragma pack(1)
typedef struct {
    spdm_message_header_t header;
    /* param1 - subcode of the request
     * param2 - Bit[7:4]: reserved
     *          Bit[3:0]: slot_id */
    uint8_t request_attributes;
    uint8_t reserved[3];
    uint8_t nonce[32];
} spdm_get_endpoint_info_request_max_t;
#pragma pack()

/* request signature, correct */
static spdm_get_endpoint_info_request_max_t m_libspdm_get_endpoint_info_request1 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_ENDPOINT_INFO,
      SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER, 0},
    SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
    {0, 0, 0},
    /* nonce */
};
static size_t m_libspdm_get_endpoint_info_request1_size =
    sizeof(spdm_get_endpoint_info_request_t) + SPDM_NONCE_SIZE;

/* request signature, correct, with slot_id == 0x1 */
static spdm_get_endpoint_info_request_max_t m_libspdm_get_endpoint_info_request2 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_ENDPOINT_INFO,
      SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER, 0x1},
    SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
    {0, 0, 0},
    /* nonce */
};
static size_t m_libspdm_get_endpoint_info_request2_size =
    sizeof(spdm_get_endpoint_info_request_t) + SPDM_NONCE_SIZE;

/* request signature, correct, with slot_id == 0xF */
static spdm_get_endpoint_info_request_max_t m_libspdm_get_endpoint_info_request3 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_ENDPOINT_INFO,
      SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER, 0xF},
    SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
    {0, 0, 0},
    /* nonce */
};
static size_t m_libspdm_get_endpoint_info_request3_size =
    sizeof(spdm_get_endpoint_info_request_t) + SPDM_NONCE_SIZE;

/* not request signature, correct */
static spdm_get_endpoint_info_request_max_t m_libspdm_get_endpoint_info_request4 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_ENDPOINT_INFO,
      SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER, 0},
    0,
    {0, 0, 0},
};
static size_t m_libspdm_get_endpoint_info_request4_size = sizeof(spdm_get_endpoint_info_request_t);

/**
 * Test 1: Successful response to get endpoint_info with signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code,
 *                    correct transcript.message_encap_e size,
 *                    correct response message size and fields
 *                    correct signature verification
 **/
static void req_encap_endpoint_info_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t* session_info;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_endpoint_info_response_t *spdm_response;
    uint32_t endpoint_info_size;
    uint8_t endpoint_info_buffer[LIBSPDM_MAX_ENDPOINT_INFO_LENGTH];
    void* signature;
    size_t signature_size;
    bool result;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }

    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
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
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_info = NULL;

    libspdm_reset_message_encap_e(spdm_context, session_info);
    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_endpoint_info_request1.nonce);
    status = libspdm_get_encap_response_endpoint_info(
        spdm_context, m_libspdm_get_endpoint_info_request1_size,
        &m_libspdm_get_endpoint_info_request1, &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* response size check */
    endpoint_info_size = 0;
    libspdm_generate_device_endpoint_info(
        spdm_context, NULL, SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
        SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
        &endpoint_info_size, endpoint_info_buffer);
    signature_size = libspdm_get_asym_signature_size(
        spdm_context->connection_info.algorithm.req_base_asym_alg);
    assert_int_equal(response_size,
                     sizeof(spdm_endpoint_info_response_t) + SPDM_NONCE_SIZE +
                     sizeof(uint32_t) + endpoint_info_size + signature_size);
    spdm_response = (void *)response;

    /* response message check */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENDPOINT_INFO);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    /* transcript.message_encap_e size check */
    assert_int_equal(spdm_context->transcript.message_encap_e.buffer_size, 0);
#endif

    /* signature verification */
    status = libspdm_append_message_encap_e(spdm_context, session_info,
                                            &m_libspdm_get_endpoint_info_request1,
                                            m_libspdm_get_endpoint_info_request1_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_encap_e(spdm_context, session_info, spdm_response,
                                            response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    signature = (void *)((uint8_t *)spdm_response + response_size - signature_size);
    result = libspdm_verify_endpoint_info_signature(
        spdm_context, session_info, false, m_libspdm_get_endpoint_info_request1.header.param2,
        signature, signature_size);
    assert_true(result);

    free(data);
#if !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    /* The key was parsed with req_base_asym_alg, not base_asym_algo, so free it explicitly. */
    libspdm_req_asym_free(spdm_context->connection_info.algorithm.req_base_asym_alg,
                          spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
    spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key = NULL;
#endif
}

/**
 * Test 2: Successful response to get endpoint_info with signature, slot_id == 0x1
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code,
 *                    correct transcript.message_encap_e size,
 *                    correct response message size and fields
 *                    correct signature verification
 **/
static void req_encap_endpoint_info_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t* session_info;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_endpoint_info_response_t *spdm_response;
    uint32_t endpoint_info_size;
    uint8_t endpoint_info_buffer[LIBSPDM_MAX_ENDPOINT_INFO_LENGTH];
    void* signature;
    size_t signature_size;
    bool result;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }
    spdm_context->local_context.local_cert_chain_provision_size[1] = data_size;
    spdm_context->local_context.local_cert_chain_provision[1] = data;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[1].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[1].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[1].buffer),
                     data, data_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[1].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[1].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[1].leaf_cert_public_key);
#endif

    session_info = NULL;

    libspdm_reset_message_encap_e(spdm_context, session_info);
    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_endpoint_info_request1.nonce);
    status = libspdm_get_encap_response_endpoint_info(
        spdm_context, m_libspdm_get_endpoint_info_request2_size,
        &m_libspdm_get_endpoint_info_request2, &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* response size check */
    endpoint_info_size = 0;
    libspdm_generate_device_endpoint_info(
        spdm_context, NULL, SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
        SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
        &endpoint_info_size, endpoint_info_buffer);
    signature_size = libspdm_get_asym_signature_size(
        spdm_context->connection_info.algorithm.req_base_asym_alg);
    assert_int_equal(response_size,
                     sizeof(spdm_endpoint_info_response_t) + SPDM_NONCE_SIZE +
                     sizeof(uint32_t) + endpoint_info_size + signature_size);
    spdm_response = (void *)response;

    /* response message check */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENDPOINT_INFO);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    /* transcript.message_encap_e size check */
    assert_int_equal(spdm_context->transcript.message_encap_e.buffer_size, 0);
#endif

    /* signature verification */
    status = libspdm_append_message_encap_e(spdm_context, session_info,
                                            &m_libspdm_get_endpoint_info_request2,
                                            m_libspdm_get_endpoint_info_request2_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_encap_e(spdm_context, session_info, spdm_response,
                                            response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    signature = (void *)((uint8_t *)spdm_response + response_size - signature_size);
    result = libspdm_verify_endpoint_info_signature(
        spdm_context, session_info, false, m_libspdm_get_endpoint_info_request2.header.param2,
        signature, signature_size);
    assert_true(result);

    free(data);
#if !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    /* The key was parsed with req_base_asym_alg, not base_asym_algo, so free it explicitly. */
    libspdm_req_asym_free(spdm_context->connection_info.algorithm.req_base_asym_alg,
                          spdm_context->connection_info.peer_used_cert_chain[1].leaf_cert_public_key);
    spdm_context->connection_info.peer_used_cert_chain[1].leaf_cert_public_key = NULL;
#endif
}

/**
 * Test 3: Successful response to get endpoint_info with signature, slot_id == 0xF
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code,
 *                    correct transcript.message_encap_e size,
 *                    correct response message size and fields
 *                    correct signature verification
 **/
static void req_encap_endpoint_info_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t* session_info;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_endpoint_info_response_t *spdm_response;
    uint32_t endpoint_info_size;
    uint8_t endpoint_info_buffer[LIBSPDM_MAX_ENDPOINT_INFO_LENGTH];
    void* signature;
    size_t signature_size;
    bool result;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    if (!libspdm_read_requester_public_key(g_libspdm_use_req_asym_algo, &data, &data_size)) {
        fail();
    }
    spdm_context->local_context.local_public_key_provision = data;
    spdm_context->local_context.local_public_key_provision_size = data_size;
    spdm_context->encap_context.req_slot_id = 0xF;
    spdm_context->local_context.peer_public_key_provision = data;
    spdm_context->local_context.peer_public_key_provision_size = data_size;

    session_info = NULL;

    libspdm_reset_message_encap_e(spdm_context, session_info);
    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_endpoint_info_request1.nonce);
    status = libspdm_get_encap_response_endpoint_info(
        spdm_context, m_libspdm_get_endpoint_info_request3_size,
        &m_libspdm_get_endpoint_info_request3, &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* response size check */
    endpoint_info_size = 0;
    libspdm_generate_device_endpoint_info(
        spdm_context, NULL, SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
        SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
        &endpoint_info_size, endpoint_info_buffer);
    signature_size = libspdm_get_asym_signature_size(
        spdm_context->connection_info.algorithm.req_base_asym_alg);
    assert_int_equal(response_size,
                     sizeof(spdm_endpoint_info_response_t) + SPDM_NONCE_SIZE +
                     sizeof(uint32_t) + endpoint_info_size + signature_size);
    spdm_response = (void *)response;

    /* response message check */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENDPOINT_INFO);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    /* transcript.message_encap_e size check */
    assert_int_equal(spdm_context->transcript.message_encap_e.buffer_size, 0);
#endif

    /* signature verification */
    status = libspdm_append_message_encap_e(spdm_context, session_info,
                                            &m_libspdm_get_endpoint_info_request3,
                                            m_libspdm_get_endpoint_info_request3_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_encap_e(spdm_context, session_info, spdm_response,
                                            response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    signature = (void *)((uint8_t *)spdm_response + response_size - signature_size);
    result = libspdm_verify_endpoint_info_signature(
        spdm_context, session_info, false, m_libspdm_get_endpoint_info_request3.header.param2,
        signature, signature_size);
    assert_true(result);

    free(data);
}

/**
 * Test 4: Successful response to get endpoint_info without signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code,
 *                    correct response message size and fields
 **/
static void req_encap_endpoint_info_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_endpoint_info_response_t *spdm_response;
    uint32_t endpoint_info_size;
    uint8_t endpoint_info_buffer[LIBSPDM_MAX_ENDPOINT_INFO_LENGTH];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_NO_SIG;
    spdm_context->connection_info.capability.flags = 0;

    response_size = sizeof(response);
    status = libspdm_get_encap_response_endpoint_info(
        spdm_context, m_libspdm_get_endpoint_info_request4_size,
        &m_libspdm_get_endpoint_info_request4, &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* response size check */
    endpoint_info_size = 0;
    libspdm_generate_device_endpoint_info(
        spdm_context, NULL, SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
        0, &endpoint_info_size, endpoint_info_buffer);
    assert_int_equal(response_size,
                     sizeof(spdm_endpoint_info_response_t) +
                     sizeof(uint32_t) + endpoint_info_size);
    spdm_response = (void *)response;

    /* response message check */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENDPOINT_INFO);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 5: Successful response to get session-based endpoint_info with signature
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code,
 *                    correct transcript.message_encap_e size,
 *                    correct response message size and fields
 *                    correct signature verification
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void req_encap_endpoint_info_case5(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t* session_info;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_endpoint_info_response_t *spdm_response;
    uint32_t endpoint_info_size;
    uint8_t endpoint_info_buffer[LIBSPDM_MAX_ENDPOINT_INFO_LENGTH];
    void* signature;
    size_t signature_size;
    bool result;
    void *data;
    size_t data_size;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }

    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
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
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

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

    libspdm_reset_message_encap_e(spdm_context, session_info);
    response_size = sizeof(response);
    libspdm_get_random_number(SPDM_NONCE_SIZE, m_libspdm_get_endpoint_info_request1.nonce);
    status = libspdm_get_encap_response_endpoint_info(
        spdm_context, m_libspdm_get_endpoint_info_request1_size,
        &m_libspdm_get_endpoint_info_request1, &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* response size check */
    endpoint_info_size = 0;
    libspdm_generate_device_endpoint_info(
        spdm_context, NULL, SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
        SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
        &endpoint_info_size, endpoint_info_buffer);
    signature_size = libspdm_get_asym_signature_size(
        spdm_context->connection_info.algorithm.req_base_asym_alg);
    assert_int_equal(response_size,
                     sizeof(spdm_endpoint_info_response_t) + SPDM_NONCE_SIZE +
                     sizeof(uint32_t) + endpoint_info_size + signature_size);
    spdm_response = (void *)response;

    /* response message check */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENDPOINT_INFO);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    /* transcript.message_encap_e size check */
    assert_int_equal(session_info->session_transcript.message_encap_e.buffer_size, 0);
#endif

    /* signature verification */
    status = libspdm_append_message_encap_e(spdm_context, session_info,
                                            &m_libspdm_get_endpoint_info_request1,
                                            m_libspdm_get_endpoint_info_request1_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_append_message_encap_e(spdm_context, session_info, spdm_response,
                                            response_size - signature_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    signature = (void *)((uint8_t *)spdm_response + response_size - signature_size);
    result = libspdm_verify_endpoint_info_signature(
        spdm_context, session_info, false, m_libspdm_get_endpoint_info_request1.header.param2,
        signature, signature_size);
    assert_true(result);

    free(data);
#if !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    /* The key was parsed with req_base_asym_alg, not base_asym_algo, so free it explicitly. */
    libspdm_req_asym_free(spdm_context->connection_info.algorithm.req_base_asym_alg,
                          spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
    spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key = NULL;
#endif
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 6: Successful response to get endpoint_info without signature in a session
 * Expected Behavior: the request re-initializes the session's L1/L2 and leaves the connection's
 *                    L1/L2 alone, as the request is not part of it.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void req_encap_endpoint_info_case6(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_endpoint_info_response_t *spdm_response;
    uint32_t session_id;
    const spdm_message_header_t get_measurements = {
        SPDM_MESSAGE_VERSION_13, SPDM_GET_MEASUREMENTS, 0, 0
    };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_NO_SIG;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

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

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;

    /* Both the connection's and the session's L1/L2 hold a GET_MEASUREMENTS request. */
    libspdm_reset_message_m(spdm_context, NULL);
    status = libspdm_append_message_m(spdm_context, NULL, &get_measurements,
                                      sizeof(get_measurements));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    status = libspdm_append_message_m(spdm_context, session_info, &get_measurements,
                                      sizeof(get_measurements));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    response_size = sizeof(response);
    status = libspdm_get_encap_response_endpoint_info(
        spdm_context, m_libspdm_get_endpoint_info_request4_size,
        &m_libspdm_get_endpoint_info_request4, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ENDPOINT_INFO);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(session_info->session_transcript.message_m.buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, sizeof(get_measurements));
#else
    assert_null(session_info->session_transcript.digest_context_l1l2);
    assert_non_null(spdm_context->transcript.digest_context_l1l2);
#endif

    libspdm_reset_message_m(spdm_context, NULL);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

int libspdm_req_encap_endpoint_info_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Successful response to get endpoint_info with signature */
        cmocka_unit_test(req_encap_endpoint_info_case1),
        /* Successful response to get endpoint_info with signature, slot_id == 0x1 */
        cmocka_unit_test(req_encap_endpoint_info_case2),
        /* Successful response to get endpoint_info with signature, slot_id == 0xF */
        cmocka_unit_test(req_encap_endpoint_info_case3),
        /* Successful response to get endpoint_info without signature */
        cmocka_unit_test(req_encap_endpoint_info_case4),
        /* Successful response to get session-based endpoint_info with signature */
        cmocka_unit_test(req_encap_endpoint_info_case5),
        /* Get endpoint_info without signature in a session */
        cmocka_unit_test(req_encap_endpoint_info_case6),
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        true,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (...) */
